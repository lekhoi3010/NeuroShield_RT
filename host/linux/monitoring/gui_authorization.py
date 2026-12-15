"""Phase 3 GUI consent -> existing CLI ticket issuer, via a private controlling PTY.

No ticket signing, lease, robot, guest command or safety implementation lives here.
The same CLI exact-match prompt still issues/consumes the existing approval.
"""

import errno
import os
from pathlib import Path
import pty
import subprocess
import time
from monitoring.amr_view import ROOT, scenario_command
from controller.safety_scenarios import SCENARIOS

CONSENT_NS = 45_000_000_000
PROMPT = b'Type exactly: SIM 2S\r\n> '


class GuiConsent:
    def __init__(self, build, target, *, scenario="normal", clock=time.monotonic_ns):
        if scenario not in SCENARIOS:
            raise ValueError("unknown safety scenario")
        self.scenario = scenario
        self.build = Path(build).resolve()
        self.target = Path(target).resolve()
        self.clock = clock
        self.deadline = clock() + CONSENT_NS
        self.used = False

    def check(self, build, target):
        if (
            self.used
            or self.clock() >= self.deadline
            or Path(build).resolve() != self.build
            or Path(target).resolve() != self.target
        ):
            raise PermissionError(
                'GUI confirmation expired, reused or mismatched; confirm a new run'
            )

    def consume(self, build, target):
        self.check(build, target)
        self.used = True


class AuthorizedProcess:
    def __init__(self, process, master, consent, log):
        self.process = process
        self.master = master
        self.consent = consent
        self.log = log
        self.buffer = b''
        self.sent = False
        self.closed = False
        os.set_blocking(master, False)

    def pump(self):
        if not self.sent and self.consent.clock() >= self.consent.deadline:
            self.sent = True
            os.write(self.master, b'\n')
            raise PermissionError('GUI confirmation expired before delivery; confirm a new run')
        try:
            data = os.read(self.master, 16384)
        except BlockingIOError:
            return
        except OSError as exc:
            if exc.errno == errno.EIO:
                return
            raise
        if not data:
            return
        self.log.write(data)
        self.log.flush()
        self.buffer = (self.buffer + data)[-4096:]
        if not self.sent and PROMPT in self.buffer:
            try:
                self.consent.consume(self.consent.build, self.consent.target)
            except PermissionError:
                # Empty input fails the unchanged exact-match check. Never retry.
                os.write(self.master, b'\n')
                self.sent = True
                raise
            self.sent = True
            if os.write(self.master, b'SIM 2S\n') != 7:
                raise OSError('GUI consent delivery incomplete')

    def poll(self):
        self.pump()
        return self.process.poll()

    def wait(self):
        while self.process.poll() is None:
            self.pump()
            time.sleep(0.03)
        self.pump()
        return self.process.returncode

    def close(self):
        if not self.closed:
            self.closed = True
            os.close(self.master)
            self.log.close()


def launch_gui_scenario(build, target, consent, progress=lambda step: None):
    build = Path(build).resolve()
    target = Path(target).resolve()
    consent.check(build, target)
    if not build.is_relative_to((Path.home() / '.cache/neuroshield-build/phase2b').resolve()):
        raise ValueError('select an existing separate phase2b preparation')
    env = dict(os.environ, NEUROSHIELD_SIM_BUILD_DIR=str(build))
    progress('Preparing')
    checked = subprocess.run(
        [
            __import__('sys').executable,
            '-B',
            str(ROOT / 'QNX/tools/controlled-simulation.py'),
            'prepare',
        ],
        cwd=ROOT,
        env=env,
        text=True,
        capture_output=True,
        stdin=subprocess.DEVNULL,
    )
    if checked.returncode:
        fd = os.open(
            target.with_suffix('.console.log'),
            os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW,
            0o600,
        )
        with os.fdopen(fd, 'w') as evidence:
            evidence.write(
                'NO-GO: preparation failed; no experiment started.\n'
                + checked.stdout
                + checked.stderr
            )
        raise RuntimeError(
            'NO-GO: preparation failed; no experiment started. '
            + (checked.stderr or checked.stdout)[-4000:]
        )
    consent.check(build, target)
    master, slave = pty.openpty()
    log = None
    try:
        log_path = target.with_suffix('.console.log')
        fd = os.open(log_path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
        log = os.fdopen(fd, 'wb')
        log.write(
            (
                'GUI consent for '
                + str(target)
                + '\nDelivery expires monotonic ns: '
                + str(consent.deadline)
                + '\n'
                + checked.stdout
            ).encode()
        )
        log.flush()
        command = scenario_command(target)
        command.extend(["--scenario", consent.scenario])
        # setsid is performed by Popen, not an unsafe Python preexec_fn in Qt.
        # Only this child gets the private PTY as controlling terminal.
        command[3] = 'import fcntl,termios; fcntl.ioctl(0,termios.TIOCSCTTY,0); ' + command[3]
        process = subprocess.Popen(
            command,
            cwd=ROOT,
            env=env,
            stdin=slave,
            stdout=slave,
            stderr=slave,
            start_new_session=True,
            close_fds=True,
        )
        progress('Connecting')
        return AuthorizedProcess(process, master, consent, log)
    except BaseException:
        os.close(master)
        if log:
            log.close()
        raise
    finally:
        os.close(slave)
