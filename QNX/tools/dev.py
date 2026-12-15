#!/usr/bin/env python3
"""User-owned QNX VM lifecycle and verified serial deployment. No sudo calls."""

import argparse
import base64
import contextlib
import fcntl
import getpass
import hashlib
import json
import os
from pathlib import Path
import re
import select
import shlex
import shutil
import socket
import stat
import subprocess
import sys
import time
import uuid

ROOT = Path(__file__).resolve().parents[2]
SDK = Path(os.environ.get('QNX_SDP_ROOT', Path.home() / 'qnx800')).resolve()
IMAGE = Path(os.environ.get('QNX_IMAGE_DIR', SDK / 'images/qemu/qemu')).resolve()
TAG = hashlib.sha256(str(ROOT).encode()).hexdigest()[:12]
STATE = Path(
    os.environ.get('QNX_DEV_STATE', Path.home() / '.cache/neuroshield-qnx-dev' / TAG / 'managed')
).resolve()
BUILD = Path(
    os.environ.get(
        'NEUROSHIELD_QNX_BUILD_DIR', Path.home() / '.cache/neuroshield-build/qnx-current'
    )
).resolve()
NAME = 'neuroshield-' + TAG


class Blocked(RuntimeError):
    pass


class GuestAccessError(Blocked):
    """Safe, fixed diagnostics; never include serial output or command text."""

    def __init__(self, category, detail):
        self.category = category
        super().__init__(detail)


def exec_guest(text):
    # Do not use live(): it deliberately collapses QMP errors for lifecycle
    # callers, hiding permission/transport errors as an absent guest.
    try:
        status = qmp('query-status')
    except OSError:
        raise GuestAccessError(
            'serial_transport', 'managed QMP host channel inaccessible'
        ) from None
    except (Blocked, ValueError, KeyError):
        raise GuestAccessError(
            'guest_unavailable', 'no responsive matching managed QMP guest'
        ) from None
    if not status or status.get('status') != 'running':
        raise GuestAccessError('guest_unavailable', 'managed guest is not running')
    try:
        require_authenticated()
    except Blocked:
        raise GuestAccessError(
            'authentication', 'guest shell not authenticated for this boot'
        ) from None
    try:
        with console() as c:
            identity(c)
            return command(c, text, 120)
    except (Blocked, OSError):
        raise GuestAccessError(
            'serial_transport', 'serial access, framing, or QNX identity verification failed'
        ) from None


def emit(status, component, detail):
    print(f'{status:7} {component}: {detail}', flush=True)


def save(name, data):
    STATE.mkdir(parents=True, exist_ok=True, mode=0o700)
    (STATE / name).write_text(json.dumps(data, indent=2) + '\n')


def run(args, **kw):
    return subprocess.run(list(map(str, args)), text=True, capture_output=True, **kw)


@contextlib.contextmanager
def locked(name):
    STATE.mkdir(parents=True, exist_ok=True, mode=0o700)
    with (STATE / name).open('a+') as lock:
        fcntl.flock(lock, fcntl.LOCK_EX)
        yield


class Channel:
    def __init__(self, name):
        for suffix in ('.in', '.out'):
            p = STATE / (name + suffix)
            if not p.exists() or not stat.S_ISFIFO(p.stat().st_mode):
                raise Blocked(f'{name} channel absent; start the managed guest first')
        self.reader = os.open(STATE / (name + '.out'), os.O_RDWR | os.O_NONBLOCK)
        self.writer = os.open(STATE / (name + '.in'), os.O_RDWR | os.O_NONBLOCK)
        self.name = name

    def close(self):
        os.close(self.reader)
        os.close(self.writer)

    def write(self, value):
        data = value.encode() if isinstance(value, str) else value
        until = time.monotonic() + 120
        while data:
            if time.monotonic() > until:
                raise Blocked('serial write timeout')
            if select.select([], [self.writer], [], 0.5)[1]:
                try:
                    n = os.write(self.writer, data[:32])
                    data = data[n:]
                    time.sleep(0.002)
                except BlockingIOError:
                    pass

    def read(self, timeout=0.1):
        if not select.select([self.reader], [], [], timeout)[0]:
            return ''
        try:
            data = os.read(self.reader, 65536).decode(errors='replace')
        except BlockingIOError:
            return ''
        # Vendor welcome text includes public default credentials; never log them.
        clean = re.sub(r'(?i)(password\s*[=:]\s*)\S+', r'\1[REDACTED]', data)
        with (STATE / (self.name + '.log')).open('a') as stream:
            stream.write(clean)
        return clean

    def drain(self):
        data = ''
        while True:
            chunk = self.read(0.02)
            if not chunk:
                return data
            data += chunk


def qmp(command, arguments=None, verify=True):
    with locked('qmp.lock'):
        channel = Channel('qmp')
        try:

            def request(name, args=None):
                ident = uuid.uuid4().hex
                obj = {'execute': name, 'id': ident}
                if args is not None:
                    obj['arguments'] = args
                channel.write(json.dumps(obj) + '\n')
                pending = ''
                until = time.monotonic() + 4
                while time.monotonic() < until:
                    pending += channel.read(0.2)
                    while '\n' in pending:
                        line, pending = pending.split('\n', 1)
                        try:
                            value = json.loads(line)
                        except ValueError:
                            continue
                        if value.get('id') == ident:
                            if 'error' in value:
                                raise Blocked(str(value['error']))
                            return value.get('return')
                raise Blocked('managed QMP endpoint did not respond; no running guest verified')

            channel.drain()
            try:
                request('qmp_capabilities')
            except Blocked as ex:
                if 'already' not in str(ex).lower() and 'negotiation' not in str(ex).lower():
                    raise
            if verify:
                actual = request('query-name')
                if actual.get('name') != NAME:
                    raise Blocked('QMP identity mismatch; refusing VM control')
                settings = json.loads((STATE / 'instance.json').read_text())
                if request('query-uuid').get('UUID') != settings['uuid']:
                    raise Blocked('QMP UUID mismatch; refusing unrelated VM control')
            return request(command, arguments)
        finally:
            channel.close()


def live():
    try:
        return qmp('query-status')
    except (Blocked, OSError, ValueError, KeyError):
        return None


def check(require_bridge=True, require_kvm=True, preflight_only=False):
    blocked = False

    def result(ok, name, detail):
        nonlocal blocked
        emit('PASS' if ok else 'BLOCKED', name, detail)
        blocked |= not ok

    result((SDK / 'qnxsdp-env.sh').exists(), 'SDK', str(SDK))
    compiler = SDK / 'host/linux/x86_64/usr/bin/qcc'
    compiler_result = (
        run(
            [
                'bash',
                '-c',
                'source "$1/qnxsdp-env.sh" >/dev/null && qcc --version',
                'bash',
                str(SDK),
            ]
        )
        if compiler.exists()
        else None
    )
    result(
        compiler_result is not None and compiler_result.returncode == 0,
        'compiler',
        compiler_result.stdout.strip() if compiler_result else 'qcc absent',
    )
    result(
        (IMAGE / 'output/ifs.bin').is_file() and (IMAGE / 'output/disk-qemu').is_file(),
        'official image',
        str(IMAGE),
    )
    qemu = shutil.which('qemu-system-x86_64')
    result(
        bool(qemu),
        'QEMU',
        run([qemu, '--version']).stdout.splitlines()[0] if qemu else 'install qemu-system-x86',
    )
    kvm = False
    try:
        descriptor = os.open('/dev/kvm', os.O_RDWR)
        try:
            api = fcntl.ioctl(descriptor, 0xAE00)
            kvm = api == 12
            kvm_detail = 'KVM API ' + str(api)
        finally:
            os.close(descriptor)
    except OSError as ex:
        kvm_detail = f'{ex.strerror}; effective device access unverified in this process'
    result(
        kvm or not require_kvm,
        'KVM',
        (
            'read/write open succeeded'
            if kvm
            else ('explicit software-emulation mode' if not require_kvm else kvm_detail)
        ),
    )
    try:
        sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        sock.bind(('127.0.0.1', 0))
        sock.close()
        network = True
    except OSError as ex:
        network = False
        network_detail = str(ex)
    result(
        network or not require_bridge,
        'host sockets',
        (
            'available'
            if network
            else (
                'not required for explicit serial-only mode'
                if not require_bridge
                else network_detail
            )
        ),
    )
    if require_bridge:
        result(
            Path('/sys/class/net/virbr0/bridge').exists(),
            'bridge',
            'virbr0 required; approved host-network-setup.sh prepares it',
        )
        helper = Path('/usr/lib/qemu/qemu-bridge-helper')
        ok = (
            helper.exists()
            and helper.stat().st_uid == 0
            and bool(helper.stat().st_mode & stat.S_ISUID)
        )
        result(
            ok,
            'bridge helper',
            'requires host root ownership, setuid bit and allow virbr0; namespace-mapped ownership is not host proof',
        )
        conf = Path('/etc/qemu/bridge.conf')
        result(
            conf.exists() and 'allow virbr0' in conf.read_text().splitlines(),
            'bridge ACL',
            '/etc/qemu/bridge.conf',
        )
        result(Path('/dev/net/tun').exists(), 'TUN', '/dev/net/tun')
    emit(
        'BLOCKED',
        'host support',
        'Ubuntu 26.04 is outside QSTI vendor support; local compatibility tests are experimental',
    )
    status = live()
    emit(
        'PASS' if status else 'BLOCKED',
        'managed guest',
        json.dumps(status) if status else 'no live, matching QMP identity',
    )
    connected = False
    if (
        status
        and (STATE / 'launch.json').exists()
        and json.loads((STATE / 'launch.json').read_text()).get('guest_boot_verified')
    ):
        try:
            with console() as channel:
                identity(channel)
                connected = True
                code, out = command(channel, 'ifconfig -a')
                save(
                    'guest_network.json', {'exit': code, 'output': out, 'verified_at': time.time()}
                )
                addresses = [
                    a for a in re.findall(r'inet ([0-9.]+)', out) if not a.startswith('127.')
                ]
                emit(
                    'PASS' if addresses else 'BLOCKED',
                    'guest IPv4',
                    ', '.join(addresses) if addresses else 'no non-loopback address verified',
                )
        except Blocked as ex:
            emit('BLOCKED', 'guest command access', str(ex))
    print('State/logs: ' + str(STATE))
    return not blocked and (preflight_only or connected)


@contextlib.contextmanager
def console():
    with locked('serial.lock'):
        c = Channel('serial')
        try:
            yield c
        finally:
            c.close()


def clean(text):
    return re.sub(r'\x1b\[[0-9;?]*[a-zA-Z]', '', text).replace('\r', '')


def command(c, text, timeout=30):
    c.drain()
    marker = uuid.uuid4().hex
    begin = 'NS_BEGIN_' + marker
    end = 'NS_END_' + marker
    c.write(
        "\n\nprintf '\\n"
        + begin
        + "\\n'; ( "
        + text
        + " ); ns_result=$?; printf '\\n"
        + end
        + ":%s\\n' \"$ns_result\"\n"
    )
    data = ''
    until = time.monotonic() + timeout
    while time.monotonic() < until:
        data += c.read(0.1)
        value = clean(data)
        start = value.find('\n' + begin + '\n')
        finish = re.search(r'\n' + end + r':(\d+)\n', value)
        if start >= 0 and finish:
            return int(finish.group(1)), value[start + len(begin) + 2 : finish.start()]
        if len(data) > 4 * 1024 * 1024:
            raise Blocked('console response exceeded bound')
    raise Blocked('guest command timeout: log in through dev.py login; inspect serial.log')


def identity(c):
    code, out = command(c, 'uname -s; uname -r; uname -p', 10)
    fields = out.strip().splitlines()
    if (
        code
        or len(fields) != 3
        or fields[0] != 'QNX'
        or not fields[1].startswith('8.0')
        or fields[2] != 'x86_64'
    ):
        raise Blocked('refusing target operation: QNX 8.0 x86_64 identity not established')
    emit('PASS', 'guest OS', ' / '.join(fields))
    if (STATE / 'launch.json').exists():
        launch = json.loads((STATE / 'launch.json').read_text())
        launch['guest_boot_verified'] = True
        save('launch.json', launch)
    save(
        'guest_identity.json',
        {
            'sysname': fields[0],
            'release': fields[1],
            'architecture': fields[2],
            'verified_at': time.time(),
        },
    )
    return fields


def has_controlling_tty():
    """Return whether this process can reach its controlling terminal.

    /dev/tty is the same device getpass uses after stdout/stderr are redirected.
    A normal stdin pipe is not sufficient for an interactive serial login.
    """
    try:
        descriptor = os.open('/dev/tty', os.O_RDWR)
    except OSError:
        return False
    try:
        return os.isatty(descriptor)
    finally:
        os.close(descriptor)


def persistent_service(args):
    """Opt in only after the owner installs this repository's user unit."""
    unit = NAME + '.service'
    installed = Path.home() / '.config/systemd/user' / unit
    if getattr(args, 'service_worker', False):
        if not args.foreground or not os.environ.get('INVOCATION_ID'):
            raise Blocked('service worker requires foreground execution by systemd')
        return False
    if not installed.is_file():
        return False
    default_state = (Path.home() / '.cache/neuroshield-qnx-dev' / TAG / 'managed').resolve()
    if STATE != default_state:
        raise Blocked(
            'installed user service uses the existing default state; refusing a different QNX_DEV_STATE'
        )
    if args.serial_only or args.tcg or args.foreground:
        raise Blocked('persistent service owns the KVM/virbr0 profile; no direct-launch fallback')
    result = run(['systemctl', '--user', 'start', unit])
    if result.returncode:
        raise Blocked('persistent service start failed; inspect systemctl --user status ' + unit)
    until = time.monotonic() + 90
    while time.monotonic() < until:
        if live():
            emit(
                'PASS',
                'persistent guest',
                'matching name/UUID verified; user service owns lifecycle',
            )
            return True
        result = run(['systemctl', '--user', 'is-active', unit])
        if result.returncode:
            raise Blocked(
                'persistent service is not active; inspect its journal; no direct-launch fallback'
            )
        time.sleep(0.2)
    raise Blocked(
        'persistent service has no verified QMP identity; inspect logs; no second launch attempted'
    )


def start(args):
    if os.geteuid() == 0:
        raise Blocked('run as your normal user; this tool never starts QEMU as root')
    if persistent_service(args):
        return
    with locked('lifecycle.lock'):
        if getattr(args, 'service_worker', False):
            # Never adopt a terminal-owned VM or create a replacement identity/disk.
            for name in ('instance.json', 'disk.qcow2'):
                if not (STATE / name).is_file():
                    raise Blocked('persistent worker requires the existing ' + name)
            if (STATE / 'qemu.pid').exists():
                raise Blocked(
                    'existing QEMU PID file; inspect or cleanly stop its verified owner before service start'
                )
        if live():
            if getattr(args, 'service_worker', False):
                raise Blocked(
                    'existing QMP guest cannot be adopted into a new service; no duplicate launched'
                )
            emit('PASS', 'guest', 'already running; preserved existing session and disk')
            launch = json.loads((STATE / 'launch.json').read_text())
            print('Active profile: ' + launch['acceleration'] + ' / ' + launch['network'])
            if launch['network'] == 'none':
                emit('BLOCKED', 'guest networking', 'active guest is serial-only')
            print('Build/deploy/test/stop tools: ' + str(ROOT / 'QNX/tools'))
            print('Logs: ' + str(STATE))
            return
        if not check(not args.serial_only, not args.tcg, preflight_only=True):
            raise Blocked(
                'preflight failed; no VM started. Use the approved host setup from a real terminal. Explicit --serial-only --tcg is available for diagnostics.'
            )
        base = IMAGE / 'output/disk-qemu'
        STATE.mkdir(parents=True, exist_ok=True, mode=0o700)
        STATE.chmod(0o700)
        instance_file = STATE / 'instance.json'
        if instance_file.exists():
            instance = json.loads(instance_file.read_text())
            if instance['base'] != str(base):
                raise Blocked('base image changed; select a separate QNX_DEV_STATE')
        else:
            suffix = os.urandom(3).hex()
            instance = {
                'uuid': str(uuid.uuid4()),
                'base': str(base),
                'mac': '52:54:00:' + ':'.join(suffix[i : i + 2] for i in range(0, 6, 2)),
                'base_size': base.stat().st_size,
            }
            save('instance.json', instance)
        overlay = STATE / 'disk.qcow2'
        if not overlay.exists():
            p = run(['qemu-img', 'create', '-f', 'qcow2', '-F', 'raw', '-b', base, overlay])
            if p.returncode:
                raise Blocked(p.stderr)
        info = run(['qemu-img', 'info', '--output=json', overlay])
        if info.returncode:
            raise Blocked(info.stderr)
        if json.loads(info.stdout).get('full-backing-filename') != str(base):
            raise Blocked('overlay backing image mismatch')
        for name in ('serial.in', 'serial.out', 'qmp.in', 'qmp.out'):
            p = STATE / name
            if p.exists() and not stat.S_ISFIFO(p.stat().st_mode):
                raise Blocked('unexpected non-FIFO ' + str(p))
            if not p.exists():
                os.mkfifo(p, 0o600)
        cmd = [
            'qemu-system-x86_64',
            '-name',
            NAME,
            '-uuid',
            instance['uuid'],
            '-accel',
            'tcg' if args.tcg else 'kvm',
            '-cpu',
            'max' if args.tcg else 'host',
            '-smp',
            '2',
            '-m',
            '2048',
            '-drive',
            f'file={overlay},format=qcow2,if=ide,id=drv0',
            '-kernel',
            str(IMAGE / 'output/ifs.bin'),
            '-display',
            'none',
            '-monitor',
            'none',
            '-chardev',
            f'pipe,id=serial0,path={STATE}/serial',
            '-serial',
            'chardev:serial0',
            '-qmp',
            f'pipe:{STATE}/qmp',
            '-object',
            'rng-random,filename=/dev/urandom,id=rng0',
            '-device',
            'virtio-rng-pci,rng=rng0',
            '-pidfile',
            str(STATE / 'qemu.pid'),
        ]
        if args.serial_only:
            cmd += ['-nic', 'none']
        else:
            cmd += [
                '-netdev',
                'bridge,br=virbr0,id=net0',
                '-device',
                'virtio-net-pci,netdev=net0,mac=' + instance['mac'],
            ]
        save(
            'launch.json',
            {
                'command': cmd,
                'network': 'none' if args.serial_only else 'virbr0',
                'acceleration': 'TCG' if args.tcg else 'KVM',
                'time': time.time(),
                'guest_boot_verified': False,
            },
        )
        startup_serial = Channel('serial')
        startup_qmp = Channel('qmp')
        if args.foreground:
            log = (STATE / 'qemu.stderr.log').open('a')
            process = subprocess.Popen(cmd, stdin=subprocess.DEVNULL, stdout=log, stderr=log)
        else:
            p = run(cmd + ['-daemonize', '-D', str(STATE / 'qemu.stderr.log')])
            if p.returncode:
                raise Blocked(p.stderr or 'QEMU launch failed; inspect qemu.stderr.log')
        until = time.monotonic() + 5
        while not live() and time.monotonic() < until:
            time.sleep(0.1)
        if not live():
            raise Blocked('QEMU did not establish matching QMP identity')
        startup_serial.close()
        startup_qmp.close()
        emit('PASS', 'QEMU process', 'running; this is not yet proof of guest boot')
        print('Login/identity: ' + str(ROOT / 'QNX/tools/check-dev.fish') + ' --login')
        print('Build: ' + str(ROOT / 'QNX/tools/build.sh'))
        print('Deploy: ' + str(ROOT / 'QNX/tools/deploy.sh'))
        print('Tests: ' + str(ROOT / 'QNX/tools/run-tests.sh'))
        print('Stop: ' + str(ROOT / 'QNX/tools/stop-dev.fish'))
        print('Logs: ' + str(STATE))
    if args.foreground:
        print(
            'Foreground supervisor active; use a second terminal for login/build/deploy/test/stop.',
            flush=True,
        )
        try:
            code = process.wait()
            if code:
                raise Blocked(
                    'foreground QEMU exited with status '
                    + str(code)
                    + '; inspect qemu.stderr.log and service journal'
                )
        except KeyboardInterrupt:
            process.terminate()
            process.wait(timeout=10)
        finally:
            log.close()


def login(args):
    if not live():
        raise Blocked('managed QNX VM not running')
    launch_path = STATE / 'launch.json'
    if not launch_path.exists():
        raise Blocked('managed guest launch identity is missing')
    launch = json.loads(launch_path.read_text())
    if not launch.get('guest_boot_verified') and not has_controlling_tty():
        raise Blocked(
            'interactive serial login requires a controlling TTY; run this command from a real terminal'
        )
    with console() as c:
        launch = json.loads((STATE / 'launch.json').read_text())
        if launch.get('guest_boot_verified'):
            identity(c)
            print('Existing authenticated guest shell is ready.')
            return
        data = c.drain()
        c.write('\n')
        until = time.monotonic() + 150
        while time.monotonic() < until:
            data += c.read(0.3)
            if 'login:' in data:
                c.write(args.user + '\n')
                data = ''
                break
            if re.search(r'\]\$|\]#|\$ $|# $', clean(data)):
                break
        else:
            raise Blocked('no guest login prompt; inspect serial.log')
        if not data:
            until = time.monotonic() + 10
            while time.monotonic() < until:
                data += c.read(0.2)
                if 'Password:' in data:
                    break
            else:
                raise Blocked('guest did not request login credentials')
            password = getpass.getpass('QNX guest password (not stored): ')
            c.write(password + '\n')
            password = ''
            data = ''
            until = time.monotonic() + 20
            while time.monotonic() < until:
                data += c.read(0.2)
                if re.search(r'\]\$|\]#|\$ $|# $', clean(data)):
                    break
                if 'Login incorrect' in data:
                    raise Blocked('guest rejected credentials')
            else:
                raise Blocked('guest shell prompt not observed')
        c.write("stty -echo; PS1=''; PS2=''; export HISTFILE=/dev/null\n")
        time.sleep(0.1)
        identity(c)
        code, out = command(c, 'ifconfig -a')
        save('guest_network.json', {'exit': code, 'output': out, 'verified_at': time.time()})
        (STATE / 'guest_network.log').write_text(out)
        print('Guest login and monotonic identity channel ready; no password saved.')


def stop(args):
    if not live():
        emit('PASS', 'stop', 'no matching running guest; nothing killed')
        return
    try:
        require_authenticated()
        with console() as c:
            identity(c)
            rc, out = command(c, 'sync')
            if rc:
                raise Blocked('guest sync failed')
            # Guest sudo has its own policy; -n never prompts or stores credentials.
            c.write('sudo -n shutdown -b\n')
            time.sleep(3)
            c.drain()
    except Blocked:
        if not args.force:
            raise Blocked(
                'cannot confirm guest sync; log in first or explicitly use --force (possible guest filesystem recovery)'
            )
    qmp('quit')
    if live():
        raise Blocked('QMP quit returned but guest is still responsive')
    save(
        'stop.json',
        {
            'time': time.time(),
            'qmp_identity_verified': True,
            'force': args.force,
            'running_after_stop': False,
        },
    )
    emit('PASS', 'stop', 'matching QMP instance stopped; overlay and logs preserved')


def service_stop(args):
    """Never turn a failed authenticated shutdown into a raw QEMU signal.

    The unit deliberately has no stop timeout. A blocked stop stays visible
    until the owner restores the channel or separately authorizes force.
    """
    if args.force:
        raise Blocked(
            'persistent shutdown never forces QEMU; use separately approved dev.py stop --force'
        )
    # Serialize with startup before deciding whether its PID file is absent.
    with locked('lifecycle.lock'):
        while (STATE / 'qemu.pid').exists():
            try:
                qmp('query-status')  # Do not collapse permission/identity failures via live().
                stop(args)
                if not (STATE / 'qemu.pid').exists():
                    return
            except (Blocked, OSError, ValueError, KeyError) as exc:
                emit('BLOCKED', 'persistent shutdown', str(exc))
            time.sleep(10)


def upload(c, encoded, remote):
    # Acknowledge each bounded batch through the shell's secondary prompt. This
    # honors the emulated UART/guest tty capacity instead of flooding its input.
    c.drain()
    c.write("PS2='@NS_MORE@'\n")
    time.sleep(0.05)
    c.drain()
    marker = 'NS_DATA_' + uuid.uuid4().hex
    done = 'NS_UPLOAD_' + uuid.uuid4().hex

    def prompts(count):
        data = ''
        until = time.monotonic() + 30
        while data.count('@NS_MORE@') < count:
            if time.monotonic() > until:
                raise Blocked('serial upload acknowledgement timed out; no transfer accepted')
            data += c.read(0.05)

    c.write('base64 -d > ' + shlex.quote(remote) + " <<'" + marker + "'\n")
    prompts(1)
    lines = encoded.splitlines(keepends=True)
    for index in range(0, len(lines), 8):
        batch = lines[index : index + 8]
        c.write(''.join(batch))
        prompts(len(batch))
    c.write(marker + '\n')
    c.write("ns_upload=$?; printf '\\n" + done + ":%s\\n' \"$ns_upload\"\n")
    data = ''
    until = time.monotonic() + 30
    while time.monotonic() < until:
        data += c.read(0.05)
        match = re.search(done + r':(\d+)\n', clean(data))
        if match:
            if int(match.group(1)):
                raise Blocked('guest base64 decoder failed')
            return
    raise Blocked('serial upload completion not observed')


def artifacts():
    return [
        'qnx_hello_c',
        'qnx_hello_cpp',
        'neuroshield_qnx_runtime',
        'neuroshield_qnx_transport',
        'qnx_adapter_tests',
        'qnx_motion_gate_probe',
        'qnx_crossos_protocol_tests',
        'qnx_crossos_runtime_smoke',
        'qnx_runtime_smoke',
        'canonical/core_tests',
        'canonical/timing_tests',
    ]


def require_authenticated():
    if not (STATE / 'launch.json').exists() or not json.loads(
        (STATE / 'launch.json').read_text()
    ).get('guest_boot_verified'):
        raise Blocked('guest shell not authenticated for this boot; run check-dev.fish --login')


def deploy(args):
    require_authenticated()
    if not live():
        raise Blocked('no managed QNX guest; no target deployment claimed')
    for name in artifacts():
        if not (BUILD / name).is_file():
            raise Blocked('missing build artifact ' + str(BUILD / name) + '; run build.sh')
    stage = STATE / 'stage'
    stage.mkdir(exist_ok=True)
    # Stage stripped copies only, preserving build artifacts and source files.
    strip = SDK / 'host/linux/x86_64/usr/bin/ntox86_64-strip'
    paths = {name: BUILD / name for name in artifacts()}
    paths['guest_verify.sh'] = ROOT / 'QNX/tools/guest_verify.sh'
    manifest = {}
    with console() as c:
        identity(c)
        code, out = command(c, 'command -v base64; command -v cksum')
        if code or len(out.strip().splitlines()) != 2:
            raise Blocked('guest requires base64 and cksum for verified serial transfer')
        code, _ = command(
            c, "mkdir -p neuroshield-dev/canonical neuroshield-dev/lib; chmod 700 neuroshield-dev"
        )
        if code:
            raise Blocked('guest deployment directory is not writable')
        # Ship the GNU C++ runtime privately; no guest system libraries replaced.
        for name in ('libstdc++.so.6', 'libgcc_s.so.1'):
            provided, _ = command(
                c,
                'test -r /usr/lib/'
                + name
                + ' || test -r /lib/'
                + name
                + ' || test -r /system/lib/'
                + name
                + ' || test -r /system/usr/lib/'
                + name,
            )
            if provided == 0:
                emit(
                    'PASS',
                    'guest runtime library',
                    name + ' already provided; no system library modified',
                )
                continue
            matches = list((SDK / 'target/qnx/x86_64').glob('lib/' + name)) + list(
                (SDK / 'target/qnx/x86_64').glob('usr/lib/' + name)
            )
            if matches:
                paths['lib/' + name] = matches[0].resolve()
        for name, source in paths.items():
            target = stage / name
            target.parent.mkdir(parents=True, exist_ok=True)
            shutil.copyfile(source, target)
            if name != 'guest_verify.sh':
                p = run([strip, '-g', target])
                if p.returncode:
                    raise Blocked(p.stderr)
            checksum = run(['cksum', target]).stdout.split()[:2]
            encoded = base64.encodebytes(target.read_bytes()).decode()
            # POSIX shell + official guest base64, with echo disabled and bounded lines.
            remote = 'neuroshield-dev/' + name
            existing_code, existing = command(c, 'cksum ' + shlex.quote(remote) + ' 2>/dev/null')
            if existing_code or existing.split()[:2] != checksum:
                temporary = remote + '.upload-' + uuid.uuid4().hex
                upload(c, encoded, temporary)
                code, out = command(c, 'cksum ' + shlex.quote(temporary))
                if code or out.split()[:2] != checksum:
                    raise Blocked(
                        'staged transfer checksum mismatch; existing target preserved: ' + name
                    )
                code, _ = command(
                    c,
                    'chmod 700 '
                    + shlex.quote(temporary)
                    + ' && mv -f '
                    + shlex.quote(temporary)
                    + ' '
                    + shlex.quote(remote),
                )
                if code:
                    raise Blocked('atomic deployment failed: ' + name)
            code, out = command(c, 'cksum ' + shlex.quote(remote))
            if code or out.split()[:2] != checksum:
                raise Blocked('transfer checksum mismatch ' + name)
            manifest[name] = {
                'source_sha256': hashlib.sha256(source.read_bytes()).hexdigest(),
                'sha256': hashlib.sha256(target.read_bytes()).hexdigest(),
                'cksum': checksum,
                'bytes': target.stat().st_size,
            }
            emit('PASS', 'deployed', name + ' (POSIX checksum verified on QNX)')
        code, _ = command(c, 'chmod 700 neuroshield-dev/* neuroshield-dev/canonical/*; sync')
        if code:
            raise Blocked('guest chmod/sync failed')
    save(
        'deployment.json',
        {
            'method': 'QEMU serial + QNX base64/cksum',
            'guest_dir': '$HOME/neuroshield-dev',
            'artifacts': manifest,
            'time': time.time(),
        },
    )


def tests(args):
    require_authenticated()
    if not live():
        raise Blocked('guest unavailable; refusing to substitute Linux tests')
    if not (STATE / 'deployment.json').exists():
        raise Blocked('deploy the verified artifacts first')
    deployment = json.loads((STATE / 'deployment.json').read_text())
    for name in artifacts():
        recorded = deployment['artifacts'][name].get('source_sha256')
        if recorded and (
            not (BUILD / name).exists()
            or recorded != hashlib.sha256((BUILD / name).read_bytes()).hexdigest()
        ):
            raise Blocked('build changed since deployment; rerun deploy.sh before tests')
    with console() as c:
        ident = identity(c)
        prefix = 'cd neuroshield-dev && '
        if any(name.startswith('lib/') for name in deployment['artifacts']):
            prefix += 'export LD_LIBRARY_PATH="$PWD/lib${LD_LIBRARY_PATH:+:$LD_LIBRARY_PATH}" && '
        separator = 'NS_STDERR_' + uuid.uuid4().hex
        code, out = command(
            c,
            prefix
            + 'sh ./guest_verify.sh "$PWD" > ns-tests.stdout 2> ns-tests.stderr; result=$?; cat ns-tests.stdout; printf \"\\n'
            + separator
            + '\\n\"; cat ns-tests.stderr; exit "$result"',
            180,
        )
        out, _, errors = out.partition('\n' + separator + '\n')
        (STATE / 'qnx-tests.stdout.log').write_text(out)
        (STATE / 'qnx-tests.stderr.log').write_text(errors)
        save(
            'qnx-tests.json',
            {'guest_identity': ident, 'exit': code, 'time': time.time(), 'transport': 'serial'},
        )
        print(out)
        if code:
            raise Blocked('QNX test runner failed; inspect qnx-tests.stdout.log and serial.log')
        separator = 'NS_STDERR_' + uuid.uuid4().hex
        code, out = command(
            c,
            prefix
            + './qnx_runtime_smoke ./neuroshield_qnx_runtime > ns-smoke.stdout 2> ns-smoke.stderr; result=$?; cat ns-smoke.stdout; printf \"\\n'
            + separator
            + '\\n\"; cat ns-smoke.stderr; exit "$result"',
            60,
        )
        out, _, errors = out.partition('\n' + separator + '\n')
        (STATE / 'qnx-runtime-smoke.stdout.log').write_text(out)
        (STATE / 'qnx-runtime-smoke.stderr.log').write_text(errors)
        log_code, log_data = command(c, prefix + 'cat runtime-smoke.guest.log')
        if log_code == 0:
            (STATE / 'runtime-smoke.guest.log').write_text(log_data)
        save('qnx-runtime-smoke.json', {'guest_identity': ident, 'exit': code, 'time': time.time()})
        print(out)
        if code:
            raise Blocked('QNX diagnostic runtime smoke failed; inspect guest log')
        emit(
            'PASS',
            'QNX execution',
            'target tests and local diagnostic runtime passed; cross-OS motion remains inhibited',
        )


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        'action',
        choices=[
            'start',
            'stop',
            'check',
            'login',
            'deploy',
            'tests',
            'exec',
            'paths',
            'service-stop',
        ],
    )
    parser.add_argument('--serial-only', action='store_true')
    parser.add_argument('--tcg', action='store_true')
    parser.add_argument('--foreground', action='store_true')
    parser.add_argument('--service-worker', action='store_true', help=argparse.SUPPRESS)
    parser.add_argument('--force', action='store_true')
    parser.add_argument('--user', default='qnxuser')
    parser.add_argument('--command')
    parser.add_argument('--result-json', action='store_true', help='safe structured exec result')
    args = parser.parse_args()
    if STATE == ROOT or ROOT in STATE.parents:
        raise Blocked('QNX_DEV_STATE must be outside the repository')
    if args.action == 'paths':
        print(
            json.dumps(
                {'state': str(STATE), 'build': str(BUILD), 'sdk': str(SDK), 'image': str(IMAGE)}
            )
        )
        return
    if args.action == 'check':
        if not check(not args.serial_only, not args.tcg):
            raise Blocked(
                'one or more prerequisites or guest command access unavailable in this process'
            )
    elif args.action == 'exec':
        if not args.command:
            raise Blocked('--command required')
        try:
            code, out = exec_guest(args.command)
        except GuestAccessError as ex:
            if args.result_json:
                print(json.dumps({'category': ex.category, 'detail': str(ex)}))
                sys.exit(3)
            raise
        if args.result_json:
            print(
                json.dumps(
                    {
                        'category': 'guest_execution' if code else 'ok',
                        'guest_exit': code,
                        'output': out,
                    }
                )
            )
        else:
            print(out)
        sys.exit(code)
    elif args.action == 'service-stop':
        service_stop(args)
    else:
        globals()[args.action](args)


if __name__ == '__main__':
    try:
        main()
    except (Blocked, OSError, subprocess.SubprocessError, ValueError) as ex:
        emit('BLOCKED', 'development environment', str(ex))
        sys.exit(3)
