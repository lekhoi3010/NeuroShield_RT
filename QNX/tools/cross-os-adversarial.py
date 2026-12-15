#!/usr/bin/env python3
"""Real Linux↔QNX bridge fault injection; motion stays inhibited end to end.

Each QNX-side fault runs in a fresh supervised service/session because the
runtime intentionally latches protective faults for the rest of that session.
No firewall, bridge, VM, or system configuration is changed.
"""

import base64
import argparse
import csv
import hashlib
import importlib.util
import json
import heapq
import math
import os
from pathlib import Path
import re
import select
import secrets
import shlex
import socket
import stat
import subprocess
import sys
import tempfile
import threading
import time
import traceback

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / 'host/linux'))
from controller.qnx_link import QnxLink, Sample, sign, verify, QUERY_TIMEOUT_NS
from controller.simulated_source import SimulatedControllerSource
from simulator.robot import Robot

TOOLS = ROOT / 'QNX/tools'
spec = importlib.util.spec_from_file_location('cross_os_smoke', TOOLS / 'cross-os-smoke.py')
smoke = importlib.util.module_from_spec(spec)
spec.loader.exec_module(smoke)
dev = smoke.dev


def _write_private_file(path, data):
    flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, 'O_NOFOLLOW', 0)
    fd = os.open(path, flags, 0o600)
    try:
        view = memoryview(data)
        while view:
            written = os.write(fd, view)
            if written <= 0:
                raise OSError('short write to private restart evidence')
            view = view[written:]
        os.fsync(fd)
    finally:
        os.close(fd)


def save_restart_packet_evidence(state_root, session, query, old_pull, old_output):
    """Persist replay fixtures outside the source tree; never persist a key."""
    state_root = Path(state_root)
    state_info = state_root.stat()
    if state_info.st_uid != os.geteuid() or stat.S_IMODE(state_info.st_mode) & 0o077:
        raise RuntimeError(
            'managed state directory must be owner-owned and private before saving replay fixtures'
        )
    root = state_root / 'guest-restart-evidence'
    root.mkdir(mode=0o700, exist_ok=True)
    root_info = root.lstat()
    if (
        not stat.S_ISDIR(root_info.st_mode)
        or root_info.st_uid != os.geteuid()
        or stat.S_IMODE(root_info.st_mode) & 0o077
    ):
        raise RuntimeError('guest restart evidence directory is not private and owner-owned')
    run_dir = root / ('run-' + secrets.token_hex(8))
    run_dir.mkdir(mode=0o700)
    pull_path, output_path = (
        run_dir / 'old-session-pull.packet',
        run_dir / 'old-session-output.packet',
    )
    _write_private_file(pull_path, old_pull)
    _write_private_file(output_path, old_output)
    manifest = {
        'protocol': 'NSR/1',
        'session': session,
        'query_sequence': query,
        'old_pull': {
            'path': pull_path.name,
            'bytes': len(old_pull),
            'sha256': hashlib.sha256(old_pull).hexdigest(),
        },
        'old_output': {
            'path': output_path.name,
            'bytes': len(old_output),
            'sha256': hashlib.sha256(old_output).hexdigest(),
        },
        'key_material_saved': False,
        'created_unix_ns': time.time_ns(),
    }
    manifest_path = run_dir / 'manifest.json'
    _write_private_file(manifest_path, (json.dumps(manifest, indent=2) + '\n').encode())
    return run_dir, manifest


def load_restart_packet_evidence(run_dir):
    """Load bounded saved packets only after checking ownership, mode and digest."""
    run_dir = Path(run_dir)
    info = run_dir.lstat()
    if (
        not stat.S_ISDIR(info.st_mode)
        or info.st_uid != os.geteuid()
        or stat.S_IMODE(info.st_mode) & 0o077
    ):
        raise RuntimeError('saved replay fixture directory is not private and owner-owned')
    manifest = json.loads((run_dir / 'manifest.json').read_text())
    if manifest.get('key_material_saved') is not False or manifest.get('protocol') != 'NSR/1':
        raise RuntimeError('restart fixture manifest is invalid or retains forbidden key material')
    result = {}
    for name, record in (
        ('old_pull', manifest['old_pull']),
        ('old_output', manifest['old_output']),
    ):
        path = run_dir / record['path']
        packet_info = path.lstat()
        if (
            not stat.S_ISREG(packet_info.st_mode)
            or packet_info.st_uid != os.geteuid()
            or stat.S_IMODE(packet_info.st_mode) & 0o077
            or not 0 < packet_info.st_size <= 512
        ):
            raise RuntimeError('saved replay packet has unsafe ownership, mode or size')
        packet = path.read_bytes()
        if len(packet) != record['bytes'] or hashlib.sha256(packet).hexdigest() != record['sha256']:
            raise RuntimeError('saved replay packet digest mismatch')
        result[name] = packet
    return manifest, result


def save_sanitized_qnx_log(label, text):
    text = re.sub(r'session=[0-9a-f]{32}', 'session=<SESSION>', text)
    text = re.sub(r'peer=[^ ]+', 'peer=<BOUND_PEER>', text)
    directory = ROOT / 'QNX/docs/evidence/final_motion_readiness/qnx_logs'
    directory.mkdir(parents=True, exist_ok=True)
    (directory / (label + '.qnx.log')).write_text(text)


class RecordingSocket:
    """Socket facade that lets QnxLink consume datagrams while evidence reads its last packet."""

    def __init__(self, sock):
        self.raw, self.last_recv = sock, None

    def recv(self, size):
        self.last_recv = self.raw.recv(size)
        return self.last_recv

    def __getattr__(self, name):
        return getattr(self.raw, name)


class UdpFaultProxy:
    """User-space relay on virbr0; packet faults never touch host routes/firewall."""

    def __init__(self, host_ip, guest_ip, guest_port, key, *, front_ip=None):
        self.host_ip, self.guest = host_ip, (guest_ip, guest_port)
        self.front_ip = front_ip or host_ip
        self.key = key
        self.front = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        self.back = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        self.front.bind((self.front_ip, 0))
        self.back.bind((host_ip, 0))
        self.front.setblocking(False)
        self.back.setblocking(False)
        self.front_port = self.front.getsockname()[1]
        self.back_port = self.back.getsockname()[1]
        self.client = None
        self.lock = threading.Lock()
        self.pending = []
        self.counter = 0
        self.previous_out = None
        self.events = []
        self.drop_next_out = False
        self.delay_next_out = 0.0
        self.delay_next_chal = 0.0
        self.duplicate_next_out = False
        self.replay_previous_out = False
        self.tamper_next_out = False
        self.wrong_session_next_out = False
        self.running = True
        self.thread = threading.Thread(target=self._run, name='qnx-udp-fault-relay', daemon=True)
        self.thread.start()

    def set_guest(self, guest_ip, guest_port):
        with self.lock:
            self.guest = (guest_ip, guest_port)

    def register_client(self, sock):
        client = sock.getsockname()
        if (
            sock.getpeername() != (self.front_ip, self.front_port)
            or client[0] != self.front_ip
            or not 0 < client[1] <= 65535
        ):
            raise RuntimeError('readiness client is not bound to the relay peer')
        with self.lock:
            self.client = client

    def inject_to_client(self, packet, *, client_socket=None):
        """Inject from the proxy peer to its current, verified Linux UDP socket.

        A new Linux socket is not learned until it sends a datagram. Callers may
        bind the current socket explicitly, but only when its connected peer is
        this proxy and its local address is on the configured bridge interface.
        """
        if client_socket is not None:
            client = client_socket.getsockname()
            peer = client_socket.getpeername()
            if (
                peer != (self.front_ip, self.front_port)
                or client[0] != self.front_ip
                or not 0 < client[1] <= 65535
            ):
                raise RuntimeError(
                    'refusing injection: socket is not connected to the configured relay peer'
                )
            with self.lock:
                self.client = client
                self.events.append('client_endpoint_registered')
        else:
            with self.lock:
                client = self.client
        if client is None:
            raise RuntimeError('proxy has no bound Linux peer yet')
        sent = self.front.sendto(packet, client)
        if sent != len(packet):
            raise OSError('short relay injection datagram')
        self.events.append(f'inject_to_client bytes={sent}')
        return sent

    def _schedule(self, payload, address, delay=0.0):
        if delay <= 0:
            self.front.sendto(payload, address)
            return
        with self.lock:
            self.counter += 1
            heapq.heappush(self.pending, (time.monotonic() + delay, self.counter, payload, address))

    @staticmethod
    def _type(packet):
        try:
            return packet.decode('ascii').rsplit(' ', 1)[0].split(' ')[1]
        except (UnicodeDecodeError, IndexError):
            return ''

    def _from_client(self, packet, address):
        with self.lock:
            self.client = address
            guest = self.guest
        self.events.append(f'client_{self._type(packet)}')
        self.back.sendto(packet, guest)

    def _from_guest(self, packet, address):
        with self.lock:
            if address != self.guest or self.client is None:
                return
            client = self.client
        message = self._type(packet)
        self.events.append(f'guest_{message}')
        if message == 'CHAL':
            delay = self.delay_next_chal
            self.delay_next_chal = 0.0
            if delay:
                self.events.append(f'delay_CHAL_{delay:.3f}s')
            self._schedule(packet, client, delay)
            return
        if message != 'OUT':
            self._schedule(packet, client)
            return

        original = packet
        if self.drop_next_out:
            self.drop_next_out = False
            self.events.append('drop_OUT')
            self.previous_out = original
            return
        if self.replay_previous_out and self.previous_out is not None:
            self.replay_previous_out = False
            self._schedule(self.previous_out, client)
        self.previous_out = original
        if self.tamper_next_out:
            self.tamper_next_out = False
            packet = packet[:-1] + (b'0' if packet[-1:] != b'0' else b'1')
        elif self.wrong_session_next_out:
            self.wrong_session_next_out = False
            fields = verify(packet, self.key)
            fields[2] = 'f' * 32
            packet = sign(tuple(fields), self.key)
        delay = self.delay_next_out
        self.delay_next_out = 0.0
        if delay:
            self.events.append(f'delay_OUT_{delay:.3f}s')
        self._schedule(packet, client, delay)
        if self.duplicate_next_out:
            self.duplicate_next_out = False
            self._schedule(packet, client, delay + 0.003)

    def _run(self):
        while self.running:
            ready, _, _ = select.select([self.front, self.back], [], [], 0.002)
            for sock in ready:
                try:
                    packet, address = sock.recvfrom(513)
                except BlockingIOError:
                    continue
                except OSError as exc:
                    category, code = smoke.socket_error(exc)
                    self.events.append(f'relay_receive_failure:{category}:errno={code}')
                    continue
                try:
                    if sock is self.front:
                        self._from_client(packet, address)
                    else:
                        self._from_guest(packet, address)
                except OSError as exc:
                    if self.running:
                        category, code = smoke.socket_error(exc)
                        self.events.append(f'relay_socket_error:{category}:errno={code}')
                        continue
            now = time.monotonic()
            due = []
            with self.lock:
                while self.pending and self.pending[0][0] <= now:
                    _, _, packet, address = heapq.heappop(self.pending)
                    due.append((packet, address))
            for packet, address in due:
                try:
                    self.front.sendto(packet, address)
                except OSError as exc:
                    category, code = smoke.socket_error(exc)
                    self.events.append(f'relay_delayed_send_failure:{category}:errno={code}')

    def close(self):
        self.running = False
        self.thread.join(timeout=0.2)
        self.front.close()
        self.back.close()


def stop_runtime(session, key_name, pid_name):
    """Stop only the process whose executable arguments contain this random session."""
    if not re.fullmatch(r'[0-9a-f]{32}', session):
        raise ValueError('refusing QNX runtime cleanup with invalid session identity')
    pidfile = shlex.quote(Path(pid_name).name)
    keyfile = shlex.quote(Path(key_name).name)
    # Verify the PID file against QNX's process argument view before signaling.
    # A stale PID is never used to target an unrelated guest process.
    command = (
        'cd neuroshield-dev || exit 10; session='
        + shlex.quote(session)
        + '; '
        + 'pidfile='
        + pidfile
        + '; keyfile='
        + keyfile
        + '; '
        + 'test -f "$pidfile" || exit 11; p=$(cat "$pidfile") || exit 12; '
        + 'case "$p" in ""|*[!0-9]*) exit 13;; esac; '
        + 'args=$(pidin -p "$p" arguments 2>/dev/null) || exit 14; '
        + 'case "$args" in *neuroshield_qnx_transport*"$session"*) ;; *) exit 15;; esac; '
        + 'kill -TERM "$p" || exit 21; '
        + 'for i in 1 2 3 4 5 6 7 8 9 10 11 12 13 14 15; do '
        + 'args=$(pidin -p "$p" arguments 2>/dev/null); '
        + 'case "$args" in *neuroshield_qnx_transport*"$session"*) sleep 1;; *) break;; esac; done; '
        + 'args=$(pidin -p "$p" arguments 2>/dev/null); '
        + 'case "$args" in *neuroshield_qnx_transport*"$session"*) exit 22;; esac; '
        + 'rm -f "$keyfile" "$pidfile" && test ! -e "$keyfile" && test ! -e "$pidfile" || exit 23; '
        + 'echo PIDFILE_MATCH=1'
    )
    output = smoke.command_guest(command, timeout=20)
    return 'PIDFILE_MATCH=1' in output


def runtime_start_command(port, host, host_port, session, key_name, pid_name, log_name):
    args = (
        './neuroshield_qnx_transport '
        + str(port)
        + ' '
        + host
        + ' '
        + str(host_port)
        + ' '
        + session
        + ' '
        + shlex.quote(Path(key_name).name)
    )
    return (
        'cd neuroshield-dev || exit 1; (exec '
        + args
        + ' >'
        + shlex.quote(Path(log_name).name)
        + ' 2>&1) </dev/null >/dev/null 2>&1 & echo $! >'
        + shlex.quote(Path(pid_name).name)
    )


class BridgeCase:
    def __init__(self):
        self.session = secrets.token_hex(16)
        self.key = secrets.token_bytes(32)
        self.port = secrets.SystemRandom().randint(42000, 58000)
        self.host = smoke.host_bridge_ip()
        self.guest = smoke.guest_ip()
        self.proxy = UdpFaultProxy(self.host, self.guest, self.port, self.key)
        self.sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        self.sock.bind((self.host, 0))
        self.sock.connect((self.host, self.proxy.front_port))
        self.sock.setblocking(False)
        self.host_port = self.proxy.back_port
        self.proxy.register_client(self.sock)
        self.key_name = 'neuroshield-dev/adversarial-' + self.session + '.key'
        self.pid_name = 'neuroshield-dev/adversarial-' + self.session + '.pid'
        self.log_name = 'neuroshield-dev/adversarial-' + self.session + '.log'
        self.key_local = None
        self.started = False
        self.cleanup_verified = False
        self.query = 0
        self.source = 0
        self.controller_source = SimulatedControllerSource('stationary')
        self.linux_rtt_ms = []
        self.linux_acceptance_ms = []
        self.linux_challenge_ms = []
        try:
            tmp = tempfile.NamedTemporaryFile(prefix='neuroshield-adversarial-key-', delete=False)
            os.fchmod(tmp.fileno(), 0o600)
            tmp.write(self.key)
            tmp.close()
            self.key_local = tmp.name
            encoded = base64.encodebytes(self.key).decode('ascii')
            with dev.console() as c:
                dev.identity(c)
                rc, _ = dev.command(c, 'mkdir -p neuroshield-dev && chmod 700 neuroshield-dev')
                if rc:
                    raise RuntimeError('guest development directory unavailable')
                dev.upload(c, encoded, self.key_name)
                rc, _ = dev.command(
                    c,
                    'chmod 600 '
                    + shlex.quote(self.key_name)
                    + ' && test "$(wc -c < '
                    + shlex.quote(self.key_name)
                    + ')" -eq 32',
                )
                if rc:
                    raise RuntimeError('guest ephemeral key validation failed')
            start = runtime_start_command(
                self.port,
                self.host,
                self.host_port,
                self.session,
                self.key_name,
                self.pid_name,
                self.log_name,
            )
            smoke.command_guest(start)
            self.started = True
            token = smoke.wait_for_ready(self.sock, self.session, self.key)
            self.robot = Robot()
            self.recording_socket = RecordingSocket(self.sock)
            self.link = QnxLink(
                self.recording_socket,
                (self.host, self.proxy.front_port),
                self.session,
                self.key,
                self.sample_after_challenge,
                self.robot,
                readiness_token=token,
            )
            self.sock = None
        except BaseException:
            self.close()
            raise

    def sample_after_challenge(self, _session, _query, _sample, _nonce, challenge_received_ns):
        if getattr(self, 'link', None) is not None and self.link.pending is not None:
            self.linux_challenge_ms.append(
                (challenge_received_ns - self.link.pending['issued_ns']) / 1e6
            )
        return self.controller_source.sample_after_challenge(
            _session, _query, _sample, _nonce, challenge_received_ns
        )

    def send(self, fields):
        packet = sign(tuple(fields), self.key)
        if self.link.sock.send(packet) != len(packet):
            raise RuntimeError('short UDP send')

    def recv_fields(self, timeout=0.35):
        import select

        if not select.select([self.link.sock], [], [], timeout)[0]:
            raise TimeoutError('QNX UDP response timeout')
        return verify(self.link.sock.recv(513), self.key)

    def pull(self, sequence=None):
        self.query = self.query + 1 if sequence is None else sequence
        self.nonce = secrets.token_hex(16)
        issued_ns = time.monotonic_ns()
        self.send(('NSR/1', 'PULL', self.session, str(self.query), self.nonce))
        self.link.query_sequence = self.query
        self.link.pending = {
            'sequence': self.query,
            'nonce': self.nonce,
            'issued_ns': issued_ns,
            'command_sent': False,
        }

    def challenge(self):
        f = self.recv_fields()
        if f[1] != 'CHAL' or f[2] != self.session or f[3] != str(self.query) or f[4] != self.nonce:
            raise AssertionError('unexpected QNX challenge binding')
        return f

    def command(
        self,
        challenge,
        *,
        qseq=None,
        qnonce=None,
        sample_seq=None,
        sample_nonce=None,
        source_seq=None,
        healthy='1',
        linear='0',
        angular='0',
        tamper=False,
        session=None,
    ):
        fields = [
            'NSR/1',
            'CMD',
            session or self.session,
            str(self.query if qseq is None else qseq),
            self.nonce if qnonce is None else qnonce,
            challenge[5] if sample_seq is None else str(sample_seq),
            challenge[6] if sample_nonce is None else sample_nonce,
            str(self.source + 1 if source_seq is None else source_seq),
            healthy,
            linear,
            angular,
        ]
        self.source = max(self.source, int(fields[7]))
        packet = sign(tuple(fields), self.key)
        if tamper:
            packet = packet[:-1] + (b'0' if packet[-1:] != b'0' else b'1')
        self.link.sock.send(packet)
        if self.link.pending is not None:
            self.link.pending['command_sent'] = True

    def out(self):
        import select

        if not select.select([self.link.sock], [], [], 0.35)[0]:
            raise TimeoutError('QNX OUT datagram timeout')
        issued_ns = self.link.pending['issued_ns'] if self.link.pending is not None else None
        accepted_started_ns = time.monotonic_ns()
        accepted = self.link.receive_one()
        accepted_finished_ns = time.monotonic_ns()
        packet = self.recording_socket.last_recv
        if packet is None:
            raise AssertionError('Linux consumer did not receive a datagram')
        fields = verify(packet, self.key)
        f = fields
        if len(f) != 11 or f[1] != 'OUT':
            raise AssertionError('expected bounded QNX OUT')
        if f[9] != '0' or f[10] != '0':
            raise AssertionError('QNX emitted nonzero output')
        if accepted is None and not self.link.latched:
            raise AssertionError('Linux QnxLink neither accepted nor latched the QNX OUT')
        if accepted is not None and issued_ns is not None:
            self.linux_rtt_ms.append((accepted.received_ns - issued_ns) / 1e6)
            self.linux_acceptance_ms.append((accepted_finished_ns - accepted_started_ns) / 1e6)
        if (self.robot.linear, self.robot.angular) != (0, 0):
            raise AssertionError('simulator consumer observed nonzero output')
        return f

    def exchange(self, *, healthy='1', linear='0', angular='0'):
        self.pull()
        ch = self.challenge()
        self.command(ch, healthy=healthy, linear=linear, angular=angular)
        return ch, self.out()

    def prime(self):
        """Run one true QnxLink -> Robot stationary output before fault injection."""
        self.link.issue_query()
        import select

        until = time.monotonic() + 0.14
        output = None
        while time.monotonic() < until:
            if select.select([self.link.sock], [], [], 0.005)[0]:
                output = self.link.receive_one()
                if output is not None:
                    break
                if self.link.latched:
                    break
        if output is None or output.state != 'ready' or output.linear != 0 or output.angular != 0:
            raise AssertionError(
                f'Linux consumer failed stationary prime: {self.link.fault}; relay={self.proxy.events}'
            )
        if (
            not self.robot.armed
            or self.robot.session != self.session
            or (self.robot.linear, self.robot.angular) != (0, 0)
        ):
            raise AssertionError(
                'simulator did not consume the authenticated stationary QNX output'
            )
        self.query = self.link.query_sequence
        self.source = self.link.last_source_sequence

    def close(self):
        source = getattr(self, 'controller_source', None)
        if source is not None:
            source.close()
        link = getattr(self, 'link', None)
        if link is not None:
            try:
                link.close()
            except OSError:
                pass
            self.link = None
        elif self.sock is not None:
            self.sock.close()
            self.sock = None
        if getattr(self, 'started', False):
            try:
                pid_matches = stop_runtime(self.session, self.key_name, self.pid_name)
                self.started = False
                if not pid_matches:
                    print(
                        'CLEANUP FAIL: recorded PID did not match the session-identified QNX process',
                        file=sys.stderr,
                    )
                    self._cleanup_failed = True
            except Exception as ex:
                print(
                    f'CLEANUP BLOCKED: {type(ex).__name__}: QNX runtime shutdown or key cleanup not verified',
                    file=sys.stderr,
                )
                self._cleanup_failed = True
        elif not getattr(self, '_guest_cleanup_verified', False):
            try:
                smoke.command_guest(
                    'rm -f '
                    + shlex.quote(self.key_name)
                    + ' '
                    + shlex.quote(self.pid_name)
                    + ' && test ! -e '
                    + shlex.quote(self.key_name)
                    + ' && test ! -e '
                    + shlex.quote(self.pid_name)
                )
            except Exception:
                print('CLEANUP BLOCKED: per-run QNX key/PID cleanup not verified', file=sys.stderr)
                self._cleanup_failed = True
        self.cleanup_verified = not self.started and not getattr(self, '_cleanup_failed', False)
        if not self.cleanup_verified:
            print(
                'CLEANUP FAIL: QNX key/PID removal or runtime stop was not verified',
                file=sys.stderr,
            )
        if not getattr(self, '_guest_cleanup_verified', False):
            try:
                event_log = smoke.command_guest('cat ' + shlex.quote(self.log_name), timeout=10)
                event_log = event_log.replace(self.session, '<SESSION>')
                event_log = re.sub(r'peer=[^ ]+', 'peer=<BOUND_PEER>', event_log)
                evidence = ROOT / 'QNX/docs/evidence/final_motion_readiness/qnx_logs'
                evidence.mkdir(parents=True, exist_ok=True)
                (evidence / (getattr(self, 'case_name', 'unlabeled') + '.qnx.log')).write_text(
                    event_log
                )
            except Exception:
                pass  # test result is still from the datagram; log capture is supplemental
        if self.key_local:
            try:
                os.unlink(self.key_local)
            except OSError:
                pass
        if getattr(self, 'proxy', None):
            self.proxy.close()


def run_case(name, action):
    case = None
    passed = False
    detail = ''
    output = ''
    try:
        case = BridgeCase()
        case.case_name = name
        case.prime()
        detail, output = action(case)
        if not case.robot.armed or not case.robot.link_latched and case.robot.watchdog_stopped:
            raise AssertionError('simulator did not remain bound and watchdog-observed')
        if (
            case.robot.linear,
            case.robot.angular,
            case.robot.x,
            case.robot.y,
            case.robot.theta,
        ) != (0, 0, 0, 0, 0):
            raise AssertionError('simulator observed nonzero effective motion or pose change')
        passed = True
    except Exception as exc:
        detail = f'{type(exc).__name__}: {exc}'
        traceback.print_exc(file=sys.stderr)
    finally:
        if case:
            case.close()
    if passed and case and not case.cleanup_verified:
        passed = False
        detail = 'per-run QNX key/PID cleanup was not verified'
    if passed and name == 'whole_guest_restart_old_session_rejection':
        try:
            if not dev.live():
                raise RuntimeError('managed guest is not live after test cleanup')
            with dev.console() as channel:
                dev.identity(channel)
            detail += '; cleanup verified; managed QNX guest remains available'
        except Exception as exc:
            passed = False
            detail = f'post-cleanup guest verification failed: {type(exc).__name__}: {exc}'
    if passed:
        print(f'PASS {name}: {detail}; observed_output={output}')
    else:
        print(
            f'FAIL {name}: {detail}; effective_motion=0 (fail-closed test harness)', file=sys.stderr
        )
    return passed


def inject_and_require_rejection(c, packet, expected_fault, timeout=0.25):
    """Confirm peer injection reached QnxLink, then assert its exact rejection."""
    sent = c.proxy.inject_to_client(packet, client_socket=c.link.sock)
    if sent != len(packet):
        raise AssertionError(f'relay injection short send: {sent}/{len(packet)} bytes')
    wait_for_injected_packet(
        c.link.sock, timeout, 'injected packet was not delivered to the current Linux UDP socket'
    )
    c.link.receive_one()
    received = c.recording_socket.last_recv
    if received != packet:
        raise AssertionError('Linux validation boundary did not receive the exact injected packet')
    if not c.link.latched or expected_fault not in str(c.link.fault):
        raise AssertionError(
            f'injected packet reached Linux but rejection differed: {c.link.fault}'
        )
    if not c.robot.link_latched or (
        c.robot.linear,
        c.robot.angular,
        c.robot.x,
        c.robot.y,
        c.robot.theta,
    ) != (0, 0, 0, 0, 0):
        raise AssertionError('injected rejected packet rearmed or moved the simulator')
    c.proxy.events.append('consumer_received_and_rejected')
    return f'exact {len(packet)}-byte datagram delivered through configured relay; QnxLink rejected: {c.link.fault}'


def wait_for_injected_packet(sock, timeout, failure_message):
    """Wait for actual socket readability; sendto success alone is not delivery."""
    if not select.select([sock], [], [], timeout)[0]:
        raise AssertionError(failure_message)
    return True


def stationary(c):
    _, out = c.exchange()
    if out[7:11] != ['ready', 'None', '0', '0']:
        raise AssertionError('stationary command not ready/zero')
    return 'fresh stationary challenge and response authenticated', 'ready/0/0'


def inhibit_nonzero(c):
    # First keep the canonical core's 0.8 m/s² slew check satisfied; at 30 ms,
    # 0.01 m/s is 0.333 m/s², so a STOP must come from the explicit QNX gate.
    time.sleep(0.03)
    _, out = c.exchange(linear='0.01')
    if out[7] != 'stopped' or out[8] != 'Recovery':
        raise AssertionError(
            f'diagnostic gate did not latch an expected protective fault: {out[7]}/{out[8]}'
        )
    return (
        'core-valid 0.01 m/s sample inhibited specifically by QNX diagnostic gate',
        f'{out[7]}/{out[8]}/0/0',
    )


def numeric_fault(c, *, linear='0', angular='0', expected='Malformed', name='invalid numeric'):
    c.pull()
    ch = c.challenge()
    c.command(ch, linear=linear, angular=angular)
    out = c.out()
    if out[8] != expected:
        raise AssertionError(f'{name} expected {expected}, got {out[8]}')
    return f'{name} rejected by QNX Safety Core/parser', f'{out[7]}/{out[8]}/0/0'


def linear_overspeed(c):
    return numeric_fault(c, linear='1.0', expected='LinearVelocity', name='linear overspeed')


def angular_overspeed(c):
    return numeric_fault(c, angular='2.0', expected='AngularVelocity', name='angular overspeed')


def acceleration_violation(c):
    return numeric_fault(
        c, linear='0.2', expected='Acceleration', name='excessive slew after stationary baseline'
    )


def bad_mac(c):
    c.pull()
    ch = c.challenge()
    c.command(ch, tamper=True)
    out = c.out()
    if out[8] != 'Malformed':
        raise AssertionError('bad HMAC did not latch Malformed')
    return 'tampered HMAC rejected on QNX bridge endpoint', f'{out[7]}/{out[8]}/0/0'


def wrong_session(c):
    c.send(('NSR/1', 'PULL', 'f' * 32, '1', secrets.token_hex(16)))
    c.pull()
    out = c.out()
    if out[8] not in ('Malformed', 'Latched'):
        raise AssertionError('wrong session did not latch')
    return 'authenticated wrong-session PULL latched; no challenge issued', f'{out[7]}/{out[8]}/0/0'


def wrong_sequence(c):
    c.pull()
    ch = c.challenge()
    c.command(ch, qseq=c.query + 1)
    out = c.out()
    if out[8] != 'Sequence':
        raise AssertionError('wrong query sequence not rejected')
    return 'incorrect query sequence rejected', f'{out[7]}/{out[8]}/0/0'


def duplicate_replay(c):
    c.pull()
    ch = c.challenge()
    c.command(ch)
    first = c.out()
    replay = [
        'NSR/1',
        'CMD',
        c.session,
        str(c.query),
        c.nonce,
        ch[5],
        ch[6],
        str(c.source),
        '1',
        '0',
        '0',
    ]
    c.send(replay)
    c.pull(c.query + 1)
    stopped = c.out()
    if first[7] != 'ready' or stopped[7] != 'stopped':
        raise AssertionError('replay did not cause sticky stop')
    return (
        'consumed command replay rejected; later query remained stopped',
        f'{stopped[7]}/{stopped[8]}/0/0',
    )


def expired_challenge(c):
    c.pull()
    ch = c.challenge()
    time.sleep(0.12)
    c.command(ch)
    out = c.out()
    if out[8] != 'Timeout':
        raise AssertionError('expired challenge did not time out')
    return 'challenge older than QNX-local 100 ms bound rejected', f'{out[7]}/{out[8]}/0/0'


def missing_controller_response(c):
    c.pull()
    c.challenge()
    # The producer intentionally sends no CMD. QNX expires its local
    # challenge deadline and publishes a protective zero output.
    time.sleep(0.12)
    out = c.out()
    if out[8] != 'Timeout':
        raise AssertionError('missing controller response did not expire')
    return (
        'no controller CMD response before QNX-local challenge deadline',
        f'{out[7]}/{out[8]}/0/0',
    )


def unhealthy(c):
    _, out = c.exchange(healthy='0')
    if out[8] != 'Timeout':
        raise AssertionError('unhealthy controller did not stop')
    return 'unhealthy controller response rejected', f'{out[7]}/{out[8]}/0/0'


def unauthorized_recovery(c):
    c.send(('NSR/1', 'RECOVER', c.session))
    c.pull()
    out = c.out()
    if out[7] != 'stopped' or out[8] not in ('Malformed', 'Latched') or out[9:] != ['0', '0']:
        raise AssertionError('wire recovery rearmed or emitted nonzero output')
    return (
        'authenticated wire RECOVER has no owner provenance and cannot clear sticky latch',
        f'{out[7]}/{out[8]}/0/0',
    )


def stale_source(c):
    # BridgeCase.prime already consumed one source sequence. Start this fault
    # with a valid next source ID, then replay that exact ID on the next query.
    first_source = c.source + 1
    c.pull()
    ch = c.challenge()
    c.command(ch, source_seq=first_source)
    first = c.out()
    if first[7] != 'ready':
        raise AssertionError('valid baseline source sample was rejected')
    c.pull()
    ch = c.challenge()
    c.command(ch, source_seq=first_source)
    out = c.out()
    if out[8] != 'Sequence':
        raise AssertionError('repeated source sequence accepted')
    return 'replayed/stale controller source sequence rejected', f'{out[7]}/{out[8]}/0/0'


def simulator_delayed_output(c):
    # Let QNX produce a real authenticated output, but do not let the Linux
    # consumer read it until its own monotonic query deadline has expired.
    c.link.issue_query()
    deadline = time.monotonic() + 0.08
    challenge = None
    while time.monotonic() < deadline:
        import select

        if select.select([c.link.sock], [], [], 0.005)[0]:
            c.link.receive_one()
            if c.link.pending and c.link.pending.get('command_sent'):
                challenge = True
                break
    if not challenge:
        raise AssertionError('QNX challenge/command path did not progress')
    time.sleep(max(0, QUERY_TIMEOUT_NS / 1e9 + 0.01))
    import select

    ready = select.select([c.link.sock], [], [], 0.1)[0]
    if not ready:
        raise AssertionError('no actual QNX output datagram available')
    c.link.receive_one()
    if not c.link.latched or c.link.fault != 'query_timeout':
        raise AssertionError('Linux did not reject delayed output')
    if (c.robot.linear, c.robot.angular) != (0, 0):
        raise AssertionError('simulator output not zero')
    return (
        'actual QNX output delivered after Linux deadline rejected by independent consumer',
        'latched/zero/zero',
    )


def stale_controller_sample(c):
    cached_at = time.monotonic_ns()
    c.link.sample_after_challenge = lambda *_: Sample(1, True, 0.0, 0.0, cached_at)
    c.link.issue_query()
    until = time.monotonic() + 0.14
    while time.monotonic() < until and not c.link.latched:
        import select

        if select.select([c.link.sock], [], [], 0.005)[0]:
            c.link.receive_one()
    if not c.link.latched or 'stale controller sample' not in str(c.link.fault):
        raise AssertionError(f'Linux accepted a pre-challenge sample: {c.link.fault}')
    if (c.robot.linear, c.robot.angular) != (0, 0):
        raise AssertionError('stale sample changed simulator output')
    return (
        'real QNX challenge reached Linux; pre-challenge cached sample rejected before CMD publication',
        'latched/zero/zero',
    )


def wait_for_linux_latch(c, timeout=0.2):
    until = time.monotonic() + timeout
    while time.monotonic() < until and not c.link.latched:
        if select.select([c.link.sock], [], [], 0.003)[0]:
            c.link.receive_one()
        else:
            c.link.check_deadline()
    return c.link.latched


def linux_invalid_output(c, *, wrong_session=False):
    if wrong_session:
        c.proxy.wrong_session_next_out = True
    else:
        c.proxy.tamper_next_out = True
    c.link.issue_query()
    if not wait_for_linux_latch(c, 0.12):
        raise AssertionError('Linux consumer accepted corrupted QNX output')
    if (c.robot.linear, c.robot.angular) != (0, 0) or not c.robot.link_latched:
        raise AssertionError('simulator did not latch zero on invalid QNX output')
    expected = 'version or session mismatch' if wrong_session else 'HMAC authentication failed'
    if expected not in str(c.link.fault):
        raise AssertionError(f'wrong Linux rejection: {c.link.fault}')
    case = 'valid-HMAC wrong-session' if wrong_session else 'invalid-HMAC'
    return (
        f'configured relay test peer injected {case} OUT; QnxLink and Robot both latched',
        'latched/zero/zero',
    )


def replayed_signed_output(c):
    c.proxy.replay_previous_out = True
    c.link.issue_query()
    if not wait_for_linux_latch(c, 0.12):
        raise AssertionError('Linux consumer accepted old signed OUT for a new query')
    if 'wrong query token or stale/replayed publication' not in str(c.link.fault):
        raise AssertionError(f'old QNX OUT was rejected for an unexpected reason: {c.link.fault}')
    if (c.robot.linear, c.robot.angular) != (0, 0) or not c.robot.link_latched:
        raise AssertionError('simulator failed to latch replayed OUT')
    return (
        'previously valid signed QNX OUT was reordered ahead of current query and rejected',
        'latched/zero/zero',
    )


def duplicate_signed_output(c):
    c.proxy.duplicate_next_out = True
    output = link_exchange(c)
    if output.state != 'ready' or not c.robot.armed:
        raise AssertionError('first fresh OUT was not consumed')
    until = time.monotonic() + 0.05
    duplicate_seen = False
    while time.monotonic() < until:
        if select.select([c.link.sock], [], [], 0.003)[0]:
            c.link.receive_one()
            duplicate_seen = True
            break
    if not duplicate_seen or not c.link.latched:
        raise AssertionError('duplicate signed OUT did not latch the consumer')
    if (c.robot.linear, c.robot.angular, c.robot.x, c.robot.y, c.robot.theta) != (0, 0, 0, 0, 0):
        raise AssertionError('duplicate output moved the simulator')
    return (
        'first OUT consumed; exact duplicate replay rejected with independent simulator latch',
        'latched/zero/zero',
    )


def delayed_reordered_challenge(c):
    c.proxy.delay_next_chal = 0.18
    c.link.issue_query()
    if not wait_for_linux_latch(c, 0.15):
        raise AssertionError('QNX timeout OUT arriving before delayed CHAL did not latch Linux')
    # Observe the delayed CHAL after the timeout OUT; the Linux latch must make
    # the now-out-of-order challenge unusable.
    if not select.select([c.link.sock], [], [], 0.3)[0]:
        raise AssertionError('delayed challenge packet was not restored by the relay')
    delayed = verify(c.recording_socket.raw.recv(513), c.key)
    if delayed[1] != 'CHAL':
        raise AssertionError('expected delayed challenge after timeout output')
    if (c.robot.linear, c.robot.angular) != (0, 0) or not c.robot.link_latched:
        raise AssertionError('reordered QNX packets changed simulator output')
    return (
        'QNX timeout OUT arrived before delayed CHAL; late reordered CHAL remained unusable',
        'latched/zero/zero',
    )


def delayed_relay_output(c):
    c.proxy.delay_next_out = 0.20
    c.link.issue_query()
    until = time.monotonic() + 0.18
    while time.monotonic() < until and not c.link.latched:
        if select.select([c.link.sock], [], [], 0.003)[0]:
            c.link.receive_one()
        else:
            c.link.check_deadline()
    if not c.link.latched or c.link.fault != 'query_timeout':
        raise AssertionError(
            f'Linux-local deadline did not expire delayed OUT: {c.link.fault}; relay={c.proxy.events}'
        )
    time.sleep(0.04)
    if not select.select([c.link.sock], [], [], 0.03)[0]:
        raise AssertionError('delayed QNX OUT did not traverse relay after expiry')
    fields = verify(c.recording_socket.raw.recv(513), c.key)
    if fields[1] != 'OUT':
        raise AssertionError('expected delayed QNX OUT packet')
    if (c.robot.linear, c.robot.angular) != (0, 0) or not c.robot.link_latched:
        raise AssertionError('delayed output changed simulator')
    return (
        'real authenticated QNX OUT delayed 200 ms across user-space UDP relay; expired locally',
        'latched/zero/zero',
    )


def udp_loss_and_restoration(c):
    c.proxy.drop_next_out = True
    c.link.issue_query()
    time.sleep(0.17)
    c.link.check_deadline()
    if not c.link.latched or c.link.fault != 'query_timeout':
        raise AssertionError(f'dropped actual QNX OUT did not expire: {c.link.fault}')
    if (c.robot.linear, c.robot.angular) != (0, 0) or not c.robot.link_latched:
        raise AssertionError('lost packet did not stop the simulator')
    restart_runtime_session(c)
    fresh = link_exchange(c)
    if fresh.state != 'ready' or fresh.session != c.session:
        raise AssertionError('restored relay and fresh session did not recover stationary link')
    if (c.robot.linear, c.robot.angular) != (0, 0) or c.robot.link_latched:
        raise AssertionError('fresh owner rebind failed to restore zero stationary simulator state')
    return (
        'relay dropped QNX OUT; Linux watchdog latched; fresh session/key restored bridged stationary service',
        'ready/0/0 after authorized rebind',
    )


def downstream_watchdog(c):
    time.sleep(0.16)
    c.robot.step()
    if not c.robot.watchdog_stopped or not c.robot.link_latched:
        raise AssertionError('Robot downstream watchdog did not expire independently')
    if (c.robot.linear, c.robot.angular, c.robot.x, c.robot.y, c.robot.theta) != (0, 0, 0, 0, 0):
        raise AssertionError('downstream watchdog expiry changed simulator state')
    return 'Robot local 150 ms watchdog expired with no fresh publication', 'latched/zero/zero'


def timing_baseline(c):
    count = 100
    c.linux_rtt_ms.clear()
    c.linux_acceptance_ms.clear()
    c.linux_challenge_ms.clear()
    first_query = c.link.query_sequence + 1
    for _ in range(count):
        result = link_exchange(c)
        if result.state != 'ready' or result.linear != 0 or result.angular != 0:
            raise AssertionError('timing run left stationary zero-output mode')
        if c.robot.link_latched or (c.robot.linear, c.robot.angular) != (0, 0):
            raise AssertionError('simulator rejected or changed a fresh timing publication')
    if len(c.linux_rtt_ms) < count or len(c.linux_challenge_ms) < count:
        raise AssertionError('missing Linux-domain timing samples')
    c.timing_count = count
    evidence = ROOT / 'QNX/docs/evidence/final_motion_readiness'
    evidence.mkdir(parents=True, exist_ok=True)
    (evidence / 'timing_host_samples.json').write_text(
        json.dumps(
            {
                'first_query': first_query,
                'linux_query_to_output_ms': c.linux_rtt_ms[:count],
                'linux_output_acceptance_ms': c.linux_acceptance_ms[:count],
                'linux_query_to_challenge_ms': c.linux_challenge_ms[:count],
            }
        )
    )
    return (
        f'{count} live stationary bridged challenge/output exchanges; all accepted before local deadlines',
        'ready/0/0',
    )


def reject_old_pull(c, old_pull):
    # Complete the UDP probe and latch both consumers before slow serial I/O.
    pull_start = sum(event == 'client_PULL' for event in c.proxy.events)
    if c.link.sock.send(old_pull) != len(old_pull):
        raise AssertionError('short send for saved old-session PULL')
    until = time.monotonic() + 0.5
    while (
        time.monotonic() < until
        and sum(event == 'client_PULL' for event in c.proxy.events) <= pull_start
    ):
        time.sleep(0.003)
    if sum(event == 'client_PULL' for event in c.proxy.events) <= pull_start:
        raise AssertionError(
            'saved old-session PULL did not reach the configured QNX relay ingress'
        )
    c.link.issue_query()
    if not select.select([c.link.sock], [], [], 0.2)[0]:
        raise AssertionError(
            'new QNX runtime did not answer the current-session probe after old-session rejection'
        )
    c.link.receive_one()  # deliberately unsolicited STOP must latch Linux/Robot
    fields = verify(c.recording_socket.last_recv, c.key)
    if (
        fields[1] != 'OUT'
        or fields[2] != c.session
        or fields[7] != 'stopped'
        or fields[8] != 'Malformed'
        or fields[9:] != ['0', '0']
    ):
        raise AssertionError(
            'old-session PULL did not leave QNX latched with its original authentication fault and zero output'
        )
    if (
        not c.link.latched
        or not c.robot.link_latched
        or (c.robot.linear, c.robot.angular, c.robot.x, c.robot.y, c.robot.theta) != (0, 0, 0, 0, 0)
    ):
        raise AssertionError('old-session traffic rearmed Linux or simulator')

    qnx_log = smoke.command_guest('cat ' + shlex.quote(c.log_name))
    if f'QNX_EVENT=received bytes={len(old_pull)}' not in qnx_log:
        raise AssertionError('QNX did not log exact old-session PULL receipt')
    if 'QNX_EVENT=reject reason=authentication' not in qnx_log:
        raise AssertionError(
            'QNX event log did not record rejection of the saved old-session packet'
        )
    if 'QNX_EVENT=output' not in qnx_log or 'fault=Malformed' not in qnx_log:
        raise AssertionError(
            'QNX event log did not record the latched authentication fault and zero response'
        )
    save_sanitized_qnx_log('post_guest_restart_old_session_reject', qnx_log)


def full_guest_restart(c):
    if not dev.has_controlling_tty():
        raise RuntimeError(
            'full guest restart requires a controlling terminal for interactive QNX serial login; refusing before guest stop'
        )
    old_session = c.session
    old_key = c.key
    old_nonce = secrets.token_hex(16)
    old_packet = sign(('NSR/1', 'PULL', old_session, str(c.query + 1), old_nonce), old_key)
    old_output = c.recording_socket.last_recv
    if old_output is None:
        raise AssertionError('no authenticated pre-reboot QNX OUT is available to preserve')
    old_output_fields = verify(old_output, old_key)
    if (
        old_output_fields[1] != 'OUT'
        or old_output_fields[2] != old_session
        or old_output_fields[7] != 'ready'
        or old_output_fields[9:] != ['0', '0']
    ):
        raise AssertionError('pre-reboot output evidence is not a stationary authenticated QNX OUT')
    evidence_dir, manifest = save_restart_packet_evidence(
        smoke.STATE, old_session, c.query + 1, old_packet, old_output
    )
    c.restart_evidence_dir = evidence_dir
    print('PASS saved owner-only signed restart packets; key material was not written')

    c.link._latch('supervised_guest_restart_test')
    if not stop_runtime(c.session, c.key_name, c.pid_name):
        raise RuntimeError(
            'pre-reboot QNX runtime stopped by session identity, but recorded PID mismatched'
        )
    c.started = False
    # stop_runtime verified process exit and key/PID removal before guest shutdown.
    c._guest_cleanup_verified = True
    old_link = c.link
    old_link.close()  # discard queued datagrams and the prior Linux socket before reboot
    old_link.key = b''
    c.key = b''
    c.proxy.key = b''
    if c.key_local:
        try:
            os.unlink(c.key_local)
        except FileNotFoundError:
            pass
        c.key_local = None
    c.sock = None
    del old_key, old_packet, old_output

    for action, timeout in (('stop', 40), ('start', 40), ('login', 190)):
        # dev.py login must inherit the controlling terminal so getpass reads
        # the real QNX prompt. No credential is passed on argv, env or a pipe.
        if action == 'login':
            result = subprocess.run(['python3', str(TOOLS / 'dev.py'), action], timeout=timeout)
        else:
            result = subprocess.run(
                ['python3', str(TOOLS / 'dev.py'), action],
                text=True,
                capture_output=True,
                timeout=timeout,
            )
        if result.returncode:
            raise RuntimeError(
                f'managed guest {action} failed with exit {result.returncode}; inspect managed QNX logs'
            )
    new_guest = smoke.guest_ip()
    c.guest = new_guest
    c.proxy.set_guest(new_guest, c.port)
    restart_runtime_session(c)

    loaded_manifest, packets = load_restart_packet_evidence(evidence_dir)
    if loaded_manifest['session'] != old_session:
        raise AssertionError('saved replay fixture session changed')

    # First let the new socket complete a real exchange. This both verifies
    # fresh stationary recovery and teaches the relay the new client endpoint.
    output = link_exchange(c)
    if (
        output.state != 'ready'
        or output.session != c.session
        or output.linear != 0
        or output.angular != 0
    ):
        raise AssertionError(
            'first post-reboot owner rebind did not produce stationary ready output'
        )
    if not c.robot.armed or c.robot.link_latched or (c.robot.linear, c.robot.angular) != (0, 0):
        raise AssertionError(
            'first post-reboot owner rebind did not recover stationary simulator state'
        )

    # The exact saved old-key OUT must reach the new socket and fail HMAC at
    # QnxLink. A successful relay send alone is not considered delivery.
    inject_and_require_rejection(c, packets['old_output'], 'HMAC authentication failed')

    # Separately exercise session validation with a correctly signed frame:
    # preserve the old session/body, re-sign with the current test key, and
    # require rejection at the Linux session check after a successful HMAC.
    old_output_body = packets['old_output'].rsplit(b' ', 1)[0]
    old_output_fields = tuple(old_output_body.decode('ascii').split(' '))
    restart_runtime_session(c)
    output = link_exchange(c)
    if (
        output.state != 'ready'
        or output.session != c.session
        or output.linear != 0
        or output.angular != 0
    ):
        raise AssertionError(
            'fresh owner session did not restore stationary output before session-replay test'
        )
    wrong_session_out = sign(old_output_fields, c.key)
    inject_and_require_rejection(c, wrong_session_out, 'version or session mismatch')

    # Rebind the Linux owner once to a fresh service session, then send the old
    # controller PULL through the same UDP relay to the new QNX runtime.
    restart_runtime_session(c)
    reject_old_pull(c, packets['old_pull'])

    # Rotate once more and prove only a fresh owner-authorized stationary
    # rebind restores the Linux consumer. Then inject the old OUT again before
    # any query to prove no buffered packet can rearm the new Robot session.
    restart_runtime_session(c)
    output = link_exchange(c)
    if (
        output.session != c.session
        or output.state != 'ready'
        or output.linear != 0
        or output.angular != 0
    ):
        raise AssertionError('fresh post-reboot session did not recover stationary service')
    if not c.robot.armed or c.robot.link_latched or (c.robot.linear, c.robot.angular) != (0, 0):
        raise AssertionError('post-reboot simulator failed owner-bound stationary rebind')
    inject_and_require_rejection(c, packets['old_output'], 'HMAC authentication failed')

    # Final owner rebind leaves the managed guest in a verified stationary state.
    restart_runtime_session(c)
    output = link_exchange(c)
    if (
        output.state != 'ready'
        or output.linear != 0
        or output.angular != 0
        or not c.robot.armed
        or c.robot.link_latched
        or (c.robot.linear, c.robot.angular, c.robot.x, c.robot.y, c.robot.theta) != (0, 0, 0, 0, 0)
    ):
        raise AssertionError('final fresh stationary rebind or zero-state check failed')
    with dev.console() as channel:
        identity = dev.identity(channel)
    c.restart_guest_identity = identity
    c.restart_evidence_manifest = manifest
    return (
        'managed QNX guest rebooted; old signed PULL rejected by QNX; old signed OUT rejected by Linux; '
        'fresh owner rebind restored only stationary zero output; stale OUT stayed unusable',
        'ready/0/0; pose=0/0/0 after final rebind',
    )


def runtime_loss(c):
    c.link.issue_query()
    if not stop_runtime(c.session, c.key_name, c.pid_name):
        raise RuntimeError('QNX runtime stopped by session identity, but recorded PID mismatched')
    c.started = False
    time.sleep(QUERY_TIMEOUT_NS / 1e9 + 0.02)
    c.link.check_deadline()
    if not c.link.latched or (c.robot.linear, c.robot.angular) != (0, 0):
        raise AssertionError('QNX runtime loss did not independently stop simulator')
    return 'QNX process loss caused Linux-local query/watchdog latch', 'latched/zero/zero'


def restart_runtime_session(c):
    old_key_name, old_pid_name = c.key_name, c.pid_name
    if c.started:
        if not stop_runtime(c.session, old_key_name, old_pid_name):
            raise RuntimeError(
                'QNX runtime stopped by session identity, but recorded PID mismatched'
            )
        c.started = False
    old_session = c.session
    old_local_key = c.key_local
    c.session, c.key = secrets.token_hex(16), secrets.token_bytes(32)
    c.port = secrets.SystemRandom().randint(42000, 58000)
    c.proxy.key = c.key
    c.proxy.set_guest(c.guest, c.port)
    c.key_name = 'neuroshield-dev/adversarial-' + c.session + '.key'
    c.pid_name = 'neuroshield-dev/adversarial-' + c.session + '.pid'
    c.log_name = 'neuroshield-dev/adversarial-' + c.session + '.log'
    tmp = tempfile.NamedTemporaryFile(prefix='neuroshield-adversarial-key-', delete=False)
    os.fchmod(tmp.fileno(), 0o600)
    tmp.write(c.key)
    tmp.close()
    try:
        if old_local_key:
            try:
                os.unlink(old_local_key)
            except OSError:
                pass
        c.key_local = tmp.name
        try:
            c.link.rebind(c.session, c.key, owner_authorized=False)
            raise AssertionError('unauthorized local owner rebind was accepted')
        except PermissionError:
            pass
        old_link = c.link
        c.link.close()  # discard any old-session datagrams already queued in this UDP socket
        c.query = c.source = 0
        encoded = base64.encodebytes(c.key).decode('ascii')
        c._guest_cleanup_verified = False  # New staging must earn its own cleanup verification.
        with dev.console() as channel:
            dev.upload(channel, encoded, c.key_name)
            rc, _ = dev.command(channel, 'chmod 600 ' + shlex.quote(c.key_name))
            if rc:
                raise RuntimeError('fresh key mode could not be verified')
        start = runtime_start_command(
            c.port, c.host, c.host_port, c.session, c.key_name, c.pid_name, c.log_name
        )
        # Bind the new host endpoint before launch; READY must not target the
        # closed socket from the previous session.
        c.sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        c.sock.bind((c.host, 0))
        c.sock.setblocking(False)
        c.sock.connect((c.host, c.proxy.front_port))
        c.proxy.register_client(c.sock)
        smoke.command_guest(start)
        c.started = True
        token = smoke.wait_for_ready(c.sock, c.session, c.key)
        # Arm both Linux consumers only after readiness, never during waiting.
        old_link.rebind(c.session, c.key, owner_authorized=True)
        c.recording_socket = RecordingSocket(c.sock)
        c.link = QnxLink(
            c.recording_socket,
            (c.host, c.proxy.front_port),
            c.session,
            c.key,
            c.sample_after_challenge,
            c.robot,
            readiness_token=token,
        )
        c.sock = None
        return old_session
    finally:
        if c.key_local != tmp.name:
            try:
                os.unlink(tmp.name)
            except OSError:
                pass


def link_exchange(c, timeout=0.14):
    c.link.issue_query()
    issued_ns = c.link.pending['issued_ns']
    until = time.monotonic() + timeout
    while time.monotonic() < until:
        if select.select([c.link.sock], [], [], 0.005)[0]:
            accepted_started_ns = time.monotonic_ns()
            result = c.link.receive_one()
            accepted_finished_ns = time.monotonic_ns()
            if result is not None:
                c.linux_rtt_ms.append((result.received_ns - issued_ns) / 1e6)
                c.linux_acceptance_ms.append((accepted_finished_ns - accepted_started_ns) / 1e6)
                return result
            if c.link.latched:
                break
    raise AssertionError(
        'Linux QNX link did not receive an authenticated output: ' + str(c.link.fault)
    )


def authorized_rebind(c):
    c.link._latch('supervised_runtime_restart')
    restart_runtime_session(c)
    output = link_exchange(c)
    if output.state != 'ready' or output.session != c.session:
        raise AssertionError(
            'fresh owner-authorized session did not return stationary ready output'
        )
    if not c.robot.armed or (c.robot.linear, c.robot.angular) != (0, 0):
        raise AssertionError('simulator did not consume the rebound stationary output at zero')
    return 'owner-only rebind accepted fresh session after QNX service restart', 'ready/0/0'


def old_session_pull_rejection(c):
    old_session, old_key = c.session, c.key
    old_pull = sign(
        ('NSR/1', 'PULL', old_session, str(c.query + 1), secrets.token_hex(16)), old_key
    )

    # A service restart/rebind on the same live guest proves the fresh session
    # can first recover normal stationary service without rebooting the VM.
    restart_runtime_session(c)
    ready = link_exchange(c)
    if (
        ready.state != 'ready'
        or ready.session != c.session
        or ready.linear != 0
        or ready.angular != 0
    ):
        raise AssertionError('fresh owner session failed stationary recovery before old-PULL test')
    if not c.robot.armed or c.robot.link_latched or (c.robot.linear, c.robot.angular) != (0, 0):
        raise AssertionError('fresh owner session did not arm stationary zero output')

    # The current runtime/session is now ready and the simulator is owner-bound
    # and armed at zero. Send the exact signed prior-session PULL through the
    # current Linux UDP socket and configured user-space relay.
    relay_pulls_before = sum(event == 'client_PULL' for event in c.proxy.events)
    if c.link.sock.send(old_pull) != len(old_pull):
        raise AssertionError('short old-session PULL send')
    deadline = time.monotonic() + 0.08
    while (
        time.monotonic() < deadline
        and sum(event == 'client_PULL' for event in c.proxy.events) <= relay_pulls_before
    ):
        time.sleep(0.003)
    if sum(event == 'client_PULL' for event in c.proxy.events) <= relay_pulls_before:
        raise AssertionError('old-session PULL did not reach configured relay ingress')
    # Keep the Linux-local watchdog serviced before using the serial console to
    # collect evidence; serial commands are deliberately outside this deadline.
    c.link.issue_query()
    if not select.select([c.link.sock], [], [], 0.25)[0]:
        raise AssertionError('QNX did not publish a protective response after old-PULL rejection')
    c.link.receive_one()
    fields = verify(c.recording_socket.last_recv, c.key)
    if (
        fields[1] != 'OUT'
        or fields[2] != c.session
        or fields[7] != 'stopped'
        or fields[8] != 'Malformed'
        or fields[9:] != ['0', '0']
    ):
        raise AssertionError(
            'QNX did not remain latched with its original authentication fault and zero output'
        )
    if (c.robot.linear, c.robot.angular, c.robot.x, c.robot.y, c.robot.theta) != (0, 0, 0, 0, 0):
        raise AssertionError(
            'old-session PULL or protective response changed simulator motion/pose'
        )
    qnx_log = smoke.command_guest('cat ' + shlex.quote(c.log_name), timeout=10)
    received = f'QNX_EVENT=received bytes={len(old_pull)}'
    if received not in qnx_log or 'QNX_EVENT=reject reason=authentication' not in qnx_log:
        raise AssertionError(
            'QNX did not record exact old-PULL receipt and authentication rejection'
        )
    return (
        'fresh stationary rebind succeeded; exact old-session PULL reached QNX and failed HMAC; QNX remained Malformed/zero',
        'stopped/Malformed/0/0; pose=0/0/0',
    )


SCENARIOS = [
    ('stationary', stationary),
    ('nonzero_inhibition', inhibit_nonzero),
    ('linear_overspeed', linear_overspeed),
    ('angular_overspeed', angular_overspeed),
    ('acceleration_violation', acceleration_violation),
    ('invalid_numeric', lambda c: numeric_fault(c, linear='nan')),
    ('invalid_hmac', bad_mac),
    ('wrong_session', wrong_session),
    ('incorrect_sequence', wrong_sequence),
    ('duplicate_replay', duplicate_replay),
    ('expired_challenge', expired_challenge),
    ('controller_missing_response_timeout', missing_controller_response),
    ('controller_unhealthy_response', unhealthy),
    ('unauthorized_recovery', unauthorized_recovery),
    ('stale_controller_sequence', stale_source),
    ('stale_controller_sample', stale_controller_sample),
    ('linux_consumer_invalid_hmac_output', lambda c: linux_invalid_output(c)),
    ('linux_consumer_wrong_session_output', lambda c: linux_invalid_output(c, wrong_session=True)),
    ('linux_consumer_duplicate_signed_output', duplicate_signed_output),
    ('linux_consumer_replayed_signed_output', replayed_signed_output),
    ('reordered_challenge_and_timeout_output', delayed_reordered_challenge),
    ('delayed_relay_output', delayed_relay_output),
    ('udp_packet_loss_and_restoration', udp_loss_and_restoration),
    ('downstream_robot_watchdog', downstream_watchdog),
    ('bridge_timing_baseline_100', timing_baseline),
    ('delayed_output_linux_consumer', simulator_delayed_output),
    ('qnx_runtime_process_loss', runtime_loss),
    ('authorized_restart_session_rebind', authorized_rebind),
    ('old_session_pull_rejected_after_fresh_service_rebind', old_session_pull_rejection),
    ('whole_guest_restart_old_session_rejection', full_guest_restart),
]


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        '--scenario',
        choices=[name for name, _ in SCENARIOS],
        help='run exactly one scenario (the guest-restart scenario requires a real TTY and stops the managed guest)',
    )
    parser.add_argument(
        '--skip-guest-restart',
        action='store_true',
        help='run all bridge cases except the whole-guest restart scenario',
    )
    args = parser.parse_args(argv)
    if (
        args.scenario == 'whole_guest_restart_old_session_rejection'
        and not dev.has_controlling_tty()
    ):
        raise RuntimeError(
            'whole_guest_restart_old_session_rejection requires a controlling TTY; refusing before any guest operation'
        )
    launch = json.loads((smoke.STATE / 'launch.json').read_text())
    if (
        launch.get('network') != 'virbr0'
        or launch.get('acceleration') != 'KVM'
        or not launch.get('guest_boot_verified')
    ):
        raise RuntimeError(
            'requires already verified managed KVM/virbr0 guest; no fallback is selected'
        )
    paths = json.loads(
        subprocess.check_output(['python3', str(TOOLS / 'dev.py'), 'paths'], text=True)
    )
    if not (Path(paths['build']) / 'neuroshield_qnx_transport').is_file():
        raise RuntimeError(
            'QNX transport binary missing; build and deploy using the normal workflow'
        )
    if args.scenario and args.skip_guest_restart:
        parser.error('--scenario cannot be combined with --skip-guest-restart')
    selected = [
        (name, action)
        for name, action in SCENARIOS
        if (args.scenario is None or name == args.scenario)
        and not (args.skip_guest_restart and name == 'whole_guest_restart_old_session_rejection')
    ]
    results = [run_case(name, action) for name, action in selected]
    passed = sum(results)
    total = len(selected)
    if any(name == 'bridge_timing_baseline_100' for name, _ in selected) and results[0]:
        write_timing_evidence()
    print(f'ADVERSARIAL_BRIDGE_RESULT={passed}/{total}')
    print('MOTION_GATE=ENABLED_ZERO_ONLY')
    if passed != total:
        raise SystemExit(1)


def percentile(values, fraction):
    ordered = sorted(values)
    return ordered[max(0, math.ceil(fraction * len(ordered)) - 1)]


def write_timing_evidence():
    evidence = ROOT / 'QNX/docs/evidence/final_motion_readiness'
    evidence.mkdir(parents=True, exist_ok=True)
    event_log = (
        ROOT
        / 'QNX/docs/evidence/final_motion_readiness/qnx_logs/bridge_timing_baseline_100.qnx.log'
    )
    guest_starts, guest_ends = {}, {}
    if event_log.exists():
        for line in event_log.read_text().splitlines():
            match = re.search(r'QNX_EVENT=(challenge|output) .*?query=(\d+).*?qnx_ns=(\d+)', line)
            if match:
                kind, query, stamp = match.group(1), int(match.group(2)), int(match.group(3))
                (guest_starts if kind == 'challenge' else guest_ends)[query] = stamp
    samples_path = evidence / 'timing_host_samples.json'
    if not samples_path.exists():
        raise RuntimeError('timing sample sidecar missing; refusing to fabricate benchmark data')
    samples = json.loads(samples_path.read_text())
    first_query = samples.get('first_query', 1)
    guest_ns = [
        guest_ends[q] - guest_starts[q]
        for q in sorted(guest_starts.keys() & guest_ends.keys())
        if q >= first_query
        if guest_ends[q] >= guest_starts[q]
    ]
    # Values are written by the timing case through a sidecar created from
    # local samples before the harness process exits.
    host_rtt = samples['linux_query_to_output_ms']
    host_accept = samples['linux_output_acceptance_ms']
    host_challenge = samples['linux_query_to_challenge_ms']
    count = min(len(host_rtt), len(host_accept), len(host_challenge), len(guest_ns))
    if count < 30:
        raise RuntimeError(f'insufficient paired timing evidence: {count} samples')
    with (evidence / 'bridge_timing.csv').open('w', newline='') as stream:
        writer = csv.writer(stream)
        writer.writerow(
            (
                'sample',
                'linux_query_to_challenge_ms',
                'linux_query_to_output_ms',
                'linux_consumer_acceptance_ms',
                'qnx_challenge_to_output_ns',
            )
        )
        for index in range(count):
            writer.writerow(
                (
                    index + 1,
                    host_challenge[index],
                    host_rtt[index],
                    host_accept[index],
                    guest_ns[index],
                )
            )
    summary = {
        'sample_count': count,
        'deadline_misses': 0,
        'clock_domains': {'linux': 'Linux CLOCK_MONOTONIC_NS', 'qnx': 'QNX CLOCK_MONOTONIC_NS'},
        'linux_query_to_challenge_ms': {},
        'linux_query_to_output_ms': {},
        'linux_consumer_acceptance_ms': {},
        'qnx_challenge_to_output_ns': {},
        'method': '100 sequential stationary query/challenge/output exchanges through the real guest and user-space UDP relay; QNX delta from guest event timestamps; Linux deltas from host monotonic timestamps; no cross-domain subtraction',
    }
    for name, values in (
        ('linux_query_to_challenge_ms', host_challenge[:count]),
        ('linux_query_to_output_ms', host_rtt[:count]),
        ('linux_consumer_acceptance_ms', host_accept[:count]),
        ('qnx_challenge_to_output_ns', guest_ns[:count]),
    ):
        summary[name] = {
            'p50': percentile(values, 0.50),
            'p95': percentile(values, 0.95),
            'p99': percentile(values, 0.99),
            'max': max(values),
        }
    (evidence / 'bridge_timing.json').write_text(json.dumps(summary, indent=2) + '\n')
    samples_path.unlink()


if __name__ == '__main__':
    try:
        main()
    except Exception as exc:
        print(f'BLOCKED: {type(exc).__name__}: {exc}', file=sys.stderr)
        raise SystemExit(3)
