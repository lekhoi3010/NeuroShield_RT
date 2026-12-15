"""Authenticated, single-flight UDP client for the QNX SafetyCore service.

No controller packet is accepted as output. Every simulator update must be an
authenticated QNX response to the one live Linux query. Motion remains disabled
by the QNX runtime; this module rejects nonzero output as an additional gate.
"""

from dataclasses import dataclass
import errno
import select
import hashlib
import hmac
import math
import os
from pathlib import Path
import re
import secrets
import socket
import stat
import time

MAX_DATAGRAM = 512
QUERY_TIMEOUT_NS = 150_000_000
CHALLENGE_RESPONSE_BUDGET_NS = 50_000_000  # leaves QNX-local network/processing margin under 100 ms
UINT64_MAX = (1 << 64) - 1
_SESSION = re.compile(r'[0-9a-f]{32}\Z')
_TOKEN = re.compile(r'[0-9a-f]{32}\Z')
_INTEGER = re.compile(r'(?:0|[1-9][0-9]*)\Z')
_FAULTS = frozenset(
    (
        'None',
        'Version',
        'NonFinite',
        'LinearVelocity',
        'AngularVelocity',
        'Acceleration',
        'Sequence',
        'Timeout',
        'Clock',
        'Recovery',
        'Latched',
        'Malformed',
        'Configuration',
    )
)


def load_key_file(path):
    """Read only a user-owned regular 32-byte key file with mode 0600 or stricter."""
    path = Path(path)
    flags = os.O_RDONLY | getattr(os, 'O_CLOEXEC', 0) | getattr(os, 'O_NOFOLLOW', 0)
    fd = os.open(path, flags)
    try:
        info = os.fstat(fd)
        if (
            not stat.S_ISREG(info.st_mode)
            or info.st_uid != os.geteuid()
            or info.st_mode & 0o077
            or info.st_size != 32
        ):
            raise ValueError(
                'session key must be an owner-owned regular 32-byte file with no group/other access'
            )
        data = bytearray()
        while len(data) < 33:
            chunk = os.read(fd, 33 - len(data))
            if not chunk:
                break
            data.extend(chunk)
        if len(data) != 32:
            raise ValueError('session key must contain exactly 32 bytes')
        return bytes(data)
    finally:
        os.close(fd)


def _uint64(text):
    if not _INTEGER.fullmatch(text):
        raise ValueError('noncanonical unsigned integer')
    value = int(text)
    if value > UINT64_MAX:
        raise ValueError('integer outside uint64 range')
    return value


def _canonical(fields):
    text = ' '.join(fields)
    data = text.encode('ascii')
    if not data or len(data) + 65 > MAX_DATAGRAM or any(b < 32 or b > 126 for b in data):
        raise ValueError('invalid or oversized protocol frame')
    return data


def sign(fields, key):
    if not isinstance(key, bytes) or len(key) != 32:
        raise ValueError('HMAC key must be 32 bytes')
    canonical = _canonical(fields)
    return canonical + b' ' + hmac.new(key, canonical, hashlib.sha256).hexdigest().encode('ascii')


def verify(data, key):
    if not isinstance(data, bytes) or not 1 <= len(data) <= MAX_DATAGRAM:
        raise ValueError('invalid datagram length')
    try:
        text = data.decode('ascii')
    except UnicodeDecodeError as exc:
        raise ValueError('non-ASCII datagram') from exc
    if any(ord(ch) < 32 or ord(ch) > 126 for ch in text):
        raise ValueError('control byte in datagram')
    canonical, separator, mac = text.rpartition(' ')
    if not separator or not re.fullmatch(r'[0-9a-f]{64}', mac):
        raise ValueError('invalid HMAC encoding')
    fields = canonical.split(' ')
    if any(not f for f in fields) or ' '.join(fields) != canonical:
        raise ValueError('noncanonical spacing')
    expected = hmac.new(key, canonical.encode('ascii'), hashlib.sha256).hexdigest()
    if not hmac.compare_digest(mac, expected):
        raise ValueError('HMAC authentication failed')
    return fields


def socket_error(exc):
    code = exc.errno
    category = (
        'connection_refused'
        if code == errno.ECONNREFUSED
        else (
            'timeout'
            if isinstance(exc, TimeoutError) or code == errno.ETIMEDOUT
            else (
                'socket_closed'
                if code in (errno.EBADF, errno.ENOTSOCK, errno.ESHUTDOWN)
                else 'os_error'
            )
        )
    )
    return category, code


def wait_for_ready(sock, session, key, *, timeout=5.0, clock=time.monotonic, wait=select.select):
    """Passive authenticated readiness; no requests sent to an unbound port.

    No operational watchdog or Robot is armed here. A timeout never retries a
    command or recovers a session. The owner must provision a fresh session.
    """
    deadline = clock() + timeout
    try:
        while True:
            remaining = deadline - clock()
            if remaining <= 0:
                raise TimeoutError(errno.ETIMEDOUT, 'initialization deadline')
            if not wait([sock], [], [], remaining)[0]:
                raise TimeoutError(errno.ETIMEDOUT, 'initialization deadline')
            try:
                packet = sock.recv(MAX_DATAGRAM + 1)
            except BlockingIOError:
                continue
            fields = verify(packet, key)
            if (
                len(fields) != 4
                or fields[:3] != ['NSR/1', 'READY', session]
                or not _TOKEN.fullmatch(fields[3])
            ):
                raise ValueError('invalid authenticated readiness')
            return fields[3]
    except OSError as exc:
        category, code = socket_error(exc)
        raise RuntimeError(f'initialization:{category}:errno={code}') from None


@dataclass(frozen=True)
class Sample:
    """A fresh controller snapshot obtained synchronously after a QNX challenge."""

    source_sequence: int
    healthy: bool
    linear: float
    angular: float
    sampled_ns: int


@dataclass(frozen=True)
class VerifiedOutput:
    session: str
    query_sequence: int
    publication: int
    accepted_sequence: int
    state: str
    fault: str
    linear: float
    angular: float
    received_ns: int


class QnxLink:
    """Single-flight authenticated QNX transport and Linux-local expiry gate.

    `sample_after_challenge` must read the live command source synchronously; it
    must not dequeue/replay prebuilt command packets. `robot` receives only
    VerifiedOutput values, directly on the networking/simulator owner thread.
    """

    def __init__(
        self,
        sock,
        endpoint,
        session,
        key,
        sample_after_challenge,
        robot=None,
        *,
        clock_ns=time.monotonic_ns,
        random_hex=None,
        motion_enabled=False,
        readiness_token=None,
        motion_policy=None,
    ):
        if not _SESSION.fullmatch(session) or not isinstance(key, bytes) or len(key) != 32:
            raise ValueError('invalid session or key')
        if not callable(sample_after_challenge):
            raise ValueError('a synchronous command sampling callback is required')
        self.motion_policy = None
        if motion_enabled or motion_policy is not None:
            from controller.simulation_policy import MotionLease, SimulationRobot

            if (
                not motion_enabled
                or type(motion_policy) is not MotionLease
                or not motion_policy.valid()
                or motion_policy.session != session
                or motion_policy.endpoint != endpoint
                or endpoint[0] != '127.0.0.1'
                or sock.getpeername() != endpoint
                or sock.getsockname()[0] != '127.0.0.1'
                or type(robot) is not SimulationRobot
                or robot.lease is not motion_policy
            ):
                raise ValueError(
                    'cross-OS motion authorization is disabled without a consumed simulation lease and in-memory sink'
                )
            self.motion_policy = motion_policy
        self.readiness_token = readiness_token
        self.last_socket_error = None
        self.sock, self.endpoint = sock, endpoint
        self.session, self.key = session, key
        self.sample_after_challenge, self.robot = sample_after_challenge, robot
        self.clock_ns = clock_ns
        self.random_hex = random_hex or (lambda: secrets.token_hex(16))
        self.query_sequence = self.last_publication = self.last_accepted = 0
        self.sample_sequence = self.last_source_sequence = 0
        self.pending = None
        self.pending_challenge = None
        self.last_output_ns = self.clock_ns()
        self.latched = False
        self.fault = None
        if self.robot is not None:
            if self.robot.session is None:
                self.robot.bind_session(session, self.last_output_ns)
            elif self.robot.session != session:
                raise ValueError('simulator must be owner-bound to the matching QNX session')

    @classmethod
    def connect(
        cls,
        host_ip,
        host_port,
        guest_ip,
        guest_port,
        session,
        key_path,
        sample_after_challenge,
        robot=None,
        **kwargs,
    ):
        key = load_key_file(key_path)
        sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        try:
            sock.bind((host_ip, host_port))
            sock.connect((guest_ip, guest_port))
            sock.setblocking(False)
            token = wait_for_ready(sock, session, key)
            return cls(
                sock,
                (guest_ip, guest_port),
                session,
                key,
                sample_after_challenge,
                robot,
                readiness_token=token,
                **kwargs,
            )
        except BaseException:
            sock.close()
            raise

    def _latch(self, reason):
        if self.motion_policy is not None:
            self.motion_policy.close()
        self.latched = True
        self.fault = str(reason)
        self.pending = None
        self.pending_challenge = None
        if self.robot is not None:
            self.robot.transport_fault()

    def issue_query(self):
        now = self.clock_ns()
        self.check_deadline(now)
        if self.latched:
            raise RuntimeError('transport latch is set; owner session rebind required')
        if self.pending is not None:
            self._latch('overlapping_query')
            raise RuntimeError('only one Linux output query may be outstanding')
        if self.query_sequence == UINT64_MAX:
            self._latch('query_sequence_exhausted')
            raise RuntimeError('query sequence exhausted')
        self.query_sequence += 1
        nonce = self.random_hex()
        if not _TOKEN.fullmatch(nonce):
            self._latch('nonce_failure')
            raise RuntimeError('CSPRNG did not produce a 128-bit lowercase hex token')
        self.pending = {
            'sequence': self.query_sequence,
            'nonce': nonce,
            'issued_ns': now,
            'command_sent': False,
        }
        try:
            packet = sign(
                ('NSR/1', 'PULL', self.session, str(self.query_sequence), nonce), self.key
            )
            if self.sock.send(packet) != len(packet):
                raise OSError('short UDP datagram send')
        except OSError as exc:
            category, code = socket_error(exc)
            self.last_socket_error = {'category': category, 'errno': code}
            self._latch(f'query_send_failure:{category}:errno={code}')
            raise RuntimeError(self.fault) from None

    def receive_one(self):
        now = self.clock_ns()
        self.check_deadline(now)
        if self.latched:
            return None
        try:
            packet = self.sock.recv(MAX_DATAGRAM + 1)
        except BlockingIOError:
            return None
        except OSError as exc:
            category, code = socket_error(exc)
            self.last_socket_error = {'category': category, 'errno': code}
            self._latch(f'socket_receive_failure:{category}:errno={code}')
            return None
        try:
            fields = verify(packet, self.key)
            if len(fields) < 3 or fields[0] != 'NSR/1' or fields[2] != self.session:
                raise ValueError('version or session mismatch')
            if fields[1] == 'READY':
                if (
                    len(fields) != 4
                    or self.readiness_token is None
                    or fields[3] != self.readiness_token
                ):
                    raise ValueError('unexpected readiness announcement')
                # Duplicate initialization advertisement cannot refresh deadlines,
                # sample a controller, or authorize an output.
                return None
            if fields[1] == 'CHAL':
                self._challenge(fields, now)
                return None
            if fields[1] == 'OUT':
                return self._output(fields, now)
            raise ValueError('unexpected message type')
        except Exception as exc:
            self._latch('protocol:' + str(exc))
            return None

    def _challenge(self, f, now):
        if len(f) != 7 or self.pending is None or self.pending_challenge is not None:
            raise ValueError('unsolicited, duplicate or malformed challenge')
        query_seq, sample_seq = _uint64(f[3]), _uint64(f[5])
        if (
            query_seq != self.pending['sequence']
            or f[4] != self.pending['nonce']
            or not _TOKEN.fullmatch(f[4])
            or not _TOKEN.fullmatch(f[6])
            or sample_seq <= self.sample_sequence
        ):
            raise ValueError('stale query, replayed token or regressing QNX challenge')
        self.pending_challenge = {'sequence': sample_seq, 'nonce': f[6], 'received_ns': now}
        # This call is the freshness boundary: sample the current controller only now.
        sample = self.sample_after_challenge(
            self.session, query_seq, sample_seq, f[6], self.pending_challenge['received_ns']
        )
        sampled_ns = self.clock_ns()
        if not isinstance(sample, Sample):
            raise ValueError('producer did not return a Sample from the live controller source')
        if (
            type(sample.source_sequence) is not int
            or not 0 < sample.source_sequence <= UINT64_MAX
            or sample.source_sequence <= self.last_source_sequence
            or type(sample.healthy) is not bool
            or type(sample.linear) not in (int, float)
            or type(sample.angular) not in (int, float)
            or not math.isfinite(sample.linear)
            or not math.isfinite(sample.angular)
            or type(sample.sampled_ns) is not int
            or sample.sampled_ns < self.pending_challenge['received_ns']
            or sample.sampled_ns > sampled_ns
        ):
            raise ValueError('invalid or stale controller sample')
        if (
            sampled_ns < self.pending_challenge['received_ns']
            or sampled_ns - self.pending_challenge['received_ns'] >= CHALLENGE_RESPONSE_BUDGET_NS
            or sampled_ns < self.pending['issued_ns']
            or sampled_ns - self.pending['issued_ns'] >= QUERY_TIMEOUT_NS
        ):
            raise ValueError('producer sample exceeded local challenge response budget')
        self.sample_sequence = sample_seq
        self.last_source_sequence = sample.source_sequence
        healthy = sample.healthy
        linear, angular = (sample.linear, sample.angular) if healthy else (0.0, 0.0)
        fields = (
            'NSR/1',
            'CMD',
            self.session,
            str(query_seq),
            self.pending['nonce'],
            str(sample_seq),
            f[6],
            str(sample.source_sequence),
            '1' if healthy else '0',
            format(linear, '.17g'),
            format(angular, '.17g'),
        )
        self.pending_challenge = None  # consumed before send; never retry/replay
        if self.motion_policy is not None and not self.motion_policy.valid(self.clock_ns()):
            raise ValueError('simulation lease expired before command send')
        try:
            packet = sign(fields, self.key)
            if self.sock.send(packet) != len(packet):
                raise OSError('short UDP datagram send')
            self.pending['command_sent'] = True
        except OSError as exc:
            category, code = socket_error(exc)
            self.last_socket_error = {'category': category, 'errno': code}
            raise ValueError(f'command_send_failure:{category}:errno={code}') from None

    def _output(self, f, now):
        if len(f) != 11 or self.pending is None:
            raise ValueError('unsolicited or malformed QNX output')
        query_seq, publication, accepted = _uint64(f[3]), _uint64(f[5]), _uint64(f[6])
        if (
            query_seq != self.pending['sequence']
            or f[4] != self.pending['nonce']
            or not _TOKEN.fullmatch(f[4])
            or publication <= self.last_publication
            or accepted < self.last_accepted
        ):
            raise ValueError('wrong query token or stale/replayed publication')
        if now < self.pending['issued_ns'] or now - self.pending['issued_ns'] >= QUERY_TIMEOUT_NS:
            raise ValueError('QNX output exceeded Linux-local query deadline')
        if f[7] not in ('ready', 'stopped') or f[8] not in _FAULTS:
            raise ValueError('invalid output state/fault')
        try:
            linear, angular = float(f[9]), float(f[10])
        except ValueError as exc:
            raise ValueError('invalid output numeric value') from exc
        if not math.isfinite(linear) or not math.isfinite(angular):
            raise ValueError('non-finite QNX output')
        if (f[7] == 'ready' and f[8] != 'None') or (
            f[7] == 'stopped' and (f[8] == 'None' or linear != 0 or angular != 0)
        ):
            raise ValueError('inconsistent QNX state, fault and output')
        if self.motion_policy is not None:
            if (
                self.sock.getpeername() != self.motion_policy.endpoint
                or self.sock.getsockname()[0] != '127.0.0.1'
            ):
                raise ValueError('simulation socket escaped loopback boundary')
            self.motion_policy.check(linear, angular, self.clock_ns())
        elif linear != 0 or angular != 0:
            raise ValueError('QNX diagnostic motion gate violation')
        if not self.pending['command_sent']:
            if f[7] == 'stopped':
                raise ValueError('authenticated protective OUT before command:' + f[8])
            raise ValueError('output before challenged command')
        value = VerifiedOutput(
            self.session, query_seq, publication, accepted, f[7], f[8], linear, angular, now
        )
        self.pending = None  # one-use output query, consumed before simulator call
        self.last_publication, self.last_accepted, self.last_output_ns = publication, accepted, now
        if self.robot is not None and not self.robot.receive_qnx(value):
            self._latch('simulator_rejected_authenticated_output')
            return None
        if value.state == 'stopped':
            # A valid protective output is itself a sticky system stop. Do not
            # accept a later ready packet from this session as recovery.
            self._latch('qnx_protective_stop:' + value.fault)
        return value

    def check_deadline(self, now_ns=None):
        now = self.clock_ns() if now_ns is None else now_ns
        if self.latched:
            return False
        if self.motion_policy is not None and not self.motion_policy.valid(now):
            self._latch('simulation_lease_expired')
            return False
        if self.pending is not None and (
            now < self.pending['issued_ns'] or now - self.pending['issued_ns'] >= QUERY_TIMEOUT_NS
        ):
            self._latch('query_timeout')
            return False
        if now < self.last_output_ns or now - self.last_output_ns >= QUERY_TIMEOUT_NS:
            self._latch('downstream_watchdog')
            return False
        return True

    def rebind(self, session, key, *, owner_authorized=False):
        if not owner_authorized:
            raise PermissionError('only the trusted owner may rebind a QNX session')
        if (
            not _SESSION.fullmatch(session)
            or session == self.session
            or not isinstance(key, bytes)
            or len(key) != 32
        ):
            raise ValueError('restart requires a new session and fresh 256-bit key')
        if self.pending is not None or self.pending_challenge is not None:
            raise RuntimeError('cannot rebind with a protocol exchange outstanding')
        if self.motion_policy is not None:
            self._latch('simulation_rebind_forbidden')
            raise PermissionError('simulation recovery requires a new owner approval and process')
        self.session, self.key = session, key
        self.query_sequence = self.last_publication = self.last_accepted = 0
        self.sample_sequence = self.last_source_sequence = 0
        self.last_output_ns = self.clock_ns()
        self.latched, self.fault = False, None
        if self.robot is not None:
            self.robot.bind_session(session, self.last_output_ns)

    def close(self):
        self._latch('closed')
        self.sock.close()
