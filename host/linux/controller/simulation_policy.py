"""One-use, owner-approved simulation leases. No hardware or production adapter."""

import hashlib
import hmac
import json
import math
import os
from pathlib import Path
import secrets
import stat
import time
from simulator.robot import Robot

CAP_LINEAR, CAP_ANGULAR = 0.05, 0.10
DURATION_NS = 2_000_000_000
APPROVAL_NS = 45_000_000_000
_PURPOSE = 'neuroshield-simulation-only'
_PROOF = object()


def private_directory(path):
    path = Path(path)
    path.mkdir(parents=True, exist_ok=True, mode=0o700)
    info = path.lstat()
    if not stat.S_ISDIR(info.st_mode) or info.st_uid != os.geteuid() or info.st_mode & 0o077:
        raise PermissionError('simulation directory must be private and owner-owned')
    return path


def read_private(path):
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW)
    try:
        info = os.fstat(fd)
        if (
            not stat.S_ISREG(info.st_mode)
            or info.st_uid != os.geteuid()
            or info.st_mode & 0o077
            or info.st_size > 8192
        ):
            raise PermissionError('invalid owner approval file')
        return os.read(fd, 8193)
    finally:
        os.close(fd)


def write_exclusive(path, data):
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
    try:
        with os.fdopen(fd, 'wb', closefd=False) as stream:
            stream.write(data)
            stream.flush()
            os.fsync(fd)
    finally:
        os.close(fd)
    parent = os.open(Path(path).parent, os.O_RDONLY | os.O_DIRECTORY)
    try:
        os.fsync(parent)
    finally:
        os.close(parent)


def boot_id():
    return Path('/proc/sys/kernel/random/boot_id').read_text().strip()


def issue_approval(store, binary_hash, *, purpose=_PURPOSE, clock=time.monotonic_ns):
    # No noninteractive flag or environment variable can approve an experiment.
    phrase = 'SIM 2S' if purpose == _PURPOSE else 'TEST REBOOT'
    # Buffered r+ requires seeking; a duplex terminal must use raw binary I/O.
    with open('/dev/tty', 'r+b', buffering=0) as terminal:
        if not terminal.isatty():
            raise PermissionError('owner approval requires a controlling terminal')
        prompt = ('Type exactly: ' + phrase + '\n> ').encode('utf-8')
        if terminal.write(prompt) != len(prompt):
            raise OSError('authorization prompt was not fully written')
        terminal.flush()
        if terminal.readline().decode('utf-8').strip() != phrase:
            raise PermissionError('owner did not approve')
    store = private_directory(store)
    key_path = store / 'approval.key'
    if not key_path.exists():
        write_exclusive(key_path, secrets.token_bytes(32))
    key = read_private(key_path)
    if len(key) != 32:
        raise PermissionError('invalid approval signing key')
    now = clock()
    body = {
        'purpose': purpose,
        'nonce': secrets.token_hex(16),
        'session': secrets.token_hex(16),
        'uid': os.geteuid(),
        'boot': boot_id(),
        'issued_ns': now,
        'expires_ns': now + APPROVAL_NS,
        'binary_sha256': binary_hash,
    }
    canonical = json.dumps(body, sort_keys=True, separators=(',', ':')).encode()
    envelope = {'body': body, 'mac': hmac.new(key, canonical, hashlib.sha256).hexdigest()}
    path = store / (body['nonce'] + '.json')
    write_exclusive(path, json.dumps(envelope).encode())
    return path


def consume_approval(path, store, binary_hash, *, purpose=_PURPOSE, clock=time.monotonic_ns):
    store = private_directory(store)
    path = Path(path).absolute()
    if path.parent.resolve() != store.resolve() or not path.name.endswith('.json'):
        raise PermissionError('approval must be a regular ticket inside the owner store')
    envelope = json.loads(read_private(path))
    body = envelope['body']
    key = read_private(store / 'approval.key')
    canonical = json.dumps(body, sort_keys=True, separators=(',', ':')).encode()
    if len(key) != 32 or not hmac.compare_digest(
        envelope['mac'], hmac.new(key, canonical, hashlib.sha256).hexdigest()
    ):
        raise PermissionError('unsigned or modified owner approval')
    nonce = body['nonce']
    session = body.get('session', '')
    if (
        not isinstance(nonce, str)
        or not isinstance(session, str)
        or path.name != nonce + '.json'
        or len(nonce) != 32
        or len(session) != 32
        or any(ch not in '0123456789abcdef' for ch in nonce + session)
    ):
        raise PermissionError('invalid approval nonce')
    # Burn authentic attempts before checking expiry; an expired approval cannot
    # become usable after a clock rollback or process crash.
    write_exclusive(store / ('used-' + nonce), b'consumed\n')
    now = clock()
    if (
        body['purpose'] != purpose
        or body['uid'] != os.geteuid()
        or body['boot'] != boot_id()
        or body['binary_sha256'] != binary_hash
        or type(body['issued_ns']) is not int
        or type(body['expires_ns']) is not int
        or not body['issued_ns'] <= now < body['expires_ns']
        or body['expires_ns'] - body['issued_ns'] != APPROVAL_NS
    ):
        raise PermissionError('wrong, expired or incompatible owner approval')
    return ClaimedApproval(body, _PROOF, clock)


class ClaimedApproval:
    def __init__(self, body, proof, clock):
        if proof is not _PROOF:
            raise PermissionError('owner approval was not consumed')
        self.body, self.clock, self.used = body, clock, False

    def lease(self, endpoint):
        if self.used or not self.body['issued_ns'] <= self.clock() < self.body['expires_ns']:
            raise PermissionError('owner approval expired or already activated')
        if endpoint[0] != '127.0.0.1' or not 0 < endpoint[1] <= 65535:
            raise PermissionError('simulation consumption must use a loopback relay')
        self.used = True
        return MotionLease(self.body['session'], endpoint, self.clock, _PROOF)


class MotionLease:
    def __init__(self, session, endpoint, clock, proof=None):
        if proof is not _PROOF:
            raise PermissionError('unapproved simulation lease')
        self.session, self.endpoint, self.clock = session, endpoint, clock
        self.start_ns = clock()
        self.deadline_ns = self.start_ns + DURATION_NS
        self.closed = False

    def valid(self, now=None):
        now = self.clock() if now is None else now
        if now < self.start_ns or now >= self.deadline_ns:
            self.closed = True
        return not self.closed

    def check(self, linear, angular, now=None):
        if (
            not self.valid(now)
            or not math.isfinite(linear)
            or not math.isfinite(angular)
            or abs(linear) > CAP_LINEAR
            or abs(angular) > CAP_ANGULAR
        ):
            self.close()
            raise ValueError('simulation lease expired, revoked, or velocity cap exceeded')

    def close(self):
        self.closed = True


class SimulationRobot(Robot):
    """Fixed in-memory sink. No injectable actuator callback or device path."""

    def __init__(self, lease):
        super().__init__()
        self.lease = lease

    def receive_qnx(self, output):
        try:
            self.lease.check(output.linear, output.angular)
        except ValueError:
            self.transport_fault()
            return False
        return super().receive_qnx(output)

    def transport_fault(self):
        self.lease.close()
        super().transport_fault()

    def step(self):
        if not self.lease.valid():
            self.transport_fault()
        return super().step()
