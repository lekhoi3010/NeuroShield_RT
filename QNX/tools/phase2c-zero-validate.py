#!/usr/bin/env python3
"""Approved real-guest validation. All CMD and OUT velocities must be exactly zero.

No motion approval is issued on Linux. QnxLink uses its default zero gate and an
exact in-memory Robot. QNX uses --zero-output-validation with a consumed lease.
Numeric velocity boundaries and the enabled motion path are NOT tested here.
"""

import base64
import json
import os
from pathlib import Path
import re
import secrets
import select
import shlex
import signal
import socket
import sys
import time
import importlib.util

sys.dont_write_bytecode = True
TOOLS = Path(__file__).resolve().parent
spec = importlib.util.spec_from_file_location('phase2c_deployment', TOOLS / 'phase2c-deploy.py')
deploy = importlib.util.module_from_spec(spec)
spec.loader.exec_module(deploy)
sys.path.insert(0, str(TOOLS.parents[1] / 'host/linux'))
from controller.qnx_link import QnxLink, Sample, sign, verify, wait_for_ready, QUERY_TIMEOUT_NS
from simulator.robot import Robot

require, guest = deploy.require, deploy.guest


class ZeroSocket:
    """Assert the wire boundary before sending CMD or delivering OUT to QnxLink."""

    def __init__(self, sock, key):
        self.sock, self.key, self.last_command = sock, key, None
        self.events = []

    def send(self, packet):
        fields = verify(packet, self.key)
        require(fields[1] in ('CMD', 'PULL'), 'unexpected outgoing operation')
        if fields[1] == 'CMD':
            require(
                len(fields) == 11 and float(fields[9]) == 0 and float(fields[10]) == 0,
                'nonzero command prohibited',
            )
            self.last_command = packet
        self.events.append({'direction': 'send', 'kind': fields[1], 'ns': time.monotonic_ns()})
        return self.sock.send(packet)

    def recv(self, size):
        packet = self.sock.recv(size)
        fields = verify(packet, self.key)
        if fields[1] == 'OUT':
            require(
                len(fields) == 11 and float(fields[9]) == 0 and float(fields[10]) == 0,
                'nonzero output prohibited',
            )
        self.events.append({'direction': 'receive', 'fields': fields, 'ns': time.monotonic_ns()})
        return packet

    def fileno(self):
        return self.sock.fileno()

    def close(self):
        self.sock.close()


def exchange(link, *, lease_started_ns=None):
    link.issue_query()
    until = time.monotonic() + 0.14
    while time.monotonic() < until:
        if select.select([link.sock], [], [], 0.002)[0]:
            output = link.receive_one()
            if output is not None:
                return output
            if (
                lease_started_ns is not None
                and link.latched
                and link.fault == 'protocol:authenticated protective OUT before command:Timeout'
            ):
                now = time.monotonic_ns()
                require(
                    now - lease_started_ns >= 2_000_000_000,
                    'protective Timeout arrived before the absolute lease duration',
                )
                require(
                    0 <= now - link.last_output_ns < QUERY_TIMEOUT_NS,
                    'lease expiry observation overlapped a stationary freshness failure',
                )
                # QnxLink authenticated/bound/zero-checked this protective OUT,
                # then correctly latched it without delivering it to the sink.
                return None
        require(
            not link.latched and link.check_deadline(),
            'stationary link deadline/fault: ' + str(link.fault),
        )
    raise RuntimeError('stationary response exceeded 140 ms')


def receive(wire, key, session, kind, timeout=0.4):
    until = time.monotonic() + timeout
    while time.monotonic() < until:
        if select.select([wire], [], [], 0.005)[0]:
            fields = verify(wire.recv(513), key)
            require(fields[:1] == ['NSR/1'] and fields[2] == session, 'wrong live session')
            if fields[1] == 'READY':
                continue
            require(fields[1] == kind, 'unexpected response type')
            return fields
    raise RuntimeError('missing authenticated ' + kind)


def stopped(fields, fault=None):
    require(
        fields[7] == 'stopped' and fields[8] != 'None' and fields[9:] == ['0', '0'],
        'expected authenticated protective zero output',
    )
    if fault is not None:
        require(fields[8] == fault, 'unexpected protective fault: ' + fields[8])


def cleanup(directory, executable, session, launched):
    q = shlex.quote
    pidfile, keyfile, grant, replay = (
        directory + '/' + name
        for name in ('runtime.pid', 'session.key', 'approval', 'approval-replay')
    )
    if launched:
        # Recheck identity at the point of signaling. No kill based on PID alone.
        guest(
            'p=$(cat ' + q(pidfile) + ') || exit 31; case "$p" in ""|*[!0-9]*) exit 32;; esac; '
            'a=$(pidin -p "$p" arguments) || exit 33; '
            'case "$a" in *'
            + q(executable)
            + '*'
            + q(session)
            + '*--zero-output-validation*) ;; *) exit 34;; esac; '
            'kill -TERM "$p" || exit 35; '
            'for i in 1 2 3 4 5; do test ! -e "/proc/$p" && break; sleep 1; done; '
            'test ! -e "/proc/$p" || exit 36'
        )
        inventory = guest('pidin arguments')
        require(
            not any(session in line and executable in line for line in inventory.splitlines()),
            'validation process still present',
        )
    # Only these freshly created per-run resources; keep logs and consumed markers.
    guest(
        'rm -f '
        + ' '.join(map(q, (pidfile, keyfile, grant, replay)))
        + '; '
        + ' && '.join('test ! -e ' + q(p) for p in (pidfile, keyfile, grant, replay))
    )


def case(name, executable, digest, host, target, evidence):
    session, nonce, key = secrets.token_hex(16), secrets.token_hex(16), secrets.token_bytes(32)
    directory = str(Path(executable).parent) + '/zero-' + session
    keyfile, grant, pidfile, logfile = (
        directory + '/' + n for n in ('session.key', 'approval', 'runtime.pid', 'runtime.log')
    )
    q = shlex.quote
    raw = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    raw.bind((host, 0))
    port = secrets.SystemRandom().randint(42000, 58000)
    raw.connect((target, port))
    raw.setblocking(False)
    peer_port = raw.getsockname()[1]
    wire = ZeroSocket(raw, key)
    link = robot = None
    created = launched = False
    result = {'check': name, 'status': 'FAIL', 'cleanup_verified': False}
    try:
        deploy.verify(executable, digest)
        guest('mkdir -m 700 ' + q(directory))
        created = True
        with deploy.dev.console() as channel:
            deploy.dev.identity(channel)
            deploy.dev.upload(channel, base64.encodebytes(key).decode(), keyfile)
        guest('chmod 600 ' + q(keyfile))
        prefix = 'export LD_LIBRARY_PATH="$HOME/neuroshield-dev/lib${LD_LIBRARY_PATH:+:$LD_LIBRARY_PATH}"; '
        missing = (
            executable,
            str(port),
            host,
            str(peer_port),
            session,
            keyfile,
            grant,
            '--zero-output-validation',
        )
        guest(prefix + ' '.join(map(q, missing)) + ' >/dev/null 2>&1; rc=$?; test \"$rc\" -eq 3')
        result['missing_capability_rejected'] = True
        guest(
            prefix
            + ' '.join(
                map(
                    q,
                    (
                        executable,
                        '--issue-approval',
                        grant,
                        session,
                        host,
                        str(peer_port),
                        nonce,
                        'simulation-only',
                        keyfile,
                    ),
                )
            )
        )
        args = list(
            map(
                q,
                (
                    executable,
                    str(port),
                    host,
                    str(peer_port),
                    session,
                    keyfile,
                    grant,
                    '--zero-output-validation',
                ),
            )
        )
        guest('cp ' + q(grant) + ' ' + q(directory + '/approval-replay'))
        # Set before command: uncertain launch is a cleanup failure, never silently retried.
        launched = True
        guest(
            '(' + prefix + 'exec ' + ' '.join(args) + ' >' + q(logfile) + ' 2>&1) '
            '</dev/null >/dev/null 2>&1 & echo $! >' + q(pidfile)
        )
        token = wait_for_ready(wire, session, key)
        sequence = 0

        def sample(*_):
            nonlocal sequence
            sequence += 1
            return Sample(sequence, True, 0.0, 0.0, time.monotonic_ns())

        robot = Robot()
        require(type(robot) is Robot, 'only the in-memory simulator is permitted')
        link = QnxLink(wire, (target, port), session, key, sample, robot, readiness_token=token)
        require(link.motion_policy is None, 'Linux nonzero gate must stay closed')
        lease_started_ns = time.monotonic_ns()
        first = exchange(link)
        require(
            first.state == 'ready' and first.linear == first.angular == 0,
            'stationary handshake failed',
        )
        first_packet = wire.last_command
        next_query = link.query_sequence

        def pull():
            nonlocal next_query
            next_query = max(next_query, link.query_sequence) + 1
            token = secrets.token_hex(16)
            wire.send(sign(('NSR/1', 'PULL', session, str(next_query), token), key))
            return next_query, token

        def sticky():
            pull()
            stopped(receive(wire, key, session, 'OUT'))

        if name == 'lease_expiry':
            start = time.monotonic()
            last = first
            while time.monotonic() - start < 2.4:
                time.sleep(0.025)
                previous_output_ns = link.last_output_ns
                last = exchange(link, lease_started_ns=lease_started_ns)
                if last is None or last.state == 'stopped':
                    break
            require(
                last is None or (last.state == 'stopped' and last.fault == 'Timeout'),
                'two-second lease did not expire',
            )
            observed_ns = time.monotonic_ns()
            require(
                observed_ns - lease_started_ns >= 2_000_000_000
                and 0 <= observed_ns - previous_output_ns < QUERY_TIMEOUT_NS,
                'expiry must follow two seconds of fresh stationary exchanges',
            )
            result['lease_expiry_observation'] = (
                'protective_stop_before_command'
                if last is None
                else 'protective_stop_after_command'
            )
            sticky()
        elif name == 'bad_hmac':
            pull()
            receive(wire, key, session, 'CHAL')
            # Only corrupt the MAC of an already checked zero command.
            bad = first_packet[:-1] + (b'0' if first_packet[-1:] != b'0' else b'1')
            raw.send(bad)
            stopped(receive(wire, key, session, 'OUT'), 'Malformed')
            sticky()
        elif name == 'replayed_command':
            pull()
            receive(wire, key, session, 'CHAL')
            wire.send(first_packet)
            stopped(receive(wire, key, session, 'OUT'), 'Sequence')
            sticky()
        elif name == 'expired_challenge':
            query, token = pull()
            challenge = receive(wire, key, session, 'CHAL')
            time.sleep(0.12)
            stopped(receive(wire, key, session, 'OUT'), 'Timeout')
            wire.send(
                sign(
                    (
                        'NSR/1',
                        'CMD',
                        session,
                        str(query),
                        token,
                        challenge[5],
                        challenge[6],
                        str(sequence + 1),
                        '1',
                        '0',
                        '0',
                    ),
                    key,
                )
            )
            sticky()
        elif name == 'watchdogs':
            time.sleep(0.32)
            robot.step()
            require(robot.link_latched, 'independent in-memory sink watchdog failed closed')
            require(
                not link.check_deadline() and link.latched, 'Linux 150 ms watchdog did not latch'
            )
            pull()
            stopped(receive(wire, key, session, 'OUT'), 'Timeout')
            sticky()
        else:
            raise RuntimeError('unknown validation case')
        # Durable one-use consumption is tested against a copied authentic grant.
        replay_args = args.copy()
        replay_args[6] = q(directory + '/approval-replay')
        guest(prefix + ' '.join(replay_args) + ' >/dev/null 2>&1; rc=$?; test \"$rc\" -eq 3')
        guest('test ! -e ' + q(grant) + ' && test -f ' + q(directory + '/simulation-used-' + nonce))
        result['consumed_capability_replay_rejected'] = True
        require(
            (robot.x, robot.y, robot.theta, robot.linear, robot.angular) == (0, 0, 0, 0, 0),
            'simulator state must remain zero',
        )
        result['status'] = 'PASS'
    finally:
        if link is not None:
            link.close()
        else:
            wire.close()
        try:
            if created:
                cleanup(directory, executable, session, launched)
                result['cleanup_verified'] = True
                if launched:
                    log = guest('cat ' + q(logfile))
                    (evidence / (name + '.qnx.log')).write_text(log)
                    require(
                        'motion_enabled=true' not in log and 'zero_output_validation=true' in log,
                        'QNX zero gate was not verified',
                    )
        except BaseException:
            result['status'] = 'FAIL'
            raise
        finally:
            (evidence / (name + '.json')).write_text(
                json.dumps({'result': result, 'events': wire.events}, indent=2) + '\n'
            )
    require(result['cleanup_verified'], 'cleanup incomplete; do not retry')
    return result


def main():
    require(len(sys.argv) == 1, 'usage: python3 -B QNX/tools/phase2c-zero-validate.py')
    metadata = deploy.precheck()
    digest = metadata['binary_sha256']
    executable = deploy.destination(digest)
    deploy.verify(executable, digest)
    smoke = deploy.load('phase2c_smoke', TOOLS / 'cross-os-smoke.py')
    profile = json.loads((deploy.dev.STATE / 'launch.json').read_text())
    require(
        profile.get('network') == 'virbr0' and profile.get('acceleration') == 'KVM',
        'existing KVM/virbr0 guest required',
    )
    host, target = smoke.host_bridge_ip(), smoke.guest_ip()
    deploy.approve('TEST ZERO')
    evidence = deploy.dev.STATE / 'phase2c-zero' / ('run-' + secrets.token_hex(12))
    evidence.mkdir(parents=True, mode=0o700)
    print('Evidence:', evidence, flush=True)
    report = {
        'status': 'FAIL',
        'binary_sha256': digest,
        'guest_binary': executable,
        'scope': 'zero-output only; both nonzero gates closed',
        'checks': [],
        'sources': metadata['sources'],
        'tools_sha256': {
            name: deploy.controlled.digest(TOOLS / name)
            for name in ('phase2c-deploy.py', 'phase2c-zero-validate.py')
        },
        'not_live_validated': [
            'nonzero velocity boundaries',
            'enabled Linux motion lease path',
            'nonzero displacement and controlled stop',
            'nonzero restoration to zero',
        ],
        'motion_authorized': False,
    }
    try:
        for name in (
            'lease_expiry',
            'bad_hmac',
            'replayed_command',
            'expired_challenge',
            'watchdogs',
        ):
            report['checks'].append(case(name, executable, digest, host, target, evidence))
        deploy.verify(executable, digest)
        report['status'] = 'PASS'
    finally:
        (evidence / 'report.json').write_text(json.dumps(report, indent=2) + '\n')
        print(json.dumps(report, indent=2))
    # Existing read-only preflight remains conservative about enabled motion.
    print(
        'PASS zero-output scope only. Run phase2-live-preflight.py; its motion checks remain BLOCKED.'
    )


if __name__ == '__main__':

    def interrupted(number, _):
        raise SystemExit(128 + number)

    for number in (signal.SIGTERM, signal.SIGHUP):
        signal.signal(number, interrupted)
    os.umask(0o077)
    try:
        main()
    except Exception as exc:
        print('NO-GO:', type(exc).__name__, str(exc), file=sys.stderr)
        sys.exit(1)
