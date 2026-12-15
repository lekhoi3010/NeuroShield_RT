#!/usr/bin/env python3
"""Real Linux↔QNX authenticated UDP smoke; all accepted QNX outputs must stay zero."""

import base64
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import select
import shlex
import secrets
import socket
import subprocess
import sys
import tempfile
import time
import traceback

ROOT = Path(__file__).resolve().parents[2]
TOOLS = ROOT / 'QNX/tools'
STATE = Path(
    os.environ.get(
        'QNX_DEV_STATE',
        Path.home()
        / '.cache/neuroshield-qnx-dev'
        / hashlib.sha256(str(ROOT).encode()).hexdigest()[:12]
        / 'managed',
    )
).resolve()
sys.path.insert(0, str(ROOT / 'host/linux'))
from controller.qnx_link import QnxLink, Sample, wait_for_ready, socket_error
from simulator.robot import Robot

spec = importlib.util.spec_from_file_location('qnx_dev_tools', TOOLS / 'dev.py')
dev = importlib.util.module_from_spec(spec)
spec.loader.exec_module(dev)


def command_guest(text, timeout=30):
    try:
        result = subprocess.run(
            ['python3', str(TOOLS / 'dev.py'), 'exec', '--command', text, '--result-json'],
            text=True,
            capture_output=True,
            timeout=timeout,
        )
    except subprocess.TimeoutExpired:
        raise RuntimeError(f'authenticated QNX command timed out after {timeout}s') from None
    # Only surface fixed category names and numeric exits, never remote output.
    try:
        record = json.loads(result.stdout.splitlines()[-1])
    except (ValueError, IndexError):
        record = {}
    if result.returncode:
        category = record.get('category')
        if category not in {
            'authentication',
            'guest_execution',
            'serial_transport',
            'guest_unavailable',
        }:
            category = 'serial_transport'
        guest_exit = record.get('guest_exit')
        detail = f'; guest exit {guest_exit}' if type(guest_exit) is int else ''
        raise RuntimeError(
            f'authenticated QNX command failed: {category} (host exit {result.returncode}{detail})'
        )
    return record.get('output', result.stdout)


def verify_transport_startup(output):
    if 'QNX_EVENT=start' not in output or 'motion_enabled=false' not in output:
        raise RuntimeError('QNX transport did not report a verified zero-motion startup')
    return output


def start_guest_link(
    start_command, host_sock, target_ip, port, session, key, sample, robot, on_started
):
    """Start the target process before arming the Linux first-output watchdog."""
    command_guest(start_command)
    on_started()
    token = wait_for_ready(host_sock, session, key)
    return QnxLink(host_sock, (target_ip, port), session, key, sample, robot, readiness_token=token)


def host_bridge_ip():
    p = subprocess.run(
        ['ip', '-4', '-o', 'addr', 'show', 'dev', 'virbr0'], text=True, capture_output=True
    )
    import re

    m = re.search(r'\binet ([0-9.]+)/', p.stdout)
    if p.returncode or not m:
        raise RuntimeError('virbr0 IPv4 unavailable in this host execution context')
    return m.group(1)


def guest_ip():
    import re

    output = command_guest(
        'command -v ifconfig >/dev/null 2>&1 || { echo NS_IFCONFIG_MISSING; exit 127; }; '
        'ifconfig -a'
    )
    if not re.search(r'^vtnet0:', output, re.MULTILINE):
        raise RuntimeError('QNX missing interface: vtnet0')
    output = re.split(r'\n(?=[^ \t\n])', output[output.index('vtnet0:') :])[0]
    m = re.search(r'\binet ([0-9.]+) netmask', output)
    if not m or m.group(1).startswith('127.'):
        raise RuntimeError('QNX guest has no verified non-loopback vtnet0 address')
    return m.group(1)


def main():
    launch_path = STATE / 'launch.json'
    if not launch_path.is_file():
        raise RuntimeError('no managed guest; run start-dev.fish first')
    profile = json.loads(launch_path.read_text())
    if profile.get('network') != 'virbr0' or profile.get('acceleration') != 'KVM':
        raise RuntimeError('requires an already verified KVM/virbr0 guest; no fallback is selected')

    host_ip = host_bridge_ip()
    target_ip = guest_ip()
    session = secrets.token_hex(16)
    key = secrets.token_bytes(32)
    port = secrets.SystemRandom().randint(42000, 58000)
    key_name = 'neuroshield-dev/crossos-' + session + '.key'
    pid_name = 'neuroshield-dev/crossos-' + session + '.pid'
    log_name = 'neuroshield-dev/crossos-' + session + '.log'
    build = Path(
        json.loads(subprocess.check_output(['python3', str(TOOLS / 'dev.py'), 'paths'], text=True))[
            'build'
        ]
    )
    if not (build / 'neuroshield_qnx_transport').is_file():
        raise RuntimeError(
            'cross-OS QNX runtime is not built; run QNX/tools/build.sh and deploy.sh'
        )

    # The random key only exists in this process, one mode-0600 temporary file,
    # and the mode-0600 guest file. It is never passed in argv or written to logs.
    tmp = tempfile.NamedTemporaryFile(prefix='neuroshield-qnx-key-', delete=False)
    key_installed = False
    cleanup_error = None
    try:
        os.fchmod(tmp.fileno(), 0o600)
        tmp.write(key)
        tmp.flush()
        tmp.close()
        encoded = base64.encodebytes(key).decode('ascii')
        with dev.console() as channel:
            dev.identity(channel)
            rc, _ = dev.command(channel, 'mkdir -p neuroshield-dev && chmod 700 neuroshield-dev')
            if rc:
                raise RuntimeError('QNX development directory unavailable')
            dev.upload(channel, encoded, key_name)
            key_installed = True
            rc, _ = dev.command(
                channel,
                'chmod 600 '
                + shlex.quote(key_name)
                + ' && test "$(wc -c < '
                + shlex.quote(key_name)
                + ')" -eq 32',
            )
            if rc:
                raise RuntimeError('QNX ephemeral session key validation failed')

        robot = Robot()
        sample_sequence = 0

        def sample(_session, _query, _sample, _nonce, _challenge_received_ns):
            nonlocal sample_sequence
            sample_sequence += 1
            # Direct controller snapshot callback: no queued/serialized command is replayed.
            return Sample(
                sample_sequence,
                True,
                0.0 if sample_sequence == 1 else 0.01,
                0.0,
                time.monotonic_ns(),
            )

        link = None
        host_sock = None
        started = False
        try:
            host_sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
            host_sock.bind((host_ip, 0))
            host_sock.connect((target_ip, port))
            host_sock.setblocking(False)
            host_port = host_sock.getsockname()[1]
            start_cmd = 'cd neuroshield-dev && sh -c ' + shlex.quote(
                './neuroshield_qnx_transport '
                + str(port)
                + ' '
                + host_ip
                + ' '
                + str(host_port)
                + ' '
                + session
                + ' '
                + shlex.quote('crossos-' + session + '.key')
                + ' >'
                + shlex.quote('crossos-' + session + '.log')
                + ' 2>&1 & echo $! >'
                + shlex.quote('crossos-' + session + '.pid')
            )

            # Wait passively for authenticated UDP readiness before arming Linux.
            # QNX has a separate bounded zero-output initialization state.
            def mark_started():
                nonlocal started
                started = True

            link = start_guest_link(
                start_cmd, host_sock, target_ip, port, session, key, sample, robot, mark_started
            )
            host_sock = None  # ownership transferred to QnxLink

            def exchange():
                link.issue_query()
                deadline = time.monotonic_ns() + 140_000_000
                while time.monotonic_ns() < deadline:
                    ready, _, _ = select.select([link.sock], [], [], 0.01)
                    if ready:
                        output = link.receive_one()
                        if output is not None:
                            return output
                    else:
                        link.check_deadline()
                    if link.latched:
                        raise RuntimeError('Linux QNX-link latch: ' + str(link.fault))
                raise RuntimeError('QNX output exceeded Linux-local 140 ms smoke deadline')

            stationary = exchange()
            if (
                stationary.state != 'ready'
                or stationary.linear != 0
                or stationary.angular != 0
                or robot.linear != 0
                or robot.angular != 0
            ):
                raise RuntimeError('stationary handshake did not produce ready zero output')
            time.sleep(0.05)
            inhibited = exchange()
            if (
                inhibited.state != 'stopped'
                or inhibited.fault != 'Recovery'
                or inhibited.linear != 0
                or inhibited.angular != 0
            ):
                raise RuntimeError('QNX did not inhibit the nonzero diagnostic sample')
            if (robot.linear, robot.angular) != (0, 0):
                raise RuntimeError('simulator observed nonzero QNX output')
            print('PASS authenticated Linux -> QNX challenge/sample -> Linux output-query exchange')
            print('PASS stationary handshake; PASS nonzero sample inhibited to zero by QNX')
            print('PASS session-bound HMAC verification; PASS one-use challenge/response')
            print('Linux bridge:', host_ip, 'QNX guest:', target_ip, 'QNX UDP port:', port)
            print(
                'NOT TESTED by this network smoke: timeout/replay fault injection; see Linux/QNX suites'
            )
        finally:
            if started:
                try:
                    command_guest(
                        'cd neuroshield-dev && test -f '
                        + shlex.quote('crossos-' + session + '.pid')
                        + ' && pid=$(cat '
                        + shlex.quote('crossos-' + session + '.pid')
                        + ') && kill -TERM "$pid" && '
                        'for i in 1 2 3 4 5 6 7 8 9 10; do '
                        'kill -0 "$pid" 2>/dev/null || exit 0; sleep 1; done; exit 1',
                        timeout=15,
                    )
                    log = command_guest('cat ' + shlex.quote(log_name), timeout=10)
                    verify_transport_startup(log)
                    evidence = STATE / 'cross-os-smoke'
                    evidence.mkdir(parents=True, exist_ok=True, mode=0o700)
                    (evidence / (session + '.qnx.log')).write_text(log)
                    print('PASS QNX transport startup record; motion_enabled=false')
                    print('QNX event log:', evidence / (session + '.qnx.log'))
                    command_guest('rm -f ' + shlex.quote(pid_name))
                except Exception:
                    cleanup_error = 'QNX runtime shutdown or event-log cleanup failed; inspect the per-run PID/log and guest key cleanup'
                    print('CLEANUP BLOCKED: ' + cleanup_error, file=sys.stderr)
            if link is not None:
                link.close()
            elif host_sock is not None:
                host_sock.close()
    finally:
        if key_installed:
            try:
                command_guest('rm -f ' + shlex.quote(key_name))
            except Exception:
                cleanup_error = 'per-run QNX key removal could not be verified'
                print('CLEANUP BLOCKED: ' + cleanup_error, file=sys.stderr)
        try:
            os.unlink(tmp.name)
        except OSError:
            pass
    if cleanup_error:
        raise RuntimeError(cleanup_error)
    print('CROSS_OS_SMOKE_EXIT=0')


if __name__ == '__main__':
    try:
        main()
    except Exception as exc:
        print(f'BLOCKED: {type(exc).__name__}: {exc}', file=sys.stderr)
        traceback.print_exception(type(exc), exc, exc.__traceback__, file=sys.stderr)
        print('CROSS_OS_SMOKE_EXIT=3', file=sys.stderr)
        sys.exit(3)
