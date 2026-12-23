#!/usr/bin/env python3
"""Prepared simulation experiment. No command enables motion without owner approval.

prepare/snapshot/record are offline. experiment requires separate interactive
owner authorization. reboot-replay requires a different explicit authorization.
"""

import argparse
import base64
import hashlib
import importlib.util
import json
import math
import os
from pathlib import Path
import secrets
import shlex
import socket
import signal
import subprocess
import sys
import tempfile
import time

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / 'host/linux'))
from controller.simulation_policy import (
    issue_approval,
    consume_approval,
    SimulationRobot,
    private_directory,
)
from controller.qnx_link import QnxLink, wait_for_ready, QUERY_TIMEOUT_NS
from controller.simulated_source import SimulatedControllerSource
from controller.safety_scenarios import (
    SafetyScenarioSource,
    SCENARIOS,
    OBSTACLE,
    validate_intervention,
)
from simulator.telemetry import TelemetryJournal, ObservedSocket

PHASE2B = Path.home() / '.cache/neuroshield-build/phase2b'
BUILD = Path(os.environ.get('NEUROSHIELD_SIM_BUILD_DIR', PHASE2B / 'qnx')).resolve()
STORE = Path.home() / '.cache/neuroshield-build/phase2b/owner-approvals'
BINARY = 'neuroshield_qnx_simulation_transport'


def require(ok, message):
    if not ok:
        raise RuntimeError(message)


def digest(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def sources():
    paths = [
        ROOT / 'safety.cpp',
        ROOT / 'safety.hpp',
        ROOT / 'QNX/CMakeLists.txt',
        ROOT / 'CMakeLists.txt',
    ]
    for directory in (
        'QNX/runtime',
        'QNX/platform',
        'QNX/tests',
        'host/linux/controller',
        'host/linux/simulator',
    ):
        paths.extend(
            p
            for p in (ROOT / directory).rglob('*')
            if p.is_file() and p.suffix in ('.cpp', '.hpp', '.h', '.cmake', '.py')
        )
    paths.extend(
        ROOT / 'QNX/tools' / name
        for name in (
            'controlled-simulation.py',
            'build-simulation.sh',
            'cross-os-adversarial.py',
            'cross-os-smoke.py',
            'dev.py',
            'phase2c-deploy.py',
            'phase2c-zero-validate.py',
        )
    )
    return {str(p.relative_to(ROOT)): digest(p) for p in sorted(set(paths))}


def prepared():
    metadata = json.loads((BUILD / 'simulation-prepared.json').read_text())
    require(
        metadata['sources'] == sources(), 'prepared source changed; rebuild simulation artifact'
    )
    require(metadata['binary_sha256'] == digest(BUILD / BINARY), 'simulation binary hash mismatch')
    require(metadata['default_policy'] == 'zero', 'invalid preparation policy')
    return metadata


def load_bridge():
    spec = importlib.util.spec_from_file_location(
        'simulation_existing_bridge', ROOT / 'QNX/tools/cross-os-adversarial.py'
    )
    bridge = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(bridge)
    return bridge


def load_deployer():
    spec = importlib.util.spec_from_file_location(
        'experiment_deployment', ROOT / 'QNX/tools/phase2c-deploy.py'
    )
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def checked_command(dev, channel, text):
    code, out = dev.command(channel, text)
    require(code == 0, 'guest preparation/verification failed')
    return out


def experiment(metadata, approval_path=None, telemetry_path=None, scenario="normal"):
    require(scenario in SCENARIOS, "unknown safety scenario")
    require(
        scenario != "communication_loss" or telemetry_path is not None,
        "communication loss requires a telemetry capture",
    )
    # Claim and burn approval before any guest access. Default/no approval does
    # not open sockets, upload keys or activate a running gate.
    path = approval_path or issue_approval(STORE, metadata['binary_sha256'])
    claim = consume_approval(path, STORE, metadata['binary_sha256'])
    bridge = load_bridge()
    dev = bridge.dev
    code, _ = dev.exec_guest('true')
    require(code == 0, 'managed QNX guest unavailable')
    profile = json.loads((dev.STATE / 'launch.json').read_text())
    require(
        profile.get('network') == 'virbr0' and profile.get('acceleration') == 'KVM',
        'unverified managed guest profile',
    )
    host, guest = bridge.smoke.host_bridge_ip(), bridge.smoke.guest_ip()
    session = claim.body['session']
    key = secrets.token_bytes(32)
    evidence = private_directory(dev.STATE / 'phase2b' / ('simulation-' + session))
    guest_dir = 'neuroshield-dev/simulation-' + session
    deployment = load_deployer()
    executable = deployment.destination(metadata['binary_sha256'])
    key_name = 'neuroshield-dev/simulation-' + session + '.key'
    pid_name = 'neuroshield-dev/simulation-' + session + '.pid'
    log_name = guest_dir + '/experiment.log'
    grant = guest_dir + '/approval'
    proxy = raw = link = source = lease = robot = None
    launched = False
    key_installed = False
    trace = []
    outcome = {'pass': False, 'simulation_only': True, 'scenario': scenario}
    relay_evidence = {
        'injected': False,
        'drop_count_before': None,
        'drop_count_after': 0,
        'drop_observed_ns': None,
        'origin': 'linux_fault_relay_counter',
        'time_basis': 'owner_observation_of_actual_drop_OUT_counter',
    }
    if scenario == 'communication_loss':
        outcome.update(
            host_fail_closed_status='NO-GO',
            qnx_watchdog_status='UNVERIFIED',
            acceptance_scope='host fail-closed only; QNX watchdog intervention is unverified',
        )
    journal = (
        TelemetryJournal(telemetry_path, dev.STATE / 'phase3a' / 'telemetry')
        if telemetry_path is not None
        else None
    )
    emit = journal.emit if journal is not None else (lambda *args, **kwargs: None)
    if journal is not None:
        journal.emit(
            'run_start',
            'linux_runner',
            session=session,
            scenario=scenario,
            validation_environment='live-QNX',
            binary_sha256=metadata['binary_sha256'],
            scope='in-memory simulation only',
        )
    if journal is not None and scenario == 'obstacle':
        journal.emit('obstacle_config', 'linux_virtual_sensor', obstacle=OBSTACLE)
    try:
        port = secrets.SystemRandom().randint(42000, 58000)
        proxy = bridge.UdpFaultProxy(host, guest, port, key, front_ip='127.0.0.1')
        raw = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        raw.bind(('127.0.0.1', 0))
        raw.connect(('127.0.0.1', proxy.front_port))
        raw.setblocking(False)
        proxy.register_client(raw)
        with dev.console() as channel:
            dev.identity(channel)
            deployment.verify(
                executable,
                metadata['binary_sha256'],
                lambda text: checked_command(dev, channel, text),
            )
            checked_command(dev, channel, 'mkdir -m 700 ' + shlex.quote(guest_dir))
            key_installed = True
            dev.upload(channel, base64.encodebytes(key).decode(), key_name)
            checked_command(dev, channel, 'chmod 600 ' + shlex.quote(key_name))
            checked_command(
                dev,
                channel,
                'export LD_LIBRARY_PATH="$HOME/neuroshield-dev/lib${LD_LIBRARY_PATH:+:$LD_LIBRARY_PATH}"; '
                + ' '.join(
                    map(
                        shlex.quote,
                        [
                            executable,
                            '--issue-approval',
                            grant,
                            session,
                            host,
                            str(proxy.back_port),
                            claim.body['nonce'],
                            'simulation-only',
                            key_name,
                        ],
                    )
                ),
            )
            arguments = ' '.join(
                map(
                    shlex.quote,
                    [executable, str(port), host, str(proxy.back_port), session, key_name, grant],
                )
            )
            command = (
                '(export LD_LIBRARY_PATH="$HOME/neuroshield-dev/lib${LD_LIBRARY_PATH:+:$LD_LIBRARY_PATH}"; exec '
                + arguments
                + ' >'
                + shlex.quote(log_name)
                + ' 2>&1) </dev/null >/dev/null 2>&1 & echo $! >'
                + shlex.quote(pid_name)
            )
            launched = True
            checked_command(dev, channel, command)
        token = wait_for_ready(raw, session, key)
        if journal is not None:
            journal.emit('session_authenticated', 'authenticated_READY', session=session)
            raw = ObservedSocket(raw, journal)
        lease = claim.lease(('127.0.0.1', proxy.front_port))
        outcome['lease_start_ns'] = lease.start_ns
        if journal is not None:
            journal.emit(
                'authorization_active',
                'linux_lease',
                ns=lease.start_ns,
                lease_start_ns=lease.start_ns,
                deadline_ns=lease.deadline_ns,
            )
        robot = SimulationRobot(lease)

        def observe(sample):
            trace.append(
                {
                    'kind': 'commanded',
                    'ns': sample.sampled_ns,
                    'linear': sample.linear,
                    'angular': sample.angular,
                    'healthy': sample.healthy,
                    'source_sequence': sample.source_sequence,
                    'query': link.pending['sequence'],
                }
            )
            if journal is not None:
                journal.emit(
                    'command_sampled',
                    'linux_controller',
                    ns=sample.sampled_ns,
                    linear=sample.linear,
                    angular=sample.angular,
                    source_sequence=sample.source_sequence,
                    query=link.pending['sequence'],
                )

        source = SafetyScenarioSource(
            SimulatedControllerSource('stationary'),
            scenario,
            lease.start_ns,
            lambda: (robot.x, robot.y, robot.theta),
            observe,
            emit,
        )
        link = QnxLink(
            raw,
            lease.endpoint,
            session,
            key,
            source.sample_after_challenge,
            robot,
            motion_enabled=True,
            motion_policy=lease,
            readiness_token=token,
        )
        raw = None
        next_query = lease.start_ns
        positive = False
        injected = False
        rejected = None
        max_applied = 0.0
        drop_before = 0

        def observe_drop(now):
            if scenario != 'communication_loss':
                return False
            count = proxy.events.count('drop_OUT')
            relay_evidence['drop_count_after'] = count
            if injected and count > drop_before and relay_evidence['drop_observed_ns'] is None:
                relay_evidence['drop_observed_ns'] = now
                emit(
                    'relay_drop_observed',
                    'linux_fault_relay_counter',
                    ns=now,
                    reason='actual relay drop_OUT counter advanced; timestamp is owner observation',
                    drop_count_before=drop_before,
                    drop_count_after=count,
                    target_query=relay_evidence['target_query'],
                )
            return (
                injected
                and count == drop_before + 1
                and relay_evidence['drop_observed_ns'] is not None
            )

        def accept_watchdog_stop(now, before, before_ns, origin):
            dropped = observe_drop(now)
            require(
                scenario == 'communication_loss'
                and validate_intervention(
                    scenario,
                    positive=positive,
                    triggered=injected,
                    output=None,
                    link=link,
                    robot=robot,
                    lease=lease,
                    dropped=dropped,
                ),
                'unexpected deadline/fault: ' + str(link.fault),
            )
            require(
                lease.start_ns <= now < lease.deadline_ns
                and robot.generated_ns == link.last_output_ns
                and now - link.last_output_ns >= robot.timeout_ns
                and before[0] > 0,
                'watchdog stop lacks timely moving-path evidence',
            )
            deadline = (
                pending_before['issued_ns'] + QUERY_TIMEOUT_NS
                if link.fault == 'query_timeout' and pending_before
                else link.last_output_ns + robot.timeout_ns
            )
            stop = dict(
                origin=origin,
                observed_ns=now,
                trigger=link.fault,
                deadline_ns=deadline,
                simulator_deadline_ns=link.last_output_ns + robot.timeout_ns,
                last_approved_ns=link.last_output_ns,
                velocity_before_ns=before_ns,
                velocity_before=before,
                velocity_after=[robot.linear, robot.angular],
                authorization_revoked=lease.closed,
                host_gate_closed=link.latched,
                qnx_watchdog_status='UNVERIFIED',
            )
            emit(
                'communication_loss_stop',
                origin,
                ns=now,
                reason=link.fault,
                **{k: v for k, v in stop.items() if k not in ('origin', 'observed_ns')},
            )
            if journal is not None:
                journal.snapshot(robot, link, lease, force=True)
            outcome.update(
                {
                    'pass': True,
                    'intervention': link.fault,
                    'pose': [robot.x, robot.y, robot.theta],
                    'motion_completed_ns': now,
                    'max_applied_linear': max_applied,
                    'relay_drop_observed': True,
                    'watchdog_stop': stop,
                }
            )

        while True:
            now = time.monotonic_ns()
            elapsed = (now - lease.start_ns) / 1e9
            before_check = [robot.linear, robot.angular]
            pending_before = dict(link.pending) if link.pending is not None else None
            observe_drop(now)
            deadline_ok = link.check_deadline(now)
            if not deadline_ok:
                accept_watchdog_stop(time.monotonic_ns(), before_check, now, 'linux_consumer')
                break
            if (
                scenario == 'communication_loss'
                and positive
                and robot.linear > 0
                and elapsed >= 0.75
                and not injected
                and link.pending is None
            ):
                drop_before = proxy.events.count('drop_OUT')
                injected = True
                relay_evidence.update(
                    injected=True,
                    injection_ns=now,
                    drop_count_before=drop_before,
                    velocity_at_injection=[robot.linear, robot.angular],
                    target_query=link.query_sequence + 1,
                )
                proxy.drop_next_out = True
                emit(
                    'communication_loss_injected',
                    'linux_fault_relay',
                    ns=now,
                    reason='drop next actual QNX OUT',
                    moving_linear=robot.linear,
                )

            if link.pending is None and now >= next_query:
                link.issue_query()
                next_query = now + 50_000_000
            if bridge.select.select([link.sock], [], [], 0.002)[0]:
                output = link.receive_one()
                if output is not None:
                    trace.append(
                        {
                            'kind': 'approved',
                            'ns': output.received_ns,
                            'linear': output.linear,
                            'angular': output.angular,
                            'state': output.state,
                            'fault': output.fault,
                            'query': output.query_sequence,
                            'publication': output.publication,
                            'accepted_sequence': output.accepted_sequence,
                            'pose': [robot.x, robot.y, robot.theta],
                        }
                    )
                    if journal is not None:
                        journal.observe_approval(output)
                        journal.snapshot(robot, link, lease, force=True)
                    positive = positive or output.linear > 0
                    max_applied = max(max_applied, abs(robot.linear))
                    if output.state == 'stopped':
                        rejected = output
                        triggered = (
                            scenario == 'overspeed'
                            and any(e['kind'] == 'commanded' and e['linear'] == 0.6 for e in trace)
                        ) or source.triggered
                        require(
                            validate_intervention(
                                scenario,
                                positive=positive,
                                triggered=triggered,
                                output=output,
                                link=link,
                                robot=robot,
                                lease=lease,
                            ),
                            'unexpected QNX fault: ' + output.fault,
                        )
                        if scenario == 'emergency_stop':
                            emit(
                                'emergency_stop',
                                'qnx_authenticated_output',
                                ns=output.received_ns,
                                reason='QNX Timeout protective stop after Linux simulated emergency inhibit; not a dedicated E-stop protocol',
                            )
                        outcome.update(
                            {
                                'pass': True,
                                'intervention': output.fault,
                                'pose': [robot.x, robot.y, robot.theta],
                                'motion_completed_ns': output.received_ns,
                                'max_applied_linear': max_applied,
                            }
                        )
                        break
            if link.latched:
                accept_watchdog_stop(time.monotonic_ns(), before_check, now, 'linux_consumer')
                break
            before_step = [robot.linear, robot.angular]
            before_step_ns = time.monotonic_ns()
            robot.step()
            # Independent simulator expiry may occur after the link's earlier
            # deadline check. Propagate only this proven moving-path watchdog.
            if (
                scenario == 'communication_loss'
                and injected
                and robot.link_latched
                and not link.latched
            ):
                stopped_ns = time.monotonic_ns()
                if (
                    robot.watchdog_stopped
                    and lease.closed
                    and robot.generated_ns is not None
                    and robot.generated_ns == link.last_output_ns
                    and lease.start_ns <= stopped_ns < lease.deadline_ns
                    and stopped_ns - robot.generated_ns >= robot.timeout_ns
                ):
                    link._latch('downstream_watchdog')
                    accept_watchdog_stop(
                        stopped_ns, before_step, before_step_ns, 'linux_simulator_watchdog'
                    )
                    break
            if journal is not None:
                journal.snapshot(robot, link, lease)
            require(not link.latched and not robot.link_latched, 'simulation fault latched')
            if scenario == 'normal' and elapsed >= 1.6 and link.pending is None:
                require(
                    positive
                    and robot.linear == 0
                    and robot.angular == 0
                    and 0 < robot.x <= 0.1
                    and robot.y == 0
                    and robot.theta == 0,
                    'forward/controlled stop acceptance failed',
                )
                require(lease.valid(), 'lease expired before completion')
                outcome.update(
                    {
                        'pass': True,
                        'pose': [robot.x, robot.y, robot.theta],
                        'velocity': [0, 0],
                        'motion_completed_ns': time.monotonic_ns(),
                    }
                )
                break
    except BaseException as exc:
        outcome['pass'] = False
        outcome['error_type'] = type(exc).__name__
        outcome['error'] = str(exc)
        raise
    finally:
        if robot is not None and link is not None:
            outcome['pre_cleanup_state'] = dict(
                observed_ns=time.monotonic_ns(),
                applied=[robot.linear, robot.angular],
                simulator_latched=robot.link_latched,
                link_latched=link.latched,
                link_fault=link.fault,
                authorization_revoked=lease.closed,
            )
        if journal is not None and link is not None:
            journal.snapshot(robot, link, lease, phase='stopping', force=True)
        if lease is not None:
            lease.close()
        if robot is not None:
            robot.transport_fault()
        if source is not None:
            source.close()
        if link is not None:
            link.close()
        elif raw is not None:
            raw.close()
        outcome['simulation_stop_ns'] = time.monotonic_ns()
        if journal is not None and link is not None:
            journal.snapshot(robot, link, lease, phase='stopped', force=True)
        try:
            if launched:
                outcome['cleanup_verified'] = bridge.stop_runtime(session, key_name, pid_name)
            elif key_installed:
                bridge.smoke.command_guest(
                    'rm -f ' + shlex.quote(key_name) + '; test ! -e ' + shlex.quote(key_name)
                )
                outcome['cleanup_verified'] = True
            else:
                outcome['cleanup_verified'] = True
            if launched:
                text = bridge.smoke.command_guest('cat ' + shlex.quote(log_name))
                text = text.replace(session, '<SESSION>')
                import re

                text = re.sub(r'peer=\S+', 'peer=<BOUND_PEER>', text)
                (evidence / 'qnx.log').write_text(text)
                if scenario == 'communication_loss':
                    require(
                        'QNX_EVENT=operational motion_enabled=true simulation_only=true' in text,
                        'missing guest simulation activation evidence',
                    )
            if outcome.get('cleanup_verified'):
                bridge.smoke.command_guest('test ! -e ' + shlex.quote(grant))
                deployment.verify(executable, metadata['binary_sha256'])
            require(outcome.get('cleanup_verified') is True, 'cleanup not verified; do not retry')
        except BaseException as exc:
            outcome['pass'] = False
            outcome['cleanup_error_type'] = type(exc).__name__
            raise
        finally:
            if proxy is not None:
                if link is not None:
                    observe_drop(time.monotonic_ns())
                proxy.close()
                if scenario == 'communication_loss':
                    outcome['relay_events'] = list(proxy.events)
                    relay_evidence['drop_count_after'] = proxy.events.count('drop_OUT')
            if scenario == 'communication_loss':
                outcome['relay_evidence'] = relay_evidence
                outcome['relay_drop_observed'] = (
                    relay_evidence['injected']
                    and relay_evidence['drop_observed_ns'] is not None
                    and relay_evidence['drop_count_after']
                    == relay_evidence['drop_count_before'] + 1
                )
                if not outcome['relay_drop_observed']:
                    outcome['pass'] = False
            outcome['lease_revoked'] = lease is None or lease.closed
            outcome['host_gate_closed'] = link is None or (
                link.latched and outcome['lease_revoked']
            )
            outcome['memory_latched'] = robot is None or robot.link_latched
            outcome['final_velocity'] = (
                [robot.linear, robot.angular] if robot is not None else [0, 0]
            )
            outcome['velocity'] = outcome['final_velocity']
            outcome['validation_environment'] = 'live-QNX'
            if not (
                outcome['lease_revoked']
                and outcome['host_gate_closed']
                and outcome['memory_latched']
                and outcome['final_velocity'] == [0, 0]
            ):
                outcome['pass'] = False
            if scenario == 'communication_loss':
                if not (
                    outcome.get('watchdog_stop')
                    and outcome['simulation_stop_ns'] < lease.deadline_ns
                ):
                    outcome['pass'] = False
                if journal is None or journal.error or journal.dropped:
                    outcome['pass'] = False
                outcome['host_fail_closed_status'] = 'PASS' if outcome['pass'] else 'NO-GO'
                emit(
                    'communication_loss_result',
                    'linux_runner',
                    reason='HOST FAIL-CLOSED '
                    + outcome['host_fail_closed_status']
                    + '; QNX WATCHDOG UNVERIFIED',
                    host_fail_closed_status=outcome['host_fail_closed_status'],
                    qnx_watchdog_status='UNVERIFIED',
                    cleanup_verified=outcome.get('cleanup_verified'),
                    relay_drop_observed=outcome['relay_drop_observed'],
                )
            if journal is not None:
                journal.emit(
                    'run_complete',
                    'linux_runner',
                    **{
                        'pass': outcome['pass'],
                        'cleanup_verified': outcome.get('cleanup_verified'),
                        'lease_revoked': outcome['lease_revoked'],
                        'host_gate_closed': outcome['host_gate_closed'],
                        'host_fail_closed_status': outcome.get('host_fail_closed_status'),
                        'qnx_watchdog_status': outcome.get('qnx_watchdog_status'),
                        'results': str(evidence / 'results.json'),
                        'simulation_stop_ns': outcome['simulation_stop_ns'],
                    },
                )
                journal.close()
                outcome['telemetry_complete'] = (
                    not journal.worker.is_alive() and not journal.error and journal.dropped == 0
                )
                if scenario == 'communication_loss' and not outcome['telemetry_complete']:
                    outcome.update(
                        {
                            'pass': False,
                            'host_fail_closed_status': 'NO-GO',
                            'evidence_error': 'telemetry incomplete',
                        }
                    )
            (evidence / 'results.json').write_text(
                json.dumps(
                    {
                        'result': outcome,
                        'events': trace,
                        'binary_sha256': metadata['binary_sha256'],
                        'sources': metadata['sources'],
                        'guest_binary': executable,
                        'scope': 'in-memory simulation only',
                        'scenario': scenario,
                        'not_live_validated': [
                            'simulation-cap boundary rejection at 0.05 m/s',
                            'QNX watchdog intervention while moving',
                        ]
                        + (
                            ['communication loss while moving']
                            if scenario != 'communication_loss' or not outcome['pass']
                            else []
                        ),
                        'telemetry_path': (
                            str(telemetry_path) if telemetry_path is not None else None
                        ),
                    },
                    indent=2,
                )
                + '\n'
            )
            print('Evidence:', evidence)
    print(json.dumps(outcome))
    require(outcome['pass'], 'scenario acceptance failed; inspect persisted evidence')


def review_motion(path, metadata=None):
    """Offline review of the existing runner's evidence; never authorizes motion."""
    metadata = prepared() if metadata is None else metadata
    path = Path(path)
    record = json.loads(path.read_text())
    result = record['result']
    events = record['events']
    require(
        record['binary_sha256'] == metadata['binary_sha256']
        and record['sources'] == metadata['sources'],
        'motion evidence binary/source mismatch',
    )
    require(
        record['scope'] == 'in-memory simulation only' and result['simulation_only'] is True,
        'motion evidence is outside the in-memory scope',
    )
    require(
        all(
            result.get(name) is True
            for name in (
                'pass',
                'cleanup_verified',
                'lease_revoked',
                'host_gate_closed',
                'memory_latched',
            )
        ),
        'motion failed, cleanup incomplete, or gates not closed',
    )
    require(result['velocity'] == result['final_velocity'] == [0, 0], 'final velocity is not zero')
    start = result['lease_start_ns']
    end = result['motion_completed_ns']
    require(
        type(start) is int and type(end) is int and 0 < end - start < 2_000_000_000,
        'motion exceeded absolute authorization duration',
    )
    approved = [e for e in events if e['kind'] == 'approved']
    commanded = [e for e in events if e['kind'] == 'commanded']
    require(approved and commanded, 'missing commanded/approved motion evidence')
    for e in events:
        require(type(e['ns']) is int and start <= e['ns'] <= end, 'event outside approved duration')
        require(
            all(type(e[k]) in (int, float) and math.isfinite(e[k]) for k in ('linear', 'angular'))
            and abs(e['linear']) <= 0.05
            and abs(e['angular']) <= 0.10,
            'event exceeds simulation velocity caps',
        )
    require(
        all(a['ns'] <= b['ns'] for a, b in zip(events, events[1:])), 'motion event time regressed'
    )
    require(
        all(e['state'] == 'ready' and e['fault'] == 'None' for e in approved),
        'motion fault observed',
    )
    require(approved[0]['linear'] == approved[0]['angular'] == 0, 'missing stationary prime')
    require(any(e['linear'] > 0 for e in approved), 'no approved positive motion')
    require(approved[-1]['linear'] == approved[-1]['angular'] == 0, 'missing controlled zero stop')
    x, y, theta = result['pose']
    require(
        all(type(v) in (int, float) and math.isfinite(v) for v in (x, y, theta))
        and 0 < x <= 0.1
        and y == theta == 0,
        'invalid final simulation pose',
    )
    require(approved[-1]['pose'] == result['pose'], 'final pose does not match approved trace')
    log = (path.parent / 'qnx.log').read_text()
    require(
        'QNX_EVENT=operational motion_enabled=true simulation_only=true' in log,
        'missing guest simulation activation evidence',
    )
    return {
        'status': 'PASS',
        'scope': 'first controlled in-memory simulation experiment',
        'binary_sha256': record['binary_sha256'],
        'evidence_sha256': digest(path),
        'pose': result['pose'],
        'duration_ns': end - start,
        'not_live_validated': ['nonzero boundary rejection', 'communication loss while moving'],
    }


def reboot_replay():
    bridge = load_bridge()
    production = Path.home() / '.cache/neuroshield-build/qnx-current/neuroshield_qnx_transport'
    purpose = 'neuroshield-guest-reboot-replay'
    approval = issue_approval(STORE, digest(production), purpose=purpose)
    consume_approval(approval, STORE, digest(production), purpose=purpose)
    require(bridge.dev.has_controlling_tty(), 'reboot replay needs interactive serial login')
    case = bridge.BridgeCase.__new__(bridge.BridgeCase)
    case.case_name = 'approved-reboot-replay-' + secrets.token_hex(12)
    initialized = False
    try:
        bridge.BridgeCase.__init__(case)
        initialized = True
        case.prime()
        detail, output = bridge.full_guest_restart(case)
        print(detail, output)
    finally:
        if initialized:
            case.close()
    require(case.cleanup_verified, 'reboot replay cleanup not verified')


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        'action',
        choices=['prepare', 'snapshot', 'record', 'experiment', 'reboot-replay', 'review'],
        nargs='?',
        default='prepare',
    )
    parser.add_argument('--snapshot', type=Path)
    parser.add_argument('--approval', type=Path)
    parser.add_argument('--scenario', choices=tuple(SCENARIOS), default='normal')
    parser.add_argument('--results', type=Path)
    parser.add_argument(
        '--telemetry',
        type=Path,
        help='Optional one-way JSONL observation inside managed state/phase3a/telemetry',
    )
    args = parser.parse_args()
    require(
        args.scenario == 'normal' or args.action == 'experiment',
        '--scenario only available for experiment',
    )
    require(
        args.telemetry is None or args.action == 'experiment',
        '--telemetry is only available for experiment',
    )
    require(
        BUILD.is_relative_to(PHASE2B.resolve()),
        'use a distinct phase2b build; baseline writes forbidden',
    )
    if args.action == 'snapshot':
        print(json.dumps(sources(), indent=2))
        return
    if args.action == 'record':
        require(
            args.snapshot is not None and json.loads(args.snapshot.read_text()) == sources(),
            'sources changed during preparation',
        )
        require(
            any(
                'set(CMAKE_SYSTEM_NAME "QNX")' in p.read_text()
                for p in BUILD.glob('CMakeFiles/*/CMakeSystem.cmake')
            ),
            'expected a QNX cross-build',
        )
        metadata = {
            'sources': sources(),
            'binary_sha256': digest(BUILD / BINARY),
            'default_policy': 'zero',
            'linear_cap': 0.05,
            'angular_cap': 0.10,
            'duration_ns': 2_000_000_000,
        }
        path = BUILD / 'simulation-prepared.json'
        if path.exists():
            import shutil

            shutil.copy2(path, args.snapshot.with_suffix('.previous-manifest.json'))
        path.write_text(json.dumps(metadata, indent=2) + '\n')
        print('PREPARED; no activation:', path)
        return
    if args.action == 'reboot-replay':
        reboot_replay()
        return
    metadata = prepared()
    if args.action == 'review':
        require(args.results is not None, 'review requires --results')
        print(json.dumps(review_motion(args.results, metadata), indent=2))
        return
    if args.action == 'experiment':

        def terminated(number, _frame):
            raise SystemExit(128 + number)

        previous = {
            number: signal.signal(number, terminated) for number in (signal.SIGTERM, signal.SIGHUP)
        }
        try:
            if args.scenario == 'normal':
                experiment(metadata, args.approval, args.telemetry)
            else:
                experiment(metadata, args.approval, args.telemetry, args.scenario)
        finally:
            for number, handler in previous.items():
                signal.signal(number, handler)
    else:
        print(
            json.dumps(
                {
                    'prepared': True,
                    'activated': False,
                    'binary_sha256': metadata['binary_sha256'],
                    'limits': [0.05, 0.10, 2],
                }
            )
        )


if __name__ == '__main__':
    try:
        main()
    except Exception as exc:
        print(
            'BLOCKED: ' + type(exc).__name__ + '; gates default closed; inspect local evidence',
            file=sys.stderr,
        )
        sys.exit(1)
