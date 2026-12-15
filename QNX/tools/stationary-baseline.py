#!/usr/bin/env python3
"""Persistent build checks and stationary-only use of the existing bridge helpers.

No protocol implementation, VM lifecycle action, deployment, or fault scenario.
"""

import argparse
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import secrets
import shutil
import sys
import tempfile

ROOT = Path(__file__).resolve().parents[2]
DEFAULT_BUILD = Path.home() / '.cache/neuroshield-build/qnx-current'


class CheckFailed(RuntimeError):
    pass


def require(condition, message):
    if not condition:
        raise CheckFailed(message)


def load_tool(name, filename):
    spec = importlib.util.spec_from_file_location(name, ROOT / 'QNX/tools' / filename)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def sha256(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def source_snapshot():
    files = {
        ROOT / 'CMakeLists.txt',
        ROOT / 'safety.cpp',
        ROOT / 'safety.hpp',
        ROOT / 'QNX/CMakeLists.txt',
    }
    for directory in ('QNX/runtime', 'QNX/platform', 'QNX/tests', 'host/tests/core'):
        files.update(
            p
            for p in (ROOT / directory).rglob('*')
            if p.is_file() and p.suffix in {'.c', '.cpp', '.h', '.hpp', '.cmake'}
        )
    for name in (
        'QNX/tools/build.sh',
        'QNX/tools/dev.py',
        'QNX/tools/guest_verify.sh',
        'QNX/tools/stationary-baseline.py',
        'QNX/tools/cross-os-smoke.py',
        'QNX/tools/cross-os-adversarial.py',
        'host/linux/controller/qnx_link.py',
        'host/linux/controller/simulated_source.py',
        'host/linux/simulator/robot.py',
    ):
        files.add(ROOT / name)
    return {
        'root': str(ROOT),
        'files': {str(p.relative_to(ROOT)): sha256(p) for p in sorted(files)},
    }


def artifact_names():
    return load_tool('baseline_dev_artifacts', 'dev.py').artifacts() + ['qnx_crossos_startup_tests']


def record_build(build, snapshot_path):
    snapshot = json.loads(snapshot_path.read_text())
    require(
        snapshot == source_snapshot(), 'sources changed during build; rebuild before verification'
    )
    systems = list(build.glob('CMakeFiles/*/CMakeSystem.cmake'))
    require(
        any('set(CMAKE_SYSTEM_NAME "QNX")' in p.read_text() for p in systems),
        'build is not configured for QNX',
    )
    manifest = {'_build': {'system': 'QNX', 'sources': snapshot}}
    for name in artifact_names():
        path = build / name
        require(path.is_file(), 'missing build artifact: ' + name)
        manifest[name] = {'path': str(path), 'sha256': sha256(path)}
    target = build / 'build_manifest.json'
    if target.exists():
        shutil.copy2(target, snapshot_path.with_suffix('.previous-manifest.json'))
    with tempfile.NamedTemporaryFile(
        mode='w', dir=build, prefix='manifest-', delete=False
    ) as stream:
        json.dump(manifest, stream, indent=2)
        stream.write('\n')
        pending = stream.name
    os.replace(pending, target)
    check_build(build)
    print('BUILD_MANIFEST=' + str(target))


def check_build(build):
    require((build / 'build_manifest.json').is_file(), 'missing manifest; run QNX/tools/build.sh')
    manifest = json.loads((build / 'build_manifest.json').read_text())
    require(
        manifest.get('_build', {}).get('system') == 'QNX', 'unverified/legacy manifest; rebuild'
    )
    require(
        manifest['_build'].get('sources') == source_snapshot(),
        'stale source/build identity; rebuild',
    )
    for name in artifact_names():
        path = build / name
        require(path.is_file(), 'missing build artifact: ' + name)
        require(
            manifest.get(name, {}).get('path') == str(path),
            'artifact belongs to a different build directory',
        )
        require(manifest[name].get('sha256') == sha256(path), 'artifact hash mismatch: ' + name)
    binary = (build / 'neuroshield_qnx_transport').read_bytes()
    require(
        binary[:6] == b'\x7fELF\x02\x01' and binary[18:20] == b'\x3e\x00',
        'transport is not an x86_64 ELF binary',
    )
    require(b'NSR/1 READY ' in binary, 'transport lacks current READY implementation')
    return manifest


def check_guest(bridge, manifest):
    # exec_guest verifies the live managed QMP identity and authenticated QNX OS.
    code, output = bridge.dev.exec_guest('cksum neuroshield-dev/neuroshield_qnx_transport')
    require(code == 0, 'guest transport unavailable; deploy the selected build')
    deployment = json.loads((bridge.dev.STATE / 'deployment.json').read_text())['artifacts'][
        'neuroshield_qnx_transport'
    ]
    expected = manifest['neuroshield_qnx_transport']['sha256']
    require(
        deployment.get('source_sha256') == expected,
        'guest deployment is stale; deploy the selected build',
    )
    staged = bridge.dev.STATE / 'stage/neuroshield_qnx_transport'
    require(
        staged.is_file() and sha256(staged) == deployment['sha256'],
        'staged deployment hash mismatch',
    )
    require(
        output.split()[:2] == deployment['cksum'], 'guest transport checksum mismatch; redeploy'
    )
    profile = json.loads((bridge.dev.STATE / 'launch.json').read_text())
    require(
        profile.get('network') == 'virbr0' and profile.get('acceleration') == 'KVM',
        'unexpected managed launch profile',
    )
    bridge.smoke.guest_ip()  # Discover from the authenticated guest; never guess/cache an IP.


def verify_events(text):
    require(
        'QNX_EVENT=start' in text and 'motion_enabled=false' in text, 'missing zero-motion startup'
    )
    require('QNX_EVENT=operational motion_enabled=false' in text, 'missing operational event')
    require(
        text.count('QNX_EVENT=challenge ') == 1 and text.count('QNX_EVENT=output ') == 1,
        'unexpected stationary handshake event count',
    )
    require(
        'fault=None' in text
        and 'fault=Timeout' not in text
        and 'initialization_failed' not in text,
        'QNX stationary handshake fault',
    )


def run_sessions(bridge, count, manifest):
    campaign = 'stationary-baseline-' + secrets.token_hex(12)
    evidence = bridge.dev.STATE / 'stationary-baseline' / campaign
    evidence.mkdir(parents=True, mode=0o700)
    print('Evidence: ' + str(evidence), flush=True)
    old_tempdir = tempfile.tempdir
    tempfile.tempdir = str(evidence)  # Existing helper's exclusive ephemeral key files, never /tmp.
    try:
        for number in range(1, count + 1):
            case = bridge.BridgeCase.__new__(bridge.BridgeCase)
            case.case_name = campaign + '-' + str(number)  # Never overwrite an older helper log.
            record = {
                'run': number,
                'pass': False,
                'phase': 'initialize',
                'transport_sha256': manifest['neuroshield_qnx_transport']['sha256'],
            }
            initialized = False
            try:
                try:
                    bridge.BridgeCase.__init__(case)
                    initialized = True
                    record['phase'] = 'stationary_exchange'
                    require(case.link.readiness_token is not None, 'authenticated READY missing')
                    case.prime()  # Exactly one PULL/CHAL/stationary CMD/OUT; no adversarial action.
                    require(
                        case.link.pending is None and not case.link.latched,
                        'Linux did not accept OUT',
                    )
                    require(
                        case.link.last_publication == 1 and case.link.last_accepted > 0,
                        'unexpected acceptance sequence',
                    )
                    require(
                        case.robot.armed
                        and (
                            case.robot.linear,
                            case.robot.angular,
                            case.robot.x,
                            case.robot.y,
                            case.robot.theta,
                        )
                        == (0, 0, 0, 0, 0),
                        'simulator not stationary',
                    )
                    record['phase'] = 'cleanup'
                finally:
                    if initialized:
                        case.close()  # Only this session's runtime/key/PID; never the VM.
                require(case.cleanup_verified, 'runtime/key/PID cleanup not verified')
                require(
                    case.key_local is None or not Path(case.key_local).exists(),
                    'host session key remains',
                )
                record['phase'] = 'event_verification'
                original = (
                    ROOT
                    / 'QNX/docs/evidence/final_motion_readiness/qnx_logs'
                    / (case.case_name + '.qnx.log')
                )
                text = original.read_text()
                verify_events(text)
                flow = [
                    event
                    for event in case.proxy.events
                    if event in ('client_PULL', 'guest_CHAL', 'client_CMD', 'guest_OUT')
                ]
                require(
                    flow == ['client_PULL', 'guest_CHAL', 'client_CMD', 'guest_OUT'],
                    'unexpected relay flow',
                )
                (evidence / f'{number}.qnx.log').write_text(text)
                record.update(
                    {
                        'pass': True,
                        'ready_authenticated': True,
                        'qnx_output': 'ready/0/0',
                        'linux_accepted': True,
                        'simulator_velocity_pose_zero': True,
                        'cleanup_verified': True,
                    }
                )
                record['phase'] = 'complete'
            except Exception as exc:
                record['error'] = str(exc) if isinstance(exc, CheckFailed) else type(exc).__name__
                record['cleanup_verified'] = bool(getattr(case, 'cleanup_verified', False))
                raise
            finally:
                (evidence / f'{number}.json').write_text(json.dumps(record, indent=2) + '\n')
                print(json.dumps(record), flush=True)
        print(f'REAL_QNX_STATIONARY_PASS={count}/{count}', flush=True)
    finally:
        tempfile.tempdir = old_tempdir


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    actions = parser.add_mutually_exclusive_group(required=True)
    actions.add_argument('--source-snapshot', action='store_true')
    actions.add_argument('--record-build', type=Path, metavar='SNAPSHOT')
    actions.add_argument('--check-build', action='store_true')
    actions.add_argument('--check-guest', action='store_true')
    actions.add_argument('--runs', type=int, choices=(1, 10))
    parser.add_argument(
        '--build-dir',
        type=Path,
        default=Path(os.environ.get('NEUROSHIELD_QNX_BUILD_DIR', DEFAULT_BUILD)),
    )
    args = parser.parse_args()
    build = args.build_dir.expanduser().resolve()
    if args.source_snapshot:
        print(json.dumps(source_snapshot(), indent=2))
        return
    if args.record_build:
        record_build(build, args.record_build)
        return
    manifest = check_build(build)
    print('TRANSPORT_SHA256=' + manifest['neuroshield_qnx_transport']['sha256'], flush=True)
    if args.check_build:
        return
    # Match imported dev/smoke helpers to the build selected by this command.
    os.environ['NEUROSHIELD_QNX_BUILD_DIR'] = str(build)
    bridge = load_tool('stationary_existing_bridge', 'cross-os-adversarial.py')
    check_guest(bridge, manifest)
    if args.runs:
        run_sessions(bridge, args.runs, manifest)
    else:
        print('GUEST_AND_DEPLOYMENT_VERIFIED=1')


if __name__ == '__main__':
    try:
        main()
    except Exception as exc:
        detail = str(exc) if isinstance(exc, CheckFailed) else type(exc).__name__
        if getattr(exc, 'category', None) in {
            'authentication',
            'guest_unavailable',
            'serial_transport',
        }:
            detail = exc.category + ': ' + str(exc)
        print('BLOCKED: ' + detail + '; no retry or deployment performed', file=sys.stderr)
        sys.exit(1)
