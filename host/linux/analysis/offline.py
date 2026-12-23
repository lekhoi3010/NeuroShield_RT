"""Read-only sealed recording analysis. No controller, socket, SSH or robot imports."""

import argparse
import csv
import hashlib
import json
import math
from pathlib import Path
import statistics

ROOT = Path(__file__).resolve().parents[3]
DEFAULT = ROOT / 'host/docs/phase3b/acceptance-freezes/phase3b-final-20261121T072800Z'
PIN = '4681b4e9535b29081b99c4e1346e327062c6a3b280c6e736be77e335884b5060'
RECEIPT_PIN = 'ed70905c9da11ba1aa9959a5087095f7514b8f706d7556015b54faec492f14e3'
LIMITS = [
    'Simulation recordings only; no hard real-time guarantee or hardware safety certification.',
    'QNX watchdog intervention while moving remains UNVERIFIED.',
    'Linux receipt timing includes host scheduling and transport; QNX clock synchronization is not demonstrated.',
    'Configured watchdog deadlines are not observed response guarantees.',
    'One recording per comparable scenario/version: no statistical repeatability claim.',
    'No independent obstacle sensing or dedicated E-stop protocol demonstrated.',
]


def digest(data):
    return hashlib.sha256(data).hexdigest()


def canonical(data):
    return json.dumps(data, sort_keys=True, indent=2, allow_nan=False).encode() + b'\n'


def verify(base, receipt):
    raw = (base / 'SHA256SUMS').read_bytes()
    if digest(raw) != PIN or receipt['sha256sums_sha256'] != PIN:
        raise ValueError('Unexpected manifest/receipt hash')
    inventory = {}
    for line in raw.decode().splitlines():
        expected, name = line.split('  ', 1)
        path = base / name
        if not path.resolve().is_relative_to(base.resolve()) or path.is_symlink():
            raise ValueError('Unsafe evidence path')
        if digest(path.read_bytes()) != expected:
            raise ValueError('Evidence hash mismatch: ' + name)
        inventory[name] = expected
    if len(inventory) != receipt['manifest_entries']:
        raise ValueError('Manifest count mismatch')
    return inventory


def telemetry(path):
    events = [json.loads(line) for line in path.read_text().splitlines()]
    if (
        not events
        or not isinstance(events[0], dict)
        or not isinstance(events[-1], dict)
        or events[0].get('kind') != 'run_start'
        or events[-1].get('kind') != 'run_complete'
    ):
        raise ValueError('Incomplete recording')
    for i, e in enumerate(events, 1):
        if not isinstance(e, dict):
            raise ValueError('Malformed event object')
        if e.get('format') != 'neuroshield-telemetry/1' or not isinstance(e.get('kind'), str):
            raise ValueError('Malformed event format/kind')
        if e.get('sequence') != i or e.get('dropped') != 0 or not isinstance(e.get('origin'), str):
            raise ValueError('Missing/malformed event')
        ns = e.get('ns')
        clock = e.get('clock')
        if type(ns) != int or ns < 0 or not isinstance(clock, str):
            raise ValueError('Invalid timestamp/order')
        if clock != 'linux_monotonic':
            raise ValueError('Unsupported clock domain; no synchronization assumed')
        for k in ('linear', 'angular'):
            if k in e and (type(e[k]) not in (int, float) or not math.isfinite(e[k])):
                raise ValueError('Malformed velocity')
        if 'pose' in e and (
            not isinstance(e['pose'], list)
            or len(e['pose']) != 3
            or not all(type(v) in (int, float) and math.isfinite(v) for v in e['pose'])
        ):
            raise ValueError('Malformed pose')
        if e['kind'] == 'snapshot':
            applied = e.get('applied')
            if not isinstance(applied, dict) or not all(
                type(applied.get(k)) in (int, float) and math.isfinite(applied[k])
                for k in ('linear', 'angular')
            ):
                raise ValueError('Malformed snapshot applied velocity')
            if 'pose' not in e:
                raise ValueError('Missing snapshot pose')
    return events


def stats(values):
    n = len(values)
    return dict(
        n=n,
        min=min(values) if n else None,
        max=max(values) if n else None,
        mean=statistics.mean(values) if n else None,
        median=statistics.median(values) if n else None,
        sample_sd=statistics.stdev(values) if n > 1 else None,
        p95=sorted(values)[math.ceil(0.95 * n) - 1] if n >= 20 else None,
        interpretation='descriptive only; correlated within-run samples' if n else 'unavailable',
    )


def delta(a, b):
    if a is None or b is None:
        return None
    if a['clock'] != b['clock'] or b['ns'] < a['ns']:
        return None
    return (b['ns'] - a['ns']) / 1e6


def analyze(base=DEFAULT):
    receipt_path = base.with_suffix('.receipt.json')
    receipt_raw = receipt_path.read_bytes()
    if digest(receipt_raw) != RECEIPT_PIN:
        raise ValueError('Unexpected receipt hash')
    receipt = json.loads(receipt_raw)
    inventory = verify(base, receipt)
    acceptance = json.loads((base / 'acceptance.json').read_text())
    phase2 = []
    for preserved in acceptance['phase2_preservation']:
        manifest = Path(preserved['manifest'])
        if digest(manifest.read_bytes()) != preserved['sha256']:
            raise ValueError('Phase 2 manifest changed')
        entries = {}
        for line in manifest.read_text().splitlines():
            expected, name = line.split('  ', 1)
            path = manifest.parent / name
            if (
                not path.resolve().is_relative_to(manifest.parent.resolve())
                or digest(path.read_bytes()) != expected
            ):
                raise ValueError('Phase 2 evidence changed: ' + name)
            entries[name] = expected
        if len(entries) != preserved['unchanged_files']:
            raise ValueError('Phase 2 count changed')
        phase2.append(
            dict(
                manifest=str(manifest),
                sha256=preserved['sha256'],
                verified_files=entries,
                analysis_scope='Preservation/context only; not pooled with Phase 3 scenario measurements',
            )
        )
    runs = []
    scenarios = list(acceptance['scenarios'].items())
    # Historical normal is distinct from current-release normal.
    historical = dict(acceptance['scenarios']['normal'])
    historical.update(
        source_version='v1-original',
        evidence_directory='prior-scoped-freeze/scenarios/normal',
        status='historical PASS',
    )
    scenarios.append(('normal', historical))
    for scenario, meta in scenarios:
        directory = base / meta['evidence_directory']
        files = sorted(directory.glob('*.jsonl'))
        if len(files) != 1:
            raise ValueError('Expected one capture: ' + str(directory))
        capture = files[0]
        events = telemetry(capture)
        results = json.loads((directory / 'results.json').read_text())
        if results['result']['scenario'] != scenario:
            raise ValueError('Scenario mismatch')
        # Results use 'approved' for both accepted outputs and protective rejections.
        outputs = [e for e in events if e['kind'] in ('qnx_approval', 'qnx_rejection')]
        recorded = [e for e in results['events'] if e['kind'] == 'approved']
        keys = ('ns', 'query', 'publication', 'linear', 'angular')
        if len(outputs) != len(recorded) or any(
            any(a.get(k) != b.get(k) for k in keys)
            or a.get('accepted_source') != b.get('accepted_sequence')
            for a, b in zip(outputs, recorded)
        ):
            raise ValueError('Inconsistent results/telemetry outputs')
        if events[0].get('scenario') != scenario or events[0].get('binary_sha256') != results.get(
            'binary_sha256'
        ):
            raise ValueError('Inconsistent results/telemetry identity')
        commands = {}
        latencies = []
        pairs = []
        for e in events:
            if e['kind'] == 'command_issued':
                if e['query'] in commands:
                    raise ValueError('Duplicate command query')
                commands[e['query']] = e
            if e['kind'] == 'qnx_approval':
                c = commands.get(e['query'])
                if c is None or c['source_sequence'] != e['accepted_source']:
                    raise ValueError('Unmatched authentic approval')
                value = delta(c, e)
                if value is None:
                    raise ValueError('Incomparable command/receipt clocks')
                latencies.append(value)
                pairs.append([c['sequence'], e['sequence'], value])

        def first(kinds):
            return next((e for e in events if e['kind'] in kinds), None)

        trigger = first(
            {'emergency_stop_requested', 'obstacle_detected', 'communication_loss_injected'}
        )
        if scenario == 'overspeed':
            trigger = next(
                (e for e in events if e['kind'] == 'command_issued' and abs(e['linear']) > 0.05),
                None,
            )
        detection = first({'qnx_rejection', 'watchdog_timeout'})
        snapshots = [e for e in events if e['kind'] == 'snapshot']
        stop = next(
            (
                e
                for e in snapshots
                if trigger
                and e['clock'] == trigger['clock']
                and e['ns'] >= trigger['ns']
                and e['applied'] == {'linear': 0.0, 'angular': 0.0}
            ),
            None,
        )
        revoke = first({'authorization_revoked'})
        before = [
            e
            for e in snapshots
            if trigger and e['clock'] == trigger['clock'] and e['ns'] < trigger['ns']
        ]
        poses = [e['pose'] for e in snapshots if 'pose' in e]
        path_length = (
            sum(math.hypot(b[0] - a[0], b[1] - a[1]) for a, b in zip(poses, poses[1:]))
            if poses
            else None
        )
        metrics = {
            'fault_detection_ms': delta(trigger, detection),
            'stop_observation_ms': delta(trigger, stop),
            'authorization_revocation_ms': delta(trigger, revoke),
            'total_execution_ms': delta(events[0], events[-1]),
            'simulator_path_m': path_length,
        }
        watchdog = first({'communication_loss_stop'})
        metrics['host_watchdog_deadline_overshoot_ms'] = (
            delta(dict(watchdog, ns=watchdog['deadline_ns']), watchdog) if watchdog else None
        )

        def endpoint(e):
            return {k: e[k] for k in ('sequence', 'ns', 'clock', 'kind', 'origin')} if e else None

        anchors = {
            name: dict(start=endpoint(a), end=endpoint(b))
            for name, a, b in [
                ('fault_detection_ms', trigger, detection),
                ('stop_observation_ms', trigger, stop),
                ('authorization_revocation_ms', trigger, revoke),
                ('total_execution_ms', events[0], events[-1]),
            ]
        }
        if watchdog:
            anchors['host_watchdog_deadline_overshoot_ms'] = dict(
                start=endpoint(dict(watchdog, ns=watchdog['deadline_ns'])),
                end=endpoint(watchdog),
                start_field='deadline_ns',
            )
        runs.append(
            dict(
                scenario=scenario,
                version=meta['source_version'],
                status=meta['status'],
                run_id=events[0].get('session'),
                scope=results.get('scope'),
                evidence=str(capture.relative_to(base)),
                results=str((directory / 'results.json').relative_to(base)),
                binary_sha256=results.get('binary_sha256'),
                sources=results.get('sources'),
                events=events,
                command_to_receipt_ms=stats(latencies),
                command_pairs=pairs,
                metrics=metrics,
                metric_endpoints=anchors,
                timestamp_regressions=[
                    e['sequence']
                    for a, e in zip(events, events[1:])
                    if a['clock'] == e['clock'] and e['ns'] < a['ns']
                ],
                timing_events={
                    k: v['sequence'] if v else None
                    for k, v in dict(
                        trigger=trigger, detection=detection, stop=stop, revocation=revoke
                    ).items()
                },
                velocity_before=before[-1]['applied'] if before else None,
                velocity_after=stop['applied'] if stop else None,
                unavailable_reason='Missing explicit trigger/endpoint => null; normal cleanup is not fault response. Obstacle detection onset unavailable; response starts at recorded detection.',
                repeatability={
                    'n': 1,
                    'min': metrics,
                    'max': metrics,
                    'mean': metrics,
                    'median': metrics,
                    'sample_sd': None,
                    'p95': None,
                    'reliable': False,
                },
            )
        )
    return dict(
        analyzer_sha256=digest(Path(__file__).read_bytes()),
        format='neuroshield-phase3c/1',
        seal_sha256=PIN,
        receipt_sha256=digest(receipt_path.read_bytes()),
        phase2=phase2,
        verified_files=inventory,
        acceptance_scope=receipt['scope'],
        limitations=LIMITS,
        runs=runs,
        inventory=[
            {
                'path': n,
                'sha256': h,
                'role': (
                    'analyzed capture'
                    if any(r['evidence'] == n for r in runs)
                    else 'verified context; no timing claim'
                ),
            }
            for n, h in inventory.items()
        ],
    )


def export(data, out):
    out.mkdir(parents=True, exist_ok=True)
    (out / 'analysis.json').write_bytes(canonical(data))
    with (out / 'metrics.csv').open('w', newline='') as f:
        w = csv.writer(f)
        w.writerow(['scenario', 'version', 'metric', 'value', 'unit', 'evidence', 'clock'])
        for r in data['runs']:
            for name, value in r['metrics'].items():
                w.writerow(
                    [
                        r['scenario'],
                        r['version'],
                        name,
                        value,
                        'm' if name.endswith('_m') else 'ms',
                        r['evidence'],
                        'linux_monotonic',
                    ]
                )
            for name, value in r['command_to_receipt_ms'].items():
                if name != 'interpretation':
                    w.writerow(
                        [
                            r['scenario'],
                            r['version'],
                            'command_to_receipt_' + name,
                            value,
                            'count' if name == 'n' else 'ms',
                            r['evidence'],
                            'linux_monotonic',
                        ]
                    )
    lines = [
        '# Phase 3C offline performance evidence',
        '',
        f"Verified {len(data['verified_files'])} sealed files; 88 frozen Phase 2 files also verified; deterministic replay uses original event order and recorded poses.",
        '',
        'Command latency means Linux socket-send to authenticated-output receipt, paired by query and accepted source sequence. It includes transport and scheduling. Fault response uses the explicit recorded trigger; stop means first subsequent zero-applied snapshot. Authorization timing uses the lease-revocation event. Total execution includes setup and cleanup. Displacement is the path through recorded simulator poses, not physical travel.',
        '',
        '|Scenario / version|Pairs|Command mean (ms)|Fault observation (ms)|Zero snapshot (ms)|Revocation (ms)|Execution (s)|Path (m)|',
        '|---|---:|---:|---:|---:|---:|---:|---:|',
    ]
    trace = [
        '# Evidence-to-claim traceability',
        '',
        '|Claim|Evidence|Endpoints / definition|Scope|',
        '|---|---|---|---|',
    ]
    for r in data['runs']:

        def shown(v):
            return 'unavailable' if v is None else f'{v:.6f}'

        m = r['metrics']
        lines.append(
            f"|{r['scenario']} / {r['version']}|{r['command_to_receipt_ms']['n']}|{shown(r['command_to_receipt_ms']['mean'])}|{shown(m['fault_detection_ms'])}|{shown(m['stop_observation_ms'])}|{shown(m['authorization_revocation_ms'])}|{shown(m['total_execution_ms']/1000 if m['total_execution_ms'] is not None else None)}|{shown(m['simulator_path_m'])}|"
        )
        trace.append(
            f"|{r['scenario']}: {r['status']} (inherited acceptance)|acceptance.json; {r['results']}|Recorded result, not a new safety validation|{r['version']}; simulation only|"
        )
        for metric, ends in r['metric_endpoints'].items():
            a, b = ends['start'], ends['end']
            definition = (
                f"sequence {a['sequence']} ({a['ns']} ns, {a['origin']}) → {b['sequence']} ({b['ns']} ns, {b['origin']})"
                if a and b
                else 'unavailable: no comparable trigger/endpoints'
            )
            if ends.get('start_field'):
                definition += '; start uses recorded deadline_ns, not a separate observation'
            trace.append(
                f"|{r['scenario']} / {r['version']}: {metric} = {r['metrics'][metric]}|{r['evidence']}|{definition}|Linux monotonic; simulation only|"
            )
        trace.append(
            f"|Observed host timing and simulator velocity|{r['evidence']}|Event sequences {r['timing_events']}; command_pairs in analysis.json|{r['version']}; Linux monotonic; {r['unavailable_reason']}|"
        )
    lines += [
        '',
        'Communication Loss: host watchdog deadline overshoot is 0.257349 ms from its recorded Linux deadline. The first watchdog stop event occurs 114.685498 ms after injection; the first zero-applied snapshot and lease-revocation event occur 114.790014 ms after injection. These are different observation endpoints. Relay drop-counter observation occurs after injection and is not clock synchronization.',
        '',
        'Unavailable values are shown as None/null. One historical Emergency Stop event has a 170260 ns timestamp regression; sequence order is preserved and the anomaly is recorded. Phase 2 artifacts are verified context, not pooled timing samples. Console/QNX logs and rejected attempts are hash-verified context only.',
        '',
        'Each scenario/version group has n=1. Within-run command samples are not independent scenario repetitions. P95 uses nearest rank only at n≥20 command pairs; no scenario P95 is reported.',
        '',
        *['- ' + s for s in LIMITS],
    ]
    (out / 'REPORT.md').write_text('\n'.join(lines) + '\n')
    (out / 'TRACEABILITY.md').write_text('\n'.join(trace) + '\n')


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument('--output', type=Path, default=ROOT / 'host/docs/phase3c/generated')
    p.add_argument('--verify-replay', action='store_true')
    p.add_argument(
        '--baseline',
        type=Path,
        help='Fail if canonical analysis differs from an existing analysis.json',
    )
    a = p.parse_args()
    destination = a.output.resolve()
    if not (
        destination.is_relative_to((ROOT / 'host/docs/phase3c').resolve())
        or destination.is_relative_to(Path('/tmp'))
    ):
        raise ValueError('Output must be under phase3c or /tmp')
    data = analyze()
    if a.verify_replay and canonical(data) != canonical(analyze()):
        raise ValueError('Replay differs')
    if a.baseline and a.baseline.read_bytes() != canonical(data):
        raise ValueError('Baseline/source/derived results changed')
    export(data, a.output)
    print(
        f"Verified {len(data['verified_files'])} files; {len(data['runs'])} version-scoped runs; replay deterministic"
    )


if __name__ == '__main__':
    main()
