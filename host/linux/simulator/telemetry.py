"""One-way simulator observations. No controller, policy or robot mutation APIs.

The owner thread copies scalar observations into a bounded queue. A daemon writer
owns disk I/O; a slow/unavailable viewer cannot backpressure the safety loop.
All event times are Linux monotonic times, including receipt of QNX decisions.
"""

import copy
import json
import math
import os
from pathlib import Path
import queue
import stat
import threading
import time

UNAVAILABLE = 'UNAVAILABLE'
FORMAT = 'neuroshield-telemetry/1'


def private_folder(path):
    path = Path(path)
    path.mkdir(parents=True, exist_ok=True, mode=0o700)
    info = path.lstat()
    if not stat.S_ISDIR(info.st_mode) or info.st_uid != os.geteuid() or info.st_mode & 0o077:
        raise PermissionError('telemetry directory must be private, owner-owned and not a symlink')
    return path


def observation(method):
    def observe(self, *args, **kwargs):
        try:
            return method(self, *args, **kwargs)
        except Exception:
            self.dropped += 1

    return observe


class TelemetryJournal:
    def __init__(self, path, allowed_root, capacity=2048):
        root = private_folder(allowed_root)
        path = Path(path).absolute()
        if path.parent != root.absolute() or path.suffix != '.jsonl':
            raise ValueError(
                'telemetry must be a new JSONL file directly inside the telemetry directory'
            )
        fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
        self.path = path
        self.stream = os.fdopen(fd, 'w')
        self.queue = queue.Queue(maxsize=capacity)
        self.closing = threading.Event()
        self.dropped = self.sequence = 0
        self.error = None
        self.approved = None
        self.last_snapshot_ns = 0
        self.previous = None
        self.worker = threading.Thread(target=self._write, name='telemetry-writer', daemon=True)
        self.worker.start()

    def emit(self, kind, origin, ns=None, **data):
        # Observation failures must never change an authorization/safety decision.
        try:
            self.sequence += 1
            event = dict(
                format=FORMAT,
                sequence=self.sequence,
                kind=kind,
                origin=origin,
                ns=time.monotonic_ns() if ns is None else ns,
                clock='linux_monotonic',
                dropped=self.dropped,
                **copy.deepcopy(data),
            )
            if self.error or self.closing.is_set():
                self.dropped += 1
            else:
                self.queue.put_nowait(event)
        except Exception:
            self.dropped += 1

    def _write(self):
        try:
            while not self.closing.is_set() or not self.queue.empty():
                try:
                    event = self.queue.get(timeout=0.05)
                except queue.Empty:
                    continue
                self.stream.write(json.dumps(event, allow_nan=False, separators=(',', ':')) + '\n')
                self.stream.flush()
        except Exception as exc:
            self.error = type(exc).__name__ + ': ' + str(exc)
        finally:
            self.stream.close()

    @observation
    def observe_approval(self, output):
        self.approved = dict(
            linear=output.linear,
            angular=output.angular,
            ns=output.received_ns,
            state=output.state,
            fault=output.fault,
            query=output.query_sequence,
            accepted_source=output.accepted_sequence,
            publication=output.publication,
        )
        self.emit(
            'qnx_approval' if output.state == 'ready' else 'qnx_rejection',
            'qnx_authenticated_output',
            ns=output.received_ns,
            **{k: v for k, v in self.approved.items() if k != 'ns'},
        )

    @observation
    def snapshot(self, robot, link, lease, phase='running', force=False):
        # READ ONLY: never call step(), check_deadline(), valid(), receive() or close().
        now = time.monotonic_ns()
        if not force and now - self.last_snapshot_ns < 20_000_000:
            return
        self.last_snapshot_ns = now
        fault = link.fault
        state = dict(
            phase=phase,
            pose=[robot.x, robot.y, robot.theta],
            applied={'linear': robot.linear, 'angular': robot.angular},
            memory_latched=robot.link_latched,
            link_latched=link.latched,
            watchdog_stopped=robot.watchdog_stopped,
            fault=fault,
            authorization='closed' if lease.closed else 'active',
            lease_start_ns=lease.start_ns,
            lease_deadline_ns=lease.deadline_ns,
            session=link.session,
            last_accepted_source=link.last_accepted,
            connection=(
                'closed locally'
                if phase == 'stopped'
                else (
                    'last authenticated output'
                    if link.last_publication
                    else 'authenticated READY only'
                )
            ),
            qnx_watchdog=UNAVAILABLE,
        )
        previous = self.previous
        if fault and (previous is None or previous['fault'] != fault):
            self.emit(
                'fault_latch', 'linux_consumer', ns=now, reason=fault, query=link.query_sequence
            )
            if 'watchdog' in fault or fault == 'query_timeout':
                self.emit('watchdog_timeout', 'linux_consumer', ns=now, reason=fault)
            if fault == 'simulation_lease_expired':
                self.emit('authorization_expiry', 'linux_lease', ns=now, reason=fault)
        if previous and previous['authorization'] == 'active' and lease.closed:
            self.emit('authorization_revoked', 'linux_lease', ns=now, reason=fault or phase)
        if (
            previous
            and previous['applied']['linear'] != 0
            and robot.linear == robot.angular == 0
            and not robot.link_latched
            and self.approved
            and self.approved['state'] == 'ready'
        ):
            self.emit('controlled_stop', 'simulator_snapshot', ns=now)
        self.emit('snapshot', 'simulator_snapshot', ns=now, **state)
        self.previous = state

    def close(self):
        self.closing.set()
        self.worker.join(timeout=2)  # Only called after safety stop/cleanup.


class ObservedSocket:
    """Transparent send observation. Bytes/return values/errors remain unchanged."""

    def __init__(self, sock, journal):
        self.raw, self.journal = sock, journal

    def send(self, packet):
        size = self.raw.send(packet)
        if size == len(packet):
            try:
                f = packet.decode('ascii').split(' ')
                if len(f) == 12 and f[:2] == ['NSR/1', 'CMD']:
                    self.journal.emit(
                        'command_issued',
                        'linux_socket_send',
                        linear=float(f[9]),
                        angular=float(f[10]),
                        query=int(f[3]),
                        source_sequence=int(f[7]),
                    )
            except Exception:
                self.journal.dropped += 1
        return size

    def __getattr__(self, name):
        return getattr(self.raw, name)


def finite(values, length):
    return (
        isinstance(values, (list, tuple))
        and len(values) == length
        and all(type(v) in (int, float) and math.isfinite(v) for v in values)
    )


class ViewState:
    """Only recorded observations; never holds a Robot/QnxLink or integrates pose."""

    def __init__(self):
        self.commanded = self.approved = self.applied = None
        self.pose = None
        self.trajectory = []
        self.status = {}
        self.timeline = []
        self.start_ns = self.current_ns = self.stop_ns = None
        self.last_rejected = None
        self.last_accepted = None
        self.dropped = 0

    def apply(self, event):
        event = copy.deepcopy(event)
        ns = event.get('ns')
        if ns is not None and (type(ns) is not int or ns < 0):
            raise ValueError('invalid observation timestamp')
        if ns is not None:
            if self.start_ns is None:
                self.start_ns = ns
            self.current_ns = ns
        kind = event.get('kind')
        for name in ('linear', 'angular'):
            if name in event and (
                type(event[name]) not in (int, float) or not math.isfinite(event[name])
            ):
                raise ValueError('invalid observed velocity')
        if kind == 'run_start':
            self.status.update(
                phase='setup',
                binary_sha256=event.get('binary_sha256', UNAVAILABLE),
                scenario=event.get('scenario', 'normal'),
                validation_environment=event.get('validation_environment', UNAVAILABLE),
            )
        elif kind == 'command_issued':
            self.status['last_sent_query'] = event.get('query', UNAVAILABLE)
        elif kind == 'command_sampled':
            self.commanded = {
                k: event.get(k)
                for k in ('linear', 'angular', 'ns', 'origin', 'source_sequence', 'query')
            }
        elif kind in ('qnx_approval', 'qnx_rejection'):
            self.approved = {
                k: event.get(k) for k in ('linear', 'angular', 'ns', 'origin', 'state', 'fault')
            }
            self.last_accepted = event.get('accepted_source', UNAVAILABLE)
            self.status['qnx_state'] = event.get('state', UNAVAILABLE)
            self.status['connection'] = 'authenticated OUT observed'
            self.status['authentication'] = 'session-bound output verified'
            if kind == 'qnx_rejection':
                self.last_rejected = (
                    'QNX query ' + str(event.get('query')) + ': ' + str(event.get('fault'))
                )
        elif kind == 'snapshot':
            if not finite(event.get('pose'), 3):
                raise ValueError('invalid observed pose')
            applied = event.get('applied')
            if applied is not None:
                if not finite([applied.get('linear'), applied.get('angular')], 2):
                    raise ValueError('invalid applied velocity')
                self.applied = dict(applied, ns=ns, origin=event.get('origin'))
            self.pose = event['pose']
            if not self.trajectory or self.trajectory[-1] != self.pose:
                self.trajectory.append(self.pose.copy())
                self.trajectory = self.trajectory[-10000:]
            self.status.update({k: v for k, v in event.items() if k not in ('pose', 'applied')})
            if event.get('phase') == 'stopped' and ns is not None:
                self.stop_ns = ns
            if event.get('lease_start_ns') is not None:
                self.start_ns = event['lease_start_ns']
        elif kind == 'fault_latch':
            self.last_rejected = (
                'Linux rejected response/query '
                + str(event.get('query', UNAVAILABLE))
                + ': '
                + str(event.get('reason'))
            )
            self.status['fault'] = event.get('reason')
        elif kind == 'session_authenticated':
            self.status.update(
                authentication='authenticated READY',
                connection='verified READY',
                session=event.get('session'),
            )
        elif kind == 'authorization_active':
            self.start_ns = event['lease_start_ns']
            self.status['authorization'] = 'active'
        elif kind == 'run_complete':
            if event.get('simulation_stop_ns') is not None:
                self.stop_ns = event['simulation_stop_ns']
            self.status.update(
                phase='complete' if event.get('pass') else 'failed',
                connection=(
                    'guest runtime stopped' if event.get('cleanup_verified') else UNAVAILABLE
                ),
                cleanup_verified=event.get('cleanup_verified'),
                results=event.get('results'),
            )
        self.dropped = max(self.dropped, event.get('dropped', 0))
        if kind != 'snapshot':
            self.timeline.append(event)
            self.timeline = self.timeline[-2000:]

    @property
    def elapsed(self):
        if self.start_ns is None or self.current_ns is None:
            return None
        end = self.stop_ns if self.stop_ns is not None else self.current_ns
        return max(0, end - self.start_ns) / 1e9


def load_recording(path):
    """Read new telemetry, or adapt legacy results without inventing applied data."""
    path = Path(path)
    info = path.stat()
    if not stat.S_ISREG(info.st_mode):
        raise ValueError('capture must be a regular file, never a device or pipe')
    if info.st_size > 32 * 1024 * 1024:
        raise ValueError('recording exceeds 32 MiB')
    if path.suffix == '.jsonl':
        events = [json.loads(line) for line in path.read_text().splitlines() if line.strip()]
        if any(e.get('format') != FORMAT for e in events):
            raise ValueError('unsupported telemetry format')
        return events
    record = json.loads(path.read_text())
    if record.get('scope') != 'in-memory simulation only' or not isinstance(
        record.get('events'), list
    ):
        raise ValueError('choose results.json from the existing simulation runner')
    events = []
    for old in record['events']:
        ns = old['ns']
        if old['kind'] == 'commanded':
            events.append(dict(old, kind='command_sampled', origin='legacy_linux_sample'))
        elif old['kind'] == 'approved':
            events.append(
                dict(
                    old,
                    kind='qnx_approval' if old['state'] == 'ready' else 'qnx_rejection',
                    origin='legacy_authenticated_output',
                    accepted_source=old.get('accepted_sequence', UNAVAILABLE),
                )
            )
            # The runner recorded robot pose at this point, but not applied velocity.
            if 'pose' in old:
                events.append(
                    dict(
                        kind='snapshot',
                        ns=ns,
                        origin='legacy_robot_pose',
                        pose=old['pose'],
                        lease_start_ns=record['result'].get('lease_start_ns'),
                        phase='recording',
                    )
                )
    result = record.get('result', {})
    if 'final_velocity' in result and 'pose' in result:
        events.append(
            dict(
                kind='snapshot',
                ns=None,
                origin='legacy_final_snapshot_timestamp_unavailable',
                pose=result['pose'],
                applied=dict(zip(('linear', 'angular'), result['final_velocity'])),
                authorization='closed' if result.get('lease_revoked') else UNAVAILABLE,
                memory_latched=result.get('memory_latched', UNAVAILABLE),
                phase='recorded stop',
            )
        )
    events.append(
        dict(
            kind='run_complete',
            ns=None,
            origin='legacy_result_timestamp_unavailable',
            **{'pass': result.get('pass'), 'cleanup_verified': result.get('cleanup_verified')},
            simulation_stop_ns=result.get('motion_completed_ns'),
            results=str(path),
        )
    )
    return events


class Playback:
    """Deterministic, stepwise playback. Time never fabricates intermediate poses."""

    def __init__(self, events):
        self.events = copy.deepcopy(events)
        self.reset()

    def reset(self):
        self.state = ViewState()
        self.index = 0
        self.cursor = 0.0
        self.paused = True
        timestamps = [e['ns'] for e in self.events if e.get('ns') is not None]
        if timestamps != sorted(timestamps):
            raise ValueError('recording timestamps regress')
        self.origin = timestamps[0] if timestamps else 0

    def advance(self, seconds):
        if self.paused:
            return
        self.cursor += max(0.0, seconds)
        while self.index < len(self.events):
            event = self.events[self.index]
            if event.get('ns') is not None and (event['ns'] - self.origin) / 1e9 > self.cursor:
                break
            self.state.apply(event)
            self.index += 1
        if self.index == len(self.events):
            self.paused = True
