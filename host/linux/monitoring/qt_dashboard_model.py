"""Read-only, bounded presentation state for the Qt observer; no robot reference.

All values originate in existing telemetry/capture readers. A viewer clock moves
only the playback cursor, never a robot, lease, watchdog or QNX connection.
"""

import copy
from collections import deque
from pathlib import Path
import time

from monitoring.amr_view import (
    PresentationPlayback,
    capture,
    default_recording,
    series,
    summary,
    event_rows,
    scenario_state,
    STATE,
)
from simulator.telemetry import ViewState, UNAVAILABLE

MAX_EVENTS = 20000
MAX_POINTS = 4096
MAX_ROWS = 1000
DISPLAY_STALE_NS = 500_000_000  # Display-only stale indication, not a safety deadline.
CHANNELS = ('commanded', 'approved', 'applied')


class DashboardModel:
    def __init__(self):
        self.events = deque(maxlen=MAX_EVENTS)
        self.state = ViewState()
        self.result = {}
        self.path = None
        self.playback = None
        self.active = False
        self.view_paused = False
        self.last_feed_ns = None
        self.history_truncated = False
        self._generation = 0
        self._series_generation = -1
        self._series_cache = None

    def load(self, events, result, path, at_end=False):
        if self.active:
            raise RuntimeError('cannot replace a capture while a scenario is supervised')
        if len(events) > MAX_EVENTS:
            raise ValueError('capture exceeds 20000 events; original evidence is untouched')
        playback = PresentationPlayback(events)
        playback.speed = 0.5
        playback.seek(playback.duration if at_end else 0)
        self.events = deque(copy.deepcopy(events), maxlen=MAX_EVENTS)
        self.state = playback.state
        self.result = copy.deepcopy(result)
        self.path = Path(path)
        self.playback = playback
        self.view_paused = False
        self.history_truncated = False
        self._generation += 1

    def begin_live(self, path):
        if self.active:
            raise RuntimeError('one approved scenario at a time')
        self.events.clear()
        self.state = ViewState()
        self.result = {}
        self.path = Path(path)
        self.playback = None
        self.active = True
        self.view_paused = False
        self.last_feed_ns = None
        self.history_truncated = False
        self._generation += 1

    def ingest(self, events, now_ns=None):
        if not self.active:
            raise RuntimeError('live observations require an active supervised request')
        for event in events:
            self.state.apply(event)
            if len(self.events) == MAX_EVENTS:
                self.history_truncated = True
            self.events.append(copy.deepcopy(event))
        if events:
            self.last_feed_ns = time.monotonic_ns() if now_ns is None else now_ns
            self._generation += 1

    def finish_live(self):
        self.active = False
        self.view_paused = False

    def advance(self, seconds):
        if self.playback:
            self.playback.advance(seconds)
            self.state = self.playback.state

    def seek(self, seconds):
        if self.active:
            raise RuntimeError('scrubbing never controls a live scenario')
        if self.playback:
            self.playback.seek(seconds)
            self.state = self.playback.state

    def toggle_pause(self):
        if self.active:
            self.view_paused = not self.view_paused
        elif self.playback:
            self.playback.paused = not self.playback.paused

    def set_speed(self, speed):
        if self.active:
            raise RuntimeError('playback speed cannot affect a live scenario')
        if speed not in (0.25, 0.5, 1.0, 2.0, 4.0):
            raise ValueError('unsupported playback speed')
        if self.playback:
            self.playback.speed = speed

    @property
    def mode(self):
        if self.active and self.events:
            return 'LIVE'
        if self.playback and self.events:
            return 'PLAYBACK'
        return 'OFFLINE'

    @property
    def scenario(self):
        return scenario_state(self.state)

    @property
    def origin(self):
        if self.playback:
            return self.playback.origin
        return next((e['ns'] for e in self.events if e.get('ns') is not None), 0)

    def channel(self, name, now_ns=None):
        if name not in CHANNELS:
            raise ValueError('unknown telemetry channel')
        sample = getattr(self.state, name)
        if sample is None:
            return dict(
                availability=UNAVAILABLE, linear=None, angular=None, ns=None, origin=UNAVAILABLE
            )
        sample = copy.deepcopy(sample)
        if self.mode == 'LIVE':
            now = time.monotonic_ns() if now_ns is None else now_ns
            stamp = sample.get('ns')
            stale = (
                stamp is None
                or self.last_feed_ns is None
                or now < stamp
                or now - stamp > DISPLAY_STALE_NS
                or now - self.last_feed_ns > DISPLAY_STALE_NS
            )
            sample['availability'] = 'STALE' if stale else 'OBSERVED'
        else:
            sample['availability'] = (
                'RECORDED' if sample.get('ns') is not None else 'RECORDED · TIME UNAVAILABLE'
            )
        return sample

    def curves(self):
        if self._series_generation != self._generation:
            raw = series(self.events)
            self._series_cache = {
                key: {axis: points[-MAX_POINTS:] for axis, points in axes.items()}
                for key, axes in raw.items()
            }
            self._series_generation = self._generation
        return self._series_cache

    def rows(self):
        return event_rows(
            self.events, self.origin, self.state.current_ns if self.playback else None
        )[-MAX_ROWS:]

    def observed_summary(self):
        return summary(self.events, self.result)

    @property
    def observed_fault(self):
        fault = self.state.status.get('fault')
        if fault and fault not in ('None', 'closed'):
            return str(fault)
        for event in reversed(self.state.timeline):
            if event.get('kind') == 'qnx_rejection' and event.get('fault') not in (None, 'None'):
                return str(event['fault'])
            if event.get('kind') == 'fault_latch' and event.get('reason') not in (None, 'closed'):
                return str(event.get('reason'))
        return None

    @property
    def emergency_stop(self):
        # A normal stop, closed gate or watchdog is NOT an E-stop observation.
        events = [e for e in self.events if e.get('kind') in ('emergency_stop', 'estop_observed')]
        if self.playback:
            events = [
                e
                for e in events
                if e.get('ns') is not None
                and self.state.current_ns is not None
                and e['ns'] <= self.state.current_ns
            ]
        return events[-1] if events else None


def recording_paths():
    paths = list((STATE / 'phase3a' / 'telemetry').glob('*.jsonl'))
    paths = sorted(paths, key=lambda p: p.stat().st_mtime_ns, reverse=True)[:100]
    fallback = default_recording()
    if fallback.is_file() and fallback not in paths:
        paths.append(fallback)
    return paths
