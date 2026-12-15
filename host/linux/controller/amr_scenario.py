"""Bounded synthetic AMR demands, sampled through the existing controller source.

These profiles never authorize an actuator. The Phase 2 runner retains both
existing nonzero-output gates and uses the authenticated QNX path exclusively.
"""

import math

from controller.qnx_link import Sample

SCENARIOS = ('forward', 'controlled_stop', 'overspeed', 'controller_timeout', 'runtime_loss')
MAX_DURATION_S = 2.0
MAX_LINEAR = 0.05
MAX_ANGULAR = 0.10


def demand(scenario, elapsed):
    if scenario not in SCENARIOS or not math.isfinite(elapsed) or elapsed < 0:
        raise ValueError('unknown scenario or invalid elapsed time')
    if elapsed >= MAX_DURATION_S:
        return False, 0.0, 0.0
    if scenario in ('forward', 'controlled_stop'):
        # Stationary handshake, gentle ramp, hold, then a zero demand. In the
        # inhibited demo the first nonzero demand must already latch Recovery.
        linear = min(MAX_LINEAR, max(0.0, elapsed - 0.15) * 0.10)
        if scenario == 'controlled_stop' and elapsed >= 1.0:
            linear = max(0.0, MAX_LINEAR - (elapsed - 1.0) * 0.10)
        return True, linear, 0.0
    if scenario == 'overspeed':
        # Deliberately invalid input above the canonical 0.5 m/s limit. This is
        # a zero-output rejection test, never a permitted experiment speed.
        return True, 0.6 if elapsed >= 0.15 else 0.0, 0.0
    if scenario == 'controller_timeout':
        return elapsed < 0.30, 0.0, 0.0
    return True, 0.0, 0.0


class ScenarioSource:
    """Wrap the existing 200 Hz source without queues or fabricated timestamps."""

    def __init__(self, base, scenario, started_ns, observer=None):
        if scenario not in SCENARIOS:
            raise ValueError('unknown AMR scenario')
        self.base, self.scenario, self.started_ns = base, scenario, started_ns
        self.observer = observer

    def sample_after_challenge(self, *binding):
        sample = self.base.sample_after_challenge(*binding)
        if not sample.healthy:
            result = Sample(sample.source_sequence, False, 0.0, 0.0, sample.sampled_ns)
            if self.observer is not None:
                self.observer(result)
            return result
        healthy, linear, angular = demand(
            self.scenario, (sample.sampled_ns - self.started_ns) / 1e9
        )
        result = Sample(
            sample.source_sequence,
            sample.healthy and healthy,
            linear if sample.healthy and healthy else 0.0,
            angular if sample.healthy and healthy else 0.0,
            sample.sampled_ns,
        )
        if self.observer is not None:
            self.observer(result)
        return result

    def close(self):
        self.base.close()
