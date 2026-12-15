"""Phase 3B deterministic demands/fault criteria, not an authorization path.

Emergency stop and obstacle inhibit use the existing authenticated healthy=False
command. QNX observes a health inhibit (Timeout), not an independent sensor or
new E-stop protocol. Invalid overspeed is a request, never permitted output.
"""

import math
from controller.qnx_link import Sample
from controller.amr_scenario import demand

SCENARIOS = {
    'normal': 'Normal Movement',
    'overspeed': 'Overspeed',
    'communication_loss': 'Communication Loss',
    'emergency_stop': 'Emergency Stop',
    'obstacle': 'Obstacle',
}
OBSTACLE = {'x': 0.045, 'y': 0.0, 'radius': 0.005, 'robot_radius': 0.008, 'clearance': 0.012}


def clearance(pose, obstacle=OBSTACLE):
    x, y, _ = pose
    if not all(math.isfinite(v) for v in pose):
        raise ValueError('invalid observed obstacle pose')
    return (
        math.hypot(x - obstacle['x'], y - obstacle['y'])
        - obstacle['radius']
        - obstacle['robot_radius']
    )


class SafetyScenarioSource:
    def __init__(self, base, scenario, started_ns, pose, observer=None, event=None):
        if scenario not in SCENARIOS:
            raise ValueError('unknown safety scenario')
        self.base, self.scenario, self.started_ns, self.pose = base, scenario, started_ns, pose
        self.observer = observer
        self.event = event or (lambda *args, **kwargs: None)
        self.triggered = False

    def sample_after_challenge(self, *binding):
        sample = self.base.sample_after_challenge(*binding)
        elapsed = (sample.sampled_ns - self.started_ns) / 1e9
        healthy, v, w = demand('controlled_stop', elapsed)
        reason = None
        if self.scenario == 'overspeed' and 0.75 <= elapsed < 2:
            v = 0.6  # Deliberate canonical-limit violation; authenticated QNX must stop.
        elif self.scenario == 'emergency_stop' and 0.75 <= elapsed < 2:
            reason = 'emergency_stop_requested'
        elif self.scenario == 'obstacle' and 0 <= elapsed < 2:
            distance = clearance(self.pose())
            if self.triggered or distance <= OBSTACLE['clearance']:
                reason = 'obstacle_detected'
        if reason:
            if not self.triggered:
                self.event(
                    reason,
                    'linux_virtual_sensor' if self.scenario == 'obstacle' else 'linux_scenario',
                    ns=sample.sampled_ns,
                    reason='authenticated controller health inhibit',
                    **({'clearance_m': distance} if self.scenario == 'obstacle' else {}),
                )
            self.triggered = True
            healthy = False
        healthy = sample.healthy and healthy
        result = Sample(
            sample.source_sequence,
            healthy,
            v if healthy else 0.0,
            w if healthy else 0.0,
            sample.sampled_ns,
        )
        if self.observer:
            self.observer(result)
        return result

    def close(self):
        self.base.close()


def validate_intervention(
    scenario, *, positive, triggered, output, link, robot, lease, dropped=False
):
    """Only observed expected faults pass; arbitrary latches never count as success."""
    if scenario not in SCENARIOS or scenario == 'normal':
        return False
    stopped = (
        robot.linear == robot.angular == 0 and robot.link_latched and lease.closed and link.latched
    )
    if not stopped:
        return False
    if scenario == 'communication_loss':
        return (
            positive
            and triggered
            and dropped
            and link.fault in ('downstream_watchdog', 'query_timeout')
        )
    expected = 'LinearVelocity' if scenario == 'overspeed' else 'Timeout'
    return (
        positive
        and triggered
        and output is not None
        and output.state == 'stopped'
        and output.fault == expected
        and output.linear == output.angular == 0
        and link.fault == 'qnx_protective_stop:' + expected
    )
