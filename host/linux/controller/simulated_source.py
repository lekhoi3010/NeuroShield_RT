"""Asynchronously sampled synthetic controller input for the simulator demo.

This source timestamps and sequences each snapshot when it is produced, not
when QnxLink later asks for it. A real controller must replace this provider
with acquisition-origin timestamps and sequence numbers from its data source.
"""

from threading import Condition, Thread
import time

from controller.qnx_link import Sample


class SimulatedControllerSource:
    PERIOD_NS = 5_000_000  # synthetic source update period: 200 Hz

    def __init__(self, scenario='normal'):
        self.scenario = scenario
        self.started_ns = time.monotonic_ns()
        self.condition = Condition()
        self.running = True
        self.sequence = 0
        self.latest = None
        self.thread = Thread(target=self._sample_loop, name='sim-controller-source', daemon=True)
        self.thread.start()

    def _sample_loop(self):
        next_sample = time.monotonic_ns()
        while self.running:
            now = time.monotonic_ns()
            elapsed = (now - self.started_ns) / 1_000_000_000
            healthy = not (self.scenario == 'controller_timeout' and elapsed >= 0.35)
            linear = angular = 0.0
            if healthy and self.scenario == 'normal' and elapsed >= 0.2:
                linear = min((elapsed - 0.2) * 0.15, 0.05)
            elif healthy and self.scenario == 'linear_overspeed' and elapsed >= 0.3:
                linear = 0.6
            elif healthy and self.scenario == 'angular_overspeed' and elapsed >= 0.3:
                angular = 1.1
            elif healthy and self.scenario == 'acceleration' and elapsed >= 0.3:
                linear = 0.4
            with self.condition:
                self.sequence += 1
                self.latest = Sample(self.sequence, healthy, linear, angular, now)
                self.condition.notify_all()
            next_sample += self.PERIOD_NS
            delay = max(0.0, (next_sample - time.monotonic_ns()) / 1_000_000_000)
            time.sleep(delay)

    def sample_after_challenge(
        self, _session, _query, _challenge_seq, _nonce, challenge_received_ns
    ):
        """Wait for a source-acquired sample generated strictly after CHAL receipt."""
        deadline = time.monotonic_ns() + 40_000_000
        with self.condition:
            while self.running and (
                self.latest is None or self.latest.sampled_ns < challenge_received_ns
            ):
                remaining = deadline - time.monotonic_ns()
                if remaining <= 0:
                    return Sample(0, False, 0.0, 0.0, 0)
                self.condition.wait(remaining / 1_000_000_000)
            return (
                self.latest
                if self.running and self.latest is not None
                else Sample(0, False, 0.0, 0.0, 0)
            )

    def close(self):
        with self.condition:
            self.running = False
            self.condition.notify_all()
        self.thread.join(timeout=0.1)
