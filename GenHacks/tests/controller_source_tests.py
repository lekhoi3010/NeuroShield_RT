"""Freshness tests for the asynchronous simulation controller source."""
import sys
import time
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'linux'))
from controller.simulated_source import SimulatedControllerSource


class ControllerSourceTests(unittest.TestCase):
    def test_samples_are_acquired_after_challenge_and_source_sequence_advances(self):
        source = SimulatedControllerSource('stationary')
        try:
            first_challenge_ns = time.monotonic_ns()
            first = source.sample_after_challenge('a' * 32, 1, 1, 'b' * 32,
                                                  first_challenge_ns)
            second_challenge_ns = time.monotonic_ns()
            second = source.sample_after_challenge('a' * 32, 2, 2, 'c' * 32,
                                                   second_challenge_ns)
            self.assertGreaterEqual(first.sampled_ns, first_challenge_ns)
            self.assertGreaterEqual(second.sampled_ns, second_challenge_ns)
            self.assertGreater(second.source_sequence, first.source_sequence)
            self.assertTrue(first.healthy and second.healthy)
        finally:
            source.close()

    def test_source_restart_uses_a_new_acquisition_epoch(self):
        first_source = SimulatedControllerSource('stationary')
        try:
            first = first_source.sample_after_challenge('a' * 32, 1, 1, 'b' * 32,
                                                         time.monotonic_ns())
        finally:
            first_source.close()
        replacement = SimulatedControllerSource('stationary')
        try:
            second = replacement.sample_after_challenge('f' * 32, 1, 1, 'd' * 32,
                                                        time.monotonic_ns())
            self.assertGreater(second.source_sequence, 0)
            self.assertGreaterEqual(second.sampled_ns, replacement.started_ns)
            self.assertGreater(second.sampled_ns, first.sampled_ns)
        finally:
            replacement.close()


if __name__ == '__main__':
    unittest.main(verbosity=2)
