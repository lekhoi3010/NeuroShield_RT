"""Deterministic wire-order, restart and event-time regressions."""

import json
from pathlib import Path
import sys
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'linux'))
from simulator.robot import Robot

SESSION = 'a' * 32


def publication(number, stamp, v=0, w=0, state='ready', session=SESSION):
    return json.dumps(
        dict(
            version=2,
            session=session,
            publication=number,
            generated_ns=stamp,
            sequence=number,
            linear=v,
            angular=w,
            state=state,
            fault='None' if state == 'ready' else 'Latched',
        )
    )


class Timing(unittest.TestCase):
    def setUp(self):
        self.clock = patch('simulator.robot.time.monotonic_ns', return_value=0)
        self.now = self.clock.start()
        self.addCleanup(self.clock.stop)
        self.r = Robot()
        self.r.bind_session(SESSION, 0)
        self.assertTrue(self.r.receive(publication(1, 0)))

    def delayed_stop(self):
        self.now.return_value = 100_000_000
        self.assertTrue(self.r.receive(publication(2, 100_000_000, 0.05, 0.1)))
        self.r.step()
        self.now.return_value = 200_000_000
        self.r.step()  # must not integrate old motion through queued stop
        self.assertEqual(self.r.x, 0)
        self.assertTrue(self.r.receive(publication(3, 120_000_000, state='stopped')))
        self.assertAlmostEqual(self.r.x, 0.001)
        self.assertAlmostEqual(self.r.theta, 0.002)
        self.assertEqual((self.r.linear, self.r.angular), (0, 0))
        return self.r.x

    def test_delayed_stop(self):
        self.delayed_stop()
        print(
            json.dumps(
                dict(
                    scenario='delayed_stop',
                    motion_generated_ms=100,
                    stop_generated_ms=120,
                    drained_ms=200,
                    expected_x=0.001,
                    actual_x=self.r.x,
                    expected_theta=0.002,
                    actual_theta=self.r.theta,
                    velocity=self.r.linear,
                )
            )
        )

    def test_delayed_move_batches(self):
        self.now.return_value = 100_000_000
        self.assertTrue(self.r.receive(publication(2, 20_000_000, 0.01)))
        self.assertTrue(self.r.receive(publication(3, 60_000_000, 0.02)))
        self.assertTrue(self.r.receive(publication(4, 80_000_000, state='stopped')))
        self.assertAlmostEqual(self.r.x, 0.0008)

    def test_duplicate_stops_without_pose_change(self):
        self.now.return_value = 100_000_000
        line = publication(2, 100_000_000, 0.05)
        self.assertTrue(self.r.receive(line))
        self.assertFalse(self.r.receive(line))
        self.assertTrue(self.r.link_latched)
        self.assertEqual((self.r.x, self.r.linear), (0, 0))

    def test_generation_regression(self):
        self.now.return_value = 100_000_000
        self.assertTrue(self.r.receive(publication(2, 100_000_000)))
        self.assertFalse(self.r.receive(publication(3, 99_000_000, 0.05)))

    def test_future_generation(self):
        self.assertFalse(self.r.receive(publication(2, 1, 0.05)))

    def test_exact_expiry_and_no_restart(self):
        self.now.return_value = 150_000_000
        self.r.step()
        self.assertFalse(self.r.receive(publication(2, 150_000_000, 0.05)))
        self.assertTrue(self.r.watchdog_stopped)
        self.assertEqual((self.r.x, self.r.linear), (0, 0))

    def test_reader_timestamp_never_refreshes(self):
        self.now.return_value = 200_000_000
        self.assertFalse(self.r.receive(publication(2, 0, 0.05), received_at=0.2))
        self.assertEqual((self.r.x, self.r.linear), (0, 0))

    def test_explicit_restart_requires_stationary(self):
        self.now.return_value = 200_000_000
        self.r.step()
        new = 'b' * 32
        self.r.bind_session(new, 200_000_000)
        self.assertTrue(self.r.receive(publication(1, 200_000_000, session=new)))
        self.now.return_value = 300_000_000
        self.assertTrue(self.r.receive(publication(2, 300_000_000, 0.05, session=new)))
        self.assertFalse(self.r.receive(publication(3, 300_000_000, 0.05, session=SESSION)))
        self.assertEqual(self.r.linear, 0)

    def test_implicit_restart_rejected(self):
        self.assertFalse(self.r.receive(publication(1, 0, session='b' * 32)))

    def test_pre_restart_generation_rejected(self):
        self.now.return_value = 100_000_000
        self.r.bind_session('b' * 32, 100_000_000)
        self.assertFalse(self.r.receive(publication(1, 99_000_000, session='b' * 32)))

    def test_first_moving_output_rejected(self):
        self.r.bind_session('b' * 32, 0)
        self.assertFalse(self.r.receive(publication(1, 0, 0.05, session='b' * 32)))

    def test_invalid_timeout(self):
        for value in (0, -1, float('nan'), float('inf'), 0.151):
            with self.assertRaises(ValueError):
                Robot(value)


if __name__ == '__main__':
    unittest.main(verbosity=2)
