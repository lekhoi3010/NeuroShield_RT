"""Real-process regressions for Phase G findings, with positive safety assertions."""

import json
import fcntl
import os
from pathlib import Path
import subprocess
import sys
import threading
import time
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'linux'))
from controller.client import Gateway
from simulator.robot import Robot

EXECUTABLE = sys.argv.pop(1)


class Regressions(unittest.TestCase):
    def launch(self, cls=Gateway):
        g = cls(EXECUTABLE)
        self.addCleanup(g.close)
        return g

    def wait(self, g, seconds=0.04, robot=None):
        end = time.monotonic() + seconds
        result = []
        while time.monotonic() < end:
            result.extend(json.loads(line) for line in g.drain(robot))
            if robot is not None:
                robot.step()
            time.sleep(0.003)
        return result

    def handshake(self, g, robot=None):
        g.send('CMD 1 1 0 0')
        outputs = self.wait(g, 0.1, robot)
        self.assertTrue(any(o['sequence'] == 1 and o['state'] == 'ready' for o in outputs))

    def test_exact_phase_g_delayed_reader(self):
        gate = threading.Event()

        class DelayedReader(Gateway):
            def _read(self):
                if gate.wait(2):
                    super()._read()

        g = self.launch(DelayedReader)
        try:
            g.send('CMD 1 1 0 0')
            time.sleep(0.1)
            g.send('CMD 1 2 0.05 0')
            time.sleep(0.04)
            g.process.kill()
            g.process.wait(timeout=2)
            died = time.monotonic_ns()
            time.sleep(0.21)
            gate.set()
            g.reader.join(timeout=2)
            self.assertFalse(g.reader.is_alive())
            self.assertFalse(g.reader_failed.is_set())
            robot = Robot()
            initial = (robot.x, robot.y, robot.theta)
            lines = []
            while not g.outputs.empty():
                batch = g.drain(robot)
                self.assertLessEqual(len(batch), g.DRAIN_BUDGET)
                lines.extend(json.loads(line) for line in batch)
                self.assertEqual((robot.linear, robot.angular), (0, 0))
                self.assertEqual(initial, (robot.x, robot.y, robot.theta))
            self.assertTrue(any(o['linear'] == 0.05 for o in lines), lines)
            self.assertTrue(all(o['generated_ns'] < died for o in lines))
            time.sleep(0.025)
            robot.step()
            self.assertTrue(robot.watchdog_stopped)
            self.assertTrue(robot.link_latched)
            self.assertEqual(initial, (robot.x, robot.y, robot.theta))
            print(
                json.dumps(
                    dict(
                        scenario='delayed_reader',
                        buffered_publications=len(lines),
                        contains_predeath_motion=True,
                        velocity=robot.linear,
                        displacement=robot.x - initial[0],
                        watchdog_stopped=robot.watchdog_stopped,
                        absent_ms=(time.monotonic_ns() - died) / 1_000_000,
                    )
                )
            )
        finally:
            gate.set()

    def test_nul_and_malformed_numeric_tokens(self):
        for token in ('0.05\0garbage', '0.05junk', '0x1p-4', '0.05\t', '+0.05', '1e999'):
            with self.subTest(token=repr(token)):
                g = self.launch()
                self.handshake(g)
                g.send(f'CMD 1 2 {token} 0')
                result = self.wait(g)
                self.assertTrue(result)
                self.assertTrue(any(o['fault'] == 'Malformed' for o in result), result)
                self.assertTrue(all(o['linear'] == 0 and o['angular'] == 0 for o in result))
                g.close()

    def test_owner_recovery_channel(self):
        g = self.launch()
        self.handshake(g)
        g.send('CMD 1 2 0.6 0')
        self.wait(g)
        g.send('RECOVER 1 3 0 0 1 1')
        result = self.wait(g)
        self.assertTrue(result)
        self.assertTrue(all(o['state'] == 'stopped' for o in result))
        g.recover(3, acknowledge=True, healthy=False)
        result = self.wait(g)
        self.assertTrue(result)
        self.assertTrue(all(o['state'] == 'stopped' for o in result))
        g.recover(3, acknowledge=True, healthy=True)
        self.assertTrue(any(o['state'] == 'ready' and o['sequence'] == 3 for o in self.wait(g)))

    def test_queue_capacity_and_sticky_overflow(self):
        g = self.launch()
        # TICK flood: bounded atomic write, no motion proposed, real reader queue.
        for _ in range(5):
            if g.reader_failed.is_set():
                break
            g.send('\n'.join(['TICK'] * 20))
            time.sleep(0.025)
        self.assertTrue(g.reader_failed.wait(1))
        self.assertLessEqual(g.outputs.qsize(), g.QUEUE_CAPACITY)
        r = Robot()
        self.assertEqual(g.drain(r), [])
        self.assertTrue(r.link_latched)
        self.assertEqual((r.linear, r.angular), (0, 0))

    def test_bounded_drain_and_generation_preserved(self):
        g = self.launch()
        g.send('\n'.join(['TICK'] * 20))
        time.sleep(0.04)
        before = time.monotonic_ns()
        result = g.drain()
        self.assertEqual(len(result), g.DRAIN_BUDGET)
        records = [json.loads(line) for line in result]
        self.assertTrue(all(o['generated_ns'] < before for o in records))
        self.assertEqual(
            sorted(o['publication'] for o in records), [o['publication'] for o in records]
        )
        self.assertGreater(g.outputs.qsize(), 0)

    def test_gateway_stdout_backpressure_exits(self):
        env = dict(os.environ, NEUROSHIELD_SESSION='c' * 32)
        env.pop('NEUROSHIELD_CONTROL_FD', None)
        p = subprocess.Popen([EXECUTABLE], stdin=subprocess.PIPE, stdout=subprocess.PIPE, env=env)
        try:
            fcntl.fcntl(p.stdout.fileno(), fcntl.F_SETPIPE_SZ, 4096)
            # No stdout reader. More than a pipe's worth of output from a small
            # bounded input burst forces nonblocking EAGAIN instead of deadlock.
            p.stdin.write(b'TICK\n' * 100)
            p.stdin.flush()
            self.assertEqual(p.wait(timeout=2), 2)
        finally:
            if p.poll() is None:
                p.kill()
            p.wait(timeout=2)
            p.stdin.close()
            p.stdout.close()

    def test_restart_explicit_binding(self):
        robot = Robot()
        old = self.launch()
        self.handshake(old, robot)
        old.close()
        time.sleep(0.16)
        robot.step()
        self.assertTrue(robot.link_latched)
        new = self.launch()
        robot.bind_session(new.session, new.started_ns)
        self.handshake(new, robot)
        self.assertFalse(robot.link_latched)
        new.send('CMD 1 2 0.05 0')
        self.wait(new, 0.06, robot)
        self.assertGreater(robot.x, 0)
        old_packet = dict(
            version=2,
            session=old.session,
            publication=999,
            generated_ns=time.monotonic_ns(),
            sequence=999,
            state='ready',
            fault='None',
            linear=0.05,
            angular=0,
        )
        self.assertFalse(robot.receive(json.dumps(old_packet)))
        self.assertEqual(robot.linear, 0)


if __name__ == '__main__':
    unittest.main(verbosity=2)
