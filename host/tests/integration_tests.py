"""Real gateway subprocess + independent simulator watchdog integration evidence."""

import json
import os
from pathlib import Path
import sys
import time
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'linux'))
from controller.client import Gateway
from fault_injection.scenarios import PACKETS
from simulator.robot import Robot

EXECUTABLE = sys.argv.pop(1)


class Integration(unittest.TestCase):
    def setUp(self):
        self.g = Gateway(EXECUTABLE)
        self.robot = Robot()

    def tearDown(self):
        self.g.close()

    def wait(self, seconds):
        end = time.monotonic() + seconds
        outputs = []
        while time.monotonic() < end:
            outputs.extend(json.loads(x) for x in self.g.drain(self.robot))
            self.robot.step()
            time.sleep(0.005)
        return outputs

    def handshake(self):
        self.g.send('CMD 1 1 0 0')
        outputs = self.wait(0.1)
        self.assertTrue(any(o['sequence'] == 1 and o['state'] == 'ready' for o in outputs))

    def moving(self):
        self.handshake()
        self.g.send('CMD 1 2 0.05 0.1')
        outputs = self.wait(0.08)
        self.assertTrue(any(o['linear'] == 0.05 for o in outputs))
        self.assertGreater(self.robot.x, 0)
        self.assertGreater(self.robot.theta, 0)
        return outputs

    def test_fault_packets(self):
        # Each mutation uses a fresh runtime so the original latch cannot mask it.
        for name, (packet, reason) in PACKETS.items():
            with self.subTest(name=name):
                self.g.close()
                self.g = Gateway(EXECUTABLE)
                self.robot = Robot()
                self.moving()
                fields = packet.split()
                if name != 'malformed':
                    fields[2] = '2' if name == 'duplicate' else ('0' if name == 'outdated' else '3')
                self.g.send(' '.join(fields))
                outputs = self.wait(0.04)
                self.assertTrue(any(o['fault'] == reason for o in outputs), outputs)
                first_fault = next(o['publication'] for o in outputs if o['fault'] == reason)
                stopped_outputs = [o for o in outputs if o['publication'] >= first_fault]
                self.assertTrue(stopped_outputs)
                self.assertTrue(
                    all(o['linear'] == 0 and o['angular'] == 0 for o in stopped_outputs)
                )
                self.assertEqual(self.robot.linear, 0)

    def test_controller_timeout(self):
        self.moving()
        outputs = self.wait(0.28)
        self.assertTrue(any(o['fault'] == 'Timeout' for o in outputs))
        self.assertEqual(self.robot.linear, 0)
        self.assertFalse(self.robot.watchdog_stopped)  # runtime is still publishing

    def test_runtime_loss(self):
        self.moving()
        self.g.close()
        self.g.drain(self.robot)
        self.wait(0.2)
        self.assertTrue(self.robot.watchdog_stopped)
        self.assertEqual(self.robot.linear, 0)
        position = self.robot.x, self.robot.y, self.robot.theta
        self.wait(0.05)
        self.assertEqual(position, (self.robot.x, self.robot.y, self.robot.theta))

    def test_latch_and_recovery(self):
        self.handshake()
        self.g.send('CMD 1 2 0.6 0')
        self.wait(0.03)
        self.g.send('CMD 1 3 0 0')
        outputs = self.wait(0.03)
        self.assertTrue(outputs)
        self.assertTrue(all(o['state'] == 'stopped' for o in outputs))
        self.g.recover(3, acknowledge=False, healthy=True)
        outputs = self.wait(0.03)
        self.assertTrue(outputs)
        self.assertTrue(all(o['state'] == 'stopped' for o in outputs))
        self.g.recover(3, acknowledge=True, healthy=True)
        self.assertTrue(any(o['state'] == 'ready' and o['sequence'] == 3 for o in self.wait(0.1)))
        self.g.send('CMD 1 4 0.05 0')
        self.assertTrue(any(o['linear'] == 0.05 for o in self.wait(0.04)))

    def test_partial_and_oversized_packets(self):
        self.moving()
        self.g.process.stdin.write('CMD 1 3')
        self.g.process.stdin.flush()
        self.assertTrue(any(o['fault'] == 'Timeout' for o in self.wait(0.28)))
        self.g.close()
        self.g = Gateway(EXECUTABLE)
        self.robot = Robot()
        os.write(self.g.process.stdin.fileno(), b'x' * 257 + b'\n')
        self.assertTrue(any(o['fault'] == 'Malformed' for o in self.wait(0.03)))

    def test_buffered_output_expires(self):
        self.moving()
        self.g.close()
        time.sleep(0.2)
        self.g.drain(self.robot)
        self.robot.step()
        self.assertTrue(self.robot.watchdog_stopped)
        self.assertEqual(self.robot.linear, 0)

    def test_invalid_runtime_output(self):
        for line in [
            '{}',
            '{"version":1,"state":"ready","linear":NaN,"angular":0}',
            '{"version":1,"state":"stopped","linear":1,"angular":0}',
        ]:
            self.assertFalse(self.robot.receive(line))
            self.assertEqual(self.robot.linear, 0)


if __name__ == '__main__':
    unittest.main(verbosity=2)
