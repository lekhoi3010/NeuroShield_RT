"""Host-only capability/consumption tests. No live QNX or simulated displacement."""

import hashlib
import contextlib
import hmac
import json
import os
from pathlib import Path
import signal
import subprocess
import sys
import tempfile
import time
import unittest
from unittest.mock import Mock, patch
from types import SimpleNamespace

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'linux'))
from controller import simulation_policy as policy
from controller.qnx_link import QnxLink, Sample, sign

SESSION = 'a' * 32
TOKEN = '1' * 32
HASH = 'e' * 64
WIRE_KEY = b'w' * 32


class Clock:
    value = 1_000_000_000

    def __call__(self):
        return self.value


class Datagram:
    def __init__(self):
        self.incoming = []
        self.sent = []

    def getpeername(self):
        return ('127.0.0.1', 1234)

    def getsockname(self):
        return ('127.0.0.1', 4321)

    def recv(self, _):
        return self.incoming.pop(0)

    def send(self, data):
        self.sent.append(data)
        return len(data)

    def close(self):
        pass


class PolicyTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.store = Path(self.temp.name)
        self.clock = Clock()
        self.counter = 0
        policy.write_exclusive(self.store / 'approval.key', b'k' * 32)

    def fixture(self, **changes):
        self.counter += 1
        body = {
            'purpose': 'neuroshield-simulation-only',
            'nonce': f'{self.counter:032x}',
            'session': SESSION,
            'uid': os.geteuid(),
            'boot': policy.boot_id(),
            'issued_ns': self.clock(),
            'expires_ns': self.clock() + policy.APPROVAL_NS,
            'binary_sha256': HASH,
        }
        body.update(changes)
        canonical = json.dumps(body, sort_keys=True, separators=(',', ':')).encode()
        path = self.store / (body['nonce'] + '.json')
        policy.write_exclusive(
            path,
            json.dumps(
                {'body': body, 'mac': hmac.new(b'k' * 32, canonical, hashlib.sha256).hexdigest()}
            ).encode(),
        )
        return path

    def claim(self, path=None):
        return policy.consume_approval(path or self.fixture(), self.store, HASH, clock=self.clock)

    def link(self):
        self.lease = self.claim().lease(('127.0.0.1', 1234))
        self.robot = policy.SimulationRobot(self.lease)
        # A recording sink only: tests do not move a real Robot pose.
        self.robot.receive_qnx = Mock(return_value=True)
        self.sock = Datagram()
        self.q = QnxLink(
            self.sock,
            ('127.0.0.1', 1234),
            SESSION,
            WIRE_KEY,
            lambda *_: Sample(self.q.last_source_sequence + 1, True, 0, 0, self.clock()),
            self.robot,
            clock_ns=self.clock,
            random_hex=lambda: TOKEN,
            motion_enabled=True,
            motion_policy=self.lease,
        )

    def exchange(self, linear='0', angular='0'):
        self.q.issue_query()
        n = self.q.query_sequence
        self.sock.incoming.append(
            sign(('NSR/1', 'CHAL', SESSION, str(n), TOKEN, str(n), TOKEN), WIRE_KEY)
        )
        self.q.receive_one()
        self.sock.incoming.append(
            sign(
                (
                    'NSR/1',
                    'OUT',
                    SESSION,
                    str(n),
                    TOKEN,
                    str(n),
                    str(n),
                    'ready',
                    'None',
                    linear,
                    angular,
                ),
                WIRE_KEY,
            )
        )
        return self.q.receive_one()

    def test_flag_or_unsigned_approval_does_not_activate(self):
        with self.assertRaises(ValueError):
            QnxLink(
                Datagram(),
                ('127.0.0.1', 1234),
                SESSION,
                WIRE_KEY,
                lambda *_: None,
                motion_enabled=True,
            )
        path = self.fixture()
        data = json.loads(path.read_text())
        data['mac'] = '0' * 64
        path.write_text(json.dumps(data))
        with self.assertRaises(PermissionError):
            self.claim(path)
        with self.assertRaises(PermissionError):
            policy.MotionLease(SESSION, ('127.0.0.1', 1234), self.clock)

    def test_arbitrary_device_path_is_rejected_before_open(self):
        with patch.object(
            policy, 'read_private', side_effect=AssertionError('unexpected device open')
        ):
            with self.assertRaises(PermissionError):
                self.claim(Path('/dev/ttyUSB0'))

    def test_owner_mode_boot_purpose_and_binary_binding(self):
        for changes in (
            {'uid': os.geteuid() + 1},
            {'boot': 'other'},
            {'purpose': 'neuroshield-guest-reboot-replay'},
            {'binary_sha256': 'f' * 64},
            {'session': '../../not-a-session'},
        ):
            with self.assertRaises(PermissionError):
                self.claim(self.fixture(**changes))
        path = self.fixture()
        path.chmod(0o644)
        with self.assertRaises(PermissionError):
            self.claim(path)

    def test_expired_approval_burned_even_after_clock_rollback(self):
        path = self.fixture()
        self.clock.value += policy.APPROVAL_NS
        with self.assertRaises(PermissionError):
            self.claim(path)
        self.clock.value -= policy.APPROVAL_NS
        with self.assertRaises(FileExistsError):
            self.claim(path)

    def test_approval_is_single_use_and_loopback_only(self):
        path = self.fixture()
        claim = self.claim(path)
        with self.assertRaises(FileExistsError):
            self.claim(path)
        with self.assertRaises(PermissionError):
            claim.lease(('192.0.2.1', 1234))
        lease = claim.lease(('127.0.0.1', 1234))
        self.assertTrue(lease.valid())
        with self.assertRaises(PermissionError):
            claim.lease(('127.0.0.1', 1234))

    def test_fixed_robot_and_actual_socket_peer_are_required(self):
        lease = self.claim().lease(('127.0.0.1', 1234))
        robot = policy.SimulationRobot(lease)
        sock = Datagram()
        with self.assertRaises(ValueError):
            QnxLink(
                sock,
                lease.endpoint,
                SESSION,
                WIRE_KEY,
                lambda *_: None,
                Mock(),
                motion_enabled=True,
                motion_policy=lease,
            )
        with patch.object(sock, 'getpeername', return_value=('192.0.2.185', 1234)):
            with self.assertRaises(ValueError):
                QnxLink(
                    sock,
                    lease.endpoint,
                    SESSION,
                    WIRE_KEY,
                    lambda *_: None,
                    robot,
                    motion_enabled=True,
                    motion_policy=lease,
                )

    def test_caps_enforced_at_consumer_not_controller_profile(self):
        self.link()
        self.assertIsNotNone(self.exchange())
        self.assertIsNotNone(self.exchange('.05', '.10'))
        calls = self.robot.receive_qnx.call_count
        self.assertIsNone(self.exchange('.050001', '0'))
        self.assertEqual(self.robot.receive_qnx.call_count, calls)
        self.assertTrue(self.q.latched)
        self.assertTrue(self.lease.closed)
        self.assertEqual(
            (self.robot.x, self.robot.y, self.robot.theta, self.robot.linear, self.robot.angular),
            (0, 0, 0, 0, 0),
        )

    def test_angular_cap_and_changed_socket_cannot_reach_sink(self):
        self.link()
        self.assertIsNone(self.exchange('0', '.100001'))
        self.robot.receive_qnx.assert_not_called()
        self.link()
        with patch.object(self.sock, 'getpeername', return_value=('192.0.2.185', 1234)):
            self.assertIsNone(self.exchange())
        self.robot.receive_qnx.assert_not_called()

    def test_two_seconds_is_absolute_and_never_rearms(self):
        self.link()
        self.clock.value += policy.DURATION_NS - 1
        self.assertTrue(self.lease.valid())
        self.clock.value += 1
        self.assertFalse(self.q.check_deadline())
        self.assertEqual(self.q.fault, 'simulation_lease_expired')
        self.clock.value -= 100
        self.assertFalse(self.lease.valid())
        with self.assertRaises(PermissionError):
            self.q.rebind('b' * 32, b'b' * 32, owner_authorized=True)

    def test_recovery_attempt_immediately_revokes_the_active_policy(self):
        self.link()
        with self.assertRaises(PermissionError):
            self.q.rebind('b' * 32, b'b' * 32, owner_authorized=True)
        self.assertTrue(self.q.latched)
        self.assertTrue(self.lease.closed)
        self.assertTrue(self.robot.link_latched)
        self.assertEqual(self.q.session, SESSION)

    def test_expiry_during_sampling_cannot_emit_another_command(self):
        self.link()
        self.clock.value += 1_990_000_000
        self.q.last_output_ns = self.clock()

        def sample(*_):
            self.clock.value += 20_000_000
            return Sample(1, True, 0.05, 0, self.clock())

        self.q.sample_after_challenge = sample
        self.q.issue_query()
        self.sock.incoming.append(
            sign(('NSR/1', 'CHAL', SESSION, '1', TOKEN, '1', TOKEN), WIRE_KEY)
        )
        self.q.receive_one()
        self.assertEqual(len(self.sock.sent), 1)  # PULL only; no expired CMD.
        self.assertTrue(self.q.latched)
        self.assertTrue(self.lease.closed)
        self.robot.receive_qnx.assert_not_called()

    def test_linux_watchdog_stays_independent(self):
        self.link()
        self.clock.value += 150_000_000
        self.assertFalse(self.q.check_deadline())
        self.assertEqual(self.q.fault, 'downstream_watchdog')
        self.assertTrue(self.lease.closed)

    def test_memory_sink_independently_rejects_caps_and_expires(self):
        lease = self.claim().lease(('127.0.0.1', 1234))
        robot = policy.SimulationRobot(lease)
        self.assertFalse(robot.receive_qnx(SimpleNamespace(linear=0.051, angular=0)))
        self.assertTrue(lease.closed)
        self.assertEqual((robot.x, robot.y, robot.theta, robot.linear), (0, 0, 0, 0))
        lease = self.claim().lease(('127.0.0.1', 1234))
        robot = policy.SimulationRobot(lease)
        self.clock.value += policy.DURATION_NS
        robot.step()
        self.assertTrue(lease.closed)
        self.assertTrue(robot.link_latched)

    def test_no_terminal_means_no_authority_key_or_approval(self):
        other = self.store / 'unapproved'
        with patch('builtins.open', side_effect=OSError('no tty')):
            with self.assertRaises(OSError):
                policy.issue_approval(other, HASH)
        self.assertFalse(other.exists())

    def test_abnormal_process_death_cannot_reuse_activation(self):
        path = self.fixture()
        ready = self.store / 'ready'
        code = '''import sys,time
from pathlib import Path
sys.path.insert(0,sys.argv[1])
from controller.simulation_policy import consume_approval
claim=consume_approval(sys.argv[2],sys.argv[3],sys.argv[4],clock=lambda:1000000000)
claim.lease(('127.0.0.1',1234))
Path(sys.argv[5]).write_text('claimed')
time.sleep(30)
'''
        child = subprocess.Popen(
            [
                sys.executable,
                '-c',
                code,
                str(Path(__file__).resolve().parents[1] / 'linux'),
                str(path),
                str(self.store),
                HASH,
                str(ready),
            ]
        )
        try:
            until = time.monotonic() + 3
            while not ready.exists() and child.poll() is None and time.monotonic() < until:
                time.sleep(0.005)
            self.assertTrue(ready.exists())
            child.send_signal(signal.SIGKILL)
            child.wait(timeout=3)
            with self.assertRaises(FileExistsError):
                self.claim(path)
            with self.assertRaises(ValueError):
                QnxLink(
                    Datagram(),
                    ('127.0.0.1', 1234),
                    SESSION,
                    WIRE_KEY,
                    lambda *_: None,
                    motion_enabled=True,
                )
        finally:
            if child.poll() is None:
                child.kill()
                child.wait()


class AuthorizationPhraseTests(unittest.TestCase):
    def terminal(self, text, is_tty=True):
        tty = Mock()
        tty.isatty.return_value = is_tty
        tty.write.side_effect = len
        tty.readline.return_value = text.encode()
        return tty

    def test_short_sim_and_reboot_phrases_issue_same_bound_tickets(self):
        for phrase, purpose in (
            ('SIM 2S', 'neuroshield-simulation-only'),
            ('TEST REBOOT', 'neuroshield-guest-reboot-replay'),
        ):
            with self.subTest(phrase=phrase), tempfile.TemporaryDirectory() as temp:
                store = Path(temp) / 'approvals'
                tty = self.terminal(phrase + '\n')
                with patch.object(
                    policy, 'open', return_value=contextlib.nullcontext(tty), create=True
                ):
                    path = policy.issue_approval(store, HASH, purpose=purpose)
                self.assertIn(
                    ('Type exactly: ' + phrase + '\n> ').encode(), tty.write.call_args.args[0]
                )
                claim = policy.consume_approval(path, store, HASH, purpose=purpose)
                self.assertEqual(claim.body['purpose'], purpose)
                self.assertEqual(claim.body['binary_sha256'], HASH)
                self.assertEqual(
                    claim.body['expires_ns'] - claim.body['issued_ns'], policy.APPROVAL_NS
                )

    def test_empty_wrong_obsolete_and_cross_operation_phrases_reject(self):
        for purpose, other in (
            ('neuroshield-simulation-only', 'TEST REBOOT'),
            ('neuroshield-guest-reboot-replay', 'SIM 2S'),
        ):
            for text in (
                '',
                '\n',
                '   \n',
                'sim 2s\n',
                'TEST ZERO\n',
                'DEPLOY SIM\n',
                other + '\n',
                'SIM 2S EXTRA\n',
                'AUTHORIZE TWO SECOND SIMULATION ONLY\n',
                'AUTHORIZE QNX REBOOT REPLAY ONLY\n',
            ):
                with (
                    self.subTest(purpose=purpose, text=text),
                    tempfile.TemporaryDirectory() as temp,
                ):
                    store = Path(temp) / 'not-created'
                    tty = self.terminal(text)
                    with patch.object(
                        policy, 'open', return_value=contextlib.nullcontext(tty), create=True
                    ):
                        with self.assertRaisesRegex(PermissionError, 'owner did not approve'):
                            policy.issue_approval(store, HASH, purpose=purpose)
                    self.assertFalse(store.exists())

    def test_exact_short_phrase_still_requires_controlling_terminal(self):
        tty = self.terminal('SIM 2S\n', is_tty=False)
        with patch.object(policy, 'open', return_value=contextlib.nullcontext(tty), create=True):
            with self.assertRaisesRegex(PermissionError, 'controlling terminal'):
                policy.issue_approval(Path('/must-not-be-created'), HASH)
        tty.write.assert_not_called()


if __name__ == '__main__':
    unittest.main()
