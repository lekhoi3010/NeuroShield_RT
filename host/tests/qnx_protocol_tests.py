"""Host unit tests for the QNX authenticated single-flight protocol."""

import errno
from unittest.mock import Mock, patch
import sys
import time
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'linux'))
from controller.qnx_link import QnxLink, Sample, sign, verify, wait_for_ready
from controller.qnx_link import VerifiedOutput
from simulator.robot import Robot

SESSION = '0123456789abcdef0123456789abcdef'
KEY = bytes(range(32))
TOKEN = '00112233445566778899aabbccddeeff'


class Clock:
    def __init__(self):
        self.value = 1_000_000_000

    def __call__(self):
        return self.value


class Datagram:
    def __init__(self):
        self.sent = []
        self.incoming = []
        self.closed = False

    def send(self, data):
        self.sent.append(data)
        return len(data)

    def recv(self, _):
        if not self.incoming:
            raise BlockingIOError
        return self.incoming.pop(0)

    def close(self):
        self.closed = True


class ProtocolTests(unittest.TestCase):
    def new(self, source=None, robot=None):
        self.clock = Clock()
        self.sock = Datagram()
        self.samples = []
        if source is None:

            def source(*args):
                self.samples.append((self.clock(), args))
                return Sample(len(self.samples), True, 0.0, 0.0, self.clock())

        self.link = QnxLink(
            self.sock,
            ('192.0.2.2', 40000),
            SESSION,
            KEY,
            source,
            robot,
            clock_ns=self.clock,
            random_hex=lambda: TOKEN,
        )
        self.link.issue_query()
        pull = verify(self.sock.sent[-1], KEY)
        self.query = (int(pull[3]), pull[4])
        self.clock.value += 1_000_000
        self.challenge = sign(
            ('NSR/1', 'CHAL', SESSION, str(self.query[0]), self.query[1], '1', TOKEN), KEY
        )

    def challenged(self):
        self.sock.incoming.append(self.challenge)
        self.link.receive_one()
        return verify(self.sock.sent[-1], KEY)

    def output(
        self,
        *,
        session=SESSION,
        qseq=None,
        qtoken=None,
        pub='1',
        accepted='1',
        state='ready',
        fault='None',
        linear='0',
        angular='0',
    ):
        return sign(
            (
                'NSR/1',
                'OUT',
                session,
                str(self.query[0] if qseq is None else qseq),
                self.query[1] if qtoken is None else qtoken,
                pub,
                accepted,
                state,
                fault,
                linear,
                angular,
            ),
            KEY,
        )

    def test_connect_binds_configured_peer_port_and_waits_before_arming(self):
        import controller.qnx_link as transport

        sock = Mock()
        robot = Robot()

        def ready(*_):
            self.assertIsNone(robot.session)
            sock.bind.assert_called_once_with(('192.0.2.1', 42001))
            sock.send.assert_not_called()
            return TOKEN

        with (
            patch.object(transport, 'load_key_file', return_value=KEY),
            patch.object(transport.socket, 'socket', return_value=sock),
            patch.object(transport, 'wait_for_ready', side_effect=ready),
        ):
            link = QnxLink.connect(
                '192.0.2.1',
                42001,
                '192.0.2.2',
                42002,
                SESSION,
                'unused-fixture-key',
                lambda *_: None,
                robot,
            )
        self.assertEqual(link.readiness_token, TOKEN)
        self.assertFalse(robot.armed)

    def test_delayed_ready_waits_without_sending_or_arming_robot(self):
        clock = Clock()
        sock = Datagram()
        robot = Robot()

        def delayed_wait(*_):
            clock.value += 900_000_000
            sock.incoming.append(sign(('NSR/1', 'READY', SESSION, TOKEN), KEY))
            return ([sock], [], [])

        token = wait_for_ready(sock, SESSION, KEY, clock=lambda: clock() / 1e9, wait=delayed_wait)
        self.assertEqual(sock.sent, [])
        self.assertFalse(robot.armed)
        self.assertEqual((robot.linear, robot.angular), (0, 0))
        link = QnxLink(
            sock,
            ('192.0.2.2', 1),
            SESSION,
            KEY,
            lambda *_: None,
            robot,
            clock_ns=clock,
            readiness_token=token,
        )
        link.issue_query()
        self.assertFalse(link.latched)
        self.assertEqual(len(sock.sent), 1)

    def test_unbound_socket_readiness_timeout_never_sends(self):
        sock = Datagram()
        with self.assertRaisesRegex(RuntimeError, 'initialization:timeout:errno=110'):
            wait_for_ready(sock, SESSION, KEY, wait=lambda *_: ([], [], []))
        self.assertEqual(sock.sent, [])

    def test_initialization_failure_requires_new_owner_attempt(self):
        failed = Datagram()
        with self.assertRaises(RuntimeError):
            wait_for_ready(failed, SESSION, KEY, wait=lambda *_: ([], [], []))
        fresh = Datagram()
        fresh_session = 'b' * 32
        fresh_key = b'n' * 32
        fresh.incoming.append(sign(('NSR/1', 'READY', fresh_session, TOKEN), fresh_key))
        self.assertEqual(
            wait_for_ready(fresh, fresh_session, fresh_key, wait=lambda *_: ([fresh], [], [])),
            TOKEN,
        )
        self.assertEqual(failed.sent, [])

    def test_readiness_socket_error_preserves_errno_without_sending(self):
        sock = Datagram()
        with patch.object(sock, 'recv', side_effect=OSError(errno.ECONNREFUSED, 'secret')):
            with self.assertRaisesRegex(RuntimeError, 'connection_refused:errno=111') as raised:
                wait_for_ready(sock, SESSION, KEY, wait=lambda *_: ([sock], [], []))
        self.assertNotIn('secret', str(raised.exception))
        self.assertEqual(sock.sent, [])

    def test_readiness_authentication_session_and_framing(self):
        for fields, key in [
            (('NSR/1', 'READY', 'f' * 32, TOKEN), KEY),
            (('NSR/1', 'READY', SESSION, TOKEN), b'x' * 32),
            (('NSR/1', 'READY', SESSION), KEY),
        ]:
            sock = Datagram()
            sock.incoming.append(sign(fields, key))
            with self.assertRaises(ValueError):
                wait_for_ready(sock, SESSION, KEY, wait=lambda *_: ([sock], [], []))
            self.assertEqual(sock.sent, [])

    def test_receive_errno_categories_fail_closed(self):
        for code, category in [
            (errno.ECONNREFUSED, 'connection_refused'),
            (errno.ETIMEDOUT, 'timeout'),
            (errno.EBADF, 'socket_closed'),
            (errno.ENETUNREACH, 'os_error'),
        ]:
            self.new(robot=Robot())
            with patch.object(self.sock, 'recv', side_effect=OSError(code, 'secret')):
                self.assertIsNone(self.link.receive_one())
            self.assertEqual(self.link.last_socket_error, {'category': category, 'errno': code})
            self.assertIn(str(code), self.link.fault)
            self.assertNotIn('secret', self.link.fault)
            self.assertTrue(self.link.latched)
            self.assertEqual((self.link.robot.linear, self.link.robot.angular), (0, 0))

    def test_send_errors_are_sanitized_and_latched(self):
        self.new()
        self.link.pending = None
        with patch.object(self.sock, 'send', side_effect=OSError(errno.EBADF, 'secret')):
            with self.assertRaisesRegex(
                RuntimeError, 'query_send_failure:socket_closed:errno=9'
            ) as raised:
                self.link.issue_query()
        self.assertNotIn('secret', str(raised.exception))
        self.assertTrue(self.link.latched)
        self.new()
        with patch.object(self.sock, 'send', side_effect=OSError(errno.ENETUNREACH, 'secret')):
            self.challenged()
        self.assertIn('command_send_failure:os_error:errno=101', self.link.fault)
        self.assertNotIn('secret', self.link.fault)
        self.assertTrue(self.link.latched)

    def test_protective_out_before_command_is_distinct_and_not_consumed(self):
        self.new(robot=Robot())
        self.sock.incoming.append(self.output(state='stopped', fault='Timeout', accepted='0'))
        self.assertIsNone(self.link.receive_one())
        self.assertIn('authenticated protective OUT before command:Timeout', self.link.fault)
        self.assertEqual(self.samples, [])
        self.assertFalse(self.link.robot.armed)
        self.assertEqual(self.link.last_publication, 0)

    def test_precommand_protective_out_still_checks_binding_and_zero(self):
        for options in ({'qseq': 9}, {'qtoken': 'f' * 32}, {'linear': '1'}, {'pub': '0'}):
            self.new()
            self.sock.incoming.append(self.output(state='stopped', fault='Timeout', **options))
            self.link.receive_one()
            self.assertTrue(self.link.latched)
            self.assertNotIn('authenticated protective OUT before command', self.link.fault)

    def test_duplicate_ready_does_not_refresh_deadlines_or_sample(self):
        self.new()
        self.link.readiness_token = TOKEN
        self.sock.incoming.append(sign(('NSR/1', 'READY', SESSION, TOKEN), KEY))
        issued = self.link.pending['issued_ns']
        last = self.link.last_output_ns
        self.link.receive_one()
        self.assertEqual(self.link.pending['issued_ns'], issued)
        self.assertEqual(self.link.last_output_ns, last)
        self.assertEqual(self.samples, [])
        self.clock.value += 150_000_000
        self.link.receive_one()
        self.assertTrue(self.link.latched)

    def test_malformed_and_unexpected_readiness_latch(self):
        for packet in (b'', b'not a frame', sign(('NSR/1', 'READY', SESSION, TOKEN), KEY)):
            self.new()
            self.sock.incoming.append(packet)
            self.link.receive_one()
            self.assertTrue(self.link.latched)

    def test_hmac_authenticated_round_trip_samples_after_challenge(self):
        self.new()
        cmd = self.challenged()
        self.assertEqual(cmd[:2], ['NSR/1', 'CMD'])
        self.assertEqual(self.samples[0][0], self.clock())
        self.sock.incoming.append(self.output())
        out = self.link.receive_one()
        self.assertEqual(out.state, 'ready')
        self.assertEqual((out.linear, out.angular), (0, 0))
        self.assertEqual(self.link.last_publication, 1)
        self.assertIsNone(self.link.pending)

    def test_hmac_reference_vector(self):
        packet = sign(('NSR/1', 'PULL', SESSION, '1', TOKEN), KEY)
        self.assertEqual(
            packet[-64:].decode(),
            '795dca2f75bc7207182d177b7c72db0c9a6127ae2338242420573404eb7247b8',
        )
        self.assertEqual(len(verify(packet, KEY)), 5)
        with self.assertRaises(ValueError):
            verify(packet, bytes(reversed(KEY)))

    def test_wrong_session_and_bad_mac_latch(self):
        for mutate in ('session', 'mac'):
            with self.subTest(mutate=mutate):
                self.new()
                good = self.output()
                packet = (
                    self.output(session='f' * 32)
                    if mutate == 'session'
                    else good[:-1] + (b'0' if good[-1:] != b'0' else b'1')
                )
                self.sock.incoming.append(packet)
                self.link.receive_one()
                self.assertTrue(self.link.latched)
                self.assertEqual(self.link.fault.startswith('protocol:'), True)

    def test_replayed_challenge_latches(self):
        self.new()
        self.challenged()
        self.sock.incoming.append(self.challenge)
        self.link.receive_one()
        self.assertTrue(self.link.latched)

    def test_stale_or_wrong_token_output_latches(self):
        for options in ({'qtoken': 'f' * 32}, {'qseq': 9}):
            with self.subTest(options=options):
                self.new()
                self.challenged()
                self.sock.incoming.append(self.output(**options))
                self.link.receive_one()
                self.assertTrue(self.link.latched)

    def test_duplicate_output_latches(self):
        self.new()
        self.challenged()
        packet = self.output()
        self.sock.incoming.append(packet)
        self.assertIsNotNone(self.link.receive_one())
        self.sock.incoming.append(packet)
        self.link.receive_one()
        self.assertTrue(self.link.latched)

    def test_delayed_output_expires_on_linux_clock(self):
        self.new()
        self.challenged()
        self.clock.value += 150_000_000
        self.sock.incoming.append(self.output())
        self.link.receive_one()
        self.assertTrue(self.link.latched)
        self.assertEqual(self.link.fault, 'query_timeout')

    def test_nonzero_diagnostic_output_is_rejected(self):
        robot = Robot()
        self.new(robot=robot)
        self.challenged()
        self.sock.incoming.append(self.output(linear='0.01'))
        self.assertIsNone(self.link.receive_one())
        self.assertTrue(self.link.latched)
        self.assertTrue(robot.link_latched)
        self.assertEqual(
            (robot.linear, robot.angular, robot.x, robot.y, robot.theta), (0, 0, 0, 0, 0)
        )

    def test_authenticated_qnx_protective_stop_is_sticky(self):
        self.new()
        self.challenged()
        self.sock.incoming.append(self.output(pub='2', state='stopped', fault='Timeout'))
        output = self.link.receive_one()
        self.assertIsNotNone(output, self.link.fault)
        self.assertEqual(output.state, 'stopped')
        self.assertTrue(self.link.latched)
        with self.assertRaises(RuntimeError):
            self.link.issue_query()

    def test_output_without_challenge_response_latches(self):
        self.new()
        self.sock.incoming.append(self.output())
        self.link.receive_one()
        self.assertTrue(self.link.latched)
        self.assertIn('output before challenged command', self.link.fault)

    def test_source_sequence_replay_latches(self):
        def source(*_):
            return Sample(1, True, 0.0, 0.0, self.clock())

        self.new(source)
        self.challenged()
        self.sock.incoming.append(self.output())
        self.link.receive_one()
        self.link.issue_query()
        pull = verify(self.sock.sent[-1], KEY)
        self.query = (int(pull[3]), pull[4])
        self.challenge = sign(
            (
                'NSR/1',
                'CHAL',
                SESSION,
                str(self.query[0]),
                self.query[1],
                '2',
                '11112222333344445555666677778888',
            ),
            KEY,
        )
        self.sock.incoming.append(self.challenge)
        self.link.receive_one()
        self.assertTrue(self.link.latched)

    def test_prechallenge_cached_command_sample_is_rejected(self):
        self.new(lambda *_: Sample(1, True, 0.0, 0.0, self.clock.value - 1))
        self.sock.incoming.append(self.challenge)
        self.link.receive_one()
        self.assertTrue(self.link.latched)
        self.assertEqual(len(self.sock.sent), 1)  # no CMD was emitted

    def test_unhealthy_producer_fails_closed(self):
        self.new(lambda *_: Sample(1, False, 0.3, 0.2, self.clock()))
        cmd = self.challenged()
        self.assertEqual(cmd[8:11], ['0', '0', '0'])

    def test_missing_output_trips_watchdog(self):
        self.new()
        self.link.pending = None
        self.clock.value += 150_000_000
        self.assertFalse(self.link.check_deadline())
        self.assertEqual(self.link.fault, 'downstream_watchdog')

    def test_network_recovery_is_not_a_message(self):
        self.new()
        self.sock.incoming.append(sign(('NSR/1', 'RECOVER', SESSION), KEY))
        self.link.receive_one()
        self.assertTrue(self.link.latched)

    def test_only_owner_can_rebind_session(self):
        self.new()
        self.link._latch('test_expiry')
        self.link.last_source_sequence = 77
        self.link.sample_sequence = 55
        with self.assertRaises(PermissionError):
            self.link.rebind('f' * 32, b'k' * 32)
        self.link.rebind('f' * 32, b'k' * 32, owner_authorized=True)
        self.assertFalse(self.link.latched)
        self.assertEqual(self.link.session, 'f' * 32)
        self.assertEqual(
            (self.link.query_sequence, self.link.sample_sequence, self.link.last_source_sequence),
            (0, 0, 0),
        )

    def test_simulator_accepts_only_verified_linux_receipt_envelope(self):
        robot = Robot()
        started = time.monotonic_ns()
        robot.bind_session(SESSION, started)
        accepted = VerifiedOutput(SESSION, 1, 1, 1, 'ready', 'None', 0.0, 0.0, time.monotonic_ns())
        self.assertTrue(robot.receive_qnx(accepted))
        self.assertTrue(robot.armed)
        self.assertEqual((robot.linear, robot.angular), (0, 0))
        replay = VerifiedOutput('f' * 32, 2, 2, 2, 'ready', 'None', 0.0, 0.0, time.monotonic_ns())
        self.assertFalse(robot.receive_qnx(replay))
        self.assertTrue(robot.link_latched)
        self.assertEqual((robot.linear, robot.angular), (0, 0))


if __name__ == '__main__':
    unittest.main(verbosity=2)
