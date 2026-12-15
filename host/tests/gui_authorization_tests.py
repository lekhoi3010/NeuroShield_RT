"""GUI consent/PTY tests. Real CLI issuer in a dummy child; no guest or motion."""

import os

os.environ['QT_QPA_PLATFORM'] = 'offscreen'
from pathlib import Path
import subprocess
import sys
import tempfile
import time
import unittest
from unittest.mock import patch, Mock

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / 'host/linux'))
from monitoring.gui_authorization import GuiConsent, launch_gui_scenario
from monitoring.amr_dashboard import QApplication, Dashboard, SimulationConfirmation, QDialog
from controller.simulation_policy import DURATION_NS, CAP_LINEAR, CAP_ANGULAR


class AdapterTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.target = Path(self.tmp.name) / 'run.jsonl'
        self.build = Path.home() / '.cache/neuroshield-build/phase2b/test-not-a-real-build'

    def test_one_use_bound_and_expiring(self):
        now = [100]
        c = GuiConsent(self.build, self.target, clock=lambda: now[0])
        with self.assertRaises(PermissionError):
            c.consume(self.build, self.target.with_name('other'))
        c.consume(self.build, self.target)
        with self.assertRaises(PermissionError):
            c.consume(self.build, self.target)
        c = GuiConsent(self.build, self.target, clock=lambda: now[0])
        now[0] = c.deadline
        with self.assertRaises(PermissionError):
            c.consume(self.build, self.target)

    def test_scenario_is_validated_and_forwarded(self):
        from controller.safety_scenarios import SCENARIOS
        from monitoring.amr_view import scenario_command

        for scenario in SCENARIOS:
            consent = GuiConsent(self.build, self.target, scenario=scenario)
            process = Mock()
            with (
                patch(
                    'monitoring.gui_authorization.subprocess.run',
                    return_value=Mock(returncode=0, stdout='', stderr=''),
                ),
                patch(
                    'monitoring.gui_authorization.subprocess.Popen', return_value=process
                ) as spawn,
            ):
                child = launch_gui_scenario(self.build, self.target, consent)
                command = spawn.call_args.args[0]
                self.assertEqual(command[-2:], ['--scenario', scenario])
                self.assertEqual(
                    command[4:6], [str(ROOT / 'QNX/tools/controlled-simulation.py'), 'experiment']
                )
            child.close()
            self.target.with_suffix('.console.log').unlink()
        with self.assertRaises(ValueError):
            GuiConsent(self.build, self.target, scenario='unknown')

    def test_failed_preflight_never_spawns(self):
        c = GuiConsent(self.build, self.target)
        with (
            patch(
                'monitoring.gui_authorization.subprocess.run',
                return_value=Mock(returncode=1, stderr='source drift', stdout=''),
            ),
            patch('monitoring.gui_authorization.subprocess.Popen') as spawn,
        ):
            with self.assertRaisesRegex(RuntimeError, 'source drift'):
                launch_gui_scenario(self.build, self.target, c)
            spawn.assert_not_called()

    def test_real_unchanged_cli_issuer_over_private_pty(self):
        # Exercises original /dev/tty exact-match, signed ticket and consume,
        # while replacing the scenario with a child that never contacts QNX.
        script = (
            'import sys; sys.path.insert(0,' + repr(str(ROOT / 'host/linux')) + '); '
            'from controller.simulation_policy import issue_approval,consume_approval; '
            'from pathlib import Path; store=Path('
            + repr(str(Path(self.tmp.name) / 'tickets'))
            + '); '
            'p=issue_approval(store,"a"*64); c=consume_approval(p,store,"a"*64); '
            'print("TICKET CONSUMED",flush=True)'
        )
        command = [sys.executable, '-B', '-c', script]
        consent = GuiConsent(self.build, self.target)
        with (
            patch(
                'monitoring.gui_authorization.subprocess.run',
                return_value=Mock(returncode=0, stderr='', stdout='prepared'),
            ),
            patch('monitoring.gui_authorization.scenario_command', return_value=command),
        ):
            child = launch_gui_scenario(self.build, self.target, consent)
        deadline = time.monotonic() + 5
        try:
            while child.poll() is None and time.monotonic() < deadline:
                time.sleep(0.01)
            self.assertEqual(child.poll(), 0)
            self.assertTrue(consent.used)
            self.assertTrue(child.sent)
        finally:
            if child.process.poll() is None:
                child.process.kill()
                child.process.wait()  # dummy test child only
            child.close()
        log = self.target.with_suffix('.console.log').read_text()
        self.assertIn('TICKET CONSUMED', log)
        self.assertEqual(len(list((Path(self.tmp.name) / 'tickets').glob('used-*'))), 1)

    def test_crash_before_confirmation_delivery_grants_no_ticket(self):
        # Closing the GUI-owned PTY cannot answer the original CLI prompt.
        script = (
            'import sys,time; sys.path.insert(0,' + repr(str(ROOT / 'host/linux')) + '); '
            'from controller.simulation_policy import issue_approval; '
            'from pathlib import Path; issue_approval(Path('
            + repr(str(Path(self.tmp.name) / 'never-issued'))
            + '),"a"*64)'
        )
        consent = GuiConsent(self.build, self.target)
        with (
            patch(
                'monitoring.gui_authorization.subprocess.run',
                return_value=Mock(returncode=0, stderr='', stdout='prepared'),
            ),
            patch(
                'monitoring.gui_authorization.scenario_command',
                return_value=[sys.executable, '-B', '-c', script],
            ),
        ):
            child = launch_gui_scenario(self.build, self.target, consent)
        child.close()
        child.process.wait(timeout=3)
        self.assertFalse(consent.used)
        self.assertFalse((Path(self.tmp.name) / 'never-issued').exists())

    def test_expired_delivery_sends_no_approval(self):
        from monitoring.gui_authorization import AuthorizedProcess, PROMPT
        import io

        c = GuiConsent(self.build, self.target, clock=lambda: 100)
        c.deadline = 100
        process = Mock()
        stream = io.BytesIO()
        with patch('monitoring.gui_authorization.os.set_blocking'):
            adapter = AuthorizedProcess(process, 7, c, stream)
        with (
            patch('monitoring.gui_authorization.os.read', return_value=PROMPT),
            patch('monitoring.gui_authorization.os.write', return_value=1) as write,
        ):
            with self.assertRaises(PermissionError):
                adapter.pump()
            write.assert_called_once_with(7, b'\n')
        self.assertFalse(c.used)

    def test_safety_constants_unchanged(self):
        self.assertEqual((DURATION_NS, CAP_LINEAR, CAP_ANGULAR), (2_000_000_000, 0.05, 0.10))


class DialogTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.app = QApplication.instance() or QApplication([])

    def setUp(self):
        self.w = Dashboard()
        self.w.show()
        self.app.processEvents()

    def tearDown(self):
        self.w.close()
        self.app.processEvents()

    def test_cancel_and_close_start_nothing(self):
        for response in (QDialog.DialogCode.Rejected, 0):
            with (
                patch(
                    'monitoring.amr_dashboard.SimulationConfirmation.exec', return_value=response
                ),
                patch('monitoring.amr_dashboard.ScenarioTask') as worker,
            ):
                self.w.request_run()
                worker.assert_not_called()
                self.assertTrue(self.w.run_button.isEnabled())

    def test_confirm_exactly_one_and_fresh_each_run(self):
        consents = []

        def track(job, kind):
            self.w.jobs.append(job)

        with (
            patch(
                'monitoring.amr_dashboard.SimulationConfirmation.exec',
                return_value=QDialog.DialogCode.Accepted,
            ),
            patch('monitoring.amr_dashboard.ScenarioTask') as worker,
            patch.object(self.w, 'track', side_effect=track),
        ):
            self.w.request_run()
            self.w.request_run()
            self.assertEqual(worker.call_count, 1)
            first = worker.call_args.args[2]
            self.assertFalse(self.w.run_button.isEnabled())
            self.w.jobs.clear()
            self.w.request_run()
            self.assertEqual(worker.call_count, 2)
            second = worker.call_args.args[2]
            self.assertNotEqual(first.target, second.target)
            self.assertIsNot(first, second)
            self.w.jobs.clear()

    def test_selector_consent_and_cancel_for_each_scenario(self):
        from controller.safety_scenarios import SCENARIOS

        selector = self.w.scenario_selector
        self.assertEqual(
            [selector.itemText(i) for i in range(selector.count())], list(SCENARIOS.values())
        )
        for index, scenario in enumerate(SCENARIOS):
            selector.setCurrentIndex(index)
            with (
                patch(
                    'monitoring.amr_dashboard.SimulationConfirmation.exec',
                    return_value=QDialog.DialogCode.Rejected,
                ),
                patch('monitoring.amr_dashboard.ScenarioTask') as worker,
            ):
                self.w.request_run()
                worker.assert_not_called()
            with (
                patch(
                    'monitoring.amr_dashboard.SimulationConfirmation.exec',
                    return_value=QDialog.DialogCode.Accepted,
                ),
                patch('monitoring.amr_dashboard.ScenarioTask') as worker,
                patch.object(
                    self.w, 'track', side_effect=lambda job, kind: self.w.jobs.append(job)
                ),
            ):
                self.w.request_run()
                self.assertEqual(worker.call_args.args[2].scenario, scenario)
                self.assertFalse(selector.isEnabled())
                self.w.jobs.clear()
                self.w.update_controls()

    def test_nested_double_click_during_dialog_is_blocked(self):
        def nested():
            self.w.request_run()
            return QDialog.DialogCode.Rejected

        with (
            patch(
                'monitoring.amr_dashboard.SimulationConfirmation.exec', side_effect=nested
            ) as dialog,
            patch('monitoring.amr_dashboard.ScenarioTask') as worker,
        ):
            self.w.request_run()
            self.assertEqual(dialog.call_count, 1)
            worker.assert_not_called()

    def test_dialog_close_is_rejection_and_limits_visible(self):
        dialog = SimulationConfirmation(self.w)
        dialog.show()
        self.app.processEvents()
        dialog.close()
        self.assertEqual(dialog.result(), QDialog.DialogCode.Rejected)
        from PySide6.QtWidgets import QLabel

        text = ' '.join(label.text() for label in dialog.findChildren(QLabel))
        for value in ('2 seconds', '0.05', '0.10', 'PHYSICAL OUTPUT PROHIBITED'):
            self.assertIn(value, text)


if __name__ == '__main__':
    unittest.main()
