"""Qt I/O workers. Only ScenarioTask may request the existing authorized runner.

No thread receives a robot, policy or velocity setter. Telemetry/capture signals
are connected to GUI-thread slots. Closing a view never signals the runner.
"""

import time
from pathlib import Path
from PySide6.QtCore import QThread, Signal
from monitoring.amr_view import Tail, STATE
from monitoring.gui_authorization import launch_gui_scenario
from monitoring.qt_dashboard_model import capture, MAX_EVENTS
from simulator.telemetry import private_folder


class CaptureTask(QThread):
    loaded = Signal(object, object, str, bool)
    failed = Signal(str)

    def __init__(self, path, at_end=False, parent=None):
        super().__init__(parent)
        self.path, self.at_end = Path(path), at_end

    def run(self):
        try:
            events, result, actual = capture(self.path)
            if len(events) > MAX_EVENTS:
                raise ValueError('recording exceeds bounded 20000-event viewer limit')
            self.loaded.emit(events, result, str(actual), self.at_end)
        except Exception as exc:
            self.failed.emit(type(exc).__name__ + ': ' + str(exc))


class ScenarioTask(QThread):
    requested = Signal(str)
    batch = Signal(object)
    notice = Signal(str)
    failed = Signal(str)
    completed = Signal(int, str)

    def __init__(self, build, target, consent, parent=None):
        super().__init__(parent)
        self.build = Path(build)
        self.target = Path(target)
        self.consent = consent
        self.process = None

    def run(self):
        target = None
        try:
            private_folder(STATE / 'phase3a' / 'telemetry')
            target = self.target
            self.requested.emit(str(target))
            self.process = launch_gui_scenario(self.build, target, self.consent, self.notice.emit)
            tail = Tail(target)
            count = 0
            while True:
                try:
                    events = tail.poll()
                    if events:
                        remaining = max(0, MAX_EVENTS - count)
                        visible = events[:remaining]
                        for index in range(0, len(visible), 128):
                            self.batch.emit(visible[index : index + 128])
                        count += len(events)
                        if count > MAX_EVENTS:
                            self.notice.emit(
                                'Viewer history limit reached; original capture remains on disk.'
                            )
                except Exception as exc:
                    self.notice.emit('Observation error; safety runner is unchanged: ' + str(exc))
                code = self.process.poll()
                if code is not None:
                    # One final read catches the writer flush at process completion.
                    try:
                        events = tail.poll()[: max(0, MAX_EVENTS - count)]
                        if events:
                            self.batch.emit(events)
                    except Exception as exc:
                        self.notice.emit('Final observation read: ' + str(exc))
                    self.notice.emit("Verifying")
                    self.completed.emit(code, str(target))
                    break
                time.sleep(0.03)
        except Exception as exc:
            if self.process is not None and self.process.poll() is None:
                self.notice.emit(
                    'Observer failed; existing runner remains supervised independently: ' + str(exc)
                )
                # Never terminate/kill an authorized process because the UI failed.
                code = self.process.wait()
                self.completed.emit(code, str(target))
            else:
                self.failed.emit(type(exc).__name__ + ': ' + str(exc))
        finally:
            if self.process is not None:
                self.process.close()
