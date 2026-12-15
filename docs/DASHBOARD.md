# Dashboard installation and local recording playback

Use Linux with Python 3.14, venv, Tkinter and Qt desktop libraries. Known Ubuntu package prerequisites include `python3-venv`, `python3-tk`, `libegl1`, `libopengl0`, `libxcb-cursor0` and `libxkbcommon-x11-0`. The [pinned dependency list](../host/offline-release/requirements.txt) includes PySide6, pyqtgraph and NumPy. Acquire packages separately.

From the repository root, replace both example paths. The recording may be a compatible NeuroShield JSONL or a runner results JSON that can resolve its recording.

```bash
python3 -m venv /path/to/qt-venv
/path/to/qt-venv/bin/python -m pip install -r host/offline-release/requirements.txt
/path/to/qt-venv/bin/python -m pip check
/path/to/qt-venv/bin/python -B host/linux/monitoring/amr_dashboard.py \
  --analysis --recording /path/to/compatible-recording.jsonl
```

The command opens Analysis and disables **Run Simulation**. Switch to **Simulation** for the supplied capture, or open a compatible capture from **Recordings** using **Open capture…**. Use **Play**, **Pause**, and the time scrubber. A runner sidecar may supply additional results when available. The Analysis tab looks for the original sealed corpus under `host/docs/phase3b/acceptance-freezes/`, with its receipt beside the snapshot directory. Supply that corpus separately and preserve its original manifest and files. The source-only checkout displays an unavailable verification status when the corpus is absent. Local recording playback is a separate dashboard function. Historical RC1 replay and report reproduction require the separately controlled release and its evidence bundle.
