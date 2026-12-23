#!/usr/bin/env python3
"""Phase 3A desktop observer. Playback is offline; live start retains terminal consent."""

import argparse
import hashlib
import json
import math
import os
from pathlib import Path
import secrets
import stat
import subprocess
import sys
import time
import tkinter as tk
from tkinter import ttk, filedialog, messagebox

ROOT = Path(__file__).resolve().parents[3]
sys.path.insert(0, str(ROOT / 'host/linux'))
from simulator.telemetry import (
    Playback,
    ViewState,
    UNAVAILABLE,
    FORMAT,
    load_recording,
    private_folder,
)

STATE = Path(
    os.environ.get(
        'QNX_DEV_STATE',
        Path.home()
        / '.cache/neuroshield-qnx-dev'
        / hashlib.sha256(str(ROOT).encode()).hexdigest()[:12]
        / 'managed',
    )
).resolve()
DEFAULT_RECORDING = (
    Path.home()
    / '.cache/neuroshield-qnx-dev/d796531bda6d/managed/phase2-final/run-20261120T081242-a224b00f/accepted/motion/results.json'
)


def scenario_command(telemetry):
    # No velocity, backend, device, approval-token or protocol controls are exposed.
    entry = 'import runpy,sys; p=sys.argv[1]; sys.argv=sys.argv[1:]; runpy.run_path(p)["main"]()'
    return [
        sys.executable,
        '-B',
        '-c',
        entry,
        str(ROOT / 'QNX/tools/controlled-simulation.py'),
        'experiment',
        '--telemetry',
        str(telemetry),
    ]


def launch_scenario(build, telemetry):
    build = Path(build).resolve()
    if not build.is_relative_to((Path.home() / '.cache/neuroshield-build/phase2b').resolve()):
        raise ValueError('select an existing separate phase2b preparation')
    with open('/dev/tty', 'r+b', buffering=0) as terminal:
        if not terminal.isatty():
            raise PermissionError('scenario authorization requires the launching terminal')
    env = dict(os.environ, NEUROSHIELD_SIM_BUILD_DIR=str(build))
    checked = subprocess.run(
        [sys.executable, '-B', str(ROOT / 'QNX/tools/controlled-simulation.py'), 'prepare'],
        cwd=ROOT,
        env=env,
        text=True,
        capture_output=True,
    )
    if checked.returncode:
        raise RuntimeError(
            'Preparation is missing or sources changed. Prepare a fresh host build first.\n'
            + checked.stderr
        )
    # No setsid/detach and no stdin pipe: original /dev/tty approval is mandatory.
    return subprocess.Popen(scenario_command(telemetry), cwd=ROOT, env=env)


class Tail:
    """Read-only tail of complete JSONL records; partial writes remain buffered."""

    def __init__(self, path):
        self.path = Path(path)
        self.offset = 0
        self.pending = ''
        self.last_sequence = 0

    def poll(self):
        if not self.path.exists():
            return []
        if not stat.S_ISREG(self.path.stat().st_mode):
            raise ValueError('telemetry capture must be a regular file')
        with self.path.open('r') as stream:
            if self.path.stat().st_size < self.offset:
                raise ValueError('telemetry file was truncated; inspect capture')
            stream.seek(self.offset)
            chunk = stream.read(1024 * 1024)
            self.offset = stream.tell()
        self.pending += chunk
        lines = self.pending.split('\n')
        self.pending = lines.pop()
        events = []
        for line in lines:
            event = json.loads(line)
            if event.get('format') != FORMAT or event.get('sequence', 0) <= self.last_sequence:
                raise ValueError('invalid telemetry format or sequence')
            self.last_sequence = event['sequence']
            events.append(event)
        return events


def signal_text(signal):
    if signal is None:
        return UNAVAILABLE
    v, w = signal.get('linear'), signal.get('angular')
    if v is None or w is None:
        return UNAVAILABLE
    return f'v  {v:+.4f} m/s\nω  {w:+.4f} rad/s'


COLORS = {'commanded': '#f7bb55', 'approved': '#a999ff', 'applied': '#52c7df'}


class PresentationPlayback(Playback):
    """Viewer-only speed/scrubbing; reconstruct state from recorded events."""

    def __init__(self, events):
        self.speed = 1.0
        super().__init__(events)
        times = [e['ns'] for e in events if e.get('ns') is not None]
        self.duration = (max(times) - self.origin) / 1e9 if times else 0.0

    def seek(self, seconds):
        paused = self.paused
        Playback.reset(self)
        self.paused = False
        Playback.advance(self, min(self.duration, max(0.0, seconds)))
        self.paused = paused or self.index == len(self.events)

    def advance(self, seconds):
        Playback.advance(self, seconds * self.speed)


def read_result(path):
    path = Path(path)
    info = path.stat()
    if not stat.S_ISREG(info.st_mode) or info.st_size > 32 * 1024 * 1024:
        raise ValueError('results must be a bounded regular file')
    record = json.loads(path.read_text())
    if record.get('scope') != 'in-memory simulation only':
        raise ValueError('not an in-memory simulation result')
    return record


def capture(path):
    """Prefer associated full telemetry; do not invent missing legacy channels."""
    path = Path(path)
    result = {}
    if path.suffix == '.json':
        record = read_result(path)
        result = record.get('result', {})
        telemetry = record.get('telemetry_path')
        if telemetry:
            try:
                events = load_recording(telemetry)
                ends = [e for e in events if e.get('kind') == 'run_complete']
                if ends and Path(ends[-1].get('results', '')).resolve() == path.resolve():
                    return events, result, Path(telemetry)
            except (OSError, ValueError, KeyError):
                pass
        return load_recording(path), result, path
    events = load_recording(path)
    ends = [e for e in events if e.get('kind') == 'run_complete']
    if ends and ends[-1].get('results'):
        try:
            result = read_result(ends[-1]['results']).get('result', {})
        except (OSError, ValueError, KeyError):
            pass
    return events, result, path


def default_recording():
    files = list((STATE / 'phase3a' / 'telemetry').glob('*.jsonl'))
    return max(files, key=lambda p: p.stat().st_mtime_ns) if files else DEFAULT_RECORDING


def series(events):
    """Timestamp/value pairs copied only from their actual observation points."""
    result = {key: {axis: [] for axis in ('linear', 'angular')} for key in COLORS}
    for e in events:
        if e.get('ns') is None:
            continue
        kind = e.get('kind')
        key = (
            'commanded'
            if kind == 'command_sampled'
            else (
                'approved'
                if kind in ('qnx_approval', 'qnx_rejection')
                else 'applied' if kind == 'snapshot' and e.get('applied') else None
            )
        )
        if key is None:
            continue
        sample = e['applied'] if key == 'applied' else e
        for axis in result[key]:
            value = sample.get(axis)
            if type(value) in (int, float) and math.isfinite(value):
                result[key][axis].append((e['ns'], value))
    return result


def summary(events, result):
    poses = [e['pose'] for e in events if e.get('kind') == 'snapshot' and e.get('pose') is not None]
    displacement = (
        math.hypot(poses[-1][0] - poses[0][0], poses[-1][1] - poses[0][1])
        if len(poses) > 1
        else None
    )
    ends = [e for e in events if e.get('kind') == 'run_complete']
    end = ends[-1] if ends else {}
    final = result.get('final_velocity')
    if final is None:
        snapshots = [e for e in events if e.get('kind') == 'snapshot' and e.get('applied')]
        if snapshots and snapshots[-1].get('phase') in ('stopped', 'recorded stop'):
            final = [snapshots[-1]['applied'].get(k) for k in ('linear', 'angular')]
    return dict(
        displacement=displacement,
        final_velocity=final,
        lease_revoked=result.get('lease_revoked', end.get('lease_revoked', UNAVAILABLE)),
        host_gate_closed=result.get('host_gate_closed', end.get('host_gate_closed', UNAVAILABLE)),
        cleanup_verified=result.get('cleanup_verified', end.get('cleanup_verified', UNAVAILABLE)),
        outcome=result.get('pass', end.get('pass', None)),
    )


def scenario_state(state):
    phase = state.status.get('phase')
    if phase in ('complete', 'failed'):
        completions = [e for e in state.timeline if e.get('kind') == 'run_complete']
        if completions:
            outcome = completions[-1].get('pass')
            return 'PASS' if outcome is True else 'FAIL' if outcome is False else 'STOPPED'
        return 'PASS' if phase == 'complete' else 'FAIL'
    if phase in ('stopped', 'recorded stop', 'stopping'):
        return 'STOPPED'
    if phase in ('running', 'recording'):
        return 'RUNNING'
    return 'IDLE'


def event_rows(events, origin, cursor_ns=None):
    rows = []
    for event in events:
        if event.get('kind') == 'snapshot':
            continue
        ns = event.get('ns')
        stamp = f'{(ns-origin)/1e9:.3f}' if ns is not None else UNAVAILABLE
        progress = (
            'time unavailable'
            if ns is None
            else 'observed' if cursor_ns is None or ns <= cursor_ns else 'upcoming'
        )
        detail = str(event.get('reason', event.get('fault', '')))
        if event.get('kind') in (
            'command_sampled',
            'command_issued',
            'qnx_approval',
            'qnx_rejection',
        ):
            detail = (
                f'query={event.get("query",UNAVAILABLE)} v={event.get("linear",UNAVAILABLE)} ω={event.get("angular",UNAVAILABLE)} '
                + detail
            )
        rows.append(
            (
                progress,
                stamp,
                event.get('origin', UNAVAILABLE),
                event.get('kind', UNAVAILABLE),
                detail,
            )
        )
    return rows


def draw_world(canvas, state, zoom=2.0):
    canvas.delete('all')
    width, height = max(canvas.winfo_width(), 1), max(canvas.winfo_height(), 1)
    if width < 80 or height < 80:
        return
    poses = state.trajectory or ([state.pose] if state.pose else [[0, 0, 0]])
    xs, ys = [p[0] for p in poses], [p[1] for p in poses]
    # Zoom changes only the world-to-screen transform, never simulator state.
    span = max(0.20, max(xs) - min(xs) + 0.06, max(ys) - min(ys) + 0.06) / max(0.25, zoom)
    scale = max(1, min(width - 60, height - 70)) / span
    cx, cy = (max(xs) + min(xs)) / 2, (max(ys) + min(ys)) / 2

    def point(x, y):
        return width / 2 + (x - cx) * scale, height / 2 - (y - cy) * scale

    grid = 0.01 if span < 0.15 else 0.02 if span < 0.5 else 0.1
    for i in range(math.floor((cx - span) / grid), math.ceil((cx + span) / grid) + 1):
        x, _ = point(i * grid, 0)
        canvas.create_line(x, 0, x, height, fill='#24374c')
    for i in range(math.floor((cy - span) / grid), math.ceil((cy + span) / grid) + 1):
        _, y = point(0, i * grid)
        canvas.create_line(0, y, width, y, fill='#24374c')
    canvas.create_text(
        12,
        14,
        anchor='w',
        fill='#c6d5e5',
        text=f'{zoom:.1f}× zoom · grid {grid*100:.0f} cm · +X right / +Y up',
    )
    if len(state.trajectory) > 1:
        trail = [v for p in state.trajectory for v in point(p[0], p[1])]
        canvas.create_line(*trail, fill=COLORS['applied'], width=4)
        sx, sy = point(*state.trajectory[0][:2])
        canvas.create_oval(sx - 4, sy - 4, sx + 4, sy + 4, fill='#ffffff', outline='')
    if state.pose is None:
        canvas.create_text(width / 2, height / 2, fill='#c6d5e5', text='NO POSE DATA')
        return
    x, y, theta = state.pose
    px, py = point(x, y)
    triangle = []
    for a, r in ((0, 18), (2.4, 14), (-2.4, 14)):
        triangle.extend((px + r * math.cos(theta + a), py - r * math.sin(theta + a)))
    canvas.create_polygon(*triangle, fill='#f7bb55', outline='#ffe0a0', width=2)
    canvas.create_line(
        px,
        py,
        px + 34 * math.cos(theta),
        py - 34 * math.sin(theta),
        fill='#ffffff',
        width=2,
        arrow='last',
    )
    if state.applied and state.applied.get('linear', 0) != 0:
        direction = 1 if state.applied['linear'] > 0 else -1
        canvas.create_line(
            px,
            py,
            px + direction * 50 * math.cos(theta),
            py - direction * 50 * math.sin(theta),
            fill='#f7bb55',
            width=3,
            arrow='last',
        )
    canvas.create_text(
        12,
        height - 14,
        anchor='w',
        fill='#c6d5e5',
        text=f'x {x*100:.3f} cm   y {y*100:.3f} cm   θ {theta:.3f} rad',
    )


def draw_graphs(canvas, events, cursor_ns=None):
    canvas.delete('all')
    w, h = max(canvas.winfo_width(), 1), max(canvas.winfo_height(), 1)
    if w < 120 or h < 80:
        canvas.create_text(w / 2, h / 2, fill='#c6d5e5', text='Enlarge this pane to view plots')
        return
    data = series(events)
    times = [t for channel in data.values() for points in channel.values() for t, _ in points]
    if not times:
        canvas.create_text(w / 2, h / 2, fill='#c6d5e5', text='VELOCITY TELEMETRY UNAVAILABLE')
        return
    recorded_times = [e['ns'] for e in events if e.get('ns') is not None]
    start, end = min(recorded_times), max(recorded_times)
    duration = max(end - start, 1)
    for panel, axis in enumerate(('linear', 'angular')):
        x0 = 55 + panel * w / 2
        x1 = (panel + 1) * w / 2 - 18
        y0 = 25
        y1 = h - 30
        vals = [v for channel in data.values() for _, v in channel[axis]]
        limit = max(0.05 if axis == 'linear' else 0.1, max(map(abs, vals), default=0) * 1.1)

        def point(t, v):
            return (
                x0 + (t - start) / duration * (x1 - x0),
                (y0 + y1) / 2 - v / limit * (y1 - y0) / 2,
            )

        canvas.create_line(x0, y0, x0, y1, x1, y1, fill='#8194aa')
        canvas.create_line(x0, (y0 + y1) / 2, x1, (y0 + y1) / 2, fill='#34485e')
        canvas.create_text(
            x0,
            12,
            anchor='w',
            fill='#c6d5e5',
            text=axis + (' (m/s)' if axis == 'linear' else ' (rad/s)'),
        )
        missing = [key for key in COLORS if not data[key][axis]]
        if missing:
            canvas.create_text(
                x1, 12, anchor='e', fill='#c6d5e5', text='UNAVAILABLE: ' + ', '.join(missing)
            )
        canvas.create_text(x0 - 5, y0, anchor='e', fill='#8194aa', text=f'{limit:.2f}')
        canvas.create_text(x0 - 5, y1, anchor='e', fill='#8194aa', text=f'{-limit:.2f}')
        canvas.create_text(x0, y1 + 14, anchor='w', fill='#8194aa', text='0 s')
        canvas.create_text(x1, y1 + 14, anchor='e', fill='#8194aa', text=f'{duration/1e9:.2f} s')
        for key, color in COLORS.items():
            points = data[key][axis]
            if len(points) > 1:
                canvas.create_line(
                    *[v for t, value in points for v in point(t, value)],
                    fill=color,
                    width=2,
                    dash=(5, 3) if key == 'commanded' else (),
                )
            for t, value in points:
                x, y = point(t, value)
                if key == 'commanded':
                    canvas.create_rectangle(x - 3, y - 3, x + 3, y + 3, outline=color)
                else:
                    radius = 3 if key == 'approved' else 2
                    canvas.create_oval(
                        x - radius, y - radius, x + radius, y + radius, fill=color, outline=''
                    )
        if cursor_ns is not None:
            x, _ = point(min(end, max(start, cursor_ns)), 0)
            canvas.create_line(x, y0, x, y1, fill='#ffffff', dash=(3, 3))


class App:
    def __init__(self, root, recording=None, build=None):
        self.root = root
        self.build = build or os.environ.get(
            'NEUROSHIELD_SIM_BUILD_DIR', str(Path.home() / '.cache/neuroshield-build/phase2b/qnx')
        )
        self.child = self.tail = self.playback = None
        self.state = ViewState()
        self.events = []
        self.result = {}
        self.paused_live = False
        self.last_tick = time.monotonic()
        self.last_feed = None
        self.current_file = None
        self.terminal_mode_changed = False
        self.feed_error = None
        self.updating_progress = False
        self.table_key = None
        root.title('NeuroShield RT · AMR observer')
        root.geometry('1100x750')
        root.minsize(760, 560)
        root.resizable(True, True)
        root.configure(bg='#101b2a')
        root.columnconfigure(0, weight=1)
        root.rowconfigure(4, weight=1)
        style = ttk.Style(root)
        style.theme_use('clam')
        style.configure('.', font=('DejaVu Sans', 10), background='#101b2a', foreground='#e2ebf4')
        style.configure('TButton', padding=(8, 5), background='#2c4058')
        style.map('TButton', background=[('active', '#3d5978')])
        style.configure(
            'Treeview',
            background='#142236',
            fieldbackground='#142236',
            foreground='#e2ebf4',
            rowheight=22,
        )
        style.configure('Treeview.Heading', background='#2c4058', foreground='#e2ebf4')
        style.map(
            'Treeview', background=[('selected', '#345d7e')], foreground=[('selected', '#ffffff')]
        )
        style.configure('TCombobox', fieldbackground='#1b2a3e', foreground='#e2ebf4')
        style.map(
            'TCombobox',
            fieldbackground=[('readonly', '#1b2a3e')],
            foreground=[('readonly', '#e2ebf4')],
        )
        style.configure(
            'TNotebook.Tab', background='#2c4058', foreground='#e2ebf4', padding=(10, 4)
        )
        style.map('TNotebook.Tab', background=[('selected', '#3d5978')])
        style.configure('Title.TLabel', font=('DejaVu Sans', 16, 'bold'))
        style.configure(
            'Value.TLabel', font=('DejaVu Sans Mono', 12), background='#1b2a3e', padding=(10, 5)
        )
        header = ttk.Frame(root, padding=(12, 8))
        header.grid(row=0, column=0, sticky='ew')
        header.columnconfigure(0, weight=1)
        ttk.Label(header, text='NEUROSHIELD RT · AMR', style='Title.TLabel').grid(
            row=0, column=0, sticky='w'
        )
        self.banner = ttk.Label(header, text='NO DATA · IDLE')
        self.banner.grid(row=0, column=1, sticky='e')
        controls = ttk.Frame(root, padding=(12, 0, 12, 4))
        controls.grid(row=1, column=0, sticky='ew')
        controls.columnconfigure(6, weight=1)
        self.start_button = ttk.Button(controls, text='Run (SIM 2S)', command=self.start_scenario)
        self.inspect_button = ttk.Button(controls, text='Open recording', command=self.inspect)
        self.play_button = ttk.Button(controls, text='Play', command=self.play)
        self.pause_button = ttk.Button(controls, text='Pause view', command=self.pause)
        self.reset_button = ttk.Button(controls, text='Reset view', command=self.reset)
        for column, button in enumerate(
            (
                self.start_button,
                self.inspect_button,
                self.play_button,
                self.pause_button,
                self.reset_button,
            )
        ):
            button.grid(row=0, column=column, padx=(0, 5), sticky='w')
        ttk.Label(controls, text='Zoom').grid(row=0, column=5, padx=4)
        self.zoom = tk.DoubleVar(value=2.5)
        ttk.Scale(
            controls, from_=0.5, to=6, variable=self.zoom, command=lambda _: self.render()
        ).grid(row=0, column=6, sticky='ew', padx=4)
        self.clock = ttk.Label(controls, text='Elapsed UNAVAILABLE')
        self.clock.grid(row=1, column=0, columnspan=2, sticky='w', pady=4)
        ttk.Label(controls, text='Playback speed ×').grid(row=1, column=2, columnspan=2, sticky='e')
        self.rate = tk.StringVar(value='0.5')
        self.speed_box = ttk.Combobox(
            controls,
            textvariable=self.rate,
            values=('0.25', '0.5', '1', '2', '4'),
            width=5,
            state='readonly',
        )
        self.speed_box.grid(row=1, column=4, sticky='w')
        self.speed_box.bind('<<ComboboxSelected>>', lambda _: self.change_speed())
        self.notice = ttk.Label(
            controls, text='Read-only view · physical output prohibited', wraplength=350
        )
        self.notice.grid(row=1, column=5, columnspan=2, sticky='w', padx=8)
        strip = ttk.Frame(root, padding=(12, 0))
        strip.grid(row=2, column=0, sticky='ew')
        self.signals = {}
        self.provenance = {}
        for column, (key, title) in enumerate(
            (
                ('commanded', 'LINUX COMMANDED'),
                ('approved', 'QNX APPROVED'),
                ('applied', 'SIMULATOR APPLIED'),
            )
        ):
            strip.columnconfigure(column, weight=1, uniform='signals')
            card = ttk.Frame(strip, padding=(0, 0, 6, 0))
            card.grid(row=0, column=column, sticky='nsew')
            ttk.Label(card, text=title, foreground=COLORS[key]).pack(anchor='w')
            label = ttk.Label(card, text=UNAVAILABLE, style='Value.TLabel')
            label.pack(fill='x')
            self.signals[key] = label
            label = ttk.Label(card, text='Last observed: ' + UNAVAILABLE, wraplength=320)
            label.pack(fill='x')
            self.provenance[key] = label
        self.summary_bar = ttk.Label(
            root, text='Run summary: UNAVAILABLE', padding=(12, 5), wraplength=1060
        )
        self.summary_bar.grid(row=3, column=0, sticky='ew')
        self.vertical = ttk.Panedwindow(root, orient='vertical')
        self.vertical.grid(row=4, column=0, sticky='nsew', padx=12)
        self.workspace = ttk.Panedwindow(self.vertical, orient='horizontal')
        self.canvas = tk.Canvas(
            self.workspace, bg='#142236', highlightthickness=0, width=750, height=330
        )
        self.workspace.add(self.canvas, weight=4)
        side = ttk.Frame(self.workspace, width=240)
        side.rowconfigure(1, weight=1)
        side.columnconfigure(0, weight=1)
        ttk.Label(side, text='SAFETY · last observation').grid(row=0, column=0, sticky='w', padx=6)
        self.safety = tk.Text(
            side,
            width=26,
            height=8,
            wrap='word',
            bg='#101b2a',
            fg='#e2ebf4',
            font=('DejaVu Sans', 10),
            highlightthickness=0,
            state='disabled',
        )
        self.safety.grid(row=1, column=0, sticky='nsew', padx=6)
        scroll = ttk.Scrollbar(side, command=self.safety.yview)
        scroll.grid(row=1, column=1, sticky='ns')
        self.safety.config(yscrollcommand=scroll.set)
        self.workspace.add(side, weight=1)
        self.vertical.add(self.workspace, weight=4)
        self.notebook = ttk.Notebook(self.vertical, height=155)
        self.vertical.add(self.notebook, weight=1)
        event_tab = ttk.Frame(self.notebook)
        event_tab.rowconfigure(1, weight=1)
        event_tab.columnconfigure(0, weight=1)
        event_intro = ttk.Label(
            event_tab,
            text='Recorded events · upcoming rows have not occurred at the playback cursor · Linux receipt/owner times',
            wraplength=1000,
        )
        event_intro.grid(row=0, column=0, sticky='w')
        event_tab.bind(
            '<Configure>', lambda e: event_intro.config(wraplength=max(180, e.width - 20))
        )
        columns = ('progress', 'time', 'source', 'event', 'detail')
        self.timeline = ttk.Treeview(event_tab, columns=columns, show='headings', height=5)
        for key, title, width in zip(
            columns,
            ('Cursor', 'Time (s)', 'Observed source', 'Recorded event', 'Details'),
            (75, 80, 180, 155, 420),
        ):
            self.timeline.heading(key, text=title)
            self.timeline.column(key, width=width, minwidth=60, stretch=key == 'detail')
        self.timeline.tag_configure('upcoming', foreground='#8899ac')
        self.timeline.tag_configure('observed', foreground='#e2ebf4')
        self.timeline.grid(row=1, column=0, sticky='nsew')
        self.timeline.bind('<Double-1>', self.show_event)
        yscroll = ttk.Scrollbar(event_tab, command=self.timeline.yview)
        yscroll.grid(row=1, column=1, sticky='ns')
        xscroll = ttk.Scrollbar(event_tab, orient='horizontal', command=self.timeline.xview)
        xscroll.grid(row=2, column=0, sticky='ew')
        self.timeline.config(yscrollcommand=yscroll.set, xscrollcommand=xscroll.set)
        self.notebook.add(event_tab, text='Events (0)')
        graph_tab = ttk.Frame(self.notebook)
        graph_tab.rowconfigure(1, weight=1)
        graph_tab.columnconfigure(0, weight=1)
        graph_intro = ttk.Label(
            graph_tab,
            text='Whole capture · white cursor · Commanded: gold · QNX approved: violet · Applied: cyan · dots are observed samples; missing channels are not inferred',
            wraplength=1000,
        )
        graph_intro.grid(row=0, column=0, sticky='w')
        graph_tab.bind(
            '<Configure>', lambda e: graph_intro.config(wraplength=max(180, e.width - 20))
        )
        self.graph = tk.Canvas(graph_tab, bg='#142236', highlightthickness=0)
        self.graph.grid(row=1, column=0, sticky='nsew')
        self.notebook.add(graph_tab, text='Velocity graphs')
        summary_tab = ttk.Frame(self.notebook)
        summary_tab.columnconfigure(0, weight=1)
        summary_tab.rowconfigure(0, weight=1)
        self.summary_text = tk.Text(
            summary_tab,
            wrap='word',
            height=6,
            bg='#0b1420',
            fg='#c6d5e5',
            font=('DejaVu Sans Mono', 10),
            state='disabled',
        )
        self.summary_text.grid(row=0, column=0, sticky='nsew')
        scroll = ttk.Scrollbar(summary_tab, command=self.summary_text.yview)
        scroll.grid(row=0, column=1, sticky='ns')
        self.summary_text.config(yscrollcommand=scroll.set)
        self.notebook.add(summary_tab, text='Run summary')
        transport = ttk.Frame(root, padding=(12, 6))
        transport.grid(row=5, column=0, sticky='ew')
        transport.columnconfigure(1, weight=1)
        ttk.Label(transport, text='Recording cursor').grid(row=0, column=0, padx=(0, 8))
        self.position = tk.DoubleVar(value=0)
        self.progress = ttk.Scale(
            transport, from_=0, to=1, variable=self.position, command=self.scrub
        )
        self.progress.grid(row=0, column=1, sticky='ew')
        self.position_label = ttk.Label(transport, text='0.00 / 0.00 s')
        self.position_label.grid(row=0, column=2, padx=8)
        self.canvas.bind('<Configure>', lambda _: self.render())
        self.graph.bind('<Configure>', lambda _: self.render())
        self.notebook.bind('<<NotebookTabChanged>>', lambda _: self.render())
        root.bind('<Configure>', self.resize)
        root.protocol('WM_DELETE_WINDOW', self.close)
        if recording:
            self.open_recording(recording)
        self.render()
        root.after(30, self.tick)
        root.after_idle(self.initial_panes)

    def initial_panes(self):
        self.workspace.sashpos(0, int(self.workspace.winfo_width() * 0.75))
        self.vertical.sashpos(0, int(self.vertical.winfo_height() * 0.64))

    def resize(self, event):
        if event.widget is not self.root:
            return
        self.summary_bar.config(wraplength=max(300, event.width - 36))
        for label in self.provenance.values():
            label.config(wraplength=max(180, event.width // 3 - 30))
        self.notice.config(wraplength=max(180, event.width - 650))

    def busy(self):
        return self.child is not None and self.child.poll() is None

    def open_recording(self, path, at_end=False):
        events, result, actual = capture(path)
        playback = PresentationPlayback(events)
        playback.speed = float(self.rate.get())
        playback.seek(playback.duration if at_end else 0)
        self.playback = playback
        self.state = playback.state
        self.events = events
        self.result = result
        self.tail = None
        self.current_file = actual
        self.paused_live = False
        self.feed_error = None
        self.table_key = None
        self.notice.config(text='RECORDING PLAYBACK · ' + actual.name)
        self.updating_progress = True
        self.progress.config(to=max(playback.duration, 0.001))
        self.position.set(playback.cursor)
        self.updating_progress = False
        self.render()

    def change_speed(self):
        if self.playback:
            self.playback.speed = float(self.rate.get())

    def play(self):
        if self.busy():
            return
        if self.tail and self.current_file:
            try:
                self.open_recording(self.current_file)
            except Exception as exc:
                messagebox.showerror('Capture unavailable', str(exc))
                return
        if self.playback:
            if self.playback.index == len(self.playback.events):
                self.playback.seek(0)
            self.playback.paused = False

    def pause(self):
        if self.tail:
            self.paused_live = not self.paused_live
        elif self.playback:
            self.playback.paused = not self.playback.paused
        self.pause_button.config(
            text=(
                'Resume view'
                if self.paused_live or (self.playback and self.playback.paused)
                else 'Pause view'
            )
        )
        if self.paused_live:
            self.banner.config(text='LIVE · VIEW PAUSED · safety loop unchanged')
        else:
            self.render()

    def scrub(self, value):
        if self.updating_progress or self.busy() or self.playback is None:
            return
        self.playback.seek(float(value))
        self.state = self.playback.state
        self.render()

    def reset(self):
        if self.busy():
            return
        if self.tail and self.current_file:
            try:
                self.open_recording(self.current_file)
            except Exception as exc:
                messagebox.showerror('Capture incomplete', str(exc))
                return
        if self.playback:
            self.playback.seek(0)
            self.playback.paused = True
            self.state = self.playback.state
        self.render()

    def inspect(self):
        if self.busy():
            return
        path = filedialog.askopenfilename(
            title='Open captured results or telemetry',
            initialdir=str(self.current_file.parent if self.current_file else STATE),
            filetypes=[('Simulation capture', '*.json *.jsonl')],
        )
        if path:
            try:
                self.open_recording(path)
            except Exception as exc:
                messagebox.showerror('Cannot read capture', str(exc))

    def show_event(self, _=None):
        selected = self.timeline.focus()
        if selected:
            values = self.timeline.item(selected, 'values')
            messagebox.showinfo('Recorded event details', '\n'.join(str(v) for v in values))

    def start_scenario(self):
        if self.busy():
            return
        try:
            target = private_folder(STATE / 'phase3a' / 'telemetry') / (
                'run-' + secrets.token_hex(16) + '.jsonl'
            )
            with open('/dev/tty', 'wb', buffering=0) as tty:
                tty.write(b'\x1b[?2004l')
            self.terminal_mode_changed = True
            self.child = launch_scenario(self.build, target)
            self.playback = None
            self.tail = Tail(target)
            self.current_file = target
            self.state = ViewState()
            self.events = []
            self.result = {}
            self.paused_live = False
            self.last_feed = None
            self.feed_error = None
            self.table_key = None
            self.notice.config(
                text='Authorize SIM 2S in the launching terminal. UI cannot approve motion.'
            )
        except Exception as exc:
            self.restore_terminal()
            messagebox.showerror('Scenario not started', str(exc))

    def restore_terminal(self):
        if self.terminal_mode_changed:
            try:
                with open('/dev/tty', 'wb', buffering=0) as tty:
                    tty.write(b'\x1b[?2004h')
            except OSError:
                pass
            self.terminal_mode_changed = False

    def tick(self):
        now = time.monotonic()
        dt = now - self.last_tick
        self.last_tick = now
        if self.tail:
            try:
                events = self.tail.poll()
                for event in events:
                    self.state.apply(event)
                self.events.extend(events)
                if events:
                    self.last_feed = now
            except Exception as exc:
                self.feed_error = str(exc)
                self.notice.config(text='TELEMETRY ERROR · safety loop unchanged · ' + str(exc))
        elif self.playback:
            self.playback.advance(dt)
            self.state = self.playback.state
        busy = self.busy()
        for button in (self.start_button, self.play_button, self.reset_button, self.inspect_button):
            button.config(state='disabled' if busy else 'normal')
        self.progress.config(state='disabled' if busy or not self.playback else 'normal')
        self.speed_box.config(state='disabled' if busy else 'readonly')
        if self.child is not None and not busy:
            code = self.child.returncode
            self.child = None
            self.restore_terminal()
            try:
                self.open_recording(self.current_file, at_end=True)
                self.notice.config(
                    text=f'Process exit {code} · captured outcome below · physical output prohibited'
                )
            except Exception as exc:
                self.notice.config(text='Capture unavailable: ' + str(exc))
        if not self.paused_live:
            self.render()
        self.root.after(30, self.tick)

    def render(self):
        if self.paused_live:
            return
        state = self.state
        status = state.status
        busy = self.busy()
        mode = (
            'LIVE'
            if busy and self.events
            else 'RECORDING PLAYBACK' if self.playback and self.events else 'NO DATA'
        )
        stale = busy and (self.last_feed is None or time.monotonic() - self.last_feed > 0.5)
        label = scenario_state(state)
        self.banner.config(text=mode + ' · ' + label + (' · FEED STALE' if stale else ''))
        if self.playback:
            self.play_button.config(
                text='Replay' if self.playback.index == len(self.playback.events) else 'Play'
            )
            self.pause_button.config(text='Resume' if self.playback.paused else 'Pause')
        draw_world(self.canvas, state, self.zoom.get())
        names = {
            'linux_controller': 'controller sample',
            'legacy_linux_sample': 'legacy controller sample',
            'qnx_authenticated_output': 'authenticated QnxLink output',
            'legacy_authenticated_output': 'legacy authenticated output',
            'simulator_snapshot': 'SimulationRobot fields',
        }
        for key in self.signals:
            signal = getattr(state, key)
            self.signals[key].config(text=signal_text(signal))
            origin = (
                names.get(signal.get('origin'), signal.get('origin')) if signal else UNAVAILABLE
            )
            stamp = signal.get('ns') if signal else None
            when = (
                f'{(stamp-state.start_ns)/1e9:.3f}s'
                if stamp is not None and state.start_ns is not None
                else UNAVAILABLE
            )
            self.provenance[key].config(
                text=f'{origin} · t={when}' + (' · last observation/stale' if stale else '')
            )
        self.clock.config(
            text='Simulation '
            + (f'{state.elapsed:.3f} s' if state.elapsed is not None else UNAVAILABLE)
        )

        def value(name):
            return str(status.get(name, UNAVAILABLE))

        safety = (
            'Physical output: PROHIBITED\nScenario at cursor: '
            + label
            + '\nConnection (observed): '
            + (UNAVAILABLE if stale else value('connection'))
            + '\nAuth (observed): '
            + value('authentication')
            + '\nSession: '
            + value('session')[:12]
            + '\nQNX state (observed): '
            + value('qnx_state')
            + '\nAuthorization: '
            + value('authorization')
            + '\nRobot watchdog stopped: '
            + value('watchdog_stopped')
            + '\nQNX watchdog: '
            + value('qnx_watchdog')
            + '\nLink / memory latch: '
            + value('link_latched')
            + ' / '
            + value('memory_latched')
            + '\nFault: '
            + value('fault')
            + '\nLast accepted source: '
            + str(state.last_accepted if state.last_accepted is not None else UNAVAILABLE)
            + '\nLast rejection: '
            + str(state.last_rejected or UNAVAILABLE)
            + '\nDropped telemetry: '
            + str(state.dropped)
        )
        self.safety.config(state='normal')
        self.safety.delete('1.0', 'end')
        self.safety.insert('end', safety)
        self.safety.config(state='disabled')
        origin = (
            self.playback.origin
            if self.playback
            else next((e['ns'] for e in self.events if e.get('ns') is not None), 0)
        )
        rows = event_rows(self.events, origin, state.current_ns if self.playback else None)
        self.notebook.tab(0, text=f'Events ({len(rows)})')
        table_key = (len(rows), self.playback.index if self.playback else len(self.events))
        if table_key != self.table_key:
            children = self.timeline.get_children()
            if children:
                self.timeline.delete(*children)
            for row in rows:
                self.timeline.insert('', 'end', values=row, tags=(row[0],))
            self.table_key = table_key
        draw_graphs(self.graph, self.events, state.current_ns)
        observed = summary(self.events, self.result)
        outcome = (
            'PASS'
            if observed['outcome'] is True
            else 'FAIL' if observed['outcome'] is False else UNAVAILABLE
        )
        distance = (
            f'{observed["displacement"]*100:.3f} cm'
            if observed['displacement'] is not None
            else UNAVAILABLE
        )
        final = (
            str(observed['final_velocity'])
            if observed['final_velocity'] is not None
            else UNAVAILABLE
        )
        report = f'Captured outcome {outcome} | displacement {distance} | final [v,ω] {final} | lease revoked {observed["lease_revoked"]} | gate closed {observed["host_gate_closed"]} | cleanup {observed["cleanup_verified"]}'
        self.summary_bar.config(text=report)
        text = (
            report.replace(' | ', '\n')
            + '\n\n'
            + str(self.current_file or 'No capture')
            + '\n\n'
            + ('Playback paused' if self.playback and self.playback.paused else 'Observing')
            + ' · pause, zoom, speed and scrub affect only visualization.\nQNX watchdog/boundary details not present in a capture remain UNAVAILABLE.'
        )
        self.summary_text.config(state='normal')
        self.summary_text.delete('1.0', 'end')
        self.summary_text.insert('end', text)
        self.summary_text.config(state='disabled')
        if self.playback:
            self.updating_progress = True
            self.position.set(min(self.playback.cursor, self.playback.duration))
            self.updating_progress = False
            self.position_label.config(
                text=f'{min(self.playback.cursor,self.playback.duration):.2f} / {self.playback.duration:.2f} s'
            )
        else:
            self.position_label.config(text='Live · scrub disabled' if busy else 'No playback')

    def close(self):
        if self.busy():
            messagebox.showinfo(
                'Scenario remains supervised',
                'Resolve authorization in the terminal and wait for the bounded scenario/cleanup. Closing a view must not terminate the runner.',
            )
            return
        self.restore_terminal()
        self.root.destroy()


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--recording', type=Path)
    parser.add_argument('--build-dir', type=Path)
    args = parser.parse_args()
    path = args.recording or default_recording()
    root = tk.Tk()
    App(root, path if path.exists() else None, args.build_dir)
    root.mainloop()


if __name__ == '__main__':
    main()
