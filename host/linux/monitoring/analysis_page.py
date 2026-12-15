"""Offline evidence page; presentation of unchanged analyzer results."""

import json
from pathlib import Path
from PySide6.QtCore import Qt
from PySide6.QtWidgets import (
    QWidget,
    QVBoxLayout,
    QLabel,
    QComboBox,
    QPlainTextEdit,
    QTabWidget,
    QSplitter,
    QTableWidget,
    QTableWidgetItem,
    QHeaderView,
)
import pyqtgraph as pg
from analysis.offline import analyze
from monitoring.ui_components import (
    DashboardPanel,
    style_plot,
    BLUE,
    GREEN,
    AMBER,
    SECONDARY,
    semantic,
)


class AnalysisPage(QWidget):
    def __init__(self):
        super().__init__()
        layout = QVBoxLayout(self)
        layout.setContentsMargins(0, 0, 0, 0)
        layout.setSpacing(7)
        self.panel = DashboardPanel('Analysis / metrics / provenance', 'Offline evidence')
        layout.addWidget(self.panel, 1)
        body = self.panel.body
        warning = QLabel('Moving QNX watchdog: unverified')
        warning.setObjectName('Badge')
        semantic(warning, 'warning')
        self.panel.header.addWidget(warning)
        self.status = QLabel('Verifying evidence…')
        self.status.setObjectName('Muted')
        self.status.setWordWrap(True)
        body.addWidget(self.status)
        self.selector = QComboBox()
        body.addWidget(self.selector)
        tabs = QTabWidget()
        body.addWidget(tabs, 1)
        self.velocity = pg.PlotWidget()
        style_plot(self.velocity, 'Velocity comparison')
        self.velocity.setLabel('bottom', 'Linux monotonic relative time', units='s')
        self.velocity.setLabel('left', 'Linear velocity', units='m/s')
        tabs.addTab(self.velocity, 'Velocity comparison')
        self.timeline = pg.PlotWidget()
        style_plot(self.timeline, 'Safety response timeline')
        self.timeline.setLabel('bottom', 'Linux monotonic relative time', units='s')
        timing = QWidget()
        timing_layout = QVBoxLayout(timing)
        timing_layout.setContentsMargins(0, 0, 0, 0)
        timing_layout.addWidget(self.timeline, 1)
        self.latency_summary = QLabel()
        self.latency_summary.setObjectName('Muted')
        self.latency_summary.setWordWrap(True)
        timing_layout.addWidget(self.latency_summary)
        tabs.addTab(timing, 'Timing')
        self.comparison = pg.PlotWidget()
        style_plot(self.comparison, 'Scenario comparison — n=1 per version; no bar = unavailable')
        self.comparison.setLabel('left', 'Stop observation', units='ms')
        tabs.addTab(self.comparison, 'Scenarios')
        details_page = QSplitter(Qt.Orientation.Horizontal)
        details_page.setChildrenCollapsible(False)
        self.metric_table = QTableWidget(0, 3)
        self.metric_table.setHorizontalHeaderLabels(['Metric', 'Value', 'Unit'])
        self.metric_table.verticalHeader().hide()
        self.metric_table.verticalHeader().setDefaultSectionSize(27)
        self.metric_table.setAlternatingRowColors(True)
        self.metric_table.setShowGrid(False)
        self.metric_table.setEditTriggers(QTableWidget.EditTrigger.NoEditTriggers)
        self.metric_table.horizontalHeader().setSectionResizeMode(0, QHeaderView.ResizeMode.Stretch)
        self.metric_table.setColumnWidth(1, 125)
        self.metric_table.setColumnWidth(2, 50)
        self.metric_table.setMinimumWidth(310)
        self.details = QPlainTextEdit()
        self.details.setReadOnly(True)
        self.details.setLineWrapMode(QPlainTextEdit.LineWrapMode.NoWrap)
        metrics = DashboardPanel('Measured metrics', 'Recorded values')
        metrics.body.addWidget(self.metric_table, 1)
        provenance = DashboardPanel('Evidence provenance', 'Original fields / SHA-256')
        provenance.body.addWidget(self.details, 1)
        details_page.addWidget(metrics)
        details_page.addWidget(provenance)
        details_page.setSizes([480, 700])
        tabs.addTab(details_page, 'Metrics / repeatability / provenance')
        self._search = ''
        try:
            self.data = analyze()
        except (ValueError, OSError, KeyError) as exc:
            self.status.setText('Evidence verification failed: ' + str(exc))
            return
        self.status.setText(
            f"SHA-256 PASS · {len(self.data['verified_files'])} sealed files · Linux clock observations · QNX watchdog while moving: UNVERIFIED"
        )
        for r in self.data['runs']:
            self.selector.addItem(r['scenario'] + ' / ' + r['version'])
        self.selector.currentIndexChanged.connect(self.select)
        ticks = []
        for i, r in enumerate(self.data['runs']):
            value = r['metrics']['stop_observation_ms']
            ticks.append((i, r['scenario'] + '\n' + r['version']))
            if value is not None:
                self.comparison.addItem(
                    pg.BarGraphItem(x=[i], height=[value], width=0.55, brush=BLUE, pen=None)
                )
        self.comparison.getAxis('bottom').setTicks([ticks])
        self.comparison.getAxis('bottom').setHeight(65)
        self.comparison.setXRange(-0.5, len(self.data['runs']) - 0.5, padding=0)
        self.select(0)

    def select(self, index):
        r = self.data['runs'][index]
        events = r['events']
        start = events[0]['ns']
        self.velocity.clear()
        self.timeline.clear()
        latency = r['command_to_receipt_ms']

        def shown(value):
            return 'unavailable' if value is None else f'{value:.6f}'

        self.latency_summary.setText(
            f"Command → authenticated receipt (Linux monotonic): n={latency['n']}; mean {shown(latency['mean'])} ms; median {shown(latency['median'])} ms; descriptive P95 {shown(latency['p95'])} ms.\n"
            f"Fault detection {shown(r['metrics']['fault_detection_ms'])} ms; zero-applied snapshot {shown(r['metrics']['stop_observation_ms'])} ms; authorization revocation {shown(r['metrics']['authorization_revocation_ms'])} ms.\n"
            'Scenario repeatability n=1, reliable=false. Normal revocation is cleanup, not a fault response. QNX moving watchdog UNVERIFIED.'
        )
        self.velocity.addLegend(
            labelTextColor=SECONDARY,
            labelTextSize='9pt',
            brush=pg.mkBrush(24, 27, 31, 220),
            pen=pg.mkPen(None),
        )
        for kind, color in [('command_issued', AMBER), ('qnx_approval', BLUE)]:
            es = [e for e in events if e['kind'] == kind]
            self.velocity.plot(
                [(e['ns'] - start) / 1e9 for e in es],
                [e['linear'] for e in es],
                pen=pg.mkPen(color, width=1.5),
                name=kind,
            )
        es = [e for e in events if e['kind'] == 'snapshot']
        self.velocity.plot(
            [(e['ns'] - start) / 1e9 for e in es],
            [e['applied']['linear'] for e in es],
            pen=pg.mkPen(GREEN, width=1.5),
            name='recorded applied',
        )
        ticks = []
        for i, (name, seq) in enumerate(r['timing_events'].items()):
            ticks.append(
                (
                    i,
                    (
                        'revocation (cleanup)'
                        if name == 'revocation' and r['timing_events']['trigger'] is None
                        else name
                    ),
                )
            )
            if seq:
                e = events[seq - 1]
                self.timeline.plot(
                    [(e['ns'] - start) / 1e9],
                    [i],
                    pen=None,
                    symbol='o',
                    symbolBrush=BLUE,
                    symbolPen=None,
                    symbolSize=7,
                )
        self.timeline.getAxis('left').setTicks([ticks])
        priority = (
            'scenario',
            'version',
            'status',
            'metrics',
            'command_to_receipt_ms',
            'repeatability',
            'velocity_before',
            'velocity_after',
            'timestamp_regressions',
            'timing_events',
            'evidence',
        )
        detail = {k: r[k] for k in priority}
        detail.update(
            {k: v for k, v in r.items() if k not in (*priority, 'events', 'command_pairs')}
        )
        detail['limitations'] = self.data['limitations']
        detail['hashes'] = {
            p: h
            for p, h in self.data['verified_files'].items()
            if p.startswith(str(Path(r['evidence']).parent) + '/')
        }
        self.details.setPlainText(json.dumps(detail, indent=2))
        rows = [
            (
                k.removesuffix('_ms').removesuffix('_m').replace('_', ' '),
                'Unavailable' if v is None else f'{v:.6f}',
                'm' if k.endswith('_m') else 'ms',
            )
            for k, v in r['metrics'].items()
        ]
        rows += [
            (
                'Command / receipt ' + k,
                'Unavailable' if v is None else str(v) if k == 'n' else f'{v:.6f}',
                'pairs' if k == 'n' else 'ms',
            )
            for k, v in latency.items()
            if k != 'interpretation'
        ]
        rows += [
            ('Comparable runs', '1', 'run'),
            ('Statistical reliability', 'Unverified', ''),
            ('Moving QNX watchdog', 'UNVERIFIED', ''),
        ]
        self.metric_table.setRowCount(len(rows))
        for i, row in enumerate(rows):
            for j, value in enumerate(row):
                self.metric_table.setItem(i, j, QTableWidgetItem(value))
        self.filter_text(self._search)

    def filter_text(self, value):
        self._search = value
        for row in range(self.metric_table.rowCount()):
            haystack = ' '.join(self.metric_table.item(row, col).text() for col in range(3))
            self.metric_table.setRowHidden(
                row, bool(value) and value.casefold() not in haystack.casefold()
            )
