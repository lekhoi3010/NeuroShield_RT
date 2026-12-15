#!/usr/bin/env python3
"""Phase 3A Qt observer. Playback never contacts QNX; Run retains SIM 2S consent."""

import argparse
import json
import math
import os
from pathlib import Path
import sys
import time
import secrets

if '--offscreen' in sys.argv:
    os.environ['QT_QPA_PLATFORM'] = 'offscreen'
os.environ.setdefault('PYQTGRAPH_QT_LIB', 'PySide6')
ROOT = Path(__file__).resolve().parents[3]
sys.path.insert(0, str(ROOT / 'host/linux'))

from PySide6.QtCore import (
    Qt,
    QTimer,
    QPointF,
    QRectF,
    QSize,
    QAbstractTableModel,
    QModelIndex,
    Slot,
    QSortFilterProxyModel,
)
from PySide6.QtGui import (
    QColor,
    QPainter,
    QPen,
    QBrush,
    QPainterPath,
    QPolygonF,
    QTransform,
    QIcon,
    QPixmap,
    QFont,
)
from PySide6.QtWidgets import (
    QApplication,
    QMainWindow,
    QWidget,
    QFrame,
    QLabel,
    QPushButton,
    QToolButton,
    QHBoxLayout,
    QVBoxLayout,
    QGridLayout,
    QSplitter,
    QStackedWidget,
    QTabWidget,
    QGraphicsView,
    QGraphicsScene,
    QGraphicsObject,
    QGraphicsItem,
    QGraphicsPathItem,
    QGraphicsEllipseItem,
    QComboBox,
    QSlider,
    QCheckBox,
    QScrollArea,
    QTableView,
    QHeaderView,
    QPlainTextEdit,
    QFileDialog,
    QMessageBox,
    QSizePolicy,
    QDialog,
    QDialogButtonBox,
    QLineEdit,
)
import pyqtgraph as pg

from monitoring.qt_dashboard_model import (
    DashboardModel,
    MAX_POINTS,
    recording_paths,
    default_recording,
    STATE,
    UNAVAILABLE,
)
from monitoring.qt_dashboard_workers import CaptureTask, ScenarioTask
from monitoring.gui_authorization import GuiConsent
from controller.safety_scenarios import SCENARIOS

from monitoring.ui_components import DashboardPanel, ElidedLabel, style_plot, semantic

CYAN = '#73bf69'
BLUE = '#5794f2'
AMBER = '#ffb357'
GREEN = '#73bf69'
RED = '#f2495c'
MUTED = '#9da4af'
CHANNEL_COLORS = {'commanded': AMBER, 'approved': BLUE, 'applied': CYAN}
pg.setConfigOptions(background='#181b1f', foreground='#9da4af', antialias=True, useOpenGL=False)


def text(value='', name=None, color=None, font_size=None):
    widget = QLabel(str(value))
    widget.setTextFormat(Qt.TextFormat.PlainText)
    if name:
        widget.setObjectName(name)
    if color:
        widget.setStyleSheet('color: ' + color + ';')
    if font_size:
        f = widget.font()
        f.setPointSize(font_size)
        widget.setFont(f)
    widget.setMinimumWidth(0)
    return widget


def icon(name, color=MUTED):
    """Small original vector symbols; no icon package or remote assets."""
    pixmap = QPixmap(24, 24)
    pixmap.fill(Qt.GlobalColor.transparent)
    painter = QPainter(pixmap)
    painter.setRenderHint(QPainter.RenderHint.Antialiasing)
    painter.setPen(
        QPen(
            QColor(color),
            1.8,
            Qt.PenStyle.SolidLine,
            Qt.PenCapStyle.RoundCap,
            Qt.PenJoinStyle.RoundJoin,
        )
    )
    painter.setBrush(Qt.BrushStyle.NoBrush)
    if name == 'simulation':
        painter.drawRoundedRect(QRectF(5, 6, 14, 12), 3, 3)
        painter.drawLine(12, 2, 12, 6)
        painter.drawLine(8, 20, 8, 22)
        painter.drawLine(16, 20, 16, 22)
        painter.drawPoint(9, 11)
        painter.drawPoint(15, 11)
    elif name == 'telemetry':
        painter.drawLine(3, 20, 21, 20)
        painter.drawLine(3, 20, 3, 4)
        painter.drawPolyline(
            QPolygonF([QPointF(5, 15), QPointF(9, 9), QPointF(13, 13), QPointF(19, 5)])
        )
    elif name == 'events':
        painter.drawPolygon(
            QPolygonF(
                [
                    QPointF(12, 2),
                    QPointF(20, 6),
                    QPointF(19, 15),
                    QPointF(12, 22),
                    QPointF(5, 15),
                    QPointF(4, 6),
                ]
            )
        )
        painter.drawLine(12, 7, 12, 13)
        painter.drawPoint(12, 17)
    elif name == 'recordings':
        painter.drawRoundedRect(QRectF(3, 7, 18, 14), 2, 2)
        painter.drawPolyline(
            QPolygonF([QPointF(3, 8), QPointF(3, 3), QPointF(10, 3), QPointF(13, 7)])
        )
    elif name in ('play', 'run'):
        painter.setBrush(QColor(color))
        painter.drawPolygon(QPolygonF([QPointF(8, 4), QPointF(20, 12), QPointF(8, 20)]))
    elif name == 'pause':
        painter.drawLine(8, 5, 8, 19)
        painter.drawLine(16, 5, 16, 19)
    elif name == 'fit':
        for x, y, sx, sy in ((3, 3, 1, 1), (21, 3, -1, 1), (3, 21, 1, -1), (21, 21, -1, -1)):
            painter.drawLine(x, y, x + 6 * sx, y)
            painter.drawLine(x, y, x, y + 6 * sy)
    elif name == 'open':
        painter.drawRoundedRect(QRectF(3, 7, 18, 13), 2, 2)
        painter.drawLine(4, 3, 10, 3)
        painter.drawLine(10, 3, 13, 7)
    painter.end()
    return QIcon(pixmap)


def panel():
    frame = QFrame()
    frame.setObjectName('Panel')
    return frame


class ChannelCard(QFrame):
    """Compact, read-only sample panel; values still come from DashboardModel."""

    def __init__(self, title, color, subtitle):
        super().__init__()
        self.setObjectName('ChannelCard')
        self.channel_color = color
        self.setMinimumWidth(150)
        layout = QGridLayout(self)
        layout.setContentsMargins(10, 6, 10, 6)
        layout.setSpacing(3)
        layout.addWidget(text(title, 'PanelTitle'), 0, 0)
        self.badge = text('No live sample', 'Muted')
        layout.addWidget(self.badge, 0, 1, alignment=Qt.AlignmentFlag.AlignRight)
        self.linear = text('No live sample', 'BigValue')
        value = QHBoxLayout()
        value.setSpacing(5)
        value.addWidget(self.linear)
        value.addWidget(text('m/s', 'Muted'))
        value.addStretch()
        layout.addLayout(value, 1, 0)
        self.angular = text('ω — rad/s', 'AngularValue')
        layout.addWidget(self.angular, 1, 1, alignment=Qt.AlignmentFlag.AlignRight)
        self.provenance = ElidedLabel(subtitle)
        self.provenance.setObjectName('Muted')
        layout.addWidget(self.provenance, 2, 0, 1, 2)
        self.setToolTip(subtitle)

    def update_sample(self, sample, origin):
        available = sample['linear'] is not None and sample['angular'] is not None
        self.linear.setText(f'{sample["linear"]:+.4f}' if available else 'No live sample')
        self.linear.setStyleSheet(
            'font-size:' + ('19px' if available else '12px') + ';color:#d8d9da;'
        )
        self.angular.setText(f'ω {sample["angular"]:+.4f} rad/s' if available else 'ω — rad/s')
        self.badge.setText(
            sample['availability']
            .replace('UNAVAILABLE', 'No sample')
            .replace('RECORDED', 'Recorded')
            .replace('OBSERVED', 'Observed')
        )
        self.badge.setStyleSheet(
            'color:' + (AMBER if sample['availability'] == 'STALE' else MUTED) + ';font-size:10px;'
        )
        stamp = sample.get('ns')
        at = f'{(stamp-origin)/1e9:.3f} s' if stamp is not None else 'No timestamp'
        self.provenance.setText(
            (str(sample.get('origin', UNAVAILABLE)) + ' · ' + at)
            if available
            else 'No data at current timestamp'
        )


class RobotGlyph(QGraphicsObject):
    def __init__(self):
        super().__init__()
        self.setFlag(QGraphicsItem.GraphicsItemFlag.ItemIgnoresTransformations, True)
        self.setZValue(5)

    def boundingRect(self):
        return QRectF(-25, -23, 66, 46)

    def paint(self, painter, option, widget=None):
        painter.setRenderHint(QPainter.RenderHint.Antialiasing)
        painter.setPen(QPen(QColor(CYAN), 2))
        painter.setBrush(QColor('#252e38'))
        painter.drawRoundedRect(QRectF(-17, -13, 34, 26), 7, 7)
        painter.setPen(QPen(QColor('#6395ab'), 3))
        painter.drawLine(-10, -16, 10, -16)
        painter.drawLine(-10, 16, 10, 16)
        painter.setPen(QPen(QColor('#eaf7ff'), 2))
        painter.drawLine(0, 0, 32, 0)
        painter.drawLine(32, 0, 25, -5)
        painter.drawLine(32, 0, 25, 5)
        painter.setPen(Qt.PenStyle.NoPen)
        painter.setBrush(QColor(CYAN))
        painter.drawEllipse(QPointF(0, 0), 3, 3)


class WorldView(QGraphicsView):
    def __init__(self):
        self.world = QGraphicsScene()
        super().__init__(self.world)
        self.setFrameShape(QFrame.Shape.NoFrame)
        self.setRenderHint(QPainter.RenderHint.Antialiasing)
        self.setDragMode(QGraphicsView.DragMode.ScrollHandDrag)
        self.setTransformationAnchor(QGraphicsView.ViewportAnchor.AnchorUnderMouse)
        self.setHorizontalScrollBarPolicy(Qt.ScrollBarPolicy.ScrollBarAlwaysOff)
        self.setVerticalScrollBarPolicy(Qt.ScrollBarPolicy.ScrollBarAlwaysOff)
        self.setSceneRect(-5, -5, 10, 10)
        self.trail_glow = QGraphicsPathItem()
        self.trail_glow.setPen(self.pen('#181b1f', 1))
        self.trail_glow.hide()
        self.world.addItem(self.trail_glow)
        self.trail = QGraphicsPathItem()
        self.trail.setPen(self.pen(CYAN, 2))
        self.world.addItem(self.trail)
        self.start = QGraphicsEllipseItem(-4, -4, 8, 8)
        self.start.setFlag(QGraphicsItem.GraphicsItemFlag.ItemIgnoresTransformations, True)
        self.start.setBrush(QColor('#f0f7ff'))
        self.start.setPen(Qt.PenStyle.NoPen)
        self.start.setZValue(3)
        self.world.addItem(self.start)
        self.obstacle = QGraphicsEllipseItem()
        self.obstacle.setPen(self.pen(AMBER, 2))
        self.obstacle.setBrush(QColor('#64452d'))
        self.obstacle.setZValue(2)
        self.world.addItem(self.obstacle)
        self.obstacle.hide()
        self.robot = RobotGlyph()
        self.world.addItem(self.robot)
        self.robot.hide()
        self.start.hide()
        self.pose = None
        self.poses = []
        self.auto_fit = True
        self.follow = False
        self.setTransform(QTransform().scale(4000, -4000))
        self.setMinimumSize(250, 110)

    @staticmethod
    def pen(color, width):
        value = QPen(QColor(color), width)
        value.setCosmetic(True)
        return value

    def update_state(self, state):
        configs = [e.get('obstacle') for e in state.timeline if e.get('kind') == 'obstacle_config']
        obstacle = configs[-1] if configs else None
        self.obstacle.hide()
        if (
            isinstance(obstacle, dict)
            and all(
                type(obstacle.get(k)) in (int, float) and math.isfinite(obstacle[k])
                for k in ('x', 'y', 'radius')
            )
            and obstacle['radius'] > 0
        ):
            x, y, r = obstacle['x'], obstacle['y'], obstacle['radius']
            self.obstacle.setRect(x - r, y - r, 2 * r, 2 * r)
            self.obstacle.show()
        self.pose = state.pose
        self.poses = state.trajectory[-10000:]
        path = QPainterPath()
        for index, p in enumerate(self.poses):
            if index == 0:
                path.moveTo(p[0], p[1])
            else:
                path.lineTo(p[0], p[1])
        self.trail.setPath(path)
        self.trail_glow.setPath(path)
        self.robot.setVisible(self.pose is not None)
        self.start.setVisible(bool(self.poses))
        if self.poses:
            self.start.setPos(self.poses[0][0], self.poses[0][1])
        if self.pose:
            self.robot.setPos(self.pose[0], self.pose[1])
            self.robot.setRotation(-math.degrees(self.pose[2]))
            if self.follow:
                self.centerOn(self.pose[0], self.pose[1])
        if self.auto_fit:
            self.fit_trajectory()
        self.viewport().update()

    def fit_trajectory(self):
        poses = self.poses or ([[self.pose[0], self.pose[1], 0]] if self.pose else [[0, 0, 0]])
        xs, ys = [p[0] for p in poses], [p[1] for p in poses]
        span_x = max(0.12, max(xs) - min(xs) + 0.07)
        span_y = max(0.08, max(ys) - min(ys) + 0.06)
        scale = max(
            300,
            min(
                40000,
                min(
                    max(1, self.viewport().width() - 80) / span_x,
                    max(1, self.viewport().height() - 75) / span_y,
                ),
            ),
        )
        self.setTransform(QTransform().scale(scale, -scale))
        self.centerOn((min(xs) + max(xs)) / 2, (min(ys) + max(ys)) / 2)
        self.viewport().update()

    def zoom_by(self, factor):
        self.auto_fit = False
        current = abs(self.transform().m11())
        target = min(60000, max(200, current * factor))
        self.scale(target / current, target / current)
        self.viewport().update()

    def wheelEvent(self, event):
        self.zoom_by(1.2 if event.angleDelta().y() > 0 else 1 / 1.2)
        event.accept()

    def resizeEvent(self, event):
        super().resizeEvent(event)
        if self.auto_fit:
            self.fit_trajectory()

    def drawBackground(self, painter, rect):
        painter.fillRect(rect, QColor('#141619'))
        scale = abs(self.transform().m11())
        step = 0.01 if scale > 1800 else 0.05 if scale > 500 else 0.1
        for axis in (0, 1):
            start = math.floor((rect.left() if axis == 0 else rect.top()) / step)
            end = math.ceil((rect.right() if axis == 0 else rect.bottom()) / step)
            for i in range(start, min(end + 1, start + 250)):
                painter.setPen(self.pen('#30343b' if i % 5 == 0 else '#22262c', 1))
                p = i * step
                if axis == 0:
                    painter.drawLine(QPointF(p, rect.top()), QPointF(p, rect.bottom()))
                else:
                    painter.drawLine(QPointF(rect.left(), p), QPointF(rect.right(), p))
        painter.setPen(self.pen('#444c58', 1))
        painter.drawLine(QPointF(0, rect.top()), QPointF(0, rect.bottom()))
        painter.drawLine(QPointF(rect.left(), 0), QPointF(rect.right(), 0))

    def drawForeground(self, painter, rect):
        painter.save()
        painter.resetTransform()
        width, height = self.viewport().width(), self.viewport().height()
        painter.setPen(QColor(MUTED))
        painter.setFont(QFont('DejaVu Sans', 9))
        painter.drawText(18, 26, 'Recorded simulator poses')
        if not self.pose:
            painter.drawText(
                QRectF(0, 0, width, height),
                Qt.AlignmentFlag.AlignCenter,
                'No data at current timestamp',
            )
        else:
            x, y, theta = self.pose
            painter.drawText(
                QRectF(15, height - 50, width - 30, 25),
                Qt.AlignmentFlag.AlignRight,
                f'x {x*100:.3f} cm   y {y*100:.3f} cm   θ {theta:.3f} rad',
            )
        scale = abs(self.transform().m11())
        meters = min(
            (0.001, 0.002, 0.005, 0.01, 0.02, 0.05, 0.1, 0.2), key=lambda m: abs(m * scale - 85)
        )
        pixels = meters * scale
        painter.setPen(QPen(QColor('#9ab6cc'), 2))
        painter.drawLine(QPointF(20, height - 34), QPointF(20 + pixels, height - 34))
        painter.drawLine(QPointF(20, height - 38), QPointF(20, height - 30))
        painter.drawLine(QPointF(20 + pixels, height - 38), QPointF(20 + pixels, height - 30))
        painter.setPen(QColor(MUTED))
        painter.drawText(20, height - 15, f'{meters*100:g} cm  ·  view scale only')
        painter.restore()


class VelocityPlots(QWidget):
    def __init__(self):
        super().__init__()
        layout = QHBoxLayout(self)
        layout.setContentsMargins(0, 0, 0, 0)
        layout.setSpacing(8)
        self.plots = {}
        self.lines = {}
        self.cursors = {}
        for axis, units in (('linear', 'm/s'), ('angular', 'rad/s')):
            plot = pg.PlotWidget()
            plot.setMinimumHeight(110)
            style_plot(plot)
            plot.setLabel('left', axis.capitalize(), units=units)
            plot.setLabel('bottom', 'Capture time', units='s')
            plot.showGrid(x=True, y=True, alpha=0.10)
            plot.setMenuEnabled(False)
            plot.getPlotItem().hideButtons()
            plot.getViewBox().setMouseEnabled(x=True, y=False)
            for key, color in CHANNEL_COLORS.items():
                pen = pg.mkPen(
                    color,
                    width=1.5,
                    style=Qt.PenStyle.DashLine if key == 'commanded' else Qt.PenStyle.SolidLine,
                )
                line = plot.plot(
                    [],
                    [],
                    pen=pen,
                    name={'commanded': 'Commanded', 'approved': 'Approved', 'applied': 'Applied'}[
                        key
                    ],
                )
                line.setClipToView(True)
                self.lines[(axis, key)] = line
            cursor = pg.InfiniteLine(angle=90, movable=False, pen=pg.mkPen('#6e879f', width=1))
            plot.addItem(cursor)
            self.plots[axis] = plot
            self.cursors[axis] = cursor
            frame = DashboardPanel(
                'Velocity telemetry' if axis == 'linear' else 'Angular telemetry'
            )
            for key, color in CHANNEL_COLORS.items():
                frame.header.addWidget(text('— ' + key.capitalize(), 'Muted', color))
            frame.body.addWidget(plot, 1)
            layout.addWidget(frame, 1)

    def update_model(self, model):
        data = model.curves()
        origin = model.origin
        for axis, plot in self.plots.items():
            for key in CHANNEL_COLORS:
                points = data[key][axis][-MAX_POINTS:]
                self.lines[(axis, key)].setData(
                    [(t - origin) / 1e9 for t, v in points], [v for t, v in points]
                )
            ns = model.state.current_ns
            self.cursors[axis].setVisible(ns is not None)
            if ns is not None:
                self.cursors[axis].setPos((ns - origin) / 1e9)
            if model.playback:
                plot.setXRange(0, max(0.1, model.playback.duration), padding=0.01)


class EventModel(QAbstractTableModel):
    HEADERS = ('Cursor', 'Time / s', 'Observed source', 'Event', 'Recorded detail')

    def __init__(self, parent=None):
        super().__init__(parent)
        self.rows = []

    def set_rows(self, rows):
        self.beginResetModel()
        self.rows = rows[-1000:]
        self.endResetModel()

    def rowCount(self, parent=QModelIndex()):
        return 0 if parent.isValid() else len(self.rows)

    def columnCount(self, parent=QModelIndex()):
        return len(self.HEADERS)

    def headerData(self, section, orientation, role=Qt.ItemDataRole.DisplayRole):
        if role == Qt.ItemDataRole.DisplayRole and orientation == Qt.Orientation.Horizontal:
            return self.HEADERS[section]
        return None

    def data(self, index, role=Qt.ItemDataRole.DisplayRole):
        if not index.isValid():
            return None
        row = self.rows[index.row()]
        if role == Qt.ItemDataRole.DisplayRole:
            return str(row[index.column()])
        if role == Qt.ItemDataRole.ToolTipRole:
            return '\n'.join(map(str, row))
        if role == Qt.ItemDataRole.ForegroundRole:
            if row[0] == 'upcoming':
                return QColor('#727985')
            if row[3] in ('qnx_rejection', 'watchdog_timeout', 'authorization_expiry'):
                return QColor(RED)
            if row[3] == 'fault_latch' and row[4] not in ('closed', 'None', ''):
                return QColor(RED)
            if row[3] == 'qnx_approval':
                return QColor(BLUE)
            return QColor('#c8ccd3')
        return None


class SafetyPanel(DashboardPanel):
    def __init__(self):
        super().__init__('Safety Core state', 'At cursor')
        self.body.setSpacing(3)
        self.fields = {}
        grid = QGridLayout()
        grid.setHorizontalSpacing(10)
        grid.setVerticalSpacing(3)
        for row, (name, title) in enumerate(
            (
                ('state', 'QNX state'),
                ('auth', 'Session'),
                ('authorization', 'Authorization'),
                ('watchdog', 'Watchdog'),
                ('latch', 'Fault latch'),
                ('decision', 'Last decision'),
                ('estop', 'Emergency stop'),
            )
        ):
            grid.addWidget(text(title, 'Muted'), row, 0)
            label = ElidedLabel('Not recorded')
            grid.addWidget(label, row, 1)
            self.fields[name] = label
        grid.setColumnStretch(1, 1)
        self.body.addLayout(grid)
        self.body.addWidget(text('Moving QNX watchdog: unverified', 'Muted'))

    def update_model(self, model):
        state = model.state
        status = state.status
        self.fields['state'].setText(str(status.get('qnx_state', 'No live sample')))
        session = str(status.get('session', 'Not recorded'))
        self.fields['auth'].setText(
            str(status.get('authentication', 'Not recorded')) + ' / ' + session
        )
        self.fields['authorization'].setText(str(status.get('authorization', 'Not recorded')))
        self.fields['watchdog'].setText(
            'Host stop: '
            + str(status.get('watchdog_stopped', UNAVAILABLE))
            + ' / QNX: '
            + str(status.get('qnx_watchdog', UNAVAILABLE))
        )
        fault = model.observed_fault
        self.fields['latch'].setText(
            fault
            if fault
            else 'Link: '
            + str(status.get('link_latched', UNAVAILABLE))
            + ' / Memory: '
            + str(status.get('memory_latched', UNAVAILABLE))
        )
        self.fields['latch'].setStyleSheet('color:' + (RED if fault else '#d8d9da') + ';')
        approved = state.approved
        self.fields['decision'].setText(
            str(approved.get('state', UNAVAILABLE))
            + ' / '
            + str(approved.get('fault', UNAVAILABLE))
            if approved
            else 'No live sample'
        )
        estop = model.emergency_stop
        self.fields['estop'].setText(
            str(estop.get('reason', 'observed')) if estop else 'Not recorded'
        )


class ResultPanel(DashboardPanel):
    def __init__(self):
        super().__init__('Capture result', 'Whole capture')
        self.body.setSpacing(3)
        self.outcome = text('Not recorded', 'Badge')
        self.header.addWidget(self.outcome)
        self.distance = text('—', 'BigValue')
        self.distance.setToolTip('Net displacement from recorded simulator poses')
        displacement = QHBoxLayout()
        displacement.addWidget(text('Displacement', 'Muted'))
        displacement.addStretch()
        displacement.addWidget(self.distance)
        self.body.addLayout(displacement)
        grid = QGridLayout()
        grid.setVerticalSpacing(2)
        self.rows = {}
        for row, (key, title) in enumerate(
            (
                ('velocity', 'Final v / ω'),
                ('lease', 'Lease revoked'),
                ('gate', 'Host gate closed'),
                ('cleanup', 'Guest cleanup'),
            )
        ):
            grid.addWidget(text(title, 'Muted'), row, 0)
            label = ElidedLabel('Not recorded')
            grid.addWidget(label, row, 1)
            self.rows[key] = label
        grid.setColumnStretch(1, 1)
        self.body.addLayout(grid)

    def update_model(self, model):
        data = model.observed_summary()
        outcome = (
            'PASS'
            if data['outcome'] is True
            else 'FAIL' if data['outcome'] is False else 'Not recorded'
        )
        self.outcome.setText(
            ('HOST ' if model.state.status.get('validation_environment') == 'host-captured' else '')
            + outcome
        )
        verified = (
            data['outcome'] is True
            and all(
                data[k] is True for k in ('lease_revoked', 'host_gate_closed', 'cleanup_verified')
            )
            and data['final_velocity'] == [0, 0]
        )
        semantic(
            self.outcome,
            (
                'pass'
                if verified
                else 'fail' if outcome == 'FAIL' else 'warning' if outcome == 'PASS' else 'neutral'
            ),
        )
        self.distance.setText(
            f'{data["displacement"]*100:.3f} cm'
            if data['displacement'] is not None
            else 'No recorded pose'
        )
        final = data['final_velocity']
        self.rows['velocity'].setText(
            f'{final[0]:.3f} m/s / {final[1]:.3f} rad/s' if final is not None else 'Not recorded'
        )
        for key, source in (
            ('lease', 'lease_revoked'),
            ('gate', 'host_gate_closed'),
            ('cleanup', 'cleanup_verified'),
        ):
            value = data[source]
            self.rows[key].setText(
                'Verified'
                if value is True
                else 'Not verified' if value is False else 'Not recorded'
            )
            self.rows[key].setStyleSheet(
                'color:' + (GREEN if value is True else AMBER if value is False else MUTED) + ';'
            )


class SimulationConfirmation(QDialog):
    """Closing/rejecting creates no consent. Only the explicit action accepts."""

    def __init__(self, parent=None, scenario="normal"):
        super().__init__(parent)
        self.setWindowTitle('Authorize simulation-only scenario')
        self.setMinimumWidth(510)
        self.setStyleSheet('QDialog { background: #181b1f; }')
        self.setWindowModality(Qt.WindowModality.ApplicationModal)
        layout = QVBoxLayout(self)
        layout.setContentsMargins(26, 24, 26, 24)
        layout.setSpacing(18)
        layout.addWidget(text('AUTHORIZE ONE SIMULATION', 'PageTitle', CYAN))
        description = text(
            SCENARIOS[scenario]
            + ' · scheduled safety scenario\n\nMaximum motion authorization: 2 seconds\nLinear velocity: ≤ 0.05 m/s\nAngular velocity: ≤ 0.10 rad/s\n\nIN-MEMORY SIMULATION ONLY\nPHYSICAL OUTPUT PROHIBITED'
        )
        description.setWordWrap(True)
        layout.addWidget(description)
        if scenario == 'overspeed':
            layout.addWidget(
                text('Invalid 0.6 m/s demand tests rejection; applied output remains capped.')
            )
        if scenario in ('emergency_stop', 'obstacle'):
            detail = text(
                'Linux triggers an authenticated health inhibit. QNX enforces the protective stop (Timeout). No dedicated E-stop protocol or independent QNX obstacle sensing.',
                'Muted',
            )
            detail.setWordWrap(True)
            layout.addWidget(detail)
        note = text(
            'Confirmation applies to this run only; delivery to the runner expires after 45 seconds. Existing preparation, authenticated QNX approval, watchdogs and cleanup remain enforced. Pausing or closing the viewer is not an emergency stop.',
            'Muted',
        )
        note.setWordWrap(True)
        layout.addWidget(note)
        buttons = QDialogButtonBox()
        cancel = buttons.addButton('Cancel', QDialogButtonBox.ButtonRole.RejectRole)
        confirm = buttons.addButton('Confirm && Run', QDialogButtonBox.ButtonRole.AcceptRole)
        confirm.setObjectName('Run')
        confirm.setAutoDefault(False)
        confirm.setDefault(False)
        cancel.setDefault(True)
        buttons.accepted.connect(self.accept)
        buttons.rejected.connect(self.reject)
        layout.addWidget(buttons)


class Dashboard(QMainWindow):
    capture_loaded = __import__('PySide6.QtCore', fromlist=['Signal']).Signal()

    def __init__(self, recording=None, build=None, at_end=False, offline_only=False):
        super().__init__()
        self.model = DashboardModel()
        self.build = build or os.environ.get(
            'NEUROSHIELD_SIM_BUILD_DIR', str(Path.home() / '.cache/neuroshield-build/phase2b/qnx')
        )
        self.confirming = False
        self.step = "Ready"
        self.run_failure = None
        self.offline_only = offline_only
        self.jobs = []
        self.run_job = None
        self.load_job = None
        self._last_tick = time.monotonic()
        self._last_plot = 0.0
        self._rows_key = None
        self._setting_cursor = False
        self.setWindowTitle('NeuroShield RT · Robotics Safety Console')
        self.resize(1366, 768)
        self.setMinimumSize(1050, 720)
        self.setStyleSheet(Path(__file__).with_name('qt_dashboard.qss').read_text())
        central = QWidget()
        central.setObjectName('Root')
        self.setCentralWidget(central)
        shell = QHBoxLayout(central)
        shell.setContentsMargins(0, 0, 0, 0)
        shell.setSpacing(0)
        rail = QFrame()
        rail.setObjectName('Rail')
        rail.setFixedWidth(152)
        rail_layout = QVBoxLayout(rail)
        rail_layout.setContentsMargins(8, 16, 8, 12)
        rail_layout.setSpacing(4)
        rail_layout.addWidget(text('NeuroShield', 'PanelTitle'))
        rail_layout.addWidget(text('Robotics observability', 'Muted'))
        rail_layout.addSpacing(22)
        self.nav = []
        for index, (name, key) in enumerate(
            (
                ('Simulation', 'simulation'),
                ('Telemetry', 'telemetry'),
                ('Safety Events', 'events'),
                ('Recordings', 'recordings'),
                ('Analysis', 'telemetry'),
            )
        ):
            button = QPushButton(name)
            button.setObjectName('Nav')
            button.setIcon(icon(key))
            button.setIconSize(QSize(16, 16))
            button.clicked.connect(lambda checked=False, n=index: self.navigate(n))
            rail_layout.addWidget(button)
            self.nav.append((button, key))
        rail_layout.addStretch()
        rail_layout.addWidget(text('Local workstation', 'Muted'))
        note = text('Simulation evidence\nNo physical actuation', 'Muted')
        note.setWordWrap(True)
        rail_layout.addWidget(note)
        shell.addWidget(rail)
        content = QWidget()
        body = QVBoxLayout(content)
        body.setContentsMargins(12, 10, 12, 10)
        body.setSpacing(7)
        shell.addWidget(content, 1)
        header = QHBoxLayout()
        header.setSpacing(9)
        header.addWidget(text('NeuroShield RT', 'Brand'))
        self.mode_badge = text('OFFLINE', 'Badge')
        header.addWidget(self.mode_badge)
        self.run_label = ElidedLabel('Run: no capture')
        self.run_label.setObjectName('Muted')
        header.addWidget(self.run_label, 1)
        self.connection = text('QNX: not observed', 'Muted')
        header.addWidget(self.connection)
        self.scenario_badge = text('No capture', 'Badge')
        header.addWidget(self.scenario_badge)
        self.scenario_selector = QComboBox()
        self.scenario_selector.setToolTip(
            'Scenario for an explicitly authorized simulation request; independent of Analysis filters'
        )
        for key, label in SCENARIOS.items():
            self.scenario_selector.addItem(label, key)
        self.scenario_selector.setMaximumWidth(155)
        header.addWidget(self.scenario_selector)
        self.run_button = QPushButton('Run simulation')
        self.run_button.setObjectName('Run')
        self.run_button.setIcon(icon('run', BLUE))
        self.run_button.clicked.connect(self.request_run)
        header.addWidget(self.run_button)
        body.addLayout(header)
        variables = QFrame()
        variables.setObjectName('Variables')
        self.variable_bar = variables
        row = QHBoxLayout(variables)
        row.setContentsMargins(8, 5, 8, 5)
        row.setSpacing(7)
        row.addWidget(text('Analysis', 'Muted'))
        self.analysis_scenario = QComboBox()
        self.analysis_version = QComboBox()
        self.analysis_run = QComboBox()
        for label, combo, width in [
            ('Scenario', self.analysis_scenario, 145),
            ('Version', self.analysis_version, 110),
            ('Run', self.analysis_run, 170),
        ]:
            row.addWidget(text(label, 'Muted'))
            combo.setMinimumWidth(65)
            combo.setMaximumWidth(width)
            combo.setSizeAdjustPolicy(
                QComboBox.SizeAdjustPolicy.AdjustToMinimumContentsLengthWithIcon
            )
            combo.setMinimumContentsLength(7)
            row.addWidget(combo)
            combo.setToolTip(
                'Filters the verified Analysis dataset; does not change Simulation playback'
            )
        row.addWidget(text('Speed', 'Muted'))
        self.speed = QComboBox()
        self.speed.addItems(['0.25×', '0.5×', '1×', '2×', '4×'])
        self.speed.setCurrentIndex(1)
        self.speed.setFixedWidth(75)
        self.speed.setToolTip(
            'Playback speed only; recorded timestamps and analysis measurements are unchanged'
        )
        self.speed.currentIndexChanged.connect(self.change_speed)
        row.addWidget(self.speed)
        self.search = QLineEdit()
        self.search.setPlaceholderText('Filter events, recordings, metrics')
        self.search.setClearButtonEnabled(True)
        row.addWidget(self.search, 1)
        body.addWidget(variables)
        self.notice = ElidedLabel('Playback only · no live sample · physical output prohibited')
        self.notice.setObjectName('Muted')
        body.addWidget(self.notice)
        self.sample_strip = QWidget()
        cards = QHBoxLayout(self.sample_strip)
        cards.setContentsMargins(0, 0, 0, 0)
        cards.setSpacing(7)
        self.cards = {}
        for key, title, subtitle in (
            ('commanded', 'Commanded', 'Linux controller request'),
            ('approved', 'Approved', 'Authenticated QNX output'),
            ('applied', 'Applied', 'SimulationRobot velocity'),
        ):
            card = ChannelCard(title, CHANNEL_COLORS[key], subtitle)
            cards.addWidget(card, 1)
            self.cards[key] = card
        body.addWidget(self.sample_strip)
        self.stack = QStackedWidget()
        body.addWidget(self.stack, 1)
        simulation = QWidget()
        sim_layout = QVBoxLayout(simulation)
        sim_layout.setContentsMargins(0, 0, 0, 0)
        vertical = QSplitter(Qt.Orientation.Vertical)
        vertical.setHandleWidth(5)
        sim_layout.addWidget(vertical)
        top = QSplitter(Qt.Orientation.Horizontal)
        top.setHandleWidth(7)
        top.setChildrenCollapsible(False)
        field = DashboardPanel('AMR field view', 'Recorded poses')
        field_layout = field.body
        toolbar = field.header
        self.follow = QCheckBox('Follow robot')
        self.follow.toggled.connect(self.set_follow)
        toolbar.addWidget(self.follow)
        for title, action in (
            ('−', lambda: self.world_view.zoom_by(1 / 1.25)),
            ('+', lambda: self.world_view.zoom_by(1.25)),
            ('Fit', self.fit_world),
        ):
            button = QPushButton(title)
            button.setFixedHeight(29)
            button.clicked.connect(action)
            toolbar.addWidget(button)
        self.world_view = WorldView()
        field_layout.addWidget(self.world_view, 1)
        field_layout.addWidget(
            text('Recorded trajectory · simulator pose · measured heading', 'Muted')
        )
        top.addWidget(field)
        right = QScrollArea()
        right.setWidgetResizable(True)
        right.setMinimumWidth(300)
        right.setMaximumWidth(340)
        right.setHorizontalScrollBarPolicy(Qt.ScrollBarPolicy.ScrollBarAlwaysOff)
        right_content = QWidget()
        right_content.setStyleSheet('background:transparent;')
        right_layout = QVBoxLayout(right_content)
        right_layout.setContentsMargins(0, 0, 0, 0)
        right_layout.setSpacing(7)
        self.safety = SafetyPanel()
        self.results = ResultPanel()
        right_layout.addWidget(self.results)
        right_layout.addWidget(self.safety)
        right_layout.addStretch()
        right.setWidget(right_content)
        top.addWidget(right)
        top.setSizes([820, 290])
        top.setStretchFactor(0, 4)
        top.setStretchFactor(1, 1)
        vertical.addWidget(top)
        analysis = QWidget()
        analysis_layout = QVBoxLayout(analysis)
        analysis_layout.setContentsMargins(0, 0, 0, 0)
        analysis_layout.setSpacing(0)
        self.tabs = QTabWidget()
        analysis_layout.addWidget(self.tabs)
        velocity_page = QWidget()
        velocity_layout = QVBoxLayout(velocity_page)
        velocity_layout.setContentsMargins(0, 3, 0, 0)
        velocity_layout.setSpacing(3)
        self.plots = VelocityPlots()
        velocity_layout.addWidget(self.plots)
        velocity_layout.addWidget(
            text(
                'Measured samples · entire capture · cursor follows playback · missing channels are not synthesized',
                'Muted',
            )
        )
        self.tabs.addTab(velocity_page, 'Telemetry')
        self.event_model = EventModel(self)
        self.event_proxy = QSortFilterProxyModel(self)
        self.event_proxy.setSourceModel(self.event_model)
        self.event_proxy.setFilterKeyColumn(-1)
        self.event_proxy.setFilterCaseSensitivity(Qt.CaseSensitivity.CaseInsensitive)
        self.timeline = self.make_event_table()
        self.tabs.addTab(self.timeline, 'Safety events')
        vertical.addWidget(analysis)
        vertical.setSizes([330, 180])
        vertical.setStretchFactor(0, 3)
        vertical.setStretchFactor(1, 1)
        self.stack.addWidget(simulation)
        telemetry_page = panel()
        layout = QVBoxLayout(telemetry_page)
        layout.setContentsMargins(10, 8, 10, 8)
        layout.addWidget(text('Telemetry', 'PageTitle'))
        layout.addWidget(
            text(
                'Independent requested, authenticated approved, and consumed simulator samples. No channel is reconstructed from another.',
                'Muted',
            )
        )
        self.expanded_plots = VelocityPlots()
        layout.addWidget(self.expanded_plots, 1)
        self.telemetry_info = text(UNAVAILABLE, 'Muted')
        layout.addWidget(self.telemetry_info)
        self.stack.addWidget(telemetry_page)
        event_page = panel()
        layout = QVBoxLayout(event_page)
        layout.setContentsMargins(10, 8, 10, 8)
        layout.addWidget(text('Safety events', 'PageTitle'))
        layout.addWidget(
            text(
                'Recorded origins and Linux receipt/owner timestamps. Upcoming rows have not occurred at the cursor. No inferred E-stop events.',
                'Muted',
            )
        )
        self.full_timeline = self.make_event_table()
        layout.addWidget(self.full_timeline, 1)
        self.event_detail = QPlainTextEdit()
        self.event_detail.setReadOnly(True)
        self.event_detail.setPlaceholderText('Select an event to inspect its recorded fields.')
        self.event_detail.setMaximumHeight(100)
        layout.addWidget(self.event_detail)
        self.full_timeline.selectionModel().currentChanged.connect(self.inspect_event)
        self.stack.addWidget(event_page)
        recording_page = panel()
        layout = QVBoxLayout(recording_page)
        layout.setContentsMargins(10, 8, 10, 8)
        layout.addWidget(text('Recordings', 'PageTitle'))
        layout.addWidget(
            text(
                'Open existing telemetry or runner results. Reading a recording never opens the QNX command channel.',
                'Muted',
            )
        )
        tools_row = QHBoxLayout()
        open_button = QPushButton('Open capture…')
        open_button.setIcon(icon('open'))
        open_button.clicked.connect(self.choose_capture)
        tools_row.addWidget(open_button)
        refresh = QPushButton('Refresh list')
        refresh.clicked.connect(self.refresh_recordings)
        tools_row.addWidget(refresh)
        tools_row.addStretch()
        layout.addLayout(tools_row)
        self.recordings_table = QTableView()
        self.recordings_table.setAlternatingRowColors(True)
        self.recordings_model = __import__(
            'PySide6.QtGui', fromlist=['QStandardItemModel']
        ).QStandardItemModel(0, 3, self)
        self.recordings_model.setHorizontalHeaderLabels(
            ['Recorded file', 'Size', 'Local file time']
        )
        self.recordings_proxy = QSortFilterProxyModel(self)
        self.recordings_proxy.setSourceModel(self.recordings_model)
        self.recordings_proxy.setFilterKeyColumn(-1)
        self.recordings_proxy.setFilterCaseSensitivity(Qt.CaseSensitivity.CaseInsensitive)
        self.recordings_table.setModel(self.recordings_proxy)
        self.recordings_table.horizontalHeader().setSectionResizeMode(
            0, QHeaderView.ResizeMode.Stretch
        )
        self.recordings_table.setShowGrid(False)
        self.recordings_table.horizontalHeader().setDefaultAlignment(
            Qt.AlignmentFlag.AlignLeft | Qt.AlignmentFlag.AlignVCenter
        )
        self.recordings_table.setSelectionBehavior(QTableView.SelectionBehavior.SelectRows)
        self.recordings_table.setEditTriggers(QTableView.EditTrigger.NoEditTriggers)
        self.recordings_table.verticalHeader().hide()
        self.recordings_table.verticalHeader().setDefaultSectionSize(26)
        self.recordings_table.doubleClicked.connect(self.open_recording_row)
        layout.addWidget(self.recordings_table, 1)
        self.recording_paths = []
        self.stack.addWidget(recording_page)
        from monitoring.analysis_page import AnalysisPage

        self.analysis_page = AnalysisPage()
        self.analysis_page.selector.hide()
        self.stack.addWidget(self.analysis_page)
        self.setup_evidence_filters()
        self.search.textChanged.connect(self.apply_text_filter)
        footer = QFrame()
        footer.setObjectName('Footer')
        transport = QHBoxLayout(footer)
        transport.setContentsMargins(8, 5, 8, 5)
        transport.setSpacing(8)
        self.play_button = QPushButton('Play')
        self.play_button.setIcon(icon('play'))
        self.play_button.clicked.connect(self.toggle_play)
        transport.addWidget(self.play_button)
        self.transport_scope = ElidedLabel('Playback: no recording')
        self.transport_scope.setObjectName('Muted')
        self.transport_scope.setMinimumWidth(125)
        self.transport_scope.setMaximumWidth(170)
        transport.addWidget(self.transport_scope)
        self.cursor = QSlider(Qt.Orientation.Horizontal)
        self.cursor.setRange(0, 10000)
        self.cursor.valueChanged.connect(self.seek)
        transport.addWidget(self.cursor, 1)
        self.time_label = text('0.00 / 0.00 s', 'Muted')
        self.time_label.setMinimumWidth(105)
        transport.addWidget(self.time_label)
        self.recording_combo = QComboBox()
        self.recording_combo.setMinimumWidth(150)
        self.recording_combo.setMaximumWidth(245)
        self.recording_combo.setSizeAdjustPolicy(
            QComboBox.SizeAdjustPolicy.AdjustToMinimumContentsLengthWithIcon
        )
        self.recording_combo.setMinimumContentsLength(13)
        self.recording_combo.activated.connect(self.select_recording)
        transport.addWidget(self.recording_combo)
        open_small = QToolButton()
        open_small.setIcon(icon('open'))
        open_small.setToolTip('Open a recording')
        open_small.clicked.connect(self.choose_capture)
        transport.addWidget(open_small)
        self.error_box = QPlainTextEdit()
        self.error_box.setReadOnly(True)
        self.error_box.setMaximumHeight(120)
        self.error_box.hide()
        body.addWidget(self.error_box)
        body.addWidget(footer)
        self.timer = QTimer(self)
        self.timer.timeout.connect(self.tick)
        self.timer.start(33)
        self.tabs.currentChanged.connect(lambda _: self.render(force=True))
        self.refresh_recordings()
        self.navigate(0)
        self.update_controls()
        self.render(force=True)
        if recording and Path(recording).is_file():
            self.load_capture(recording, at_end)

    def setup_evidence_filters(self):
        data = getattr(self.analysis_page, 'data', None)
        self.analysis_scenario.addItem('All scenarios', '')
        if data:
            for key in dict.fromkeys(r['scenario'] for r in data['runs']):
                self.analysis_scenario.addItem(SCENARIOS.get(key, key), key)
        self.analysis_version.addItem('All versions', '')
        if data:
            for key in dict.fromkeys(r['version'] for r in data['runs']):
                self.analysis_version.addItem(key, key)
            for index, r in enumerate(data['runs']):
                self.analysis_run.addItem(str(r['run_id'])[:12], index)
                self.analysis_run.setItemData(index, r['run_id'], Qt.ItemDataRole.ToolTipRole)
        self.analysis_scenario.currentIndexChanged.connect(self.filter_evidence)
        self.analysis_version.currentIndexChanged.connect(self.filter_evidence)
        self.analysis_run.currentIndexChanged.connect(self.select_evidence_run)
        self.analysis_page.selector.currentIndexChanged.connect(self.sync_evidence_context)

    def sync_evidence_context(self, index):
        match = self.analysis_run.findData(index)
        if match < 0:
            self.analysis_scenario.blockSignals(True)
            self.analysis_scenario.setCurrentIndex(0)
            self.analysis_scenario.blockSignals(False)
            self.analysis_version.blockSignals(True)
            self.analysis_version.clear()
            self.analysis_version.addItem('All versions', '')
            for key in dict.fromkeys(r['version'] for r in self.analysis_page.data['runs']):
                self.analysis_version.addItem(key, key)
            self.analysis_version.blockSignals(False)
            self.filter_evidence()
        else:
            self.analysis_run.blockSignals(True)
            self.analysis_run.setCurrentIndex(match)
            self.analysis_run.blockSignals(False)
        self.render_context()

    def filter_evidence(self):
        data = getattr(self.analysis_page, 'data', None)
        if not data:
            return
        scenario = self.analysis_scenario.currentData()
        version = self.analysis_version.currentData()
        if self.sender() is self.analysis_scenario:
            self.analysis_version.blockSignals(True)
            self.analysis_version.clear()
            self.analysis_version.addItem('All versions', '')
            for key in dict.fromkeys(
                r['version'] for r in data['runs'] if not scenario or r['scenario'] == scenario
            ):
                self.analysis_version.addItem(key, key)
            self.analysis_version.blockSignals(False)
            version = ''
        selected = self.analysis_page.selector.currentIndex()
        self.analysis_run.blockSignals(True)
        self.analysis_run.clear()
        for index, r in enumerate(data['runs']):
            if (not scenario or r['scenario'] == scenario) and (
                not version or r['version'] == version
            ):
                self.analysis_run.addItem(str(r['run_id'])[:12], index)
                self.analysis_run.setItemData(
                    self.analysis_run.count() - 1, r['run_id'], Qt.ItemDataRole.ToolTipRole
                )
        keep = self.analysis_run.findData(selected)
        self.analysis_run.setCurrentIndex(keep if keep >= 0 else 0)
        self.analysis_run.blockSignals(False)
        self.select_evidence_run()

    def select_evidence_run(self):
        index = self.analysis_run.currentData()
        if index is not None:
            self.analysis_page.selector.setCurrentIndex(index)
            self.analysis_page.filter_text(self.search.text())
            self.render(force=True)

    def apply_text_filter(self, value):
        self.event_proxy.setFilterFixedString(value)
        self.recordings_proxy.setFilterFixedString(value)
        self.analysis_page.filter_text(value)

    def render_context(self):
        if self.stack.currentIndex() == 4 and getattr(self.analysis_page, 'data', None):
            r = self.analysis_page.data['runs'][self.analysis_page.selector.currentIndex()]
            self.run_label.setText('Run ' + str(r['run_id'])[:12] + ' · ' + r['version'])
            self.run_label.setToolTip(str(r['run_id']) + '\n' + r['evidence'])
            self.mode_badge.setText('ANALYSIS')
            semantic(self.mode_badge, 'info')
            self.scenario_badge.setText(r['status'] + ' · recorded')
            semantic(self.scenario_badge, 'pass' if 'PASS' in r['status'] else 'warning')
            self.connection.setText('QNX source: recorded')
            self.notice.setText(
                'Offline analysis · '
                + r['scenario']
                + ' / '
                + r['version']
                + ' · transport below controls the separate playback recording'
            )
        else:
            self.notice.setText(
                getattr(
                    self,
                    '_notice_message',
                    'Playback only · no live sample · physical output prohibited',
                )
            )
            session = self.model.state.status.get('session')
            self.run_label.setText(
                'Run ' + str(session)[:16]
                if session
                else 'Run ' + self.model.path.stem[:22] if self.model.path else 'Run: no capture'
            )
            self.run_label.setToolTip(str(session or self.model.path or 'No capture'))

    def make_event_table(self):
        table = QTableView()
        table.setModel(self.event_proxy)
        table.setAlternatingRowColors(True)
        table.setSelectionBehavior(QTableView.SelectionBehavior.SelectRows)
        table.setEditTriggers(QTableView.EditTrigger.NoEditTriggers)
        table.horizontalHeader().setDefaultAlignment(
            Qt.AlignmentFlag.AlignLeft | Qt.AlignmentFlag.AlignVCenter
        )
        table.verticalHeader().hide()
        table.verticalHeader().setDefaultSectionSize(25)
        table.setShowGrid(False)
        table.setWordWrap(False)
        table.horizontalHeader().setSectionResizeMode(4, QHeaderView.ResizeMode.Stretch)
        for index, width in enumerate((74, 78, 185, 160)):
            table.setColumnWidth(index, width)
        table.setHorizontalScrollMode(QTableView.ScrollMode.ScrollPerPixel)
        return table

    def track(self, job, kind):
        self.jobs.append(job)

        def done():
            if job in self.jobs:
                self.jobs.remove(job)
            if kind == 'run' and self.run_job is job:
                self.run_job = None
                if self.model.active:
                    self.model.finish_live()
            if kind == 'load' and self.load_job is job:
                self.load_job = None
            job.deleteLater()
            self.update_controls()

        job.finished.connect(done)
        job.start()
        self.update_controls()

    @Slot(int)
    def navigate(self, index):
        self.stack.setCurrentIndex(index)
        self.sample_strip.setVisible(index != 4)
        for combo in (self.analysis_scenario, self.analysis_version, self.analysis_run):
            combo.setEnabled(index == 4 and bool(getattr(self.analysis_page, 'data', None)))
        for n, (button, key) in enumerate(self.nav):
            button.setProperty('active', n == index)
            button.setIcon(icon(key, BLUE if n == index else MUTED))
            button.style().unpolish(button)
            button.style().polish(button)
        self.render(force=True)

    def set_follow(self, enabled):
        self.world_view.follow = enabled
        if enabled:
            self.world_view.auto_fit = False
            if self.model.state.pose:
                self.world_view.centerOn(*self.model.state.pose[:2])

    def fit_world(self):
        self.follow.setChecked(False)
        self.world_view.auto_fit = True
        self.world_view.fit_trajectory()

    def refresh_recordings(self):
        self.recording_paths = recording_paths()
        self.recording_combo.blockSignals(True)
        self.recording_combo.clear()
        self.recordings_model.removeRows(0, self.recordings_model.rowCount())
        Item = __import__('PySide6.QtGui', fromlist=['QStandardItem']).QStandardItem
        for path in self.recording_paths:
            self.recording_combo.addItem(path.name, str(path))
            self.recording_combo.setItemData(
                self.recording_combo.count() - 1, str(path), Qt.ItemDataRole.ToolTipRole
            )
            info = path.stat()
            row = [
                Item(path.name),
                Item(f'{info.st_size/1024:.1f} KiB'),
                Item(time.strftime('%Y-%m-%d %H:%M:%S', time.localtime(info.st_mtime))),
            ]
            row[0].setToolTip(str(path))
            self.recordings_model.appendRow(row)
        self.recording_combo.blockSignals(False)

    @Slot(int)
    def select_recording(self, index):
        if not self.model.active:
            path = self.recording_combo.itemData(index)
            if path:
                self.load_capture(path)

    def open_recording_row(self, index):
        if index.isValid() and not self.model.active:
            self.load_capture(self.recording_paths[self.recordings_proxy.mapToSource(index).row()])

    def choose_capture(self):
        if self.jobs:
            return
        path, _ = QFileDialog.getOpenFileName(
            self, 'Open recorded telemetry', str(STATE), 'Simulation capture (*.json *.jsonl)'
        )
        if path:
            self.load_capture(path)

    def load_capture(self, path, at_end=False):
        if self.model.active or self.jobs:
            self.notify('Wait for the current supervised request to finish.')
            return
        self.load_job = CaptureTask(path, at_end, self)
        self.load_job.loaded.connect(self.on_loaded, Qt.ConnectionType.QueuedConnection)
        self.load_job.failed.connect(self.on_load_error, Qt.ConnectionType.QueuedConnection)
        self.track(self.load_job, 'load')
        self.notify('Reading capture…', warning=False)

    @Slot(object, object, str, bool)
    def on_loaded(self, events, result, path, at_end):
        try:
            self.model.load(events, result, path, at_end)
            found = self.recording_combo.findData(str(path))
            if found < 0:
                self.recording_combo.addItem(Path(path).name, str(path))
                found = self.recording_combo.count() - 1
            self.recording_combo.setCurrentIndex(found)
            self.speed.setCurrentIndex(1)
            self._rows_key = None
            self.notify(
                self.run_failure
                or ('Playback-only run · ' + Path(path).name + ' · no live validation'),
                warning=bool(self.run_failure),
            )
            self.render(force=True)
            self.capture_loaded.emit()
        except Exception as exc:
            self.on_load_error(str(exc))

    @Slot(str)
    def on_load_error(self, message):
        self.notify('Capture unavailable: ' + message)

    def notify(self, message, warning=True):
        if warning and (len(message) > 250 or message.startswith('NO-GO')):
            self.error_box.setPlainText(message)
            self.error_box.show()
        display = (
            message if len(message) < 250 else message.splitlines()[0][:220] + ' · details below'
        )
        self._notice_message = display
        self.notice.setText(display)
        self.notice.setStyleSheet('color: ' + (AMBER if warning else MUTED) + ';')
        self.notice.setToolTip(message)

    def request_run(self):
        if self.offline_only:
            self.notify('This screenshot/replay-only instance cannot request a scenario.')
            return
        if self.jobs or self.model.active or self.confirming:
            return
        self.confirming = True
        self.update_controls()
        try:
            scenario = self.scenario_selector.currentData()
            dialog = SimulationConfirmation(self, scenario)
            if dialog.exec() != QDialog.DialogCode.Accepted:
                return
            # A fresh, specific destination and one-use consent exist only after Confirm.
            target = STATE / 'phase3a' / 'telemetry' / ('run-' + secrets.token_hex(16) + '.jsonl')
            consent = GuiConsent(self.build, target, scenario=scenario)
            self.run_job = ScenarioTask(self.build, target, consent, self)
            self.run_job.requested.connect(self.on_requested, Qt.ConnectionType.QueuedConnection)
            self.run_job.batch.connect(self.on_batch, Qt.ConnectionType.QueuedConnection)
            self.run_job.notice.connect(self.on_progress, Qt.ConnectionType.QueuedConnection)
            self.run_job.failed.connect(self.on_run_error, Qt.ConnectionType.QueuedConnection)
            self.run_job.completed.connect(self.on_completed, Qt.ConnectionType.QueuedConnection)
            self.track(self.run_job, 'run')
            self.run_failure = None
            self.error_box.clear()
            self.error_box.hide()
            self.on_progress('Preparing')
        finally:
            self.confirming = False
            self.update_controls()

    @Slot(str)
    def on_progress(self, message):
        if message in ('Preparing', 'Connecting', 'Running', 'Stopping', 'Verifying', 'Completed'):
            self.step = message
        self.notify('Scenario · ' + message, warning=message.startswith('NO-GO'))

    @Slot(str)
    def on_requested(self, path):
        self.model.begin_live(path)
        self._rows_key = None
        self.render(force=True)

    @Slot(object)
    def on_batch(self, events):
        try:
            self.model.ingest(events)
            kinds = {e.get('kind') for e in events}
            if 'run_complete' in kinds:
                self.on_progress('Verifying')
            elif kinds & {
                'controlled_stop',
                'authorization_revoked',
                'authorization_expired',
            } or any(e.get('phase') == 'stopped' for e in events):
                self.on_progress('Stopping')
            elif 'authorization_active' in kinds:
                self.on_progress('Running')
        except Exception as exc:
            self.notify('Observation rejected; runner is unchanged: ' + str(exc))

    @Slot(str)
    def on_run_error(self, message):
        self.model.finish_live()
        self.step = 'NO-GO'
        self.run_failure = 'NO-GO: ' + message
        self.notify(self.run_failure)

    @Slot(int, str)
    def on_completed(self, code, path):
        if code:
            log = Path(path).with_suffix('.console.log')
            try:
                with log.open('rb') as stream:
                    stream.seek(0, 2)
                    stream.seek(max(0, stream.tell() - 3500))
                    detail = stream.read().decode(errors='replace')
            except OSError:
                detail = 'Console log unavailable: ' + str(log)
            self.run_failure = 'NO-GO: runner failed; no automatic retry. ' + detail
        self.model.finish_live()
        self.step = 'Completed' if code == 0 else 'NO-GO'
        self.notify(
            self.run_failure or f'{self.step}: runner exited {code}; reviewing recorded outcome.',
            warning=code != 0,
        )

        # finished is queued after completed. Wait until the worker is retired.
        def load_after_finish():
            if self.jobs:
                QTimer.singleShot(30, load_after_finish)
            elif Path(path).is_file():
                self.refresh_recordings()
                self.load_capture(path, at_end=True)
            else:
                self.notify(
                    'NO-GO: no telemetry capture; inspect '
                    + str(Path(path).with_suffix('.console.log'))
                )

        QTimer.singleShot(30, load_after_finish)

    def toggle_play(self):
        if self.model.active:
            self.model.toggle_pause()
        elif self.model.playback:
            playback = self.model.playback
            if playback.index == len(playback.events):
                self.model.seek(0)
            self.model.toggle_pause()
        self.render(force=True)

    @Slot(int)
    def change_speed(self, index):
        if not self.model.active:
            self.model.set_speed((0.25, 0.5, 1.0, 2.0, 4.0)[index])

    @Slot(int)
    def seek(self, value):
        if self._setting_cursor or self.model.active or not self.model.playback:
            return
        self.model.seek(self.model.playback.duration * value / 10000)
        self.render(force=True)

    def inspect_event(self, index, previous=QModelIndex()):
        if index.isValid():
            self.event_detail.setPlainText(
                '\n'.join(
                    map(str, self.event_model.rows[self.event_proxy.mapToSource(index).row()])
                )
            )

    def update_controls(self):
        busy = bool(self.jobs) or self.model.active or self.confirming
        self.run_button.setEnabled(not busy and not self.offline_only)
        self.scenario_selector.setEnabled(not busy and not self.offline_only)
        self.recording_combo.setEnabled(not busy)
        self.recordings_table.setEnabled(not busy)
        self.cursor.setEnabled(not busy and self.model.playback is not None)
        self.speed.setEnabled(not busy and self.model.playback is not None)
        self.play_button.setEnabled(self.model.active or self.model.playback is not None)

    def tick(self):
        now = time.monotonic()
        self.model.advance(now - self._last_tick)
        self._last_tick = now
        self.render()
        self.update_controls()

    def render(self, force=False):
        model = self.model
        mode = model.mode
        self.mode_badge.setText(mode + (' · VIEW PAUSED' if model.view_paused else ''))
        semantic(self.mode_badge, 'info' if mode in ('LIVE', 'PLAYBACK') else 'neutral')
        self.scenario_badge.setText(
            self.step.upper()
            if self.jobs or self.step == 'NO-GO'
            else SCENARIOS.get(model.state.status.get('scenario'), 'Recording')
            + ' · '
            + model.scenario
        )
        actual_fault = model.observed_fault
        semantic(
            self.scenario_badge,
            'fail' if actual_fault else 'pass' if model.scenario == 'PASS' else 'neutral',
        )
        self.connection.setText(
            'QNX source: host capture'
            if model.state.status.get('validation_environment') == 'host-captured'
            else (
                'QNX source: recorded'
                if mode == 'PLAYBACK'
                else 'QNX: observed output' if model.state.approved else 'QNX: no live sample'
            )
        )
        self.render_context()
        self.transport_scope.setText(
            'Playback: ' + SCENARIOS.get(model.state.status.get('scenario'), 'no recording')
        )
        if model.active:
            self.play_button.setText('Resume view' if model.view_paused else 'Pause view')
        elif model.playback:
            self.play_button.setText('Play' if model.playback.paused else 'Pause')
        else:
            self.play_button.setText('Play')
        if model.view_paused and not force:
            return
        for key, card in self.cards.items():
            card.update_sample(model.channel(key), model.origin)
        self.world_view.update_state(model.state)
        self.safety.update_model(model)
        self.results.update_model(model)
        now = time.monotonic()
        if force or now - self._last_plot > 0.12:
            plots = self.expanded_plots if self.stack.currentIndex() == 1 else self.plots
            plots.update_model(model)
            rows = model.rows()
            key = (model._generation, model.playback.index if model.playback else -1)
            if self._rows_key != key:
                self.event_model.set_rows(rows)
                self._rows_key = key
            self.tabs.setTabText(1, f'Safety events · {len(rows)}')
            self.telemetry_info.setText(
                'Bounded history: '
                + str(MAX_POINTS)
                + ' samples per signal · rejected/unknown samples are never replaced with zeros · dropped observations '
                + str(model.state.dropped)
            )
            self._last_plot = now
        if model.playback:
            duration = max(model.playback.duration, 0.001)
            self._setting_cursor = True
            self.cursor.setValue(int(min(1, model.playback.cursor / duration) * 10000))
            self._setting_cursor = False
            self.time_label.setText(f'{min(model.playback.cursor,duration):.2f} / {duration:.2f} s')
        else:
            self.time_label.setText('LIVE / no scrubbing' if model.active else 'No recording')

    def closeEvent(self, event):
        if self.jobs or self.model.active:
            QMessageBox.information(
                self,
                'Observer still supervising',
                'Wait for the bounded scenario and cleanup to complete. The viewer never terminates its runner.',
            )
            event.ignore()
            return
        self.timer.stop()
        event.accept()


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--recording', type=Path)
    parser.add_argument(
        '--analysis',
        action='store_true',
        help='Open verified offline Analysis page; disables scenario execution',
    )
    parser.add_argument('--build-dir', type=Path)
    parser.add_argument('--at-end', action='store_true', help='Open at final recorded observation')
    parser.add_argument(
        '--offscreen',
        action='store_true',
        help='Qt offscreen renderer; no native desktop connection',
    )
    parser.add_argument(
        '--screenshot',
        type=Path,
        help='Save actual Qt widgets from recording and exit; scenario requests disabled',
    )
    args = parser.parse_args()
    app = QApplication.instance() or QApplication(sys.argv[:1])
    app.setApplicationName('NeuroShield RT')
    recording = args.recording or default_recording()
    window = Dashboard(
        recording if recording.is_file() else None,
        args.build_dir,
        args.at_end,
        offline_only=args.screenshot is not None or args.analysis,
    )
    if args.analysis:
        window.navigate(4)
    if args.screenshot:
        destination = args.screenshot.absolute()
        protected = (STATE / 'phase2-final').resolve()
        if (
            destination.suffix.lower() != '.png'
            or destination.exists()
            or destination.resolve().is_relative_to(protected)
        ):
            raise ValueError('choose a new PNG path outside frozen Phase 2 evidence')

        def take():
            destination.parent.mkdir(parents=True, exist_ok=True)
            if not window.grab().save(str(destination), 'PNG'):
                raise RuntimeError('Qt screenshot save failed')
            print('Offline Qt widget screenshot:', destination, flush=True)
            window.close()
            app.quit()

        window.capture_loaded.connect(lambda: QTimer.singleShot(400, take))

        def fail_timeout():
            if not destination.exists():
                print('Screenshot not captured: check recording/dependencies', file=sys.stderr)
                app.exit(1)

        QTimer.singleShot(15000, fail_timeout)
    window.show()
    return app.exec()


if __name__ == '__main__':
    sys.exit(main())
