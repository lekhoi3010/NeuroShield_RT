"""Presentation-only workstation components. No telemetry or control dependencies."""

from PySide6.QtCore import Qt, QSize
from PySide6.QtGui import QColor, QFont, QPainter
from PySide6.QtWidgets import QFrame, QLabel, QVBoxLayout, QHBoxLayout, QSizePolicy
import pyqtgraph as pg

BACKGROUND = '#111217'
SURFACE = '#181b1f'
BORDER = '#30343b'
TEXT = '#d8d9da'
SECONDARY = '#9da4af'
BLUE = '#5794f2'
GREEN = '#73bf69'
AMBER = '#ffb357'
RED = '#f2495c'


class ElidedLabel(QLabel):
    """Keep the complete text/tool tip while allowing dense rows to shrink."""

    def __init__(self, value='', parent=None):
        super().__init__(value, parent)
        self.setMinimumWidth(0)
        self.setSizePolicy(QSizePolicy.Policy.Preferred, QSizePolicy.Policy.Preferred)
        self.setTextFormat(Qt.TextFormat.PlainText)

    def minimumSizeHint(self):
        return QSize(0, max(14, self.fontMetrics().height()))

    def sizeHint(self):
        return QSize(
            min(240, self.fontMetrics().horizontalAdvance(self.text())),
            max(14, self.fontMetrics().height()),
        )

    def paintEvent(self, event):
        painter = QPainter(self)
        painter.setPen(self.palette().windowText().color())
        value = self.fontMetrics().elidedText(
            self.text(), Qt.TextElideMode.ElideRight, self.contentsRect().width()
        )
        painter.drawText(
            self.contentsRect(), Qt.AlignmentFlag.AlignVCenter | Qt.AlignmentFlag.AlignLeft, value
        )

    def setText(self, value):
        super().setText(value)
        self.setToolTip(value)


class DashboardPanel(QFrame):
    def __init__(self, title='', subtitle='', parent=None):
        super().__init__(parent)
        self.setObjectName('Panel')
        self.setMinimumWidth(0)
        self.body = QVBoxLayout(self)
        self.body.setContentsMargins(10, 8, 10, 8)
        self.body.setSpacing(6)
        self.header = QHBoxLayout()
        self.header.setSpacing(8)
        self.title = QLabel(title)
        self.title.setObjectName('PanelTitle')
        self.header.addWidget(self.title)
        self.header.addStretch()
        self.subtitle = ElidedLabel(subtitle)
        self.subtitle.setObjectName('Muted')
        self.subtitle.setAlignment(Qt.AlignmentFlag.AlignRight)
        self.header.addWidget(self.subtitle, 1)
        self.body.addLayout(self.header)


def semantic(widget, level='neutral'):
    widget.setProperty('level', level)
    widget.style().unpolish(widget)
    widget.style().polish(widget)


def style_plot(plot, title=None):
    plot.setBackground(SURFACE)
    plot.showGrid(x=True, y=True, alpha=0.10)
    plot.setMenuEnabled(False)
    plot.getPlotItem().hideButtons()
    plot.getViewBox().setDefaultPadding(0.04)
    font = QFont('DejaVu Sans')
    font.setPixelSize(10)
    for key in ('left', 'bottom'):
        axis = plot.getAxis(key)
        axis.setPen(pg.mkPen(BORDER))
        axis.setTextPen(SECONDARY)
        axis.setTickFont(font)
        axis.setStyle(tickLength=-3, autoExpandTextSpace=True)
        axis.enableAutoSIPrefix(False)
        axis.label.setDefaultTextColor(QColor(SECONDARY))
    if title:
        plot.setTitle(title, color=TEXT, size='11pt')
