"""TocEntry flowable, SpectraAssureDocTemplate, and page callbacks."""

from __future__ import annotations

import datetime
import re

from reportlab.lib.units import mm
from reportlab.platypus import BaseDocTemplate, Paragraph

from ..constants import (
    MARGIN_BOTTOM,
    MARGIN_LEFT,
    MARGIN_RIGHT,
    MARGIN_TOP,
    PAGE_H,
    PAGE_W,
    RL_BORDER,
    RL_MUTED,
)

_TAG_RE = re.compile(r"<[^>]+>")


class TocEntry(Paragraph):
    """Paragraph that auto-registers with the Table of Contents."""

    def __init__(self, text, style, toc_level=0):
        super().__init__(text, style)
        self._toc_level = toc_level
        self._toc_text = _TAG_RE.sub("", text)


class SpectraAssureDocTemplate(BaseDocTemplate):
    """Document template with afterFlowable for TOC registration."""

    def afterFlowable(self, flowable):
        if isinstance(flowable, TocEntry):
            level = flowable._toc_level
            text = flowable._toc_text
            self.notify("TOCEntry", (level, text, self.page))


def _page_cover(canvas, doc):
    """Cover page: no footer."""
    pass


def _page_footer(canvas, doc):
    """Draw the page footer and header."""
    canvas.saveState()
    canvas.setFont("Helvetica", 6.5)
    canvas.setFillColor(RL_MUTED)

    # Top-right header: report title
    canvas.drawRightString(
        PAGE_W - MARGIN_RIGHT,
        PAGE_H - MARGIN_TOP + 8,
        "Spectra Assure Report",
    )

    # Bottom divider line
    y = MARGIN_BOTTOM - 12 * mm
    canvas.setStrokeColor(RL_BORDER)
    canvas.setLineWidth(0.5)
    canvas.line(MARGIN_LEFT, y + 10, PAGE_W - MARGIN_RIGHT, y + 10)

    # Footer text
    footer_text = (
        f"{doc.page} | \u00a9{datetime.date.today().year} ReversingLabs \u2013 All Rights Reserved TRUST DELIVERED"
    )
    canvas.drawCentredString(PAGE_W / 2, y, footer_text)
    canvas.restoreState()
