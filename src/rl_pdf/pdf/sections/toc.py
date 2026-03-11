"""Table of Contents page builder."""

from __future__ import annotations

from reportlab.lib.styles import ParagraphStyle
from reportlab.platypus import Paragraph, Spacer
from reportlab.platypus.tableofcontents import TableOfContents

from ...constants import RL_DARK, RL_MUTED


def _build_toc(styles: dict) -> list:
    """Table of Contents placeholder for multiBuild."""
    elements = []
    elements.append(Paragraph("Table of Contents", styles["cover_title"]))
    elements.append(Spacer(1, 20))

    toc = TableOfContents()
    toc.levelStyles = [
        ParagraphStyle(
            "TOCLevel0",
            fontName="Helvetica",
            fontSize=11,
            leading=20,
            leftIndent=0,
            textColor=RL_DARK,
        ),
        ParagraphStyle(
            "TOCLevel1",
            fontName="Helvetica",
            fontSize=10,
            leading=18,
            leftIndent=24,
            textColor=RL_MUTED,
        ),
    ]
    elements.append(toc)
    return elements
