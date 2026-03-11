"""ParagraphStyle definitions, badges, and table styling helpers."""

from __future__ import annotations

from reportlab.lib import colors
from reportlab.lib.enums import TA_CENTER, TA_LEFT
from reportlab.lib.styles import ParagraphStyle
from reportlab.platypus import Paragraph, Table, TableStyle

from ..constants import (
    _STEP_TYPE_COLORS,
    RL_BG_ALT,
    RL_BG_HEADER,
    RL_BORDER,
    RL_CRITICAL,
    RL_DARK,
    RL_FAIL,
    RL_HIGH,
    RL_LOW,
    RL_MEDIUM,
    RL_MUTED,
    RL_PASS,
    RL_WARN,
    WHITE,
)


def _get_styles() -> dict[str, ParagraphStyle]:
    """Build the ParagraphStyle dictionary used across all sections."""
    return {
        "title": ParagraphStyle(
            "title",
            fontName="Helvetica-Bold",
            fontSize=20,
            leading=24,
            textColor=RL_DARK,
            spaceAfter=4,
        ),
        "h2": ParagraphStyle(
            "h2",
            fontName="Helvetica-Bold",
            fontSize=14,
            leading=18,
            textColor=RL_DARK,
            spaceBefore=16,
            spaceAfter=8,
        ),
        "h3": ParagraphStyle(
            "h3",
            fontName="Helvetica-Bold",
            fontSize=11,
            leading=14,
            textColor=RL_DARK,
            spaceBefore=12,
            spaceAfter=6,
        ),
        "body": ParagraphStyle(
            "body",
            fontName="Helvetica",
            fontSize=9,
            leading=13,
            textColor=RL_DARK,
        ),
        "body_center": ParagraphStyle(
            "body_center",
            fontName="Helvetica",
            fontSize=9,
            leading=13,
            textColor=RL_DARK,
            alignment=TA_CENTER,
        ),
        "small": ParagraphStyle(
            "small",
            fontName="Helvetica",
            fontSize=7,
            leading=10,
            textColor=RL_MUTED,
        ),
        "small_center": ParagraphStyle(
            "small_center",
            fontName="Helvetica",
            fontSize=7,
            leading=10,
            textColor=RL_MUTED,
            alignment=TA_CENTER,
        ),
        "mono": ParagraphStyle(
            "mono",
            fontName="Helvetica",
            fontSize=8,
            leading=10,
            textColor=RL_DARK,
        ),
        "mono_small": ParagraphStyle(
            "mono_small",
            fontName="Helvetica",
            fontSize=7,
            leading=9,
            textColor=RL_DARK,
        ),
        "card_number": ParagraphStyle(
            "card_number",
            fontName="Helvetica-Bold",
            fontSize=22,
            leading=26,
            alignment=TA_CENTER,
            textColor=RL_DARK,
        ),
        "card_label": ParagraphStyle(
            "card_label",
            fontName="Helvetica",
            fontSize=7,
            leading=9,
            alignment=TA_CENTER,
            textColor=RL_MUTED,
        ),
        "table_header": ParagraphStyle(
            "table_header",
            fontName="Helvetica-Bold",
            fontSize=7.5,
            leading=10,
            textColor=RL_DARK,
        ),
        "table_cell": ParagraphStyle(
            "table_cell",
            fontName="Helvetica",
            fontSize=8,
            leading=10,
            textColor=RL_DARK,
        ),
        "table_cell_small": ParagraphStyle(
            "table_cell_small",
            fontName="Helvetica",
            fontSize=7,
            leading=9,
            textColor=RL_DARK,
        ),
        "table_cell_mono": ParagraphStyle(
            "table_cell_mono",
            fontName="Helvetica",
            fontSize=8,
            leading=10,
            textColor=RL_DARK,
        ),
        # --- Additional styles ---
        "cover_title": ParagraphStyle(
            "cover_title",
            fontName="Helvetica-Bold",
            fontSize=28,
            leading=34,
            textColor=RL_DARK,
            alignment=TA_LEFT,
        ),
        "cover_subtitle": ParagraphStyle(
            "cover_subtitle",
            fontName="Helvetica",
            fontSize=14,
            leading=18,
            textColor=RL_DARK,
            alignment=TA_LEFT,
        ),
        "toc_h1": ParagraphStyle(
            "toc_h1",
            fontName="Helvetica-Bold",
            fontSize=14,
            leading=18,
            textColor=RL_DARK,
            spaceBefore=16,
            spaceAfter=8,
        ),
        "toc_h2": ParagraphStyle(
            "toc_h2",
            fontName="Helvetica-Bold",
            fontSize=11,
            leading=14,
            textColor=RL_DARK,
            spaceBefore=12,
            spaceAfter=6,
        ),
        "toc_entry": ParagraphStyle(
            "toc_entry",
            fontName="Helvetica",
            fontSize=10,
            leading=16,
            textColor=RL_DARK,
        ),
        "toc_entry_indent": ParagraphStyle(
            "toc_entry_indent",
            fontName="Helvetica",
            fontSize=10,
            leading=16,
            textColor=RL_DARK,
            leftIndent=24,
        ),
    }


def _status_color(status: str) -> colors.HexColor:
    """Return the color for a pass/warning/fail status."""
    if status == "pass":
        return RL_PASS
    elif status == "warning":
        return RL_WARN
    return RL_FAIL


def _status_bg(status: str) -> colors.HexColor:
    """Return the background color for a status badge."""
    if status == "pass":
        return colors.HexColor("#e0f4dc")
    elif status == "warning":
        return colors.HexColor("#fce9cf")
    return colors.HexColor("#ffcccc")


def _severity_color(sev: str) -> colors.HexColor:
    """Return the color for a severity level."""
    return {
        "critical": RL_CRITICAL,
        "high": RL_HIGH,
        "medium": RL_MEDIUM,
        "low": RL_LOW,
    }.get(sev, RL_MUTED)


def _make_status_badge(status: str, styles: dict) -> Table:
    """Create a small colored badge table cell for pass/warning/fail."""
    label = status.upper()
    color_hex = _status_color(status).hexval()
    para = Paragraph(
        f'<font face="Helvetica" color="{color_hex}">{label}</font>',
        styles["table_cell_small"],
    )
    t = Table([[para]], colWidths=[None])
    t.setStyle(
        TableStyle(
            [
                ("BACKGROUND", (0, 0), (-1, -1), _status_bg(status)),
                ("ALIGN", (0, 0), (-1, -1), "CENTER"),
                ("TOPPADDING", (0, 0), (-1, -1), 1),
                ("BOTTOMPADDING", (0, 0), (-1, -1), 1),
                ("LEFTPADDING", (0, 0), (-1, -1), 4),
                ("RIGHTPADDING", (0, 0), (-1, -1), 4),
            ]
        )
    )
    return t


def _make_sev_badge(sev: str) -> Table:
    """Create a colored severity badge (C/H/M/L)."""
    letter = {
        "critical": "C",
        "high": "H",
        "medium": "M",
        "low": "L",
    }.get(sev, "?")
    bg = _severity_color(sev)
    fg = WHITE if sev != "medium" else RL_DARK
    para = Paragraph(
        f'<font face="Helvetica" color="{fg.hexval()}"><b>{letter}</b></font>',
        ParagraphStyle(
            "sev",
            fontName="Helvetica",
            fontSize=7,
            leading=9,
            alignment=TA_CENTER,
        ),
    )
    t = Table([[para]], colWidths=[18], rowHeights=[14])
    t.setStyle(
        TableStyle(
            [
                ("BACKGROUND", (0, 0), (-1, -1), bg),
                ("ALIGN", (0, 0), (-1, -1), "CENTER"),
                ("VALIGN", (0, 0), (-1, -1), "MIDDLE"),
                ("TOPPADDING", (0, 0), (-1, -1), 1),
                ("BOTTOMPADDING", (0, 0), (-1, -1), 1),
                ("LEFTPADDING", (0, 0), (-1, -1), 2),
                ("RIGHTPADDING", (0, 0), (-1, -1), 2),
            ]
        )
    )
    return t


def _make_step_type_badge(step_type: str) -> Table:
    """Create a small colored badge for a remediation step type."""
    bg_color, fg_color = _STEP_TYPE_COLORS.get(
        step_type.lower(),
        (RL_MUTED, WHITE),
    )
    label = step_type.upper()
    para = Paragraph(
        f'<font face="Helvetica" size="6" color="{fg_color.hexval()}"><b>{label}</b></font>',
        ParagraphStyle("step_badge", fontSize=6, leading=8, alignment=TA_CENTER),
    )
    badge = Table([[para]], colWidths=[60], rowHeights=[13])
    badge.setStyle(
        TableStyle(
            [
                ("BACKGROUND", (0, 0), (-1, -1), bg_color),
                ("ALIGN", (0, 0), (-1, -1), "CENTER"),
                ("VALIGN", (0, 0), (-1, -1), "MIDDLE"),
                ("TOPPADDING", (0, 0), (-1, -1), 1),
                ("BOTTOMPADDING", (0, 0), (-1, -1), 1),
                ("LEFTPADDING", (0, 0), (-1, -1), 3),
                ("RIGHTPADDING", (0, 0), (-1, -1), 3),
            ]
        )
    )
    return badge


def _data_table_style() -> list:
    """Return the base TableStyle commands for data tables."""
    return [
        ("BACKGROUND", (0, 0), (-1, 0), RL_BG_HEADER),
        ("TEXTCOLOR", (0, 0), (-1, 0), RL_DARK),
        ("FONTNAME", (0, 0), (-1, 0), "Helvetica-Bold"),
        ("FONTSIZE", (0, 0), (-1, 0), 7.5),
        ("BOTTOMPADDING", (0, 0), (-1, 0), 6),
        ("TOPPADDING", (0, 0), (-1, 0), 6),
        ("LINEBELOW", (0, 0), (-1, 0), 1.5, RL_BORDER),
        ("FONTNAME", (0, 1), (-1, -1), "Helvetica"),
        ("FONTSIZE", (0, 1), (-1, -1), 8),
        ("TOPPADDING", (0, 1), (-1, -1), 4),
        ("BOTTOMPADDING", (0, 1), (-1, -1), 4),
        ("LEFTPADDING", (0, 0), (-1, -1), 6),
        ("RIGHTPADDING", (0, 0), (-1, -1), 6),
        ("LINEBELOW", (0, 1), (-1, -1), 0.5, RL_BORDER),
        ("VALIGN", (0, 0), (-1, -1), "TOP"),
    ]


def _add_alt_row_shading(style_cmds: list, row_count: int) -> list:
    """Add alternating row shading to table style commands."""
    for i in range(1, row_count):
        if i % 2 == 0:
            style_cmds.append(("BACKGROUND", (0, i), (-1, i), RL_BG_ALT))
    return style_cmds
