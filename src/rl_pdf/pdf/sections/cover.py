"""Cover page, banner, and back cover builders."""

from __future__ import annotations

from reportlab.graphics.shapes import Drawing, Rect
from reportlab.lib.styles import ParagraphStyle
from reportlab.platypus import (
    Image,
    Paragraph,
    Spacer,
    Table,
    TableStyle,
)

from ...constants import (
    DEFAULT_ASSETS,
    FRAME_W,
    RL_BORDER,
    RL_DARK,
    RL_MUTED,
    WHITE,
)


def _build_banner(context: dict, styles: dict) -> list:
    """Dark banner bar with RL icon and report title."""
    icon_path = DEFAULT_ASSETS / "rl-icon.png"
    cells = []
    if icon_path.exists():
        cells.append(Image(str(icon_path), width=28, height=28))
    else:
        cells.append("")
    cells.append(
        Paragraph(
            '<font face="Helvetica" color="#867d79" size="8"><b>TRUST DELIVERED</b></font>',
            styles["body"],
        )
    )
    cells.append(
        Paragraph(
            '<font face="Helvetica" color="#ffffff" size="9">'
            "<b>SBOM &amp; Security Report</b></font>",
            styles["body"],
        )
    )

    banner = Table([cells], colWidths=[36, None, 160])
    banner.setStyle(
        TableStyle(
            [
                ("BACKGROUND", (0, 0), (-1, -1), RL_DARK),
                ("VALIGN", (0, 0), (-1, -1), "MIDDLE"),
                ("LEFTPADDING", (0, 0), (0, 0), 12),
                ("RIGHTPADDING", (-1, -1), (-1, -1), 12),
                ("TOPPADDING", (0, 0), (-1, -1), 8),
                ("BOTTOMPADDING", (0, 0), (-1, -1), 8),
                ("ALIGN", (-1, 0), (-1, 0), "RIGHT"),
            ]
        )
    )
    return [banner, Spacer(1, 16)]


def _build_cover_page(context: dict, styles: dict) -> list:
    """Full-page cover: banner, title, package name, date."""
    elements = []

    # Dark banner bar at top
    icon_path = DEFAULT_ASSETS / "rl-icon.png"
    cells = []
    if icon_path.exists():
        cells.append(Image(str(icon_path), width=28, height=28))
    else:
        cells.append("")
    cells.append(
        Paragraph(
            '<font face="Helvetica" color="#ffffff" size="10"><b>REVERSINGLABS</b></font>',
            ParagraphStyle(
                "banner_text",
                fontName="Helvetica-Bold",
                fontSize=10,
                leading=14,
                textColor=WHITE,
            ),
        )
    )

    banner = Table([cells], colWidths=[36, None])
    banner.setStyle(
        TableStyle(
            [
                ("BACKGROUND", (0, 0), (-1, -1), RL_DARK),
                ("VALIGN", (0, 0), (-1, -1), "MIDDLE"),
                ("LEFTPADDING", (0, 0), (0, 0), 12),
                ("TOPPADDING", (0, 0), (-1, -1), 10),
                ("BOTTOMPADDING", (0, 0), (-1, -1), 10),
            ]
        )
    )
    elements.append(banner)
    elements.append(Spacer(1, 120))

    # Title
    elements.append(
        Paragraph(
            "Spectra Assure Report",
            styles["cover_title"],
        )
    )
    elements.append(Spacer(1, 20))

    # Divider line
    d = Drawing(FRAME_W, 2)
    d.add(Rect(0, 0, 80, 2, fillColor=RL_DARK, strokeColor=None))
    elements.append(d)
    elements.append(Spacer(1, 20))

    # Package name + subtitle
    elements.append(
        Paragraph(
            f"<b>{context['package_name']}</b>",
            styles["cover_subtitle"],
        )
    )
    elements.append(Spacer(1, 6))
    elements.append(
        Paragraph(
            "SAFE Report Analysis",
            styles["cover_subtitle"],
        )
    )
    elements.append(Spacer(1, 30))

    # Date
    ts = context.get("timestamp", "")
    date_str = ts.split("T")[0] if "T" in ts else ts
    if date_str:
        elements.append(
            Paragraph(
                f'<font face="Helvetica" color="{RL_MUTED.hexval()}" size="10">{date_str}</font>',
                styles["body"],
            )
        )

    return elements


def _build_back_cover(context: dict, styles: dict) -> list:
    """Back cover with RL branding."""
    elements = []
    elements.append(Spacer(1, 180))

    icon_path = DEFAULT_ASSETS / "rl-icon.png"
    if icon_path.exists():
        img = Image(str(icon_path), width=48, height=48)
        img.hAlign = "CENTER"
        elements.append(img)
        elements.append(Spacer(1, 12))

    elements.append(
        Paragraph(
            '<font face="Helvetica" size="10"><b>ReversingLabs</b></font>',
            styles["body_center"],
        )
    )
    elements.append(Spacer(1, 4))
    elements.append(
        Paragraph(
            '<font face="Helvetica" color="#867d79" size="8">TRUST DELIVERED</font>',
            styles["small_center"],
        )
    )
    elements.append(Spacer(1, 16))

    d = Drawing(FRAME_W, 2)
    d.add(
        Rect(
            (FRAME_W - 200) / 2,
            0,
            200,
            0.5,
            fillColor=RL_BORDER,
            strokeColor=None,
        )
    )
    elements.append(d)
    elements.append(Spacer(1, 16))

    elements.append(
        Paragraph(
            '<font face="Helvetica" color="#867d79" size="7">'
            "Generated by <b>rl-pdf</b> — Spectra Assure Report Generator"
            "<br/>Report data from Spectra Assure "
            f"{context['tool_version']}<br/>"
            "SBOM minimum elements aligned with NTIA guidelines</font>",
            styles["small_center"],
        )
    )
    elements.append(Spacer(1, 16))
    elements.append(
        Paragraph(
            '<font face="Helvetica" color="#867d79" size="7">'
            "This report is auto-generated. "
            "Verify findings against the original scan data.</font>",
            styles["small_center"],
        )
    )
    return elements
