"""Body section builders: exec summary, apps reviewed, dashboard cards,
evaluation table, recommendations, quick wins, conclusions."""

from __future__ import annotations

from reportlab.lib import colors
from reportlab.lib.enums import TA_CENTER
from reportlab.lib.styles import ParagraphStyle
from reportlab.platypus import Paragraph, Spacer, Table, TableStyle

from ...constants import (
    FRAME_W,
    RL_CRITICAL,
    RL_FAIL,
    RL_HIGH,
    RL_MEDIUM,
    RL_MUTED,
    RL_PASS,
    RL_WARN,
    cvss_to_severity,
    filter_and_sort_evaluations,
)
from ..prose import (
    _generate_conclusions,
    _generate_exec_summary,
    _generate_recommendations,
)
from ..styles import (
    _add_alt_row_shading,
    _data_table_style,
    _make_status_badge,
    _severity_color,
)
from ..template import TocEntry


def _build_dashboard_cards(context: dict, styles: dict) -> list:
    """4 stat cards with descriptive subtitles."""
    elements = []
    vs = context["vuln_stats"]
    q = context["quality"]

    qs = context["quality_status"]
    if qs == "pass":
        card1_icon = "\u2713"
        card1_icon_color = RL_PASS
        card1_subtitle = "Everything is awesome!"
        card1_sub_color = RL_PASS
    elif qs == "warning":
        card1_icon = "!"
        card1_icon_color = RL_WARN
        card1_subtitle = "Potential issues detected"
        card1_sub_color = RL_WARN
    else:
        card1_icon = "\u2717"
        card1_icon_color = RL_FAIL
        card1_subtitle = "Issues detected — review required"
        card1_sub_color = RL_FAIL

    issues_total = q["issues"]["total"] + q["metrics"]["total"]
    evals_count = (
        q["issues"]["pass"] + q["issues"]["fail"] + q["metrics"]["pass"] + q["metrics"]["fail"]
    )
    card2_subtitle = f"{evals_count} evaluated policies"

    if vs["total"] == 0:
        card3_subtitle = "No known vulnerabilities"
        card3_sub_color = RL_PASS
    else:
        parts = []
        if vs["critical"] > 0:
            parts.append(f"{vs['critical']} critical")
        if vs["high"] > 0:
            parts.append(f"{vs['high']} high")
        if not parts and vs["medium"] > 0:
            parts.append(f"{vs['medium']} medium")
        card3_subtitle = ", ".join(parts) if parts else f"{vs['total']} total"
        card3_sub_color = (
            RL_CRITICAL if vs["critical"] > 0 else RL_HIGH if vs["high"] > 0 else RL_MEDIUM
        )

    # Use assessment malware data (scanner findings) instead of vuln-associated malware
    malware_assessment = next(
        (a for a in context.get("assessments", []) if a["category"].lower() == "malware"),
        None,
    )
    if malware_assessment:
        mal_status = malware_assessment.get("status", "pass")
        mal_count = sum(
            1 for ev in malware_assessment.get("evaluations", []) if ev.get("status") != "pass"
        )
    else:
        mal_status = "pass"
        mal_count = 0

    if mal_status == "pass":
        card4_number = "0"
        card4_subtitle = "No evidence of malware"
        card4_sub_color = RL_PASS
    elif mal_status == "warning":
        card4_number = str(mal_count)
        card4_subtitle = f"{mal_count} indicator{'s' if mal_count != 1 else ''} detected"
        card4_sub_color = RL_WARN
    else:
        card4_number = str(mal_count)
        card4_subtitle = f"{mal_count} indicator{'s' if mal_count != 1 else ''} detected"
        card4_sub_color = RL_FAIL

    # Build as a standard data table matching report style
    col_w = FRAME_W / 4
    centered_header = ParagraphStyle(
        "card_header",
        parent=styles["table_header"],
        alignment=TA_CENTER,
    )
    header_row = [
        Paragraph("<b>Deployment Risk</b>", centered_header),
        Paragraph("<b>Issues Found</b>", centered_header),
        Paragraph("<b>Vulnerabilities</b>", centered_header),
        Paragraph("<b>Malware Found</b>", centered_header),
    ]

    value_style = ParagraphStyle(
        "card_val",
        fontName="Helvetica-Bold",
        fontSize=18,
        leading=22,
        alignment=TA_CENTER,
    )
    value_row = [
        Paragraph(
            f'<font color="{card1_icon_color.hexval()}">{card1_icon}</font>',
            value_style,
        ),
        Paragraph(str(issues_total), value_style),
        Paragraph(str(vs["total"]), value_style),
        Paragraph(card4_number, value_style),
    ]

    sub_style = ParagraphStyle(
        "card_sub",
        fontName="Helvetica",
        fontSize=7,
        leading=9,
        alignment=TA_CENTER,
    )
    subtitle_row = [
        Paragraph(
            f'<font color="{card1_sub_color.hexval()}">{card1_subtitle}</font>',
            sub_style,
        ),
        Paragraph(
            f'<font color="{RL_MUTED.hexval()}">{card2_subtitle}</font>',
            sub_style,
        ),
        Paragraph(
            f'<font color="{card3_sub_color.hexval()}">{card3_subtitle}</font>',
            sub_style,
        ),
        Paragraph(
            f'<font color="{card4_sub_color.hexval()}">{card4_subtitle}</font>',
            sub_style,
        ),
    ]

    cards_tbl = Table(
        [header_row, value_row, subtitle_row],
        colWidths=[col_w] * 4,
        hAlign="LEFT",
    )
    style_cmds = _data_table_style() + [
        ("ALIGN", (0, 0), (-1, -1), "CENTER"),
        ("ALIGN", (0, 1), (-1, 1), "CENTER"),
        ("TOPPADDING", (0, 1), (-1, 1), 8),
        ("BOTTOMPADDING", (0, 1), (-1, 1), 2),
        ("TOPPADDING", (0, 2), (-1, 2), 0),
        ("BOTTOMPADDING", (0, 2), (-1, 2), 8),
        ("LINEBELOW", (0, 1), (-1, 1), 0, colors.white),
    ]
    cards_tbl.setStyle(TableStyle(style_cmds))
    elements.append(cards_tbl)
    elements.append(Spacer(1, 16))
    return elements


def _build_evaluation_table(evaluations: list[dict], styles: dict) -> list:
    """Build a compact table of triggered policy evaluations."""
    triggered = filter_and_sort_evaluations(evaluations)
    if not triggered:
        return []

    headers = [
        Paragraph(f"<b>{h}</b>", styles["table_header"])
        for h in ["Policy", "Status", "Finding", "Priority", "Effort"]
    ]
    rows = [headers]
    for ev in triggered:
        p_val = ev.get("priority")
        p_str = f"P{p_val}" if p_val is not None else "\u2014"
        rows.append(
            [
                Paragraph(ev.get("policy_id", ""), styles["mono_small"]),
                _make_status_badge(ev.get("status", "pass"), styles),
                Paragraph(ev.get("label", ""), styles["table_cell_small"]),
                Paragraph(p_str, styles["table_cell_small"]),
                Paragraph(ev.get("effort", "").title(), styles["table_cell_small"]),
            ]
        )

    col_widths = [55, 55, FRAME_W - 220, 45, 55]
    tbl = Table(rows, colWidths=col_widths)
    cmds = _data_table_style()
    _add_alt_row_shading(cmds, len(rows))
    tbl.setStyle(TableStyle(cmds))
    return [tbl]


def _build_executive_summary(context: dict, styles: dict, sections: dict | None = None) -> list:
    """Executive Summary: prose + stat cards at bottom."""
    elements = []
    elements.append(
        TocEntry(
            "Executive Summary",
            styles["toc_h1"],
            toc_level=0,
        )
    )
    elements.append(Spacer(1, 8))

    exec_style = ParagraphStyle(
        "exec_body",
        parent=styles["body"],
        fontSize=10,
        leading=14,
        wordWrap="CJK",
    )
    prose = _generate_exec_summary(context, sections)
    elements.append(Paragraph(prose, exec_style))
    elements.append(Spacer(1, 14))

    # Stat cards at bottom
    elements.extend(_build_dashboard_cards(context, styles))
    return elements


def _build_applications_reviewed(context: dict, styles: dict) -> list:
    """Applications Reviewed: intro prose + simple table."""
    elements = []
    elements.append(
        TocEntry(
            "Applications Reviewed",
            styles["toc_h1"],
            toc_level=0,
        )
    )
    elements.append(Spacer(1, 8))

    st = context["stats"]
    elements.append(
        Paragraph(
            "The following application was submitted for Spectra Assure "
            "assessment. The analysis encompassed recursive "
            f"extraction and examination of <b>{st['extracted']}</b> "
            f"artifacts, identification of <b>{st['components']}</b> "
            f"software components, and mapping of "
            f"<b>{st['dependencies']}</b> dependencies. "
            "Each component was evaluated across all applicable SAFE "
            "assessment categories to produce the findings detailed "
            "in this report.",
            styles["body"],
        )
    )
    elements.append(Spacer(1, 12))

    # Build platform string
    platform_parts = []
    if context["file_format"]:
        platform_parts.append(context["file_format"])
    if context["file_type"]:
        platform_parts.append(context["file_type"])
    platform = " / ".join(platform_parts) if platform_parts else "N/A"

    headers = [
        Paragraph("<b>Product</b>", styles["table_header"]),
        Paragraph("<b>Version</b>", styles["table_header"]),
        Paragraph("<b>Platform</b>", styles["table_header"]),
        Paragraph("<b>Size</b>", styles["table_header"]),
    ]
    data_row = [
        Paragraph(context["package_name"], styles["table_cell"]),
        Paragraph(
            context.get("file_name", "N/A") or "N/A",
            styles["table_cell"],
        ),
        Paragraph(platform, styles["table_cell"]),
        Paragraph(
            context.get("file_size_human", "N/A") or "N/A",
            styles["table_cell"],
        ),
    ]

    t = Table(
        [headers, data_row],
        colWidths=[FRAME_W * 0.30, FRAME_W * 0.28, FRAME_W * 0.27, FRAME_W * 0.15],
    )
    cmds = _data_table_style()
    t.setStyle(TableStyle(cmds))
    elements.append(t)
    return elements


def _build_recommendations_section(context: dict, styles: dict) -> list:
    """Recommendations section with conditional bullets."""
    elements = []
    elements.append(
        TocEntry(
            "Recommendations",
            styles["toc_h1"],
            toc_level=0,
        )
    )
    elements.append(Spacer(1, 8))

    bullets = _generate_recommendations(context)
    for bullet in bullets:
        elements.append(
            Paragraph(
                f"\u2022 &nbsp; {bullet}",
                styles["body"],
            )
        )
        elements.append(Spacer(1, 4))
    return elements


def _build_quick_wins_section(context: dict, styles: dict) -> list:
    """Quick Wins section: high-impact component updates that fix many CVEs."""
    quick_wins = context.get("quick_wins", [])
    if not quick_wins:
        return []

    elements = []
    elements.append(
        TocEntry(
            "Quick Wins: High-Impact Remediation",
            styles["toc_h1"],
            toc_level=0,
        )
    )
    elements.append(Spacer(1, 8))

    total_cves = sum(e["cve_count"] for e in quick_wins)
    elements.append(
        Paragraph(
            f"The following <b>{len(quick_wins)}</b> component"
            f"{'s' if len(quick_wins) != 1 else ''} can be updated to "
            f"resolve a combined <b>{total_cves}</b> known vulnerabilities. "
            "These represent the highest-impact remediation actions "
            "available, where a single version update addresses multiple "
            "security issues. Components are ordered by risk priority.",
            styles["body"],
        )
    )
    elements.append(Spacer(1, 12))

    # Build table
    headers = [
        Paragraph(f"<b>{h}</b>", styles["table_header"])
        for h in [
            "Component",
            "Current",
            "Recommended",
            "CVEs Fixed",
            "Max CVSS",
            "Flags",
        ]
    ]
    rows = [headers]
    for entry in quick_wins:
        # Build flags string
        flags = []
        if entry["patch_mandate"]:
            flags.append("PATCH")
        if entry["exploit_malware"]:
            flags.append("MALWARE")
        if entry["exploit"]:
            flags.append("EXPLOIT")
        flags_str = ", ".join(flags) if flags else "\u2014"

        # CVSS severity color
        cvss = entry["max_cvss"]
        cvss_color = _severity_color(cvss_to_severity(cvss)).hexval()

        recommended = entry.get("recommended_ver", "")
        rec_display = recommended if recommended else "Latest"

        rows.append(
            [
                Paragraph(entry["component"], styles["table_cell"]),
                Paragraph(entry["current_ver"] or "\u2014", styles["table_cell_small"]),
                Paragraph(f"<b>{rec_display}</b>", styles["table_cell"]),
                Paragraph(str(entry["cve_count"]), styles["table_cell"]),
                Paragraph(
                    f'<font color="{cvss_color}"><b>{cvss:.1f}</b></font>',
                    styles["table_cell"],
                ),
                Paragraph(
                    f'<font size="6">{flags_str}</font>',
                    styles["table_cell_small"],
                ),
            ]
        )

    col_widths = [
        FRAME_W * 0.25,
        FRAME_W * 0.13,
        FRAME_W * 0.15,
        FRAME_W * 0.12,
        FRAME_W * 0.12,
        FRAME_W * 0.23,
    ]
    t = Table(rows, colWidths=col_widths)
    cmds = _data_table_style()
    _add_alt_row_shading(cmds, len(rows))
    t.setStyle(TableStyle(cmds))
    elements.append(t)
    return elements


def _build_conclusions_section(context: dict, styles: dict, sections: dict | None = None) -> list:
    """Conclusions section with conditional prose."""
    elements = []
    elements.append(
        TocEntry(
            "Conclusions",
            styles["toc_h1"],
            toc_level=0,
        )
    )
    elements.append(Spacer(1, 8))

    prose = _generate_conclusions(context, sections)
    elements.append(Paragraph(prose, styles["body"]))
    return elements
