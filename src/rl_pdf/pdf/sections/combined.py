"""Section builders for combined (multi-package) reports.

The single-report section builders in ``body.py``, ``findings.py``, and
``appendices.py`` operate on a single ``context`` dict and assume one
package, one SBOM, one assessment grid. The combined renderer keeps that
code path untouched and uses the builders below instead - they read from
``context["rollup"]`` and ``context["packages"]``.
"""

from __future__ import annotations

from reportlab.graphics.shapes import Drawing, Rect
from reportlab.lib.enums import TA_CENTER, TA_LEFT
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
    MAX_VULNS,
    RL_BG_HEADER,
    RL_BORDER,
    RL_DARK,
    RL_FAIL,
    RL_MUTED,
    RL_PASS,
    RL_WARN,
    WHITE,
    cvss_to_severity,
)
from ..styles import (
    _add_alt_row_shading,
    _data_table_style,
    _make_sev_badge,
    _make_status_badge,
    _severity_color,
    _status_color,
)
from ..template import TocEntry

# ---------------------------------------------------------------------------
# Cover
# ---------------------------------------------------------------------------


def _build_combined_cover_page(context: dict, styles: dict) -> list:
    """Cover page for a combined (project- or org-scope) report.

    Differs from the single-report cover by:
    - Title says "Combined Spectra Assure Report"
    - Subtitle is the scope name (project or org name) and "N packages"
    - A neutral "X of Y passing" pill replaces the per-package date line
    """
    elements = []

    # --- Banner ---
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

    # --- Title ---
    elements.append(
        Paragraph(
            "Combined Spectra Assure Report",
            styles["cover_title"],
        )
    )
    elements.append(Spacer(1, 20))

    # --- Divider ---
    d = Drawing(FRAME_W, 2)
    d.add(Rect(0, 0, 80, 2, fillColor=RL_DARK, strokeColor=None))
    elements.append(d)
    elements.append(Spacer(1, 20))

    # --- Scope name + package count subtitle ---
    rollup = context["rollup"]
    package_count = rollup["package_count"]
    scope_label = "Project" if context["scope"] == "project" else "Organization"
    elements.append(
        Paragraph(
            f"<b>{context['scope_name']}</b>",
            styles["cover_subtitle"],
        )
    )
    elements.append(Spacer(1, 6))
    elements.append(
        Paragraph(
            f"{scope_label} rollup: {package_count} package{'s' if package_count != 1 else ''}",
            styles["cover_subtitle"],
        )
    )
    elements.append(Spacer(1, 24))

    # --- Neutral "X of Y passing" pill ---
    passing = rollup["passing_count"]
    pill_text = f"{passing} of {package_count} packages passing"
    pill_para = Paragraph(
        f'<font face="Helvetica-Bold" color="{RL_DARK.hexval()}" size="11">{pill_text}</font>',
        ParagraphStyle("pill", fontName="Helvetica-Bold", fontSize=11, alignment=TA_LEFT),
    )
    pill = Table([[pill_para]], colWidths=[None])
    pill.hAlign = "LEFT"
    pill.setStyle(
        TableStyle(
            [
                ("BACKGROUND", (0, 0), (-1, -1), RL_BG_HEADER),
                ("BOX", (0, 0), (-1, -1), 0.75, RL_BORDER),
                ("TOPPADDING", (0, 0), (-1, -1), 6),
                ("BOTTOMPADDING", (0, 0), (-1, -1), 6),
                ("LEFTPADDING", (0, 0), (-1, -1), 12),
                ("RIGHTPADDING", (0, 0), (-1, -1), 12),
            ]
        )
    )
    elements.append(pill)
    elements.append(Spacer(1, 20))

    # --- Report generation date ---
    report_date = context.get("report_generated", "")
    if report_date:
        elements.append(
            Paragraph(
                f'<font face="Helvetica" color="{RL_MUTED.hexval()}" size="10">'
                f"Report Date: {report_date}</font>",
                styles["body"],
            )
        )

    return elements


# ---------------------------------------------------------------------------
# Executive summary
# ---------------------------------------------------------------------------


def _build_combined_executive_summary(context: dict, styles: dict) -> list:
    """Combined exec summary with neutral X-of-Y prose and rollup totals."""
    elements = []
    elements.append(TocEntry("Executive Summary", styles["toc_h1"], toc_level=0))
    elements.append(Spacer(1, 8))

    rollup = context["rollup"]
    pkg_n = rollup["package_count"]
    passing = rollup["passing_count"]
    stats = rollup["stats"]
    vs = rollup["vuln_stats"]
    scope_label = "project" if context["scope"] == "project" else "organization"
    scope_name = context["scope_name"]

    triaged_n = vs.get("triaged", 0)
    active_n = vs.get("active", vs["total"])
    if triaged_n > 0:
        vuln_text = (
            f"<b>{vs['total']}</b> known vulnerabilities were identified across all "
            f"packages (<b>{active_n}</b> active, <b>{triaged_n}</b> triaged "
            "as not applicable)"
        )
    else:
        vuln_text = (
            f"<b>{vs['total']}</b> known vulnerabilities were identified across all packages"
        )

    qw = rollup.get("quick_wins", [])
    qw_note = ""
    if qw:
        qw_total_cves = sum(e["cve_count"] for e in qw)
        qw_pkgs = len({p for e in qw for p in e["affected_packages"]})
        qw_note = (
            f" The Quick Wins section identifies <b>{len(qw)}</b> "
            f"high-impact component upgrade{'s' if len(qw) != 1 else ''} that, if "
            f"applied, would close <b>{qw_total_cves}</b> CVEs across "
            f"<b>{qw_pkgs}</b> package{'s' if qw_pkgs != 1 else ''}."
        )

    unscanned = context.get("unscanned", [])
    unscanned_note = ""
    if unscanned:
        unscanned_note = (
            f" Note: <b>{len(unscanned)}</b> "
            f"package{'s were' if len(unscanned) != 1 else ' was'} listed in the "
            "store but had no usable scan reports. See the Unscanned Packages "
            "appendix for details."
        )

    prose = (
        f"This combined report aggregates ReversingLabs Spectra Assure scan results "
        f"for the <b>{scope_name}</b> {scope_label}, covering "
        f"<b>{pkg_n}</b> scanned package{'s' if pkg_n != 1 else ''} totalling "
        f"<b>{stats['components']}</b> software components and "
        f"<b>{stats['dependencies']}</b> dependencies. "
        f"<b>{passing}</b> of <b>{pkg_n}</b> "
        f"package{'s' if pkg_n != 1 else ''} passed all SAFE assessment categories "
        "without failing findings."
        "<br/><br/>"
        f"Across the rollup, {vuln_text}. The combined view deduplicates findings by "
        "CVE identifier and component, so each unique issue surfaces once with the "
        "list of packages it affects. Per-category breakdowns appear in the SAFE grid "
        "below, and per-package detail is available in the appendix."
        f"{qw_note}{unscanned_note}"
    )

    exec_style = ParagraphStyle(
        "exec_body",
        parent=styles["body"],
        fontSize=10,
        leading=14,
        wordWrap="CJK",
    )
    elements.append(Paragraph(prose, exec_style))
    elements.append(Spacer(1, 14))

    elements.extend(_build_rollup_dashboard(context, styles))
    return elements


def _build_rollup_dashboard(context: dict, styles: dict) -> list:
    """Four stat cards for the combined report header."""
    elements = []
    rollup = context["rollup"]
    vs = rollup["vuln_stats"]
    stats = rollup["stats"]
    pkg_n = rollup["package_count"]
    passing = rollup["passing_count"]
    verdict = rollup["verdict"]

    # Card 1 - Verdict
    verdict_color = _status_color(verdict)
    verdict_label = {"pass": "PASS", "warning": "WARN", "fail": "FAIL"}[verdict]  # nosec B105
    card1_subtitle = f"{passing} of {pkg_n} passing"
    card1_sub_color = RL_MUTED  # neutral, not pass/fail-colored

    # Card 2 - Components
    card2_value = str(stats["components"])
    card2_subtitle = f"across {pkg_n} package{'s' if pkg_n != 1 else ''}"

    # Card 3 - Vulnerabilities (active vs triaged)
    card3_value = str(vs.get("active", vs["total"]))
    triaged_n = vs.get("triaged", 0)
    if triaged_n > 0:
        card3_subtitle = f"active ({triaged_n} triaged)"
    else:
        card3_subtitle = "active vulnerabilities"
    if vs.get("active_critical", 0) > 0:
        card3_sub_color = _severity_color("critical")
    elif vs.get("active_high", 0) > 0:
        card3_sub_color = _severity_color("high")
    elif vs.get("active", 0) > 0:
        card3_sub_color = RL_WARN
    else:
        card3_sub_color = RL_PASS

    # Card 4 - Quick Wins
    qw = rollup.get("quick_wins", [])
    qw_cves = sum(e["cve_count"] for e in qw)
    card4_value = str(qw_cves)
    card4_subtitle = (
        f"CVEs fixable via {len(qw)} upgrade{'s' if len(qw) != 1 else ''}"
        if qw
        else "no quick wins"
    )
    card4_sub_color = RL_PASS if qw else RL_MUTED

    col_w = FRAME_W / 4
    centered_header = ParagraphStyle(
        "card_header",
        parent=styles["table_header"],
        alignment=TA_CENTER,
    )
    header_row = [
        Paragraph("<b>Rollup Verdict</b>", centered_header),
        Paragraph("<b>Components</b>", centered_header),
        Paragraph("<b>Vulnerabilities</b>", centered_header),
        Paragraph("<b>Quick Wins</b>", centered_header),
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
            f'<font color="{verdict_color.hexval()}">{verdict_label}</font>',
            value_style,
        ),
        Paragraph(card2_value, value_style),
        Paragraph(card3_value, value_style),
        Paragraph(card4_value, value_style),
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
    cards_tbl.setStyle(
        TableStyle(
            _data_table_style()
            + [
                ("ALIGN", (0, 0), (-1, -1), "CENTER"),
                ("ALIGN", (0, 1), (-1, 1), "CENTER"),
                ("TOPPADDING", (0, 1), (-1, 1), 8),
                ("BOTTOMPADDING", (0, 1), (-1, 1), 2),
                ("TOPPADDING", (0, 2), (-1, 2), 0),
                ("BOTTOMPADDING", (0, 2), (-1, 2), 8),
                ("LINEBELOW", (0, 1), (-1, 1), 0, WHITE),
            ]
        )
    )
    elements.append(cards_tbl)
    elements.append(Spacer(1, 16))
    return elements


# ---------------------------------------------------------------------------
# Packages reviewed (multi-row Apps Reviewed equivalent)
# ---------------------------------------------------------------------------


def _build_combined_packages_reviewed(context: dict, styles: dict) -> list:
    """Multi-row table listing every scanned package in the rollup."""
    elements = []
    elements.append(TocEntry("Packages Reviewed", styles["toc_h1"], toc_level=0))
    elements.append(Spacer(1, 8))

    packages = context.get("packages", [])
    elements.append(
        Paragraph(
            f"The following <b>{len(packages)}</b> "
            f"package{'s were' if len(packages) != 1 else ' was'} included in this "
            "combined report. Verdict reflects the worst-case SAFE assessment "
            "status for each package; warnings are not failures.",
            styles["body"],
        )
    )
    elements.append(Spacer(1, 12))

    headers = [
        Paragraph(f"<b>{h}</b>", styles["table_header"])
        for h in ["Project", "Package", "Version", "Scan Date", "Verdict", "CVEs (active)"]
    ]
    rows = [headers]

    for pkg in packages:
        ctx = pkg["context"]
        # Per-package verdict: any failed assessment → fail; any warning → warning
        statuses = [a.get("status", "pass") for a in ctx.get("assessments", [])]
        if "fail" in statuses:
            verdict = "fail"
        elif "warning" in statuses:
            verdict = "warning"
        else:
            verdict = "pass"
        vs = ctx.get("vuln_stats", {})
        active = vs.get("active", vs.get("total", 0))
        triaged = vs.get("triaged", 0)
        cve_cell = f"{active}" + (
            f" <font color='{RL_MUTED.hexval()}'>(+{triaged} triaged)</font>" if triaged else ""
        )
        rows.append(
            [
                Paragraph(pkg["project"], styles["table_cell"]),
                Paragraph(pkg["package"], styles["table_cell"]),
                Paragraph(pkg["version"], styles["table_cell_small"]),
                Paragraph(pkg["scan_date"], styles["table_cell_small"]),
                _make_status_badge(verdict, styles),
                Paragraph(cve_cell, styles["table_cell"]),
            ]
        )

    col_widths = [
        FRAME_W * 0.17,
        FRAME_W * 0.32,
        FRAME_W * 0.11,
        FRAME_W * 0.12,
        FRAME_W * 0.13,
        FRAME_W * 0.15,
    ]
    t = Table(rows, colWidths=col_widths, repeatRows=1)
    cmds = _data_table_style()
    _add_alt_row_shading(cmds, len(rows))
    t.setStyle(TableStyle(cmds))
    elements.append(t)
    return elements


# ---------------------------------------------------------------------------
# SAFE grid + rollup findings summary
# ---------------------------------------------------------------------------


def _build_combined_safe_grid(context: dict, styles: dict) -> list:
    """SAFE assessment matrix: rows = categories, columns = pass/warn/fail counts."""
    elements = []
    elements.append(TocEntry("SAFE Assessment Rollup", styles["toc_h1"], toc_level=0))
    elements.append(Spacer(1, 8))

    rollup = context["rollup"]
    grid = rollup.get("safe_grid", {})
    pkg_n = rollup["package_count"]

    elements.append(
        Paragraph(
            "Each row shows how many packages passed, warned, or failed for that "
            f"SAFE category. A package is counted once per category. Total packages "
            f"in this rollup: <b>{pkg_n}</b>.",
            styles["body"],
        )
    )
    elements.append(Spacer(1, 10))

    headers = [
        Paragraph(f"<b>{h}</b>", styles["table_header"])
        for h in ["Category", "Pass", "Warning", "Fail"]
    ]
    rows = [headers]
    for category, counts in grid.items():
        p, w, f = counts.get("pass", 0), counts.get("warning", 0), counts.get("fail", 0)
        rows.append(
            [
                Paragraph(category, styles["table_cell"]),
                Paragraph(
                    f'<font color="{RL_PASS.hexval()}"><b>{p}</b></font>',
                    styles["table_cell"],
                ),
                Paragraph(
                    f'<font color="{RL_WARN.hexval()}"><b>{w}</b></font>',
                    styles["table_cell"],
                ),
                Paragraph(
                    f'<font color="{RL_FAIL.hexval()}"><b>{f}</b></font>',
                    styles["table_cell"],
                ),
            ]
        )
    col_widths = [FRAME_W * 0.4, FRAME_W * 0.2, FRAME_W * 0.2, FRAME_W * 0.2]
    t = Table(rows, colWidths=col_widths, repeatRows=1)
    cmds = _data_table_style()
    _add_alt_row_shading(cmds, len(rows))
    cmds.append(("ALIGN", (1, 0), (-1, -1), "CENTER"))
    t.setStyle(TableStyle(cmds))
    elements.append(t)
    return elements


# ---------------------------------------------------------------------------
# Cross-package Quick Wins
# ---------------------------------------------------------------------------


def _build_combined_quick_wins(context: dict, styles: dict) -> list:
    """Cross-package Quick Wins table - the showcase section."""
    quick_wins = context["rollup"].get("quick_wins", [])
    if not quick_wins:
        return []

    elements = []
    elements.append(
        TocEntry("Quick Wins: Cross-Package Remediation", styles["toc_h1"], toc_level=0)
    )
    elements.append(Spacer(1, 8))

    total_cves = sum(e["cve_count"] for e in quick_wins)
    total_pkgs = len({p for e in quick_wins for p in e["affected_packages"]})
    elements.append(
        Paragraph(
            f"The following <b>{len(quick_wins)}</b> component "
            f"upgrade{'s' if len(quick_wins) != 1 else ''} would close a combined "
            f"<b>{total_cves}</b> known vulnerabilities across "
            f"<b>{total_pkgs}</b> package{'s' if total_pkgs != 1 else ''}. Items are "
            "ranked by impact score (unique CVEs × packages affected). The highest "
            "entries close the most issues with the least change. Triaged CVEs are "
            "excluded.",
            styles["body"],
        )
    )
    elements.append(Spacer(1, 12))

    headers = [
        Paragraph(f"<b>{h}</b>", styles["table_header"])
        for h in [
            "Component",
            "Current",
            "Recommended",
            "CVEs",
            "Pkgs",
            "Max CVSS",
            "Affected Packages",
        ]
    ]
    rows = [headers]
    for entry in quick_wins:
        cvss = entry["max_cvss"]
        cvss_color = _severity_color(cvss_to_severity(cvss)).hexval()
        recommended = entry.get("recommended_ver", "") or "Latest"
        pkg_list = ", ".join(entry["affected_packages"])
        rows.append(
            [
                Paragraph(entry["component"], styles["table_cell"]),
                Paragraph(entry["current_ver"] or "N/A", styles["table_cell_small"]),
                Paragraph(f"<b>{recommended}</b>", styles["table_cell"]),
                Paragraph(str(entry["cve_count"]), styles["table_cell"]),
                Paragraph(str(len(entry["affected_packages"])), styles["table_cell"]),
                Paragraph(
                    f'<font color="{cvss_color}"><b>{cvss:.1f}</b></font>',
                    styles["table_cell"],
                ),
                Paragraph(
                    f'<font size="6">{pkg_list}</font>',
                    styles["table_cell_small"],
                ),
            ]
        )

    col_widths = [
        FRAME_W * 0.16,
        FRAME_W * 0.12,
        FRAME_W * 0.13,
        FRAME_W * 0.08,
        FRAME_W * 0.07,
        FRAME_W * 0.09,
        FRAME_W * 0.35,
    ]
    t = Table(rows, colWidths=col_widths, repeatRows=1)
    cmds = _data_table_style()
    _add_alt_row_shading(cmds, len(rows))
    cmds.append(("ALIGN", (3, 0), (5, -1), "CENTER"))
    t.setStyle(TableStyle(cmds))
    elements.append(t)
    return elements


# ---------------------------------------------------------------------------
# Combined vulnerability details (Appendix C variant)
# ---------------------------------------------------------------------------


def _build_combined_vuln_details(context: dict, styles: dict) -> list:
    """Appendix C variant: deduped CVEs with an Affected Packages column."""
    elements = []
    elements.append(TocEntry("Appendix C: Vulnerability Details", styles["toc_h1"], toc_level=0))

    rollup = context["rollup"]
    top = rollup.get("top_vulns", [])
    total = rollup["vuln_stats"].get("total", 0)
    if total == 0 or not top:
        elements.append(Paragraph("No vulnerabilities were found.", styles["body"]))
        return elements

    elements.append(
        Paragraph(
            f"Top <b>{len(top)}</b> of <b>{total}</b> unique CVEs across the rollup, "
            "sorted with active findings first then by CVSS. The Affected Packages "
            "column lists every package where the CVE was observed.",
            styles["body"],
        )
    )
    elements.append(Spacer(1, 8))

    headers = [
        Paragraph(f"<b>{h}</b>", styles["table_header"])
        for h in ["CVE ID", "CVSS", "Sev", "Description", "Affected Packages", "Tri"]
    ]
    rows = [headers]
    for v in top:
        desc = v.get("summary", "")
        desc = desc[:120] + ("..." if len(desc) > 120 else "")
        affected = ", ".join(v.get("affected_packages", []))
        tri = "Y" if v.get("triaged") else "N"
        tri_color = (RL_MUTED if v.get("triaged") else RL_DARK).hexval()

        rows.append(
            [
                Paragraph(v["id"], styles["table_cell_mono"]),
                Paragraph(
                    f"<b>{v['cvss_score']}</b>",
                    ParagraphStyle(
                        "cvss",
                        fontName="Helvetica",
                        fontSize=8,
                        alignment=TA_CENTER,
                        textColor=RL_DARK,
                    ),
                ),
                _make_sev_badge(v.get("severity", "info")),
                Paragraph(
                    desc,
                    ParagraphStyle(
                        "desc",
                        fontName="Helvetica",
                        fontSize=7,
                        leading=9,
                        textColor=RL_DARK,
                    ),
                ),
                Paragraph(
                    f'<font size="6">{affected}</font>',
                    styles["table_cell_small"],
                ),
                Paragraph(
                    f'<font face="Helvetica" color="{tri_color}"><b>{tri}</b></font>',
                    ParagraphStyle(
                        "tri",
                        fontName="Helvetica",
                        fontSize=7,
                        alignment=TA_CENTER,
                    ),
                ),
            ]
        )

    col_widths = [
        FRAME_W * 0.19,
        FRAME_W * 0.08,
        FRAME_W * 0.07,
        FRAME_W * 0.27,
        FRAME_W * 0.34,
        FRAME_W * 0.05,
    ]
    t = Table(rows, colWidths=col_widths, repeatRows=1)
    cmds = _data_table_style()
    _add_alt_row_shading(cmds, len(rows))
    cmds.append(("ALIGN", (1, 0), (2, -1), "CENTER"))
    cmds.append(("ALIGN", (5, 0), (5, -1), "CENTER"))
    cmds.append(("VALIGN", (2, 1), (2, -1), "MIDDLE"))
    t.setStyle(TableStyle(cmds))
    elements.append(t)

    if len(top) < total:
        elements.append(
            Paragraph(
                f'<font color="{RL_MUTED.hexval()}">'
                f"{total - len(top)} additional vulnerabilities not shown "
                f"(capped at {MAX_VULNS}).</font>",
                styles["small"],
            )
        )
    return elements


# ---------------------------------------------------------------------------
# Combined components / dependencies / licenses (Appendix D/E/F variants)
# ---------------------------------------------------------------------------


def _build_combined_components(context: dict, styles: dict) -> list:
    """Appendix D variant: deduped components with a 'Seen In' count column."""
    elements = []
    elements.append(TocEntry("Appendix D: Component Inventory", styles["toc_h1"], toc_level=0))

    rollup = context["rollup"]
    top = rollup.get("top_components", [])
    total = rollup["stats"]["components"]
    elements.append(
        Paragraph(
            f"Across the rollup, <b>{total}</b> total component "
            f"observation{'s were' if total != 1 else ' was'} recorded. The table "
            f"below shows the top <b>{len(top)}</b> unique components by the number "
            "of packages they appear in.",
            styles["body"],
        )
    )
    elements.append(Spacer(1, 10))

    headers = [
        Paragraph(f"<b>{h}</b>", styles["table_header"])
        for h in ["Component", "Version", "Type", "License", "Seen In"]
    ]
    rows = [headers]
    for c in top:
        rows.append(
            [
                Paragraph(c.get("name", ""), styles["table_cell"]),
                Paragraph(c.get("version", ""), styles["table_cell_small"]),
                Paragraph(c.get("type", ""), styles["table_cell_small"]),
                Paragraph(c.get("license", "") or "N/A", styles["table_cell_small"]),
                Paragraph(str(c.get("seen_in", 1)), styles["table_cell"]),
            ]
        )

    col_widths = [
        FRAME_W * 0.26,
        FRAME_W * 0.16,
        FRAME_W * 0.20,
        FRAME_W * 0.26,
        FRAME_W * 0.12,
    ]
    t = Table(rows, colWidths=col_widths, repeatRows=1)
    cmds = _data_table_style()
    _add_alt_row_shading(cmds, len(rows))
    cmds.append(("ALIGN", (4, 0), (4, -1), "CENTER"))
    t.setStyle(TableStyle(cmds))
    elements.append(t)
    return elements


def _build_combined_licenses(context: dict, styles: dict) -> list:
    """Appendix F variant: deduped licenses with seen_in counts across packages."""
    elements = []
    elements.append(TocEntry("Appendix F: License Analysis", styles["toc_h1"], toc_level=0))

    rollup = context["rollup"]
    licenses = rollup.get("top_licenses", [])

    if not licenses:
        elements.append(Paragraph("No license data available.", styles["body"]))
        return elements

    elements.append(
        Paragraph(
            f"Across the rollup, <b>{len(licenses)}</b> unique license "
            f"identifier{'s were' if len(licenses) != 1 else ' was'} observed. "
            "The Seen In column counts how many packages each license appears in.",
            styles["body"],
        )
    )
    elements.append(Spacer(1, 10))

    headers = [
        Paragraph(f"<b>{h}</b>", styles["table_header"]) for h in ["License", "Family", "Seen In"]
    ]
    rows = [headers]
    for lic in licenses[:50]:  # cap to keep PDF manageable
        rows.append(
            [
                Paragraph(lic.get("name", ""), styles["table_cell"]),
                Paragraph(lic.get("family", ""), styles["table_cell_small"]),
                Paragraph(str(lic.get("seen_in", 1)), styles["table_cell"]),
            ]
        )
    col_widths = [FRAME_W * 0.50, FRAME_W * 0.30, FRAME_W * 0.20]
    t = Table(rows, colWidths=col_widths, repeatRows=1)
    cmds = _data_table_style()
    _add_alt_row_shading(cmds, len(rows))
    cmds.append(("ALIGN", (2, 0), (2, -1), "CENTER"))
    t.setStyle(TableStyle(cmds))
    elements.append(t)
    return elements


# ---------------------------------------------------------------------------
# Per-package detail appendix (Appendix G)
# ---------------------------------------------------------------------------


def _build_per_package_appendix(context: dict, styles: dict) -> list:
    """Appendix G: one row per package with verdict, counts, top vulns."""
    elements = []
    elements.append(TocEntry("Appendix G: Per-Package Detail", styles["toc_h1"], toc_level=0))
    elements.append(Spacer(1, 8))

    packages = context.get("packages", [])
    if not packages:
        elements.append(Paragraph("No packages to detail.", styles["body"]))
        return elements

    elements.append(
        Paragraph(
            "Compact summary of every scanned package in this rollup. For full "
            "category-level findings, re-run rl-pdf scoped to the individual "
            "project (single-package mode).",
            styles["body"],
        )
    )
    elements.append(Spacer(1, 10))

    headers = [
        Paragraph(f"<b>{h}</b>", styles["table_header"])
        for h in [
            "Project / Package@Version",
            "Scan Date",
            "Verdict",
            "Comps",
            "Deps",
            "Active CVEs",
            "Triaged",
            "Top Severity",
        ]
    ]
    rows = [headers]
    for pkg in packages:
        ctx = pkg["context"]
        statuses = [a.get("status", "pass") for a in ctx.get("assessments", [])]
        if "fail" in statuses:
            verdict = "fail"
        elif "warning" in statuses:
            verdict = "warning"
        else:
            verdict = "pass"
        st = ctx.get("stats", {})
        vs = ctx.get("vuln_stats", {})
        active = vs.get("active", vs.get("total", 0))
        triaged = vs.get("triaged", 0)
        # Top severity for this package
        if vs.get("active_critical", 0) > 0:
            top_sev = "critical"
        elif vs.get("active_high", 0) > 0:
            top_sev = "high"
        elif vs.get("active_medium", 0) > 0:
            top_sev = "medium"
        elif vs.get("active_low", 0) > 0:
            top_sev = "low"
        else:
            top_sev = "info"

        rows.append(
            [
                Paragraph(
                    f"{pkg['project']}<br/><font size='6'>{pkg['package']}@{pkg['version']}</font>",
                    styles["table_cell_small"],
                ),
                Paragraph(pkg["scan_date"], styles["table_cell_small"]),
                _make_status_badge(verdict, styles),
                Paragraph(str(st.get("components", 0)), styles["table_cell_small"]),
                Paragraph(str(st.get("dependencies", 0)), styles["table_cell_small"]),
                Paragraph(str(active), styles["table_cell_small"]),
                Paragraph(
                    f'<font color="{RL_MUTED.hexval()}">{triaged}</font>',
                    styles["table_cell_small"],
                ),
                _make_sev_badge(top_sev)
                if active > 0
                else Paragraph("N/A", styles["table_cell_small"]),
            ]
        )

    col_widths = [
        FRAME_W * 0.22,
        FRAME_W * 0.10,
        FRAME_W * 0.13,
        FRAME_W * 0.08,
        FRAME_W * 0.08,
        FRAME_W * 0.11,
        FRAME_W * 0.10,
        FRAME_W * 0.18,
    ]
    t = Table(rows, colWidths=col_widths, repeatRows=1)
    cmds = _data_table_style()
    _add_alt_row_shading(cmds, len(rows))
    cmds.append(("ALIGN", (3, 0), (6, -1), "CENTER"))
    cmds.append(("VALIGN", (0, 1), (-1, -1), "MIDDLE"))
    t.setStyle(TableStyle(cmds))
    elements.append(t)
    return elements


# ---------------------------------------------------------------------------
# Unscanned packages appendix (Appendix H)
# ---------------------------------------------------------------------------


def _build_unscanned_appendix(context: dict, styles: dict) -> list:
    """Appendix H: list packages found in the store but lacking usable reports."""
    unscanned = context.get("unscanned", [])
    if not unscanned:
        return []

    elements = []
    elements.append(TocEntry("Appendix H: Unscanned Packages", styles["toc_h1"], toc_level=0))
    elements.append(Spacer(1, 8))
    elements.append(
        Paragraph(
            f"The following <b>{len(unscanned)}</b> "
            f"package{'s were' if len(unscanned) != 1 else ' was'} present in the "
            "rl-secure store but had no usable scan reports (no versions/ subtree "
            "or missing report.rl.json / report.cve.csv). They are listed here so "
            "the rollup totals are not misinterpreted as covering them.",
            styles["body"],
        )
    )
    elements.append(Spacer(1, 10))

    headers = [Paragraph(f"<b>{h}</b>", styles["table_header"]) for h in ["Project", "Package"]]
    rows = [headers]
    for project, package in unscanned:
        rows.append(
            [
                Paragraph(project, styles["table_cell"]),
                Paragraph(package, styles["table_cell"]),
            ]
        )
    col_widths = [FRAME_W * 0.5, FRAME_W * 0.5]
    t = Table(rows, colWidths=col_widths, repeatRows=1)
    cmds = _data_table_style()
    _add_alt_row_shading(cmds, len(rows))
    t.setStyle(TableStyle(cmds))
    elements.append(t)
    return elements
