"""Findings section: SAFE grid, vuln visuals, quality cards, per-category analysis."""

from __future__ import annotations

from reportlab.lib import colors
from reportlab.lib.styles import ParagraphStyle
from reportlab.platypus import Paragraph, Spacer, Table, TableStyle

from ...constants import (
    CATEGORY_ORDER,
    FRAME_W,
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
    filter_and_sort_evaluations,
)
from ..prose import _describe_assessment, _generate_finding_prose
from ..styles import (
    _add_alt_row_shading,
    _data_table_style,
    _make_sev_badge,
    _make_status_badge,
    _make_step_type_badge,
    _status_color,
)
from ..template import TocEntry


def _build_safe_grid(context: dict, styles: dict) -> list:
    """3-column SAFE Assessment grid (no section heading)."""
    elements = []

    column_map = {
        "licenses": "Compliance",
        "secrets": "Compliance",
        "vulnerabilities": "Security",
        "hardening": "Security",
        "tampering": "Threats",
        "malware": "Threats",
    }
    columns: dict[str, list] = {"Compliance": [], "Security": [], "Threats": []}
    for a in context["assessments"]:
        cat_key = a["category"].lower()
        col_name = column_map.get(cat_key, "Security")
        columns[col_name].append(a)

    col_w = (FRAME_W - 16) / 3

    def _build_column(title, items):
        col_elements = []
        col_elements.append(
            [
                Paragraph(
                    f'<font face="Helvetica" size="10"><b>{title}</b></font>',
                    ParagraphStyle(
                        "col_h",
                        fontName="Helvetica-Bold",
                        fontSize=10,
                        leading=14,
                        textColor=RL_DARK,
                    ),
                )
            ]
        )
        col_elements.append([Spacer(1, 6)])
        for a in items:
            dot_color = _status_color(a["status"])
            description = _describe_assessment(
                a["category"].lower(),
                a["status"],
                a["count"],
            )
            item_text = (
                f'<font face="Helvetica" color="{dot_color.hexval()}" '
                f'size="12">\u25cf</font> '
                f'<font face="Helvetica" size="9">'
                f"<b>{a['category']}</b></font><br/>"
                f'<font face="Helvetica" color="{RL_MUTED.hexval()}" '
                f'size="7">{description}</font>'
            )
            col_elements.append(
                [
                    Paragraph(
                        item_text,
                        ParagraphStyle(
                            "assess_item",
                            fontName="Helvetica",
                            fontSize=9,
                            leading=12,
                            spaceBefore=4,
                            spaceAfter=4,
                        ),
                    )
                ]
            )
        col_table = Table(col_elements, colWidths=[col_w])
        col_table.setStyle(
            TableStyle(
                [
                    ("LEFTPADDING", (0, 0), (-1, -1), 8),
                    ("RIGHTPADDING", (0, 0), (-1, -1), 8),
                    ("TOPPADDING", (0, 0), (-1, -1), 3),
                    ("BOTTOMPADDING", (0, 0), (-1, -1), 3),
                ]
            )
        )
        return col_table

    compliance_col = _build_column("Compliance", columns["Compliance"])
    security_col = _build_column("Security", columns["Security"])
    threats_col = _build_column("Threats", columns["Threats"])

    grid = Table(
        [[compliance_col, security_col, threats_col]],
        colWidths=[col_w + 4, col_w + 4, col_w + 4],
    )
    grid.setStyle(
        TableStyle(
            [
                ("VALIGN", (0, 0), (-1, -1), "TOP"),
                ("LEFTPADDING", (0, 0), (-1, -1), 0),
                ("RIGHTPADDING", (0, 0), (-1, -1), 2),
                ("BOX", (0, 0), (0, -1), 0.5, RL_BORDER),
                ("BOX", (1, 0), (1, -1), 0.5, RL_BORDER),
                ("BOX", (2, 0), (2, -1), 0.5, RL_BORDER),
                ("BACKGROUND", (0, 0), (-1, -1), RL_BG_ALT),
            ]
        )
    )
    elements.append(grid)
    return elements


def _build_vuln_visuals(context: dict, styles: dict) -> list:
    """Vulnerability visuals: severity cards + exploitation lifecycle."""
    elements: list = []
    vs = context["vuln_stats"]
    total = vs["total"]
    if total == 0:
        return elements

    half_w = (FRAME_W - 12) / 2

    # --- Left table: Severity Distribution ---
    sev_header = [
        Paragraph("<b>Severity</b>", styles["table_header"]),
        Paragraph("<b>Count</b>", styles["table_header"]),
    ]
    sev_rows = [sev_header]
    sev_items = [
        ("Critical", vs["critical"], RL_CRITICAL),
        ("High", vs["high"], RL_HIGH),
        ("Medium", vs["medium"], RL_MEDIUM),
        ("Low", vs["low"], RL_LOW),
    ]
    for label, count, _color in sev_items:
        sev_rows.append(
            [
                _make_sev_badge(label.lower()),
                Paragraph(f"<b>{count}</b>", styles["table_cell"]),
            ]
        )

    sev_table = Table(sev_rows, colWidths=[half_w * 0.6, half_w * 0.4])
    sev_cmds = _data_table_style()
    _add_alt_row_shading(sev_cmds, len(sev_rows))
    sev_table.setStyle(TableStyle(sev_cmds))

    # --- Right table: Exploitation Lifecycle ---
    lc_header = [
        Paragraph("<b>Stage</b>", styles["table_header"]),
        Paragraph("<b>Count</b>", styles["table_header"]),
    ]
    lc_rows = [lc_header]
    lifecycle_stages = [
        ("Exploits Unknown", total - vs["exploit"]),
        ("Exploits Exist", vs["exploit"]),
        ("Exploited by Malware", vs["malware"]),
        ("Patching Mandated", vs["mandate"]),
    ]
    for label, count in lifecycle_stages:
        lc_rows.append(
            [
                Paragraph(label, styles["table_cell"]),
                Paragraph(f"<b>{count}</b>", styles["table_cell"]),
            ]
        )

    lc_table = Table(lc_rows, colWidths=[half_w * 0.7, half_w * 0.3])
    lc_cmds = _data_table_style()
    _add_alt_row_shading(lc_cmds, len(lc_rows))
    lc_table.setStyle(TableStyle(lc_cmds))

    # Side-by-side layout
    side_by_side = Table(
        [[sev_table, lc_table]],
        colWidths=[half_w, half_w],
        hAlign="LEFT",
    )
    side_by_side.setStyle(
        TableStyle(
            [
                ("VALIGN", (0, 0), (-1, -1), "TOP"),
                ("LEFTPADDING", (0, 0), (0, 0), 0),
                ("RIGHTPADDING", (0, 0), (0, 0), 6),
                ("LEFTPADDING", (1, 0), (1, 0), 6),
                ("RIGHTPADDING", (1, 0), (1, 0), 0),
                ("TOPPADDING", (0, 0), (-1, -1), 0),
                ("BOTTOMPADDING", (0, 0), (-1, -1), 0),
            ]
        )
    )
    elements.append(side_by_side)
    elements.append(Spacer(1, 4))
    return elements


def _build_quality_cards(context: dict, styles: dict) -> list:
    """Quality summary prose + side-by-side issue/metric cards."""
    elements = []
    q = context["quality"]
    total_checks = q["issues"]["total"] + q["metrics"]["total"]
    total_fail = q["issues"]["fail"] + q["metrics"]["fail"]

    if total_fail == 0:
        summary = (
            f"Software quality analysis evaluated <b>{total_checks}</b> "
            "checks across two dimensions: issues (policy violations "
            "and best-practice deviations) and metrics (quantitative "
            "measurements of software composition and complexity). "
            "Quality checks assess factors such as debugging artifacts, "
            "build reproducibility, dependency hygiene, and code "
            "complexity indicators. All quality checks passed "
            "successfully, indicating that the package adheres to "
            "established software quality standards."
        )
    else:
        summary = (
            f"Software quality analysis evaluated <b>{total_checks}</b> "
            "checks across two dimensions: issues (policy violations "
            "and best-practice deviations) and metrics (quantitative "
            "measurements of software composition and complexity). "
            f'<font face="Helvetica" color="'
            f'{RL_FAIL.hexval()}"><b>{total_fail}</b></font> '
            f"check{'s' if total_fail != 1 else ''} failed "
            f"({q['issues']['fail']} "
            f"issue{'s' if q['issues']['fail'] != 1 else ''}, "
            f"{q['metrics']['fail']} "
            f"metric{'s' if q['metrics']['fail'] != 1 else ''}). "
            "Failed quality checks may indicate debugging artifacts "
            "left in production builds, excessive complexity, or "
            "deviations from packaging best practices that should "
            "be addressed."
        )
    elements.append(Paragraph(summary, styles["body"]))
    elements.append(Spacer(1, 12))

    half_w = (FRAME_W - 16) / 2

    def _quality_card(title: str, data: dict) -> Table:
        rows = []
        rows.append(
            [
                Paragraph(
                    f'<font face="Helvetica" size="10"><b>{title}</b></font>',
                    ParagraphStyle(
                        "qt",
                        fontName="Helvetica-Bold",
                        fontSize=10,
                        leading=14,
                        textColor=RL_DARK,
                    ),
                )
            ]
        )
        rows.append([Spacer(1, 4)])
        rows.append([_make_status_badge(data["status"], styles)])
        rows.append([Spacer(1, 6)])
        for sev, color in [("High", RL_HIGH), ("Medium", RL_MEDIUM), ("Low", RL_LOW)]:
            count = data[sev.lower()]
            rows.append(
                [
                    Paragraph(
                        f'<font face="Helvetica" color="{color.hexval()}">'
                        f"<b>{count}</b></font>"
                        f'<font face="Helvetica"> {sev}</font>',
                        styles["body"],
                    )
                ]
            )
        rows.append([Spacer(1, 4)])
        rows.append(
            [
                Paragraph(
                    f'<font face="Helvetica"><b>{data["total"]}</b> Total  |  '
                    f'<font face="Helvetica" color="{RL_PASS.hexval()}">'
                    f"{data['pass']}</font> Pass  |  "
                    f'<font face="Helvetica" color="{RL_FAIL.hexval()}">'
                    f"{data['fail']}</font> Fail</font>",
                    styles["body"],
                )
            ]
        )
        t = Table(rows, colWidths=[half_w])
        t.setStyle(
            TableStyle(
                [
                    ("LEFTPADDING", (0, 0), (-1, -1), 10),
                    ("RIGHTPADDING", (0, 0), (-1, -1), 10),
                    ("TOPPADDING", (0, 0), (-1, -1), 3),
                    ("BOTTOMPADDING", (0, 0), (-1, -1), 3),
                    ("BACKGROUND", (0, 0), (-1, -1), RL_BG_ALT),
                    ("BOX", (0, 0), (-1, -1), 0.5, RL_BORDER),
                ]
            )
        )
        return t

    issues_card = _quality_card("Issues", q["issues"])
    metrics_card = _quality_card("Metrics", q["metrics"])

    side_by_side = Table(
        [[issues_card, metrics_card]],
        colWidths=[half_w + 8, half_w + 8],
    )
    side_by_side.setStyle(
        TableStyle(
            [
                ("VALIGN", (0, 0), (-1, -1), "TOP"),
                ("LEFTPADDING", (0, 0), (-1, -1), 0),
                ("RIGHTPADDING", (0, 0), (-1, -1), 0),
            ]
        )
    )
    elements.append(side_by_side)
    return elements


def _build_findings(context: dict, styles: dict) -> list:
    """Findings: SAFE grid + per-category prose + inline visuals."""
    elements = []
    elements.append(
        TocEntry(
            "Findings",
            styles["toc_h1"],
            toc_level=0,
        )
    )
    elements.append(Spacer(1, 4))

    # Intro paragraph
    elements.append(
        Paragraph(
            "The following findings are organized according to the "
            "ReversingLabs SAFE framework, which evaluates software "
            "packages across six core security dimensions: license "
            "compliance, secret detection, vulnerability assessment, "
            "application hardening, tampering detection, and malware "
            "scanning. Each category is assessed independently and "
            "assigned a pass, warning, or fail status. The grid below "
            "provides a consolidated overview, followed by detailed "
            "per-category analysis with supporting visuals where "
            "applicable.",
            styles["body"],
        )
    )
    elements.append(Spacer(1, 12))

    # SAFE Assessment grid at top
    elements.extend(_build_safe_grid(context, styles))
    elements.append(Spacer(1, 16))

    # Per-category subsections

    # Build a lookup from assessments
    assess_map = {}
    for a in context["assessments"]:
        assess_map[a["category"].lower()] = a

    for cat_name in CATEGORY_ORDER:
        cat_key = cat_name.lower()
        a = assess_map.get(cat_key)
        if a is None:
            continue

        # Hidden TOC anchor
        toc_anchor_style = ParagraphStyle(
            "toc_anchor",
            fontSize=0.1,
            leading=0.1,
            spaceBefore=0,
            spaceAfter=0,
            textColor=colors.white,
        )
        elements.append(TocEntry(cat_name, toc_anchor_style, toc_level=1))

        # Section divider bar with category name + status badge
        cat_status = a.get("status", "pass")
        cat_accent = (
            RL_FAIL if cat_status == "fail" else RL_WARN if cat_status == "warning" else RL_PASS
        )
        section_label = Paragraph(
            f'<font face="Helvetica-Bold" size="11" color="{RL_DARK.hexval()}">{cat_name}</font>',
            styles["body"],
        )
        section_badge = _make_status_badge(cat_status, styles)
        section_bar = Table(
            [[section_label, section_badge]],
            colWidths=[FRAME_W - 70, 60],
            hAlign="LEFT",
        )
        section_bar.setStyle(
            TableStyle(
                [
                    ("BACKGROUND", (0, 0), (-1, -1), RL_BG_HEADER),
                    ("LINEBEFORE", (0, 0), (0, -1), 4, cat_accent),
                    ("LINEBELOW", (0, 0), (-1, -1), 1, RL_BORDER),
                    ("VALIGN", (0, 0), (-1, -1), "MIDDLE"),
                    ("TOPPADDING", (0, 0), (-1, -1), 6),
                    ("BOTTOMPADDING", (0, 0), (-1, -1), 6),
                    ("LEFTPADDING", (0, 0), (0, 0), 10),
                    ("ALIGN", (-1, 0), (-1, 0), "RIGHT"),
                    ("RIGHTPADDING", (-1, 0), (-1, 0), 8),
                ]
            )
        )
        elements.append(Spacer(1, 12))
        elements.append(section_bar)
        elements.append(Spacer(1, 8))

        base_prose = _generate_finding_prose(
            cat_key,
            a["status"],
            a["count"],
            context,
        )
        elements.append(Paragraph(base_prose, styles["body"]))
        elements.append(Spacer(1, 8))

        # Per-policy details with inline table rows (when metadata available)
        triggered = filter_and_sort_evaluations(a.get("evaluations", []))
        if triggered:
            elements.append(
                Paragraph(
                    '<font face="Helvetica-Bold" size="8">'
                    "The following policy evaluations were triggered:</font>",
                    styles["body"],
                )
            )
            elements.append(Spacer(1, 4))
            for i, ev in enumerate(triggered):
                pid = ev.get("policy_id", "")
                label = ev.get("label", "")
                desc = ev.get("description", "")

                # Policy heading with colored left accent
                heading_para = Paragraph(
                    f'<font face="Helvetica-Bold" size="10">'
                    f"{pid}</font>"
                    f'<font face="Helvetica" size="10"> \u2014 {label}</font>',
                    styles["body"],
                )
                heading_bar = Table(
                    [[heading_para]],
                    colWidths=[FRAME_W - 6],
                    hAlign="LEFT",
                )
                ev_status = ev.get("status", "pass")
                accent = (
                    RL_FAIL
                    if ev_status == "fail"
                    else (RL_MEDIUM if ev_status == "warning" else RL_PASS)
                )
                heading_bar.setStyle(
                    TableStyle(
                        [
                            ("BACKGROUND", (0, 0), (-1, -1), RL_BG_ALT),
                            ("LINEBEFORE", (0, 0), (0, -1), 3, accent),
                            ("VALIGN", (0, 0), (-1, -1), "MIDDLE"),
                            ("TOPPADDING", (0, 0), (-1, -1), 5),
                            ("BOTTOMPADDING", (0, 0), (-1, -1), 5),
                            ("LEFTPADDING", (0, 0), (-1, -1), 8),
                        ]
                    )
                )
                elements.append(heading_bar)
                elements.append(Spacer(1, 6))

                # Evaluation table with header + data row
                p_val = ev.get("priority")
                p_str = f"P{p_val}" if p_val is not None else "\u2014"
                ev_count = ev.get("count", 0)
                header_row = [
                    Paragraph("<b>Policy ID</b>", styles["table_header"]),
                    Paragraph("<b>Status</b>", styles["table_header"]),
                    Paragraph("<b>Finding</b>", styles["table_header"]),
                    Paragraph("<b>Count</b>", styles["table_header"]),
                    Paragraph("<b>Priority</b>", styles["table_header"]),
                    Paragraph("<b>Effort</b>", styles["table_header"]),
                ]
                data_row = [
                    Paragraph(pid, styles["table_cell"]),
                    _make_status_badge(ev.get("status", "pass"), styles),
                    Paragraph(label, styles["table_cell"]),
                    Paragraph(str(ev_count), styles["table_cell"]),
                    Paragraph(p_str, styles["table_cell"]),
                    Paragraph(ev.get("effort", "").title(), styles["table_cell"]),
                ]
                col_widths = [55, 55, FRAME_W - 260, 40, 45, 55]
                tbl = Table(
                    [header_row, data_row],
                    colWidths=col_widths,
                    hAlign="LEFT",
                )
                tbl.setStyle(TableStyle(_data_table_style()))
                elements.append(tbl)
                elements.append(Spacer(1, 8))

                # Policy description
                if desc:
                    elements.append(Paragraph(desc, styles["body"]))
                    elements.append(Spacer(1, 8))

                # Remediation steps with type badges
                steps = ev.get("steps", [])
                if steps:
                    elements.append(
                        Paragraph(
                            '<font face="Helvetica-Bold" size="9">Remediation Steps</font>',
                            styles["body"],
                        )
                    )
                    elements.append(Spacer(1, 4))
                    for step in steps:
                        step_type = step.get("type", "")
                        step_content = step.get("content", "")
                        badge = _make_step_type_badge(step_type)
                        step_row = Table(
                            [[badge, Paragraph(step_content, styles["body"])]],
                            colWidths=[65, FRAME_W - 75],
                            hAlign="LEFT",
                            style=TableStyle(
                                [
                                    ("VALIGN", (0, 0), (-1, -1), "TOP"),
                                    ("LEFTPADDING", (0, 0), (-1, -1), 0),
                                    ("RIGHTPADDING", (0, 0), (-1, -1), 0),
                                    ("TOPPADDING", (0, 0), (-1, -1), 2),
                                    ("BOTTOMPADDING", (0, 0), (-1, -1), 4),
                                ]
                            ),
                        )
                        elements.append(step_row)

                # Separator between policies
                if i < len(triggered) - 1:
                    elements.append(Spacer(1, 8))
                    sep = Table(
                        [[""]],
                        colWidths=[FRAME_W],
                        rowHeights=[1],
                        style=TableStyle(
                            [
                                ("LINEBELOW", (0, 0), (-1, -1), 0.5, RL_BORDER),
                                ("TOPPADDING", (0, 0), (-1, -1), 0),
                                ("BOTTOMPADDING", (0, 0), (-1, -1), 0),
                            ]
                        ),
                    )
                    elements.append(sep)
                    elements.append(Spacer(1, 8))
                else:
                    elements.append(Spacer(1, 10))

        # Inline vuln visuals for Vulnerabilities
        if cat_key == "vulnerabilities":
            vs = context["vuln_stats"]
            total = vs["total"]
            if total > 0:
                comp_count = context["stats"]["components"]
                vuln_summary = (
                    f"The analysis identified <b>{total}</b> "
                    f"vulnerabilities across <b>{comp_count}</b> "
                    "components. "
                )
                sev_parts = []
                if vs["critical"] > 0:
                    sev_parts.append(
                        f'<font face="Helvetica" color="'
                        f'{RL_CRITICAL.hexval()}"><b>'
                        f"{vs['critical']}</b></font> critical"
                    )
                if vs["high"] > 0:
                    sev_parts.append(
                        f'<font face="Helvetica" color="'
                        f'{RL_HIGH.hexval()}"><b>'
                        f"{vs['high']}</b></font> high"
                    )
                if vs["medium"] > 0:
                    sev_parts.append(
                        f'<font face="Helvetica" color="'
                        f'{RL_MEDIUM.hexval()}"><b>'
                        f"{vs['medium']}</b></font> medium"
                    )
                if vs["low"] > 0:
                    sev_parts.append(
                        f'<font face="Helvetica" color="'
                        f'{RL_LOW.hexval()}"><b>'
                        f"{vs['low']}</b></font> low"
                    )
                if sev_parts:
                    if len(sev_parts) > 1:
                        vuln_summary += ", ".join(sev_parts[:-1]) + f", and {sev_parts[-1]}"
                    else:
                        vuln_summary += sev_parts[0]
                    vuln_summary += " severity."
                elements.append(Paragraph(vuln_summary, styles["body"]))
                elements.append(Spacer(1, 8))
            elements.extend(_build_vuln_visuals(context, styles))
            elements.extend(_build_component_impact_table(context, styles))

    return elements


def _build_component_impact_table(context: dict, styles: dict) -> list:
    """Component-level vulnerability narrative table.

    Groups active (non-triaged) vulnerabilities by ``product_name``, and for
    each component generates a concise analysis blurb covering: what it is,
    how many CVEs affect it, the max severity, and the recommended upgrade
    path. Capped at 10 components to keep the section digestible.

    Edge cases handled:
    - No ``all_vulns`` key → returns empty.
    - All vulns triaged → returns empty.
    - Component has no ``resolved_ver`` → prose says "no fix available".
    - Only one CVE per component → singular grammar.
    - Summary text missing → falls back to generic description.
    """
    all_vulns = context.get("all_vulns", [])
    active = [v for v in all_vulns if not v.get("triaged") and v.get("product_name")]
    if not active:
        return []

    # Group by component name
    by_component: dict[str, list[dict]] = {}
    for v in active:
        by_component.setdefault(v["product_name"], []).append(v)

    # Sort by max CVSS desc, then by CVE count desc
    ranked = sorted(
        by_component.items(),
        key=lambda t: (max(v["cvss_score"] for v in t[1]), len(t[1])),
        reverse=True,
    )[:10]

    if not ranked:
        return []

    elements: list = []
    elements.append(Spacer(1, 12))
    elements.append(
        Paragraph(
            "<b>Component Impact Analysis</b>",
            styles["h3"],
        )
    )
    elements.append(
        Paragraph(
            "The following components have the most significant vulnerability "
            "exposure. Each entry summarises the risk and the recommended "
            "remediation path.",
            styles["body"],
        )
    )
    elements.append(Spacer(1, 8))

    headers = [Paragraph(f"<b>{h}</b>", styles["table_header"]) for h in ["Component", "Analysis"]]
    rows = [headers]

    for comp_name, vulns in ranked:
        n = len(vulns)
        max_cvss = max(v["cvss_score"] for v in vulns)
        max_sev = max(
            (v["severity"] for v in vulns),
            key=lambda s: {"critical": 4, "high": 3, "medium": 2, "low": 1}.get(s, 0),
        )
        # Get the best fix version for this component (highest resolved_ver)
        fix_versions = [
            v["resolved_ver"] for v in vulns if v.get("resolved_ver") and v.get("fixable")
        ]
        # Current version from the first vuln
        current = vulns[0].get("product_ver", "")

        # Representative summary: pick the highest-CVSS CVE's summary
        best_vuln = max(vulns, key=lambda v: v["cvss_score"])
        summary_text = best_vuln.get("summary", "")

        # Build analysis prose
        parts = []
        ver_note = f" (version {current})" if current else ""
        parts.append(
            f"The <b>{comp_name}</b>{ver_note} dependency has been identified "
            f"with <b>{n}</b> "
            f"{'vulnerabilities' if n != 1 else 'vulnerability'}"
            f" (max CVSS: <b>{max_cvss:.1f}</b>, {max_sev} severity)."
        )
        if summary_text:
            # Use the top CVE summary as a representative risk description
            clipped = summary_text[:200] + ("..." if len(summary_text) > 200 else "")
            parts.append(clipped)
        if fix_versions:
            from ..prose import _best_fix_ver

            recommended = _best_fix_ver(fix_versions)
            parts.append(
                f"To mitigate these security risks, upgrading to version "
                f"<b>{recommended}</b> is recommended."
            )
        elif any(v.get("fixable") for v in vulns):
            parts.append("Fixes are available — upgrade to the latest patched version.")
        else:
            parts.append(
                "No fix is currently available. Monitor for patches and "
                "consider compensating controls."
            )

        analysis = " ".join(parts)
        rows.append(
            [
                Paragraph(
                    f"<b>{comp_name}</b>",
                    ParagraphStyle(
                        "comp_name",
                        fontName="Helvetica-Bold",
                        fontSize=8,
                        leading=10,
                        textColor=RL_DARK,
                    ),
                ),
                Paragraph(
                    analysis,
                    ParagraphStyle(
                        "comp_analysis",
                        fontName="Helvetica",
                        fontSize=7.5,
                        leading=10,
                        textColor=RL_DARK,
                    ),
                ),
            ]
        )

    col_widths = [FRAME_W * 0.18, FRAME_W * 0.82]
    t = Table(rows, colWidths=col_widths, repeatRows=1)
    cmds = _data_table_style()
    _add_alt_row_shading(cmds, len(rows))
    t.setStyle(TableStyle(cmds))
    elements.append(t)
    return elements
