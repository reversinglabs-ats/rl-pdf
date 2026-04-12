"""Appendix sections A-F: SAFE levels, methodology, vulns, components,
dependencies, licenses."""

from __future__ import annotations

from reportlab.lib import colors
from reportlab.lib.enums import TA_CENTER
from reportlab.lib.styles import ParagraphStyle
from reportlab.platypus import Paragraph, Spacer, Table, TableStyle

from ...constants import (
    FRAME_W,
    RL_DARK,
    RL_FAIL,
    RL_HIGH,
    RL_MEDIUM,
    RL_MUTED,
    RL_PASS,
)
from ..charts import _bar_chart
from ..styles import (
    _add_alt_row_shading,
    _data_table_style,
    _make_sev_badge,
    _make_status_badge,
)
from ..template import TocEntry


def _build_appendix_safe_levels(styles: dict) -> list:
    """Appendix A: Understanding SAFE Levels (static)."""
    elements = []
    elements.append(
        TocEntry(
            "Appendix A: Understanding SAFE Levels",
            styles["toc_h1"],
            toc_level=0,
        )
    )
    elements.append(Spacer(1, 8))

    elements.append(
        Paragraph(
            "The ReversingLabs SAFE (Software Assurance for Excellence) "
            "framework defines five assessment levels that represent "
            "increasing depth of security analysis. Each level builds "
            "upon the previous, providing progressively more comprehensive "
            "assurance of software security posture. The framework is "
            "designed to be applied at any stage of the software delivery "
            "lifecycle, from initial evaluation through continuous "
            "monitoring.",
            styles["body"],
        )
    )
    elements.append(Spacer(1, 8))
    elements.append(
        Paragraph(
            "SAFE levels are determined by the depth and breadth of "
            "analysis techniques applied to the software package. Higher "
            "levels incorporate additional data sources, more sophisticated "
            "analysis techniques, and broader threat intelligence "
            "correlation. Organizations should select the appropriate "
            "SAFE level based on the criticality of the software being "
            "assessed, regulatory requirements, and the organization's "
            "overall risk tolerance. The level achieved for a given "
            "assessment reflects the scan configuration and the "
            "capabilities available at the time of analysis.",
            styles["body"],
        )
    )
    elements.append(Spacer(1, 12))

    headers = [
        Paragraph("<b>Level</b>", styles["table_header"]),
        Paragraph("<b>Security Goals</b>", styles["table_header"]),
        Paragraph("<b>Focus Areas</b>", styles["table_header"]),
    ]
    rows = [headers]
    levels = [
        (
            "Level 1",
            "No malware detected\n"
            "No restricted behaviors\n"
            "No restricted networking\n"
            "No restricted licenses\n"
            "No tampered signatures\n"
            "No unprotected keys\n"
            "No source code leaks",
            "Foundational hygiene: secure libraries, basic coding standards, "
            "eliminating known vulnerabilities in dependencies.",
        ),
        (
            "Level 2",
            "No CVE patching mandates\n"
            "No suspicious components\n"
            "No riskware applications\n"
            "No code signing abuses\n"
            "No private key leaks",
            "Static code analysis, misconfiguration checks, appropriate "
            "use of permissions, moderate third-party component risks.",
        ),
        (
            "Level 3",
            "No malware-exploited CVEs\n"
            "No license restrictions\n"
            "No unsafe loading practices\n"
            "No signature coverage gaps\n"
            "No embedded private keys",
            "Secure coding enforcement, comprehensive vulnerability scans, "
            "compliance with recognized standards (OWASP, NIST).",
        ),
        (
            "Level 4",
            "No actively exploited CVEs\n"
            "No code loading abuses\n"
            "No revoked code signatures\n"
            "No deprecated code signing\n"
            "No package integrity errors",
            "Runtime behavior testing, memory safety checks, dynamic "
            "analysis tools simulating real-world attack scenarios.",
        ),
        (
            "Level 5",
            "No critical severity CVEs\n"
            "No patent restrictions\n"
            "No executable code packers\n"
            "No self-modifying executables",
            "Automated penetration testing, threat modeling, zero-trust "
            "principles, alignment with ISO/IEC 27001.",
        ),
    ]
    for level, goals, focus in levels:
        rows.append(
            [
                Paragraph(f"<b>{level}</b>", styles["table_cell"]),
                Paragraph(goals, styles["table_cell"]),
                Paragraph(focus, styles["table_cell"]),
            ]
        )

    t = Table(rows, colWidths=[FRAME_W * 0.12, FRAME_W * 0.40, FRAME_W * 0.48])
    cmds = _data_table_style()
    _add_alt_row_shading(cmds, len(rows))
    t.setStyle(TableStyle(cmds))
    elements.append(t)
    return elements


def _build_appendix_methodology(styles: dict) -> list:
    """Appendix B: Assessment Methodology (static)."""
    elements = []
    elements.append(
        TocEntry(
            "Appendix B: Assessment Methodology",
            styles["toc_h1"],
            toc_level=0,
        )
    )
    elements.append(Spacer(1, 8))

    elements.append(
        Paragraph(
            "The Spectra Assure assessment methodology follows a "
            "structured, multi-phase approach designed to provide "
            "comprehensive visibility into the security posture of "
            "software packages. The methodology is repeatable, "
            "evidence-based, and aligned with industry standards for "
            "software composition analysis and supply chain security.",
            styles["body"],
        )
    )
    elements.append(Spacer(1, 10))

    sections = [
        (
            "Risk Assessment",
            (
                "The assessment begins with a comprehensive risk evaluation "
                "of the software package. This includes recursive extraction "
                "of all embedded files and archives, identification of "
                "package contents by file type and format, analysis of "
                "metadata and identity information, and establishment of "
                "the software bill of materials (SBOM). Cryptographic "
                "hashes (MD5, SHA-1, SHA-256) are computed for integrity "
                "verification. Risk scoring is based on multiple weighted "
                "factors including vulnerability severity, exploit "
                "availability, malware association, and the presence of "
                "sensitive information. The resulting risk profile "
                "determines the overall deployment recommendation."
            ),
        ),
        (
            "Comprehensive Analysis",
            (
                "A multi-dimensional analysis is performed covering six "
                "key SAFE assessment areas: license compliance, secret "
                "detection, vulnerability assessment, application hardening, "
                "tampering detection, and malware scanning. Each area is "
                "evaluated independently using specialized analysis engines "
                "and contributes to the overall security posture assessment. "
                "License analysis evaluates SPDX identifiers and license "
                "family classification. Secret detection employs entropy "
                "analysis and pattern matching. Vulnerability assessment "
                "correlates components against CVE databases. Hardening "
                "checks verify compiler-level protections. Tampering "
                "detection validates integrity through structural analysis. "
                "Malware scanning uses signature and behavioral detection."
            ),
        ),
        (
            "Threat Validation",
            (
                "Identified threats are validated against authoritative "
                "threat intelligence sources, including the National "
                "Vulnerability Database (NVD), MITRE CVE registry, exploit "
                "databases such as Exploit-DB, and proprietary malware "
                "signature repositories. CVSS scores are used to assess "
                "potential impact, and exploit availability is checked to "
                "determine real-world exploitability. This validation step "
                "reduces false positives and enables risk-based "
                "prioritization. Vulnerabilities with known exploits or "
                "malware associations are flagged with elevated priority. "
                "Patch availability and mandate status (e.g., CISA KEV) "
                "are also tracked to support remediation planning."
            ),
        ),
        (
            "Remediation and Reporting",
            (
                "Findings are categorized by severity (critical, high, "
                "medium, low) and actionability. Each finding includes "
                "sufficient context for remediation planning, including "
                "the affected component identity, CVSS score, severity "
                "classification, exploit status, and available fixes. "
                "The report is structured to serve multiple audiences: "
                "the executive summary provides a high-level risk "
                "overview for decision-makers, the findings section "
                "offers category-level detail for security teams, and "
                "the appendices provide granular technical data for "
                "engineers. This layered approach ensures that all "
                "stakeholders have the information needed to take "
                "appropriate action."
            ),
        ),
        (
            "Key Takeaways",
            (
                "The assessment methodology is designed to provide "
                "actionable, evidence-based intelligence for security "
                "teams and engineering organizations. Results should be "
                "interpreted in the context of the organization's risk "
                "tolerance, deployment environment, and compliance "
                "requirements. Periodic reassessment is essential, as "
                "new vulnerabilities are continuously disclosed and "
                "threat actors actively target software supply chains. "
                "Organizations are encouraged to integrate Spectra Assure "
                "assessments into their CI/CD pipelines to establish "
                "continuous security validation and prevent the "
                "introduction of new risks during the development "
                "lifecycle."
            ),
        ),
    ]
    for title, body in sections:
        elements.append(Paragraph(title, styles["h3"]))
        elements.append(Paragraph(body, styles["body"]))
        elements.append(Spacer(1, 8))
    return elements


def _build_vuln_details(context: dict, styles: dict) -> list:
    """Appendix C: Vulnerability details table."""
    elements = []
    elements.append(
        TocEntry(
            "Appendix C: Vulnerability Details",
            styles["toc_h1"],
            toc_level=0,
        )
    )
    top = context["top_vulns"]
    total = context["vuln_stats"]["total"]

    if total == 0:
        elements.append(
            Paragraph(
                "No vulnerabilities were found.",
                styles["body"],
            )
        )
        return elements

    elements.append(
        Paragraph(
            f"Top <b>{len(top)}</b> of <b>{total}</b> unique CVEs, sorted by CVSS score.",
            styles["body"],
        )
    )
    elements.append(Spacer(1, 8))

    headers = [
        "CVE ID",
        "CVSS",
        "Sev",
        "Description",
        "Affected Product",
        "Exp",
        "Fix",
        "Tri",
    ]
    header_row = [Paragraph(f"<b>{h}</b>", styles["table_header"]) for h in headers]
    col_widths = [FRAME_W * p for p in [0.15, 0.05, 0.03, 0.40, 0.21, 0.053, 0.053, 0.053]]
    rows = [header_row]

    for v in top:
        desc = v["summary"][:120] + ("..." if len(v["summary"]) > 120 else "")
        product = f"{v['product_name']}@{v['product_ver']}"
        exp = "Y" if v["exploit"] else "N"
        fix = "Y" if v["fixable"] else "N"
        tri = "Y" if v["triaged"] else "N"
        exp_color = RL_FAIL if v["exploit"] else RL_PASS
        fix_color = RL_PASS if v["fixable"] else RL_FAIL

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
                _make_sev_badge(v["severity"]),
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
                Paragraph(product, styles["mono_small"]),
                Paragraph(
                    f'<font face="Helvetica" color="{exp_color.hexval()}"><b>{exp}</b></font>',
                    ParagraphStyle(
                        "f",
                        fontName="Helvetica",
                        fontSize=7,
                        alignment=TA_CENTER,
                    ),
                ),
                Paragraph(
                    f'<font face="Helvetica" color="{fix_color.hexval()}"><b>{fix}</b></font>',
                    ParagraphStyle(
                        "f2",
                        fontName="Helvetica",
                        fontSize=7,
                        alignment=TA_CENTER,
                    ),
                ),
                Paragraph(
                    f'<font face="Helvetica" '
                    f'color="{(RL_MUTED if v["triaged"] else RL_DARK).hexval()}">'
                    f"<b>{tri}</b></font>",
                    ParagraphStyle(
                        "f3",
                        fontName="Helvetica",
                        fontSize=7,
                        alignment=TA_CENTER,
                    ),
                ),
            ]
        )

    t = Table(rows, colWidths=col_widths, repeatRows=1)
    cmds = _data_table_style()
    _add_alt_row_shading(cmds, len(rows))
    cmds.append(("ALIGN", (1, 0), (2, -1), "CENTER"))
    cmds.append(("ALIGN", (5, 0), (7, -1), "CENTER"))
    cmds.append(("VALIGN", (2, 1), (2, -1), "MIDDLE"))
    t.setStyle(TableStyle(cmds))
    elements.append(t)

    if len(top) < total:
        elements.append(
            Paragraph(
                f'<font face="Helvetica" color="{RL_MUTED.hexval()}">'
                f"{total - len(top)} additional vulnerabilities "
                "not shown.</font>",
                styles["small"],
            )
        )
    return elements


def _build_components(context: dict, styles: dict) -> list:
    """Appendix D: Component inventory."""
    elements = []
    elements.append(
        TocEntry(
            "Appendix D: Component Inventory",
            styles["toc_h1"],
            toc_level=0,
        )
    )

    stats = context["stats"]
    total_comps = stats["components"]
    total_deps = stats["dependencies"]

    top_types = context["component_types"][:3]
    type_names = [t["type"] for t in top_types]
    if type_names:
        if len(type_names) > 1:
            types_str = ", ".join(type_names[:-1]) + f" and {type_names[-1]}"
        else:
            types_str = type_names[0]
        summary = (
            f"This package contains <b>{total_comps}</b> software "
            f"components with <b>{total_deps}</b> dependencies. "
            f"The most common component types are {types_str}."
        )
    else:
        summary = (
            f"This package contains <b>{total_comps}</b> software "
            f"components with <b>{total_deps}</b> dependencies."
        )
    elements.append(Paragraph(summary, styles["body"]))
    elements.append(Spacer(1, 10))

    if context["component_types"]:
        elements.append(Paragraph("Component Types", styles["h3"]))
        chart = _bar_chart(
            context["component_types"],
            "type",
            "count",
            "pct",
        )
        elements.append(chart)
        elements.append(Spacer(1, 10))

    elements.append(Paragraph("Top Components by Risk", styles["h3"]))
    comp_headers = [
        "Name",
        "Type",
        "Version",
        "PURL / CPE",
        "License",
        "Quality",
    ]
    comp_col_w = [FRAME_W * p for p in [0.20, 0.13, 0.08, 0.27, 0.20, 0.12]]
    comp_rows = [[Paragraph(f"<b>{h}</b>", styles["table_header"]) for h in comp_headers]]

    for c in context["top_components"]:
        purl_cpe = c["purl"] or c["cpe"] or "\u2014"
        comp_rows.append(
            [
                Paragraph(c["name"], styles["table_cell_small"]),
                Paragraph(c["type"], styles["table_cell_small"]),
                Paragraph(c["version"], styles["table_cell_mono"]),
                Paragraph(purl_cpe, styles["mono_small"]),
                Paragraph(c["license"] or "\u2014", styles["table_cell_small"]),
                _make_status_badge(c["quality_status"], styles),
            ]
        )

    ct = Table(comp_rows, colWidths=comp_col_w, repeatRows=1)
    cmds = _data_table_style()
    _add_alt_row_shading(cmds, len(comp_rows))
    ct.setStyle(TableStyle(cmds))
    elements.append(ct)
    return elements


def _build_dependencies(context: dict, styles: dict) -> list:
    """Appendix E: Dependencies table."""
    elements = []
    elements.append(
        TocEntry(
            "Appendix E: Top Dependencies",
            styles["toc_h1"],
            toc_level=0,
        )
    )

    total_deps = context["stats"]["dependencies"]
    shown = len(context["top_dependencies"])
    elements.append(
        Paragraph(
            f"Showing <b>{shown}</b> of <b>{total_deps}</b> dependencies, sorted alphabetically.",
            styles["body"],
        )
    )
    elements.append(Spacer(1, 8))

    dep_headers = ["Product", "Version", "PURL", "License", "Publisher"]
    dep_col_w = [FRAME_W * p for p in [0.18, 0.10, 0.38, 0.20, 0.14]]
    dep_rows = [[Paragraph(f"<b>{h}</b>", styles["table_header"]) for h in dep_headers]]

    for d in context["top_dependencies"]:
        dep_rows.append(
            [
                Paragraph(d["product"], styles["table_cell_small"]),
                Paragraph(d["version"], styles["table_cell_mono"]),
                Paragraph(d["purl"] or "\u2014", styles["mono_small"]),
                Paragraph(d["license"] or "\u2014", styles["table_cell_small"]),
                Paragraph(
                    d["publisher"] or "\u2014",
                    styles["table_cell_small"],
                ),
            ]
        )

    dt = Table(dep_rows, colWidths=dep_col_w, repeatRows=1)
    cmds = _data_table_style()
    _add_alt_row_shading(cmds, len(dep_rows))
    dt.setStyle(TableStyle(cmds))
    elements.append(dt)
    return elements


def _license_bar_color(item: dict) -> colors.HexColor:
    """Color for license family bar chart."""
    family = item.get("family", "")
    if family == "Copyleft":
        return RL_HIGH
    if family == "Permissive":
        return RL_PASS
    if family == "Weak Copyleft":
        return RL_MEDIUM
    if family == "Proprietary":
        return colors.HexColor("#5864a7")
    return colors.HexColor("#9ba2ca")


def _build_licenses(context: dict, styles: dict) -> list:
    """Appendix F: License analysis."""
    elements = []
    elements.append(
        TocEntry(
            "Appendix F: License Analysis",
            styles["toc_h1"],
            toc_level=0,
        )
    )

    n_licenses = len(context["licenses"])
    families = context["license_families"]
    permissive = sum(f["count"] for f in families if f["family"] == "Permissive")
    copyleft = sum(f["count"] for f in families if "Copyleft" in f["family"])
    la = context["license_assessment"]
    status_sentence = ""
    if la:
        if la["status"] == "pass":
            status_sentence = " The license assessment passed all checks."
        else:
            status_sentence = (
                f" The license assessment flagged {la['count']} "
                f"finding{'s' if la['count'] != 1 else ''}."
            )
    summary = (
        f"The package includes <b>{n_licenses}</b> distinct "
        f"license{'s' if n_licenses != 1 else ''}."
    )
    if permissive or copyleft:
        summary += f" {permissive} permissive, {copyleft} copyleft."
    summary += status_sentence
    elements.append(Paragraph(summary, styles["body"]))
    elements.append(Spacer(1, 10))

    if context["license_families"]:
        elements.append(
            Paragraph(
                "License Family Distribution",
                styles["h3"],
            )
        )
        chart = _bar_chart(
            context["license_families"],
            "family",
            "count",
            "pct",
            color_fn=_license_bar_color,
        )
        elements.append(chart)
        elements.append(Spacer(1, 10))

    elements.append(Paragraph("License Assessment", styles["h3"]))
    la = context["license_assessment"]
    if la:
        la_headers = [
            Paragraph(f"<b>{h}</b>", styles["table_header"]) for h in ["Status", "Finding", "Count"]
        ]
        la_rows = [la_headers]
        la_rows.append(
            [
                _make_status_badge(la["status"], styles),
                Paragraph(la["label"], styles["table_cell"]),
                Paragraph(str(la["count"]), styles["table_cell"]),
            ]
        )
        for ev in la["evaluations"]:
            la_rows.append(
                [
                    _make_status_badge(ev["status"], styles),
                    Paragraph(
                        f"&nbsp;&nbsp;&nbsp;{ev['label']}",
                        styles["table_cell"],
                    ),
                    Paragraph(str(ev["count"]), styles["table_cell"]),
                ]
            )
        lat = Table(la_rows, colWidths=[60, FRAME_W - 120, 60])
        cmds = _data_table_style()
        _add_alt_row_shading(cmds, len(la_rows))
        lat.setStyle(TableStyle(cmds))
        elements.append(lat)
    else:
        elements.append(
            Paragraph(
                '<font face="Helvetica" color="#867d79">'
                "No license assessment data available.</font>",
                styles["body"],
            )
        )
    elements.append(Spacer(1, 10))

    elements.append(Paragraph("Declared Licenses", styles["h3"]))
    lic_headers = [Paragraph(f"<b>{h}</b>", styles["table_header"]) for h in ["License", "Family"]]
    lic_rows = [lic_headers]
    for lic in context["licenses"]:
        lic_rows.append(
            [
                Paragraph(lic["name"], styles["table_cell"]),
                Paragraph(lic["family"], styles["table_cell"]),
            ]
        )
    lt = Table(
        lic_rows,
        colWidths=[FRAME_W * 0.6, FRAME_W * 0.4],
        repeatRows=1,
    )
    cmds = _data_table_style()
    _add_alt_row_shading(cmds, len(lic_rows))
    lt.setStyle(TableStyle(cmds))
    elements.append(lt)
    return elements
