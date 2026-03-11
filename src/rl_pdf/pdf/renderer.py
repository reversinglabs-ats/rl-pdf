"""PDF story assembly and rendering via multiBuild."""

from __future__ import annotations

import os

from reportlab.lib.pagesizes import A4
from reportlab.platypus import Frame, NextPageTemplate, PageBreak, PageTemplate

from ..constants import (
    FRAME_W,
    MARGIN_BOTTOM,
    MARGIN_LEFT,
    MARGIN_RIGHT,
    MARGIN_TOP,
    PAGE_H,
)
from .sections.appendices import (
    _build_appendix_methodology,
    _build_appendix_safe_levels,
    _build_components,
    _build_dependencies,
    _build_licenses,
    _build_vuln_details,
)
from .sections.body import (
    _build_applications_reviewed,
    _build_conclusions_section,
    _build_executive_summary,
    _build_quick_wins_section,
    _build_recommendations_section,
)
from .sections.cover import _build_back_cover, _build_cover_page
from .sections.findings import _build_findings
from .sections.toc import _build_toc
from .styles import _get_styles
from .template import SpectraAssureDocTemplate, _page_cover, _page_footer

DEFAULT_SECTIONS = {
    "executive_summary": True,
    "apps_reviewed": True,
    "findings": True,
    "recommendations": True,
    "quick_wins": True,
    "conclusions": True,
    "appendix_safe": True,
    "appendix_method": True,
    "appendix_vulns": True,
    "appendix_components": True,
    "appendix_deps": True,
    "appendix_licenses": True,
}


def render_pdf(
    context: dict,
    output_path: str,
    sections: dict | None = None,
) -> None:
    """Build the Spectra Assure PDF report using ReportLab Platypus."""
    sec = {**DEFAULT_SECTIONS, **(sections or {})}
    styles = _get_styles()

    doc = SpectraAssureDocTemplate(
        output_path,
        pagesize=A4,
        leftMargin=MARGIN_LEFT,
        rightMargin=MARGIN_RIGHT,
        topMargin=MARGIN_TOP,
        bottomMargin=MARGIN_BOTTOM,
        title=(f"Spectra Assure Report — {context['package_name']}"),
        author="ReversingLabs — Spectra Assure",
    )

    frame = Frame(
        MARGIN_LEFT,
        MARGIN_BOTTOM,
        FRAME_W,
        PAGE_H - MARGIN_TOP - MARGIN_BOTTOM,
        id="main",
        leftPadding=0,
        rightPadding=0,
        topPadding=0,
        bottomPadding=0,
    )

    doc.addPageTemplates(
        [
            PageTemplate(
                id="cover",
                frames=[frame],
                onPage=_page_cover,
            ),
            PageTemplate(
                id="content",
                frames=[frame],
                onPage=_page_footer,
            ),
        ]
    )

    # Build story
    story = []

    # Cover Page (structural — always included)
    story.extend(_build_cover_page(context, styles))
    story.append(NextPageTemplate("content"))
    story.append(PageBreak())

    # Table of Contents (structural — always included)
    story.extend(_build_toc(styles))
    story.append(PageBreak())

    # --- Flow group 1: Executive Summary + Applications Reviewed ---
    _fg1 = []
    if sec["executive_summary"]:
        _fg1.append("executive_summary")
        story.extend(_build_executive_summary(context, styles, sec))
    if sec["apps_reviewed"]:
        _fg1.append("apps_reviewed")
        story.extend(_build_applications_reviewed(context, styles))
    if _fg1:
        story.append(PageBreak())

    # Findings (standalone page break)
    if sec["findings"]:
        story.extend(_build_findings(context, styles))
        story.append(PageBreak())

    # --- Flow group 2: Recommendations + Quick Wins + Conclusions ---
    _fg2 = []
    if sec["recommendations"]:
        _fg2.append("recommendations")
        story.extend(_build_recommendations_section(context, styles))
    if sec["quick_wins"]:
        qw_elements = _build_quick_wins_section(context, styles)
        if qw_elements:
            _fg2.append("quick_wins")
            story.extend(qw_elements)
    if sec["conclusions"]:
        _fg2.append("conclusions")
        story.extend(_build_conclusions_section(context, styles, sec))
    if _fg2:
        story.append(PageBreak())

    # --- Appendices (each gets its own page break) ---
    if sec["appendix_safe"]:
        story.extend(_build_appendix_safe_levels(styles))
        story.append(PageBreak())

    if sec["appendix_method"]:
        story.extend(_build_appendix_methodology(styles))
        story.append(PageBreak())

    if sec["appendix_vulns"]:
        if context["vuln_stats"]["total"] > 0 and context["top_vulns"]:
            story.extend(_build_vuln_details(context, styles))
            story.append(PageBreak())

    if sec["appendix_components"]:
        story.extend(_build_components(context, styles))
        story.append(PageBreak())

    if sec["appendix_deps"]:
        story.extend(_build_dependencies(context, styles))
        story.append(PageBreak())

    if sec["appendix_licenses"]:
        story.extend(_build_licenses(context, styles))
        story.append(PageBreak())

    # Back Cover (structural — always included)
    story.append(NextPageTemplate("cover"))
    story.extend(_build_back_cover(context, styles))

    print(f"Generating PDF: {output_path}")
    doc.multiBuild(story)
    print(f"PDF written successfully ({os.path.getsize(output_path):,} bytes)")
