"""Assemble the full report context from scan data."""

from __future__ import annotations

import datetime

from ..data.merging import aggregate_cve_rows, merge_vulnerabilities
from ..data.quick_wins import build_quick_wins
from .extractors import (
    _extract_assessments,
    _extract_components,
    _extract_dependencies,
    _extract_file_info,
    _extract_licenses,
    _extract_quality,
    _extract_top_vulns,
    _extract_vuln_stats,
)


def build_report_context(
    rl_data: dict,
    csv_rows: list[dict],
    policies: dict | None = None,
    label_index: dict | None = None,
) -> dict:
    """Assemble the full report context from scan data and optional metadata."""
    report_section = rl_data.get("report", {})
    info = report_section.get("info", {})
    metadata = report_section.get("metadata", {})
    stats = info.get("statistics", {})

    file_ctx = _extract_file_info(info, rl_data)
    assessments = _extract_assessments(metadata, policies, label_index)
    # Merge vulnerabilities once, reuse for vuln_stats, top_vulns, and quick_wins
    csv_cves = aggregate_cve_rows(csv_rows)
    json_vulns = metadata.get("vulnerabilities", {})
    all_vulns = merge_vulnerabilities(json_vulns, csv_cves)
    vuln_stats = _extract_vuln_stats(stats, all_vulns)
    top_vulns = _extract_top_vulns(all_vulns)
    quick_wins = build_quick_wins(all_vulns)
    top_components, component_types = _extract_components(metadata)
    top_dependencies = _extract_dependencies(metadata)
    licenses, license_families, license_assessment = _extract_licenses(metadata)
    quality = _extract_quality(stats)

    inhibitors = info.get("inhibitors", {})
    scan_level = inhibitors.get("scan_level", 0)
    license_stats = stats.get("licenses", {})

    return {
        **file_ctx,
        "report_generated": datetime.date.today().isoformat(),
        "scan_level": scan_level,
        "stats": {
            "components": stats.get("components", 0),
            "dependencies": stats.get("dependencies", 0),
            "extracted": stats.get("extracted", 0),
            "total_vulns": vuln_stats["total"],
        },
        "vuln_stats": vuln_stats,
        "vuln_pct": {
            "critical": round(vuln_stats["critical"] / max(vuln_stats["total"], 1) * 100, 1),
            "high": round(vuln_stats["high"] / max(vuln_stats["total"], 1) * 100, 1),
            "medium": round(vuln_stats["medium"] / max(vuln_stats["total"], 1) * 100, 1),
            "low": round(vuln_stats["low"] / max(vuln_stats["total"], 1) * 100, 1),
        },
        "top_vulns": top_vulns,
        "quick_wins": quick_wins,
        "assessments": assessments,
        "top_components": top_components,
        "component_types": component_types,
        "top_dependencies": top_dependencies,
        "licenses": licenses,
        "license_families": license_families,
        "license_assessment": license_assessment,
        "license_stats": license_stats,
        "quality": quality,
        "policies": policies or {},
        "label_index": label_index or {},
    }
