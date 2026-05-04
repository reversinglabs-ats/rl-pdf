"""Extract individual report context sections from scan data."""

from __future__ import annotations

from collections import Counter

from ..constants import MAX_COMPONENT_TYPES, MAX_COMPONENTS, MAX_DEPENDENCIES, MAX_VULNS
from ..metadata.loader import enrich_evaluations


def _severity_order(severity: str) -> int:
    return {"critical": 0, "high": 1, "medium": 2, "low": 3}.get(severity, 4)


def _quality_sort_key(component: dict) -> tuple:
    """Sort components: lowest priority number first, then severity."""
    q = component.get("quality", {})
    return (q.get("priority", 99), _severity_order(q.get("severity", "")))


def _format_size(size_bytes: int | float) -> str:
    """Format byte size as human-readable string."""
    for unit in ("B", "KB", "MB", "GB", "TB"):
        if abs(size_bytes) < 1024:
            return f"{size_bytes:.1f} {unit}"
        size_bytes = size_bytes / 1024
    return f"{size_bytes:.1f} PB"


def _extract_file_info(info: dict, rl_data: dict) -> dict:
    """Extract file identity, hashes, classification, and quality metadata."""
    file_info = info.get("file", {})
    identity = file_info.get("identity", {})
    hashes = {h[0]: h[1] for h in file_info.get("hashes", []) if len(h) >= 2}
    package_name = identity.get("product", "") or file_info.get("name", "Unknown Package")
    return {
        "package_name": package_name,
        "file_name": file_info.get("name", ""),
        "file_format": file_info.get("format", ""),
        "file_type": file_info.get("type", ""),
        "file_subtype": file_info.get("subtype", ""),
        "file_size_human": _format_size(file_info.get("size", 0)),
        "md5": hashes.get("md5", ""),
        "sha1": hashes.get("sha1", ""),
        "sha256": hashes.get("sha256", ""),
        "sha512": hashes.get("sha512", ""),
        "classification_status": file_info.get("classification", {}).get("status", "Unknown"),
        "quality_status": file_info.get("quality", {}).get("status", "pass"),
        "quality_priority": file_info.get("quality", {}).get("priority", ""),
        "quality_severity": file_info.get("quality", {}).get("severity", ""),
        "timestamp": rl_data.get("timestamp", ""),
        "tool_version": rl_data.get("version", ""),
        "duration": rl_data.get("duration", ""),
    }


def _extract_assessments(
    metadata: dict,
    policies: dict | None = None,
    label_index: dict | None = None,
) -> list[dict]:
    """Extract SAFE assessments and optionally enrich evaluations with metadata."""
    assessments_raw = metadata.get("assessments", {})
    assessments = []
    for category in ("hardening", "vulnerabilities", "malware", "tampering", "secrets", "licenses"):
        a = assessments_raw.get(category)
        if a is None:
            continue
        evaluations = [
            {
                "label": ev.get("label", ""),
                "status": ev.get("status", "pass"),
                "count": ev.get("count", 0),
            }
            for ev in a.get("evaluations", [])
        ]
        # When evaluations is empty but violations has policy IDs,
        # synthesize evaluation entries from the violations array + metadata
        if not evaluations and policies:
            for vid in a.get("violations", []):
                policy_data = policies.get(vid, {})
                assessment_meta = policy_data.get("assessment") or {}
                label = ""
                for loc in assessment_meta.get("localization", []):
                    label = loc.get("label", "")
                    break
                evaluations.append(
                    {
                        "label": label or a.get("label", ""),
                        "status": a.get("status", "pass"),
                        "count": a.get("count", 0),
                    }
                )
        if policies and label_index:
            evaluations = enrich_evaluations(evaluations, label_index, policies)
        assessments.append(
            {
                "category": category.replace("_", " ").title(),
                "status": a.get("status", "pass"),
                "label": a.get("label", ""),
                "count": a.get("count", 0),
                "evaluations": evaluations,
            }
        )
    return assessments


def _extract_vuln_stats(stats: dict, merged_vulns: list[dict] | None = None) -> dict:
    """Extract vulnerability statistics from report statistics.

    When ``merged_vulns`` is provided, the result also includes per-severity
    "active" counts (excluding triaged CVEs) so that downstream consumers can
    distinguish actionable vulnerabilities from analyst-dismissed ones.
    """
    vuln_stats_raw = stats.get("vulnerabilities", {})
    total = vuln_stats_raw.get("total", 0)
    triaged = vuln_stats_raw.get("triaged", 0)

    out = {
        "critical": vuln_stats_raw.get("critical", 0),
        "high": vuln_stats_raw.get("high", 0),
        "medium": vuln_stats_raw.get("medium", 0),
        "low": vuln_stats_raw.get("low", 0),
        "total": total,
        "exploit": vuln_stats_raw.get("exploit", 0),
        "malware": vuln_stats_raw.get("malware", 0),
        "fixable": vuln_stats_raw.get("fixable", 0),
        "triaged": triaged,
        "mandate": vuln_stats_raw.get("mandate", 0),
        # Active = not triaged. Defaults derived from raw stats; per-severity
        # active counts are only accurate when merged_vulns is supplied.
        "active": max(total - triaged, 0),
        "active_critical": vuln_stats_raw.get("critical", 0),
        "active_high": vuln_stats_raw.get("high", 0),
        "active_medium": vuln_stats_raw.get("medium", 0),
        "active_low": vuln_stats_raw.get("low", 0),
    }

    if merged_vulns is not None:
        active_by_sev: Counter = Counter()
        triaged_count = 0
        for v in merged_vulns:
            if v.get("triaged"):
                triaged_count += 1
                continue
            active_by_sev[v.get("severity", "info")] += 1
        # Recompute active totals from the merged list - authoritative
        out["triaged"] = triaged_count
        out["active"] = sum(active_by_sev.values())
        out["active_critical"] = active_by_sev.get("critical", 0)
        out["active_high"] = active_by_sev.get("high", 0)
        out["active_medium"] = active_by_sev.get("medium", 0)
        out["active_low"] = active_by_sev.get("low", 0)

    return out


def _extract_top_vulns(all_vulns: list[dict]) -> list[dict]:
    """Return the top vulnerabilities from a pre-merged list."""
    return all_vulns[:MAX_VULNS]


def _extract_components(metadata: dict) -> tuple[list[dict], list[dict], list[dict]]:
    """Extract components sorted by quality risk.

    Returns ``(top_components, component_types, all_components)`` where
    ``top_components`` is capped at ``MAX_COMPONENTS`` for single-mode
    display, and ``all_components`` is the full sorted inventory used by
    the combined rollup for true cross-package prevalence ranking.
    """
    components_raw = metadata.get("components", {})
    components_list = []
    type_counter: Counter = Counter()
    for _comp_id, comp in components_raw.items():
        comp_identity = comp.get("identity", {})
        comp_type = comp.get("type", "Unknown")
        if comp.get("subtype"):
            comp_type = f"{comp_type} ({comp.get('subtype')})"
        type_counter[comp_type] += 1
        components_list.append(
            {
                "name": comp.get("name", ""),
                "type": comp_type,
                "version": comp_identity.get("version", comp.get("version", "")),
                "purl": comp_identity.get("purl", ""),
                "cpe": comp_identity.get("cpe", ""),
                "publisher": comp_identity.get("publisher", ""),
                "license": comp_identity.get("license", ""),
                "quality_status": comp.get("quality", {}).get("status", "pass"),
                "quality": comp.get("quality", {}),
                "sbom": comp.get("sbom", False),
            }
        )
    components_list.sort(key=_quality_sort_key)
    top_components = components_list[:MAX_COMPONENTS]

    total_comps = len(components_list)
    component_types = [
        {"type": t, "count": c, "pct": round(c / total_comps * 100, 1) if total_comps else 0}
        for t, c in type_counter.most_common(MAX_COMPONENT_TYPES)
    ]
    return top_components, component_types, components_list


def _extract_dependencies(metadata: dict) -> list[dict]:
    """Extract dependencies sorted alphabetically, return top 25."""
    deps_raw = metadata.get("dependencies") or {}
    deps_list = []
    for _dep_id, dep in deps_raw.items():
        deps_list.append(
            {
                "product": dep.get("product", ""),
                "version": dep.get("version", ""),
                "purl": dep.get("purl", ""),
                "license": dep.get("license", ""),
                "publisher": dep.get("publisher", ""),
                "community": dep.get("community", ""),
            }
        )
    deps_list.sort(key=lambda d: d["product"].lower())
    return deps_list[:MAX_DEPENDENCIES]


def _extract_licenses(metadata: dict) -> tuple[list[dict], list[dict], dict | None]:
    """Extract licenses, license families, and license assessment.

    Returns (licenses, license_families, license_assessment).
    """
    licenses_raw = metadata.get("licenses") or {}
    licenses = []
    family_counter: Counter = Counter()
    for lic_name, lic_data in licenses_raw.items():
        family = lic_data.get("family", "Unknown")
        licenses.append({"name": lic_name, "family": family})
        family_counter[family] += 1
    licenses.sort(key=lambda lic: (lic["family"], lic["name"]))

    total_lics = len(licenses)
    license_families = [
        {"family": f, "count": c, "pct": round(c / total_lics * 100, 1) if total_lics else 0}
        for f, c in family_counter.most_common()
    ]

    assessments_raw = metadata.get("assessments", {})
    license_assessment = None
    lic_assess = assessments_raw.get("licenses")
    if lic_assess:
        license_assessment = {
            "status": lic_assess.get("status", "pass"),
            "label": lic_assess.get("label", ""),
            "count": lic_assess.get("count", 0),
            "evaluations": [
                {
                    "label": ev.get("label", ""),
                    "status": ev.get("status", "pass"),
                    "count": ev.get("count", 0),
                }
                for ev in lic_assess.get("evaluations", [])
            ],
        }
    return licenses, license_families, license_assessment


def _extract_quality(stats: dict) -> dict:
    """Extract quality issues and metrics."""
    quality_data = stats.get("quality", {})
    quality_issues = quality_data.get("issues", {})
    quality_metrics = quality_data.get("metrics", {})
    return {
        "issues": {
            "high": quality_issues.get("high", 0),
            "medium": quality_issues.get("medium", 0),
            "low": quality_issues.get("low", 0),
            "total": quality_issues.get("total", 0),
            "pass": quality_issues.get("pass", 0),
            "fail": quality_issues.get("fail", 0),
            "status": "pass" if quality_issues.get("fail", 0) == 0 else "fail",
        },
        "metrics": {
            "high": quality_metrics.get("high", 0),
            "medium": quality_metrics.get("medium", 0),
            "low": quality_metrics.get("low", 0),
            "total": quality_metrics.get("total", 0),
            "pass": quality_metrics.get("pass", 0),
            "fail": quality_metrics.get("fail", 0),
            "status": "pass" if quality_metrics.get("fail", 0) == 0 else "fail",
        },
    }
