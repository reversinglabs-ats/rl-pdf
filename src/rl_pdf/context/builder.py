"""Assemble the full report context from scan data."""

from __future__ import annotations

import datetime
from collections import Counter

from ..constants import MAX_COMPONENTS, MAX_VULNS, cvss_to_severity, partition_assessments
from ..data.loaders import load_cve_csv, load_rl_json
from ..data.merging import aggregate_cve_rows, merge_vulnerabilities
from ..data.quick_wins import build_combined_quick_wins, build_quick_wins
from ..discovery import DiscoveryResult, PackageScan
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
    top_components, component_types, all_components = _extract_components(metadata)
    top_dependencies = _extract_dependencies(metadata)
    licenses, license_families, license_assessment = _extract_licenses(metadata)
    quality = _extract_quality(stats)

    inhibitors = info.get("inhibitors", {})
    scan_level = inhibitors.get("scan_level", 0)
    license_stats = stats.get("licenses", {})

    return {
        "mode": "single",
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
        "all_vulns": all_vulns,
        "quick_wins": quick_wins,
        "assessments": assessments,
        "top_components": top_components,
        "all_components": all_components,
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


# ---------------------------------------------------------------------------
# Combined (multi-package) context
# ---------------------------------------------------------------------------


def _package_label(scan: PackageScan) -> str:
    """Stable display label for a package within a combined report."""
    return f"{scan.project_name}/{scan.package_name}@{scan.version_name}"


def _verdict(per_package: list[dict]) -> str:
    """Worst-case verdict across packages: any fail wins, else any warning."""
    seen_warning = False
    for pkg in per_package:
        for a in pkg["context"].get("assessments", []):
            status = a.get("status", "pass")
            if status == "fail":
                return "fail"
            if status == "warning":
                seen_warning = True
    return "warning" if seen_warning else "pass"


def _package_passing(ctx: dict) -> bool:
    """A package "passes" the rollup if no assessment failed (warnings allowed)."""
    failed, _, _ = partition_assessments(ctx.get("assessments", []))
    return not failed


def _build_safe_grid(per_package: list[dict]) -> dict[str, dict[str, int]]:
    """For each SAFE category, count how many packages pass/warn/fail."""
    grid: dict[str, dict[str, int]] = {}
    for pkg in per_package:
        for a in pkg["context"].get("assessments", []):
            cat = a.get("category", "")
            bucket = grid.setdefault(cat, {"pass": 0, "warning": 0, "fail": 0})  # nosec B105
            status = a.get("status", "pass")
            if status not in bucket:
                bucket[status] = 0
            bucket[status] += 1
    return grid


def _dedupe_vulns_across_packages(per_package: list[dict]) -> list[dict]:
    """Merge per-package ``all_vulns`` into a single list deduped by CVE id.

    For each CVE:
    - ``cvss_score`` is escalated to the maximum seen across packages, and
      ``severity`` is re-derived from that escalated score.
    - Boolean hazard/opportunity flags (``exploit``, ``exploit_malware``,
      ``fixable``, ``patch_mandate``) are ORed across packages.
    - ``triaged`` is True only when every package where the CVE appears
      has triaged it.
    - ``affected_packages`` lists every package label where the CVE was
      seen (sorted, unique).
    """
    by_id: dict[str, dict] = {}
    for pkg in per_package:
        label = pkg["label"]
        for v in pkg["context"].get("all_vulns", []):
            existing = by_id.get(v["id"])
            if existing is None:
                copy = dict(v)
                copy["affected_packages"] = [label]
                copy["_triaged_count"] = 1 if v.get("triaged") else 0
                copy["_seen_count"] = 1
                by_id[v["id"]] = copy
            else:
                if label not in existing["affected_packages"]:
                    existing["affected_packages"].append(label)
                if v["cvss_score"] > existing["cvss_score"]:
                    existing["cvss_score"] = v["cvss_score"]
                    existing["severity"] = cvss_to_severity(v["cvss_score"])
                for flag in ("exploit", "exploit_malware", "fixable", "patch_mandate"):
                    if v.get(flag):
                        existing[flag] = True
                if v.get("triaged"):
                    existing["_triaged_count"] += 1
                existing["_seen_count"] += 1

    out = []
    for entry in by_id.values():
        entry["triaged"] = entry["_triaged_count"] == entry["_seen_count"]
        entry["affected_packages"].sort()
        del entry["_triaged_count"]
        del entry["_seen_count"]
        out.append(entry)
    return out


def _aggregate_top_vulns(deduped_vulns: list[dict]) -> list[dict]:
    """Pick the top-N vulns from the deduped list.

    Active CVEs sort above triaged. Within each group, sort by CVSS desc.
    Returns up to ``MAX_VULNS`` entries.
    """
    out = sorted(deduped_vulns, key=lambda v: (v["triaged"], -v["cvss_score"]))
    return out[:MAX_VULNS]


def _aggregate_top_components(per_package: list[dict]) -> list[dict]:
    """Dedupe components across packages by (name, version), record seen_in count.

    Iterates the full per-package component inventory (``all_components``)
    so that healthy, widely-used components are ranked correctly by true
    cross-package prevalence rather than by which packages happened to
    rank them in their worst-quality top 25.
    """
    by_key: dict[tuple[str, str], dict] = {}
    for pkg in per_package:
        seen_in_pkg: set[tuple[str, str]] = set()
        for c in pkg["context"].get("all_components", []):
            key = (c.get("name", ""), c.get("version", ""))
            if key in seen_in_pkg:
                continue
            seen_in_pkg.add(key)
            existing = by_key.get(key)
            if existing is None:
                copy = dict(c)
                copy["seen_in"] = 1
                by_key[key] = copy
            else:
                existing["seen_in"] += 1
    out = sorted(by_key.values(), key=lambda c: (-c["seen_in"], c.get("name", "")))
    return out[:MAX_COMPONENTS]


def _aggregate_vuln_stats(deduped_vulns: list[dict]) -> dict:
    """Count stats from the cross-package deduped CVE list.

    A CVE that appears in N packages contributes 1 to each applicable
    field in the rollup, matching the executive-summary prose that
    claims combined-mode output deduplicates by CVE identifier.
    """
    out = {
        "critical": 0,
        "high": 0,
        "medium": 0,
        "low": 0,
        "total": len(deduped_vulns),
        "exploit": 0,
        "malware": 0,
        "fixable": 0,
        "triaged": 0,
        "mandate": 0,
        "active": 0,
        "active_critical": 0,
        "active_high": 0,
        "active_medium": 0,
        "active_low": 0,
    }
    for v in deduped_vulns:
        sev = v.get("severity", "info")
        if sev in ("critical", "high", "medium", "low"):
            out[sev] += 1
        if v.get("exploit"):
            out["exploit"] += 1
        if v.get("exploit_malware"):
            out["malware"] += 1
        if v.get("fixable"):
            out["fixable"] += 1
        if v.get("patch_mandate"):
            out["mandate"] += 1
        if v.get("triaged"):
            out["triaged"] += 1
        else:
            out["active"] += 1
            if sev in ("critical", "high", "medium", "low"):
                out[f"active_{sev}"] += 1
    return out


def _aggregate_stats(per_package: list[dict]) -> dict:
    """Sum the per-package stats block (components, dependencies, extracted)."""
    out = {"components": 0, "dependencies": 0, "extracted": 0, "total_vulns": 0}
    for pkg in per_package:
        s = pkg["context"].get("stats", {})
        for k in out:
            out[k] += s.get(k, 0)
    return out


def _aggregate_top_licenses(per_package: list[dict]) -> list[dict]:
    """Dedupe licenses across packages and count appearances."""
    counter: Counter = Counter()
    family_by_name: dict[str, str] = {}
    for pkg in per_package:
        for lic in pkg["context"].get("licenses", []):
            name = lic.get("name", "")
            counter[name] += 1
            family_by_name.setdefault(name, lic.get("family", "Unknown"))
    out = [
        {"name": name, "family": family_by_name.get(name, "Unknown"), "seen_in": count}
        for name, count in counter.most_common()
    ]
    return out


def build_combined_context(
    discovery: DiscoveryResult,
    policies: dict | None = None,
    label_index: dict | None = None,
) -> dict:
    """Assemble a combined report context for a multi-package discovery result.

    Loads each scan, builds a per-package single-report context, and then
    rolls up cross-cutting views (verdict, totals, top vulns/components,
    cross-package quick wins) into a ``rollup`` block. The original
    per-package contexts are kept under ``packages`` so the renderer can
    emit a per-package detail appendix.
    """
    per_package: list[dict] = []
    for scan in discovery.scanned:
        rl_data = load_rl_json(str(scan.rl_json_path))
        csv_rows = load_cve_csv(str(scan.cve_csv_path))
        ctx = build_report_context(rl_data, csv_rows, policies, label_index)
        per_package.append(
            {
                "project": scan.project_name,
                "package": scan.package_name,
                "version": scan.version_name,
                "label": _package_label(scan),
                "scan_date": datetime.date.fromtimestamp(scan.scan_mtime).isoformat(),
                "context": ctx,
            }
        )

    package_count = len(per_package)
    passing_count = sum(1 for pkg in per_package if _package_passing(pkg["context"]))

    # Cross-package quick wins are computed from raw merged vulns so the
    # cross-package signal (same component in N packages) can override the
    # single-package threshold.
    per_package_vulns = [(pkg["label"], pkg["context"].get("all_vulns", [])) for pkg in per_package]
    combined_quick_wins = build_combined_quick_wins(per_package_vulns)

    # Dedupe CVEs across packages once; both top_vulns and vuln_stats
    # consume the same list so the headline numbers match what Appendix C
    # actually renders.
    deduped_vulns = _dedupe_vulns_across_packages(per_package)

    rollup = {
        "package_count": package_count,
        "passing_count": passing_count,
        "verdict": _verdict(per_package),
        "stats": _aggregate_stats(per_package),
        "vuln_stats": _aggregate_vuln_stats(deduped_vulns),
        "safe_grid": _build_safe_grid(per_package),
        "top_vulns": _aggregate_top_vulns(deduped_vulns),
        "top_components": _aggregate_top_components(per_package),
        "top_licenses": _aggregate_top_licenses(per_package),
        "quick_wins": combined_quick_wins,
    }

    if discovery.scope == "project" and per_package:
        scope_name = per_package[0]["project"]
    else:
        scope_name = discovery.org_name or "Organization"

    return {
        "mode": "combined",
        "scope": discovery.scope,
        "scope_name": scope_name,
        "org_name": discovery.org_name,
        "report_generated": datetime.date.today().isoformat(),
        "packages": per_package,
        "unscanned": list(discovery.unscanned),
        "rollup": rollup,
        "policies": policies or {},
        "label_index": label_index or {},
    }
