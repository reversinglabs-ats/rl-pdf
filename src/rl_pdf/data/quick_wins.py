"""Quick-win remediation aggregation from fixable CVEs."""

from __future__ import annotations

import re

from ..constants import MAX_QUICK_WINS

_VERSION_OP_RE = re.compile(r"^[<>=!]+")
_VERSION_RANGE_RE = re.compile(r"##")


def _clean_version(ver: str) -> str:
    """Strip version specifier operators (==, >=, <, ##ranges) to get a plain version."""
    # Handle range expressions like "<2.6.0##>=2.0.0" — take the lower bound
    parts = _VERSION_RANGE_RE.split(ver)
    if len(parts) > 1:
        # Pick the part with >= or == (lower bound), else first part
        for p in parts:
            stripped = _VERSION_OP_RE.sub("", p).strip()
            if stripped and (">=" in p or "==" in p):
                return stripped
        return _VERSION_OP_RE.sub("", parts[0]).strip()
    return _VERSION_OP_RE.sub("", ver).strip()


def _parse_version_tuple(ver: str) -> tuple:
    """Parse a version string into a comparable tuple of ints.

    Falls back to the original string for non-numeric segments so that
    comparison still works (lexicographic) when versions aren't purely numeric.
    """
    parts: list[tuple[int, int | str]] = []
    for segment in re.split(r"[.\-_+]", ver):
        try:
            parts.append((0, int(segment)))
        except ValueError:
            parts.append((1, segment))
    return tuple(parts)


def _best_fix_version(versions: list[str]) -> str:
    """Pick the highest version string from a list."""
    if not versions:
        return ""
    try:
        return max(versions, key=_parse_version_tuple)
    except (TypeError, ValueError):
        return sorted(versions)[-1]


def build_quick_wins(all_vulns: list[dict]) -> list[dict]:
    """Aggregate fixable CVEs by component to surface quick-win remediation.

    Groups CVEs by product_name, picks the best fix version, and returns
    a prioritised list of components where a single update resolves
    multiple high-severity vulnerabilities.
    """
    components: dict[str, dict] = {}
    for v in all_vulns:
        if not v.get("fixable"):
            continue
        # Triaged CVEs are dismissed by the analyst — they should not drive
        # remediation recommendations. A component whose only fixable CVEs
        # are all triaged drops out of Quick Wins entirely.
        if v.get("triaged"):
            continue
        resolved = v.get("resolved_ver", "")
        product = v.get("product_name", "")
        if not product:
            continue

        if product not in components:
            components[product] = {
                "component": product,
                "current_ver": _clean_version(v.get("product_ver", "")),
                "fix_versions": [],
                "cve_count": 0,
                "cve_ids": [],
                "max_cvss": 0.0,
                "exploit": False,
                "exploit_malware": False,
                "patch_mandate": False,
            }
        entry = components[product]
        entry["cve_count"] += 1
        entry["cve_ids"].append(v["id"])
        if v["cvss_score"] > entry["max_cvss"]:
            entry["max_cvss"] = v["cvss_score"]
        if v.get("exploit"):
            entry["exploit"] = True
        if v.get("exploit_malware"):
            entry["exploit_malware"] = True
        if v.get("patch_mandate"):
            entry["patch_mandate"] = True
        if resolved:
            entry["fix_versions"].append(resolved)

    # Compute recommended version and apply filters
    results = []
    for entry in components.values():
        entry["recommended_ver"] = _best_fix_version(entry["fix_versions"])
        del entry["fix_versions"]
        # Keep high-impact items: CVSS >= 7, or any risk flag, or multiple CVEs
        if (
            entry["max_cvss"] >= 7
            or entry["patch_mandate"]
            or entry["exploit_malware"]
            or entry["exploit"]
            or entry["cve_count"] >= 3
        ):
            results.append(entry)

    # Sort: patch_mandate > malware > exploit > cvss > cve_count
    results.sort(
        key=lambda e: (
            e["patch_mandate"],
            e["exploit_malware"],
            e["exploit"],
            e["max_cvss"],
            e["cve_count"],
        ),
        reverse=True,
    )
    return results[:MAX_QUICK_WINS]


def build_combined_quick_wins(per_package_vulns: list[tuple[str, list[dict]]]) -> list[dict]:
    """Aggregate fixable, non-triaged CVEs across multiple packages.

    ``per_package_vulns`` is a list of ``(package_label, merged_vulns)`` tuples.
    The same vulnerable component (e.g. ``openssl@1.1.1``) appearing across
    several packages becomes a single high-impact entry: one upgrade closes
    every fixable CVE for every affected package.

    Returns entries shaped like single-package quick wins, plus:

    - ``affected_packages``: sorted list of package labels where the
      component (at this current version) appears
    - ``impact_score``: ``unique_cve_count * len(affected_packages)`` —
      the ranking signal that surfaces high-leverage upgrades

    Triaged CVEs are excluded entirely. A component whose only fixable CVEs
    are all triaged drops out — no recommendation noise.
    """
    # Key by (component, current_version) so a true upgrade target is grouped
    # even when the same component appears in many packages.
    grouped: dict[tuple[str, str], dict] = {}

    for package_label, vulns in per_package_vulns:
        for v in vulns:
            if not v.get("fixable") or v.get("triaged"):
                continue
            product = v.get("product_name", "")
            if not product:
                continue
            current = _clean_version(v.get("product_ver", ""))
            key = (product, current)
            entry = grouped.get(key)
            if entry is None:
                entry = {
                    "component": product,
                    "current_ver": current,
                    "fix_versions": [],
                    "cve_ids": set(),
                    "max_cvss": 0.0,
                    "exploit": False,
                    "exploit_malware": False,
                    "patch_mandate": False,
                    "affected_packages": set(),
                }
                grouped[key] = entry
            entry["cve_ids"].add(v["id"])
            if v["cvss_score"] > entry["max_cvss"]:
                entry["max_cvss"] = v["cvss_score"]
            if v.get("exploit"):
                entry["exploit"] = True
            if v.get("exploit_malware"):
                entry["exploit_malware"] = True
            if v.get("patch_mandate"):
                entry["patch_mandate"] = True
            resolved = v.get("resolved_ver", "")
            if resolved:
                entry["fix_versions"].append(resolved)
            entry["affected_packages"].add(package_label)

    results = []
    for entry in grouped.values():
        cve_count = len(entry["cve_ids"])
        affected = sorted(entry["affected_packages"])
        recommended = _best_fix_version(entry["fix_versions"])
        # Cross-package threshold: same as single-package, plus a new signal —
        # affecting two or more packages is itself a quick-win opportunity.
        keep = (
            entry["max_cvss"] >= 7
            or entry["patch_mandate"]
            or entry["exploit_malware"]
            or entry["exploit"]
            or cve_count >= 3
            or len(affected) >= 2
        )
        if not keep:
            continue
        results.append(
            {
                "component": entry["component"],
                "current_ver": entry["current_ver"],
                "recommended_ver": recommended,
                "cve_count": cve_count,
                "cve_ids": sorted(entry["cve_ids"]),
                "max_cvss": entry["max_cvss"],
                "exploit": entry["exploit"],
                "exploit_malware": entry["exploit_malware"],
                "patch_mandate": entry["patch_mandate"],
                "affected_packages": affected,
                "impact_score": cve_count * len(affected),
            }
        )

    # Rank by impact (CVEs * packages), then by severity signals as tiebreakers.
    results.sort(
        key=lambda e: (
            e["impact_score"],
            e["patch_mandate"],
            e["exploit_malware"],
            e["exploit"],
            e["max_cvss"],
            e["cve_count"],
        ),
        reverse=True,
    )
    return results[:MAX_QUICK_WINS]
