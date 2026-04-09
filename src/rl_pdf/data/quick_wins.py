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
