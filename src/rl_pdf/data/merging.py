"""CVE aggregation and vulnerability merging."""

from __future__ import annotations

from ..constants import cvss_to_severity


def aggregate_cve_rows(csv_rows: list[dict]) -> dict[str, dict]:
    """
    Aggregate CSV rows by unique CVE ID.

    Each CVE may appear multiple times (once per affected file).
    We keep the highest CVSS score and collect unique affected products.
    """
    cves: dict[str, dict] = {}
    for row in csv_rows:
        cve_id = row.get("id", "")
        if not cve_id:
            continue

        score_str = row.get("cvss-score", "0")
        try:
            score = float(score_str)
        except (ValueError, TypeError):
            score = 0.0

        product = row.get("product-name", "")
        version = row.get("product-ver", "")
        product_key = f"{product}@{version}" if product else ""

        resolved = row.get("resolved-ver", "").strip()

        if cve_id not in cves:
            cves[cve_id] = {
                "id": cve_id,
                "cvss_score": score,
                "cvss_ver": row.get("cvss-ver", ""),
                "marketing_name": row.get("marketing-name", ""),
                "exploit": row.get("exploit-exists", "").lower() == "true",
                "exploit_malware": row.get("exploit-malware", "").lower() == "true",
                "patch_mandate": row.get("patch-mandate", "").lower() == "true",
                "fixable": row.get("fixable", "").lower() == "true",
                "triaged": row.get("triaged", "").lower() == "true",
                "products": set(),
                "product_name": product,
                "product_ver": version,
                "resolved_ver": resolved,
                "cpe": row.get("cpe", ""),
                "purl": row.get("purl", ""),
                "type": row.get("type", ""),
            }
        else:
            entry = cves[cve_id]
            if score > entry["cvss_score"]:
                entry["cvss_score"] = score
            # Escalate boolean flags to True if any row says True
            if row.get("exploit-exists", "").lower() == "true":
                entry["exploit"] = True
            if row.get("exploit-malware", "").lower() == "true":
                entry["exploit_malware"] = True
            if row.get("fixable", "").lower() == "true":
                entry["fixable"] = True
            if row.get("triaged", "").lower() == "true":
                entry["triaged"] = True

        if product_key:
            cves[cve_id]["products"].add(product_key)

    return cves


def merge_vulnerabilities(json_vulns: dict, csv_cves: dict[str, dict]) -> list[dict]:
    """
    Merge vulnerability data from the JSON report with aggregated CSV CVEs.

    JSON provides: summary, CVSS metrics, exploit flags, triage audit info.
    CSV provides: affected products, fixable/triaged status.

    Triage status is fused from both sources: a CVE is triaged if either
    the CSV row says so OR the JSON `exploit` list contains "TRIAGED".
    When the JSON carries an `audit` block, its author/reason/timestamp
    are surfaced as `triage_*` fields for downstream display.
    """
    merged = []
    for cve_id, csv_entry in csv_cves.items():
        json_entry = json_vulns.get(cve_id, {})
        summary = json_entry.get("summary", "")
        score = csv_entry["cvss_score"]
        severity = cvss_to_severity(score)

        json_exploit_flags = {
            flag.upper() for flag in json_entry.get("exploit", []) if isinstance(flag, str)
        }
        json_triaged = "TRIAGED" in json_exploit_flags
        is_triaged = bool(csv_entry.get("triaged", False)) or json_triaged

        audit = json_entry.get("audit") or {}
        triage_author = audit.get("author", "") if is_triaged else ""
        triage_reason = audit.get("reason", "") if is_triaged else ""
        triage_timestamp = audit.get("timestamp", "") if is_triaged else ""

        merged.append(
            {
                "id": cve_id,
                "cvss_score": score,
                "cvss_ver": csv_entry.get("cvss_ver", ""),
                "severity": severity,
                "marketing_name": csv_entry.get("marketing_name", ""),
                "summary": summary,
                "exploit": csv_entry.get("exploit", False),
                "exploit_malware": csv_entry.get("exploit_malware", False),
                "fixable": csv_entry.get("fixable", False),
                "triaged": is_triaged,
                "triage_author": triage_author,
                "triage_reason": triage_reason,
                "triage_timestamp": triage_timestamp,
                "patch_mandate": csv_entry.get("patch_mandate", False),
                "product_name": csv_entry.get("product_name", ""),
                "product_ver": csv_entry.get("product_ver", ""),
                "resolved_ver": csv_entry.get("resolved_ver", ""),
                "products": sorted(csv_entry.get("products", set())),
            }
        )

    # Sort by CVSS score descending, with triaged CVEs sinking to the bottom
    # so the most actionable items surface in capped views (top_vulns).
    merged.sort(key=lambda v: (v["triaged"], -v["cvss_score"]))
    return merged
