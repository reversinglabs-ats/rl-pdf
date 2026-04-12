"""Prose generation functions for report sections."""

from __future__ import annotations

from ..constants import (
    _STEP_TYPE_ORDER,
    partition_assessments,
)
from ..data.quick_wins import _best_fix_version


def _best_fix_ver(versions: list[str]) -> str:
    """Pick the highest version from a list of resolved-version strings.

    Thin wrapper around the quick_wins version comparator, exposed here so
    that section builders can import it without reaching into the data layer.
    """
    return _best_fix_version(versions)


def _top_offenders_text(context: dict, max_items: int = 3) -> str:
    """Build a prose fragment naming the top problematic components.

    Pulls from ``quick_wins`` (preferred — already filtered, prioritised) or
    falls back to grouping ``all_vulns`` by product_name. Returns an empty
    string when there is nothing actionable to surface.

    Handles edge cases: 0 quick wins, 1 quick win, triaged-only packages,
    packages with no vulns, and missing context keys.
    """
    qw = context.get("quick_wins", [])
    if qw:
        items = qw[:max_items]
        parts = []
        for e in items:
            name = e.get("component", "")
            cve_n = e.get("cve_count", 0)
            if name:
                parts.append(f"<b>{name}</b> ({cve_n} CVE{'s' if cve_n != 1 else ''})")
        if not parts:
            return ""
        if len(parts) == 1:
            return f" Key affected component{'s include' if len(qw) > 1 else ' is'} {parts[0]}."
        return " Key affected components include " + ", ".join(parts[:-1]) + f", and {parts[-1]}."

    # Fallback: derive from all_vulns when quick_wins is empty
    all_vulns = context.get("all_vulns", [])
    active = [v for v in all_vulns if not v.get("triaged") and v.get("product_name")]
    if not active:
        return ""
    # Group by product, count unique CVEs, pick the top N
    by_product: dict[str, set[str]] = {}
    for v in active:
        by_product.setdefault(v["product_name"], set()).add(v["id"])
    ranked = sorted(by_product.items(), key=lambda t: len(t[1]), reverse=True)
    items = ranked[:max_items]
    parts = []
    for name, cve_ids in items:
        n = len(cve_ids)
        parts.append(f"<b>{name}</b> ({n} CVE{'s' if n != 1 else ''})")
    if len(parts) == 1:
        return f" Key affected component is {parts[0]}."
    return " Key affected components include " + ", ".join(parts[:-1]) + f", and {parts[-1]}."


def _generate_exec_summary(context: dict, sections: dict | None = None) -> str:
    """Generate executive summary prose based on assessment results."""
    sec = sections or {}
    pkg = context["package_name"]
    vs = context["vuln_stats"]
    assessments = context["assessments"]
    st = context["stats"]
    n_comps = st["components"]
    n_deps = st["dependencies"]
    n_cats = len(assessments)
    level = context.get("scan_level", 0)

    level_note = ""
    if level:
        level_desc = {
            5: "comprehensive",
            4: "advanced",
            3: "moderate",
            2: "basic",
            1: "minimal",
        }.get(level, "standard")
        level_note = (
            f" This assessment was conducted at <b>SAFE Level {level}</b>"
            f" ({level_desc} assurance coverage)."
        )

    failed, warned, passed = partition_assessments(assessments)

    if not failed and not warned and vs["total"] == 0:
        return (
            f"ReversingLabs Spectra Assure performed a comprehensive "
            f"security assessment of <b>{pkg}</b>, evaluating "
            f"<b>{n_comps}</b> software components and "
            f"<b>{n_deps}</b> dependencies across <b>{n_cats}</b> "
            "SAFE assessment categories."
            f"{level_note}"
            " The analysis encompassed "
            "license compliance verification, secret and credential "
            "detection, known vulnerability correlation against CVE "
            "databases, application hardening evaluation, software "
            "tampering detection, and malware scanning."
            "<br/><br/>"
            "The assessment confirmed that the package exhibits a "
            "strong security posture with no actionable findings. "
            "No secrets or sensitive data were exposed, no confirmed "
            "vulnerabilities were identified, and no hardening or "
            "configuration issues were detected. No evidence of "
            "software tampering or malware inclusion was found. "
            "All license declarations were reviewed and no compliance "
            "concerns were raised. The package demonstrates a mature "
            "development lifecycle and adherence to security best "
            "practices, and is considered suitable for deployment "
            "in accordance with organizational security policies."
        )

    if not failed and (warned or vs["total"] > 0):
        obs_parts = []
        if vs["total"] > 0:
            triaged_n = vs.get("triaged", 0)
            active_n = vs.get("active", vs["total"])
            if triaged_n > 0:
                obs_parts.append(
                    f"{vs['total']} known vulnerabilit"
                    f"{'ies were' if vs['total'] != 1 else 'y was'} detected "
                    f"(<b>{active_n}</b> active, <b>{triaged_n}</b> triaged "
                    f"as not applicable)"
                )
            else:
                obs_parts.append(
                    f"{vs['total']} known vulnerabilit"
                    f"{'ies were' if vs['total'] != 1 else 'y was'} detected"
                )
        for w in warned:
            obs_parts.append(f"{w['category'].lower()} review is recommended")
        observations = "; ".join(obs_parts) if obs_parts else ""
        n_pass = len(passed)
        qw = context.get("quick_wins", [])
        qw_note = ""
        if qw and sec.get("quick_wins", True):
            qw_cves = sum(e["cve_count"] for e in qw)
            qw_note = (
                f" Notably, <b>{len(qw)}</b> component"
                f"{'s have' if len(qw) != 1 else ' has'} quick-win "
                f"remediation opportunities that would resolve "
                f"<b>{qw_cves}</b> vulnerabilities through version "
                "updates; see the Quick Wins section for details."
            )
        findings_note = ""
        if sec.get("findings", True):
            findings_note = (
                " The detailed findings in subsequent "
                "sections provide category-level context and "
                "recommended actions."
            )
        return (
            f"ReversingLabs Spectra Assure performed a comprehensive "
            f"security assessment of <b>{pkg}</b>, evaluating "
            f"<b>{n_comps}</b> software components and "
            f"<b>{n_deps}</b> dependencies across <b>{n_cats}</b> "
            "SAFE assessment categories."
            f"{level_note}"
            " The analysis covered license "
            "compliance, secret detection, vulnerability assessment, "
            "application hardening, tampering detection, and malware "
            "scanning."
            "<br/><br/>"
            f"The assessment indicates a generally strong security "
            f"posture with minor observations. <b>{n_pass}</b> of "
            f"<b>{n_cats}</b> categories passed without issue. "
            f"While no critical security deficiencies were found, "
            f"{observations}. These findings are informational in "
            "nature and do not represent an immediate deployment risk, "
            "but should be monitored as part of ongoing security "
            f"hygiene.{_top_offenders_text(context)}{qw_note}{findings_note}"
        )

    # Has failures
    n_fail = len(failed)
    n_pass = len(passed)
    cat_list = ", ".join(f["category"].lower() for f in failed)
    detail_parts = []
    for f in failed:
        cat = f["category"].lower()
        cnt = f["count"]
        detail_parts.append(f"{cnt} {cat} finding{'s' if cnt != 1 else ''}")
    details = "; ".join(detail_parts)
    pass_note = ""  # nosec B105
    if n_pass > 0:
        pass_cats = ", ".join(p["category"].lower() for p in passed)
        pass_note = (
            f" It should be noted that <b>{n_pass}</b> "
            f"categor{'ies' if n_pass != 1 else 'y'} "
            f"({pass_cats}) passed evaluation without findings, "
            "indicating that the package maintains sound practices "
            "in those areas."
        )
    qw = context.get("quick_wins", [])
    qw_note = ""
    if qw and sec.get("quick_wins", True):
        qw_cves = sum(e["cve_count"] for e in qw)
        qw_note = (
            f" The Quick Wins section identifies <b>{len(qw)}</b> "
            f"component{'s' if len(qw) != 1 else ''} where version "
            f"updates would resolve <b>{qw_cves}</b> vulnerabilities."
        )
    return (
        f"ReversingLabs Spectra Assure performed a comprehensive "
        f"security assessment of <b>{pkg}</b>, evaluating "
        f"<b>{n_comps}</b> software components and "
        f"<b>{n_deps}</b> dependencies across <b>{n_cats}</b> "
        "SAFE assessment categories."
        f"{level_note}"
        " The analysis covered license "
        "compliance, secret detection, vulnerability assessment, "
        "application hardening, tampering detection, and malware "
        "scanning."
        "<br/><br/>"
        f"The assessment identified findings requiring attention "
        f"across <b>{n_fail}</b> "
        f"categor{'ies' if n_fail != 1 else 'y'} ({cat_list}). "
        f"Specifically: {details}. Prompt remediation is recommended "
        "to reduce risk exposure and bring the package into "
        f"compliance with organizational security policies."
        f"{_top_offenders_text(context)}{pass_note}{qw_note}"
    )


def _generate_finding_prose(category: str, status: str, count: int, context: dict) -> str:
    """Generate per-category prose for the Findings section."""
    cat = category.lower()
    st = context["stats"]
    vs = context["vuln_stats"]
    n_lics = len(context.get("licenses", []))
    families = context.get("license_families", [])

    # --- Licenses ---
    if cat == "licenses":
        if status == "pass":
            fam_summary = ""
            if families:
                names = [f["family"] for f in families[:3]]
                fam_summary = f" License families identified include {', '.join(names)}."
            return (
                "All declared licenses were reviewed for compliance "
                "with organizational and regulatory requirements. "
                "The analysis evaluated SPDX license identifiers, "
                "copyleft and permissive license classification, "
                "license family grouping, and compatibility across "
                "all components. "
                f"A total of <b>{n_lics}</b> distinct "
                f"license{'s were' if n_lics != 1 else ' was'} "
                f"identified across the package.{fam_summary} "
                "No license compliance issues were detected, and all "
                "component licenses are considered compatible with "
                "standard distribution models."
            )
        if status == "warning":
            return (
                "License compliance analysis reviewed all declared "
                f"licenses across <b>{n_lics}</b> distinct license "
                "identifiers. The analysis evaluates SPDX compliance, "
                "copyleft obligations, and license compatibility. "
                "Potential observations were identified that warrant "
                "review to confirm compatibility with your intended "
                "distribution and usage requirements."
            )
        return (
            f"The license compliance analysis identified "
            f"<b>{count}</b> "
            f"finding{'s' if count != 1 else ''} requiring review. "
            f"A total of <b>{n_lics}</b> distinct licenses were "
            "evaluated for SPDX compliance, copyleft obligations, "
            "and compatibility with organizational distribution "
            "policies. The flagged items may indicate copyleft "
            "license obligations, license conflicts between "
            "components, or licenses that require legal review "
            "prior to redistribution."
        )

    # --- Secrets ---
    if cat == "secrets":
        n_extracted = st.get("extracted", 0)
        if status == "pass":
            return (
                "A comprehensive secret detection scan was performed "
                "across all extracted files and artifacts within the "
                "package. The analysis employed entropy-based detection, "
                "pattern matching against known credential formats "
                "(API keys, tokens, passwords, private keys, "
                "connection strings), and contextual analysis to "
                "identify inadvertently embedded sensitive information. "
                f"<b>{n_extracted}</b> extracted artifacts were "
                "examined. No secrets, credentials, or sensitive "
                "data exposure was identified."
            )
        if status == "warning":
            return (
                "Secret detection analysis scanned all extracted "
                f"artifacts (<b>{n_extracted}</b> files) using "
                "entropy analysis, pattern matching, and credential "
                "format detection. Potential sensitive information "
                "observations were identified that warrant manual "
                "review to confirm whether they represent actual "
                "credential exposure or false positives."
            )
        return (
            f"The secret detection analysis identified <b>{count}</b> "
            f"finding{'s' if count != 1 else ''} indicating potential "
            "exposure of sensitive information within the package. "
            f"<b>{n_extracted}</b> extracted artifacts were scanned "
            "using entropy-based detection, pattern matching for "
            "known credential formats (API keys, tokens, private keys, "
            "connection strings), and contextual analysis. "
            "Exposed secrets pose a significant risk as they may "
            "enable unauthorized access to systems and services. "
            "Immediate rotation of any confirmed credentials is "
            "recommended."
        )

    # --- Vulnerabilities ---
    if cat == "vulnerabilities":
        n_comps = st["components"]
        if status == "pass":
            return (
                "Vulnerability assessment was performed by correlating "
                f"all <b>{n_comps}</b> software components against "
                "authoritative CVE databases and known vulnerability "
                "repositories. Each component was evaluated using "
                "CVSS scoring methodology to assess potential impact. "
                "The analysis also examined exploit availability, "
                "malware association, and patch mandate status for "
                "any matched entries. No known vulnerabilities were "
                "detected in any component within this package, "
                "indicating a current and well-maintained dependency "
                "chain."
            )
        if status == "warning":
            return (
                "Vulnerability assessment correlated all "
                f"<b>{n_comps}</b> software components against CVE "
                "databases and known vulnerability repositories. "
                "While no confirmed high-risk vulnerabilities were "
                "identified, observations were noted that warrant "
                "review. Periodic reassessment is recommended as "
                "new vulnerabilities are continuously disclosed."
            )
        # fail
        parts = []
        if vs["critical"]:
            parts.append(f"{vs['critical']} critical")
        if vs["high"]:
            parts.append(f"{vs['high']} high")
        if vs["medium"]:
            parts.append(f"{vs['medium']} medium")
        if vs["low"]:
            parts.append(f"{vs['low']} low")
        sev_text = " Severity breakdown: " + ", ".join(parts) + "." if parts else ""
        triaged_text = ""
        if vs.get("triaged", 0) > 0:
            active_n = vs.get("active", vs["total"])
            triaged_text = (
                f" Of the total, <b>{active_n}</b> "
                f"{'remain' if active_n != 1 else 'remains'} active and "
                f"<b>{vs['triaged']}</b> "
                f"{'have' if vs['triaged'] != 1 else 'has'} been triaged as "
                "not applicable by an analyst."
            )
        exploit_text = ""
        if vs["exploit"] > 0:
            exploit_text = (
                f" Of these, <b>{vs['exploit']}</b> "
                f"{'have' if vs['exploit'] != 1 else 'has'} known "
                "exploits in the wild"
            )
            if vs["malware"] > 0:
                exploit_text += (
                    f" and <b>{vs['malware']}</b> "
                    f"{'are' if vs['malware'] != 1 else 'is'} "
                    "associated with active malware campaigns"
                )
            exploit_text += "."
        fix_text = ""
        if vs["fixable"] > 0:
            fix_text = (
                f" <b>{vs['fixable']}</b> of the identified "
                "vulnerabilities have known fixes or patches "
                "available."
            )
        return (
            f"The vulnerability assessment identified <b>{count}</b> "
            f"known vulnerabilit"
            f"{'ies' if count != 1 else 'y'} across "
            f"<b>{n_comps}</b> analyzed components.{sev_text}"
            f"{triaged_text}"
            f"{exploit_text}{fix_text} "
            "Components were correlated against CVE databases "
            "and scored using CVSS methodology. The detailed "
            "vulnerability breakdown, including exploitation "
            "lifecycle and severity distribution, is provided below."
        )

    # --- Hardening ---
    if cat == "hardening":
        if status == "pass":
            return (
                "Application hardening analysis evaluated compiled "
                "binaries and executables within the package for the "
                "presence of recommended security protections. "
                "Checks included verification of Address Space Layout "
                "Randomization (ASLR), Data Execution Prevention "
                "(DEP/NX), stack canary protections, position-"
                "independent code (PIC/PIE), and other compiler-level "
                "security flags. All examined components demonstrated "
                "appropriate hardening measures, indicating adherence "
                "to secure compilation practices."
            )
        if status == "warning":
            return (
                "Application hardening analysis evaluated binaries "
                "for recommended security protections including "
                "ASLR, DEP/NX, stack canaries, and position-"
                "independent code. Potential observations were "
                "identified that suggest some components may benefit "
                "from additional compiler-level protections."
            )
        return (
            f"The application hardening analysis identified "
            f"<b>{count}</b> "
            f"finding{'s' if count != 1 else ''} where recommended "
            "security protections are absent or incomplete. "
            "The analysis checks for Address Space Layout "
            "Randomization (ASLR), Data Execution Prevention "
            "(DEP/NX), stack canary protections, position-"
            "independent code (PIC/PIE), and compiler-level security "
            "flags. Missing hardening protections can increase the "
            "exploitability of any vulnerabilities present in the "
            "affected components. Recompilation with recommended "
            "security flags is advised."
        )

    # --- Tampering ---
    if cat == "tampering":
        if status == "pass":
            return (
                "Software tampering detection performed integrity "
                "verification across all components in the package. "
                "The analysis included digital signature validation, "
                "cryptographic hash verification, modification "
                "detection through structural analysis, and comparison "
                "against known-good baselines where available. "
                "No evidence of unauthorized modification, code "
                "injection, or supply chain tampering was identified. "
                "The package contents are consistent with their "
                "expected state from the original publisher."
            )
        if status == "warning":
            return (
                "Tampering detection analysis verified package "
                "integrity through signature validation, hash "
                "verification, and structural analysis. Potential "
                "observations were identified that warrant review "
                "to confirm the integrity of affected components."
            )
        return (
            f"The tampering detection analysis identified "
            f"<b>{count}</b> "
            f"indicator{'s' if count != 1 else ''} suggesting "
            "potential unauthorized modification within the package. "
            "The analysis performs digital signature validation, "
            "cryptographic hash verification, and structural "
            "analysis to detect code injection, unauthorized "
            "patches, or supply chain interference. Tampering "
            "indicators should be investigated promptly, as they "
            "may indicate compromise of the software supply chain. "
            "Verification against the original publisher's artifacts "
            "is recommended."
        )

    # --- Malware ---
    if cat == "malware":
        if status == "pass":
            return (
                "Malware scanning was performed across all components "
                "and extracted artifacts within the package. The "
                "analysis employed signature-based detection against "
                "known malware families, behavioral pattern analysis, "
                "heuristic evaluation, and correlation with threat "
                "intelligence feeds. No evidence of malware inclusion, "
                "trojanized components, or malicious code was "
                "identified. The package is considered free of known "
                "malware threats at the time of assessment."
            )
        if status == "warning":
            return (
                f"Malware scanning analyzed all components using "
                f"signature-based detection, behavioral analysis, and "
                f"threat intelligence correlation. The analysis identified "
                f"<b>{count}</b> indicator{'s' if count != 1 else ''} "
                f"that warrant further investigation to rule out "
                f"malicious content."
            )
        return (
            f"The malware analysis identified <b>{count}</b> "
            f"indicator{'s' if count != 1 else ''} of potential "
            "malicious content within the package. The analysis "
            "employs signature-based detection against known "
            "malware families, behavioral pattern analysis, "
            "heuristic evaluation, and correlation with active "
            "threat intelligence feeds. The presence of malware "
            "indicators represents a critical security concern "
            "that requires immediate investigation. Affected "
            "components should be isolated and the software "
            "supply chain should be verified from trusted sources."
        )

    # Fallback for unknown categories
    desc = category.lower()
    if status == "pass":
        return (
            f"All components associated with {desc} were "
            f"reviewed and assessed. No issues were identified."
        )
    return (
        f"The analysis identified <b>{count}</b> {desc} "
        f"finding{'s' if count != 1 else ''} requiring review."
    )


def _generate_recommendations(
    context: dict,
) -> list[tuple[str, list[str]]]:
    """Generate structured recommendation sections.

    Returns a list of ``(heading, bullets)`` tuples. Each heading becomes a
    sub-section in the Recommendations page; bullets are the items under it.

    Two tiers when findings exist:
    - **Immediate Priorities** — per-category remediation naming specific
      components when possible (data-driven from quick_wins / all_vulns).
    - **Long-Term Security Governance** — general posture hardening.

    When there are no failures, a single "Ongoing Security Practices" section
    is returned instead.
    """
    assessments = context["assessments"]
    failed, _, _ = partition_assessments(assessments)

    if not failed:
        return [
            (
                "Ongoing Security Practices",
                [
                    "Continue adhering to current secure development practices "
                    "and maintain the security posture demonstrated in this "
                    "assessment.",
                    "Monitor all third-party dependencies for newly disclosed "
                    "vulnerabilities using automated tooling and update "
                    "promptly when patches become available.",
                    "Perform periodic reassessments — ideally as part of the "
                    "CI/CD pipeline — to ensure security posture is maintained "
                    "as the software evolves and new threats emerge.",
                    "Keep all third-party libraries and transitive dependencies "
                    "up to date with the latest stable releases, prioritizing "
                    "components with known security track records.",
                    "Use this clean assessment as a baseline for future "
                    "comparisons. Document the results for compliance records "
                    "and audit readiness.",
                    "Integrate Spectra Assure SAFE assessments into the "
                    "software delivery lifecycle to catch regressions before "
                    "deployment.",
                    "Establish a vulnerability disclosure monitoring process "
                    "for key dependencies so that newly published CVEs are "
                    "triaged within your organization's SLA.",
                ],
            )
        ]

    vs = context["vuln_stats"]

    # --- Build the "upgrade specific libraries" bullet dynamically ---
    qw = context.get("quick_wins", [])
    if qw:
        lib_names = [e["component"] for e in qw[:5]]
        if len(lib_names) == 1:
            lib_list = f"<b>{lib_names[0]}</b>"
        else:
            lib_list = ", ".join(f"<b>{n}</b>" for n in lib_names[:-1])
            lib_list += f", and <b>{lib_names[-1]}</b>"
        upgrade_bullet = (
            f"Upgrade vulnerable third-party libraries — the following "
            f"should be updated to their latest secure versions: {lib_list}. "
            f"See the Quick Wins section for recommended target versions."
        )
    else:
        upgrade_bullet = (
            "Upgrade all vulnerable third-party libraries to their latest "
            "secure versions. Prioritize components with critical and high "
            "severity CVEs."
        )

    rec_map = {
        "vulnerabilities": (
            "Remediate identified vulnerabilities, prioritizing "
            "critical and high severity findings first. "
            + (
                f"Of the <b>{vs['total']}</b> vulnerabilities found, "
                f"<b>{vs['fixable']}</b> have known fixes available — "
                "these should be addressed immediately. "
                if vs.get("fixable", 0) > 0
                else ""
            )
            + "Establish a triage process to track remediation "
            "progress and ensure no high-risk items are left "
            "unresolved."
        ),
        "secrets": (
            "Remove or rotate all detected secrets and sensitive "
            "credentials immediately. Any exposed API keys, tokens, "
            "or passwords should be considered compromised and "
            "replaced. Implement pre-commit hooks and secret "
            "scanning in CI/CD pipelines to prevent future "
            "credential leakage."
        ),
        "malware": (
            "Investigate and remove all malware indicators "
            "immediately — this is the highest priority finding. "
            "Quarantine affected components and verify the "
            "integrity of the software supply chain end-to-end. "
            "Rebuild affected artifacts from trusted sources."
        ),
        "tampering": (
            "Investigate all tampering indicators and verify the "
            "integrity of modified components against the original "
            "publisher's artifacts. Re-sign or rebuild any affected "
            "binaries from verified source code."
        ),
        "hardening": (
            "Address application hardening findings by recompiling "
            "affected binaries with recommended security flags "
            "enabled, including ASLR, DEP/NX, stack canaries, and "
            "position-independent code."
        ),
        "licenses": (
            "Review all flagged license compliance issues with your "
            "legal and compliance teams. Ensure that component "
            "licenses are compatible with your intended distribution "
            "model."
        ),
    }

    immediate = [upgrade_bullet]
    for f in failed:
        cat = f["category"].lower()
        if cat in rec_map:
            immediate.append(rec_map[cat])
        policy_steps = _collect_policy_steps(f.get("evaluations", []))
        if policy_steps:
            immediate.extend(policy_steps)

    immediate.append(
        "Establish a remediation tracking process with clear "
        "ownership and timelines for each finding category. "
        "Critical and high severity items should be targeted "
        "for resolution within the shortest feasible timeframe."
    )

    long_term = [
        "Align with the SAFE Levels model to establish security "
        "maturity benchmarks and progressively raise the assurance "
        "bar for software packages.",
        "Integrate Spectra Assure SAFE assessments into the CI/CD "
        "pipeline and the software delivery lifecycle so that "
        "regressions are caught before deployment.",
        "Perform periodic reassessments — including regular "
        "vulnerability scanning, dependency audits, and dynamic "
        "analysis — to catch newly disclosed threats.",
        "Perform a follow-up Spectra Assure assessment after "
        "remediation to confirm resolution of all findings and "
        "establish a clean baseline for ongoing monitoring.",
    ]

    return [
        ("Immediate Priorities", immediate),
        ("Long-Term Security Governance", long_term),
    ]


# Generic step phrases that overlap with the hardcoded recommendation prose.
# Steps matching these (case-insensitive substring) are filtered out to avoid
# redundancy in the Recommendations section.
_GENERIC_STEP_PHRASES = [
    "update the component",
    "updating the component",
    "advise updating",
    "update to the latest",
    "upgrade to the latest",
    "lower severity vulnerabilities",
    "perform impact analysis",
    "isolate or replace",
    "make a plan to do so",
    "plan to isolate",
]


def _collect_policy_steps(evaluations: list[dict]) -> list[str]:
    """Collect and deduplicate remediation steps from enriched evaluations.

    Returns a list of unique, non-generic step strings sorted by urgency
    (stop first). Generic steps that restate the hardcoded recommendation
    prose are filtered out.
    """
    if not evaluations:
        return []

    seen: set[str] = set()
    steps_with_order: list[tuple[int, str]] = []

    for ev in evaluations:
        if ev.get("status") == "pass" or not ev.get("steps"):
            continue
        for step in ev["steps"]:
            content = step.get("content", "").strip()
            if not content or content in seen:
                continue
            # Skip generic/redundant steps
            content_lower = content.lower()
            if any(phrase in content_lower for phrase in _GENERIC_STEP_PHRASES):
                continue
            seen.add(content)
            order = _STEP_TYPE_ORDER.get(step.get("type", ""), 5)
            steps_with_order.append((order, content))

    steps_with_order.sort(key=lambda s: s[0])
    return [s[1] for s in steps_with_order]


def _generate_conclusions(context: dict, sections: dict | None = None) -> str:
    """Generate conclusions prose based on overall results."""
    pkg = context["package_name"]
    assessments = context["assessments"]
    st = context["stats"]
    failed, warned, passed = partition_assessments(assessments)
    level = context.get("scan_level", 0)

    level_note = ""
    if level:
        level_note = (
            f" The assessment was conducted at SAFE Level "
            f"<b>{level}</b>, providing "
            + {
                5: "comprehensive",
                4: "advanced",
                3: "moderate",
                2: "basic",
                1: "minimal",
            }.get(level, "standard")
            + " assurance coverage."
        )

    # All categories passed — clean bill of health
    if not failed and not warned:
        return (
            f"Based on the comprehensive analysis performed, "
            f"<b>{pkg}</b> meets the requirements for a secure "
            "software package. All <b>"
            f"{len(assessments)}</b> assessed categories — "
            "including licenses, secrets, vulnerabilities, "
            "hardening, tampering, and malware — passed evaluation "
            "with no actionable findings. The package demonstrates "
            "adherence to security best practices across its "
            f"<b>{st['components']}</b> components and "
            f"<b>{st['dependencies']}</b> dependencies."
            f"{level_note}"
            "<br/><br/>"
            "The package is considered suitable for deployment in "
            "accordance with organizational security policies. "
            "To maintain this posture, it is recommended that "
            "periodic reassessments be conducted — particularly "
            "after dependency updates or significant code changes. "
            "Integrating SAFE assessments into the CI/CD pipeline "
            "will help ensure that the security posture is "
            "continuously validated throughout the software "
            "delivery lifecycle."
        )

    # Build summary of issues by severity
    n_fail = len(failed)
    n_warn = len(warned)
    n_pass = len(passed)

    # No failures but warnings present
    if not failed and warned:
        warn_cats = ", ".join(w["category"].lower() for w in warned)
        pass_note = ""  # nosec B105
        if n_pass > 0:
            pass_cats = ", ".join(p["category"].lower() for p in passed)
            pass_note = (
                f" <b>{n_pass}</b> "
                f"categor{'ies' if n_pass != 1 else 'y'} "
                f"({pass_cats}) passed evaluation without findings."
            )
        return (
            f"Based on the comprehensive analysis performed, "
            f"<b>{pkg}</b> demonstrates a generally strong security "
            f"posture with minor observations. <b>{n_warn}</b> "
            f"categor{'ies' if n_warn != 1 else 'y'} "
            f"({warn_cats}) produced warning-level findings that "
            "warrant review but do not represent immediate "
            f"deployment risks.{pass_note}{level_note}"
            "<br/><br/>"
            "The identified observations are informational in "
            "nature and should be addressed as part of ongoing "
            "security hygiene. Periodic reassessments are "
            "recommended — particularly after dependency updates "
            "or significant code changes — to ensure that the "
            "security posture is continuously maintained."
        )

    # Failures present (with possible warnings)
    cat_list = ", ".join(f["category"].lower() for f in failed)
    pass_note = ""  # nosec B105
    if n_pass > 0:
        pass_cats = ", ".join(p["category"].lower() for p in passed)
        pass_note = (
            f" Importantly, <b>{n_pass}</b> "
            f"categor{'ies' if n_pass != 1 else 'y'} "
            f"({pass_cats}) passed evaluation, demonstrating "
            "that the package maintains sound practices in those "
            "areas."
        )
    warn_note = ""
    if n_warn > 0:
        warn_cats = ", ".join(w["category"].lower() for w in warned)
        warn_note = (
            f" Additionally, <b>{n_warn}</b> "
            f"categor{'ies' if n_warn != 1 else 'y'} "
            f"({warn_cats}) produced warning-level findings "
            "that should also be reviewed."
        )
    return (
        f"Based on the comprehensive analysis performed, "
        f"<b>{pkg}</b> requires remediation in <b>{n_fail}</b> "
        f"categor{'ies' if n_fail != 1 else 'y'}: {cat_list}. "
        "The identified findings should be addressed before "
        "the package is approved for production deployment. "
        "The severity and nature of the findings should guide "
        "remediation prioritization — critical and high severity "
        f"items warrant the most urgent attention."
        f"{warn_note}{pass_note}"
        "<br/><br/>"
        "After remediation, a follow-up Spectra Assure assessment "
        "is strongly recommended to verify that all findings have "
        "been resolved and no new issues have been introduced. "
        "Establishing a continuous assessment cadence will help "
        "prevent regression and ensure that the security posture "
        "improves over time. Areas that passed evaluation should "
        "continue to be monitored as part of ongoing security "
        "hygiene, as the threat landscape evolves continuously."
    )


def _describe_assessment(category: str, status: str, count: int) -> str:
    """Generate a prose description for a SAFE assessment item."""
    descriptions = {
        "licenses": {
            "pass": "No license compliance issues",  # nosec B105
            "fail": f"{count} license compliance issue{'s' if count != 1 else ''}",
            "warning": "License compliance review recommended",
        },
        "secrets": {
            "pass": "No sensitive information detected",  # nosec B105
            "fail": f"{count} secret{'s' if count != 1 else ''} found in package",
            "warning": "Potential sensitive information detected",
        },
        "vulnerabilities": {
            "pass": "No known vulnerabilities detected",  # nosec B105
            "fail": f"{count} known vulnerabilit{'ies' if count != 1 else 'y'}",
            "warning": "Vulnerability review recommended",
        },
        "hardening": {
            "pass": "No application hardening issues",  # nosec B105
            "fail": f"{count} hardening issue{'s' if count != 1 else ''}",
            "warning": "Hardening review recommended",
        },
        "tampering": {
            "pass": "No evidence of software tampering",  # nosec B105
            "fail": f"{count} tampering indicator{'s' if count != 1 else ''}",
            "warning": "Tampering review recommended",
        },
        "malware": {
            "pass": "No evidence of malware inclusion",  # nosec B105
            "fail": f"{count} malware indicator{'s' if count != 1 else ''}",
            "warning": "Malware review recommended",
        },
    }
    cat = category.lower()
    return descriptions.get(cat, {}).get(status, f"{count} finding{'s' if count != 1 else ''}")
