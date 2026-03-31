"""Tests for rl_pdf.pdf.prose."""

from __future__ import annotations

import pytest

from rl_pdf.pdf.prose import (
    _describe_assessment,
    _generate_conclusions,
    _generate_exec_summary,
    _generate_finding_prose,
)


def _make_context(
    failed_categories=None,
    warned_categories=None,
    passed_categories=None,
    vuln_total=0,
    critical=0,
    high=0,
    medium=0,
    low=0,
    exploit=0,
    malware=0,
    fixable=0,
    scan_level=0,
    quick_wins=None,
    n_components=42,
    n_dependencies=18,
    n_extracted=120,
    licenses=None,
    license_families=None,
):
    assessments = []
    for cat in failed_categories or []:
        assessments.append({"category": cat, "status": "fail", "count": 3, "evaluations": []})
    for cat in warned_categories or []:
        assessments.append({"category": cat, "status": "warning", "count": 1, "evaluations": []})
    for cat in passed_categories or []:
        assessments.append({"category": cat, "status": "pass", "count": 0, "evaluations": []})
    return {
        "package_name": "test-package",
        "assessments": assessments,
        "vuln_stats": {
            "critical": critical,
            "high": high,
            "medium": medium,
            "low": low,
            "total": vuln_total,
            "exploit": exploit,
            "malware": malware,
            "fixable": fixable,
            "triaged": 0,
            "mandate": 0,
        },
        "stats": {
            "components": n_components,
            "dependencies": n_dependencies,
            "extracted": n_extracted,
        },
        "scan_level": scan_level,
        "quick_wins": quick_wins or [],
        "licenses": licenses or [],
        "license_families": license_families or [],
    }


class TestGenerateExecSummary:
    def test_clean_branch(self):
        ctx = _make_context(
            passed_categories=["Hardening", "Vulnerabilities", "Malware"],
            vuln_total=0,
        )
        result = _generate_exec_summary(ctx)
        assert "strong security posture" in result
        assert "test-package" in result

    def test_warning_branch_with_vulns(self):
        ctx = _make_context(
            passed_categories=["Hardening", "Malware"],
            vuln_total=5,
            critical=1,
            high=2,
            medium=1,
            low=1,
        )
        result = _generate_exec_summary(ctx)
        assert "minor observations" in result

    def test_warning_branch_with_warned_categories(self):
        ctx = _make_context(
            warned_categories=["Licenses"],
            passed_categories=["Hardening"],
            vuln_total=0,
        )
        result = _generate_exec_summary(ctx)
        assert "minor observations" in result
        assert "licenses review is recommended" in result

    def test_failure_branch(self):
        ctx = _make_context(
            failed_categories=["Vulnerabilities"],
            passed_categories=["Hardening"],
            vuln_total=5,
        )
        result = _generate_exec_summary(ctx)
        assert "requiring attention" in result
        assert "vulnerabilities" in result

    def test_scan_level_note(self):
        ctx = _make_context(
            passed_categories=["Hardening"],
            vuln_total=0,
            scan_level=5,
        )
        result = _generate_exec_summary(ctx)
        assert "SAFE Level 5" in result
        assert "comprehensive" in result

    def test_quick_wins_note(self):
        qw = [{"cve_count": 3}, {"cve_count": 2}]
        ctx = _make_context(
            warned_categories=["Licenses"],
            passed_categories=["Hardening"],
            vuln_total=5,
            quick_wins=qw,
        )
        result = _generate_exec_summary(ctx, sections={"quick_wins": True})
        assert "quick-win" in result.lower()

    def test_quick_wins_suppressed_by_sections(self):
        qw = [{"cve_count": 3}]
        ctx = _make_context(
            warned_categories=["Licenses"],
            passed_categories=["Hardening"],
            vuln_total=5,
            quick_wins=qw,
        )
        result = _generate_exec_summary(ctx, sections={"quick_wins": False})
        assert "quick-win" not in result.lower()


class TestGenerateFindingProse:
    @pytest.mark.parametrize(
        "category",
        [
            "licenses",
            "secrets",
            "vulnerabilities",
            "hardening",
            "tampering",
            "malware",
        ],
    )
    def test_pass_returns_nonempty(self, category):
        ctx = _make_context(passed_categories=["Hardening"])
        result = _generate_finding_prose(category, "pass", 0, ctx)
        assert len(result) > 0

    def test_vulnerability_fail_includes_severity(self):
        ctx = _make_context(
            failed_categories=["Vulnerabilities"],
            vuln_total=7,
            critical=1,
            high=2,
            medium=3,
            low=1,
            exploit=1,
            fixable=3,
        )
        result = _generate_finding_prose("vulnerabilities", "fail", 7, ctx)
        assert "1 critical" in result
        assert "2 high" in result
        assert "known exploit" in result.lower()
        assert "3</b> of the identified" in result

    def test_malware_fail_critical_concern(self):
        ctx = _make_context(failed_categories=["Malware"])
        result = _generate_finding_prose("malware", "fail", 2, ctx)
        assert "critical security concern" in result

    def test_secrets_fail_mentions_rotation(self):
        ctx = _make_context(failed_categories=["Secrets"])
        result = _generate_finding_prose("secrets", "fail", 3, ctx)
        assert "rotation" in result.lower()

    def test_unknown_category_fallback(self):
        ctx = _make_context()
        result = _generate_finding_prose("unknown_cat", "fail", 5, ctx)
        assert "5" in result


class TestGenerateConclusions:
    def test_clean_branch(self):
        ctx = _make_context(
            passed_categories=["Hardening", "Vulnerabilities", "Malware"],
        )
        result = _generate_conclusions(ctx)
        assert "meets the requirements" in result

    def test_warning_branch(self):
        ctx = _make_context(
            warned_categories=["Licenses"],
            passed_categories=["Hardening"],
        )
        result = _generate_conclusions(ctx)
        assert "generally strong" in result

    def test_failure_branch(self):
        ctx = _make_context(
            failed_categories=["Vulnerabilities"],
            passed_categories=["Hardening"],
        )
        result = _generate_conclusions(ctx)
        assert "requires remediation" in result

    def test_conclusions_clean_differs_from_exec_summary_with_vulns(self):
        ctx = _make_context(
            passed_categories=["Hardening", "Malware"],
            vuln_total=5,
        )
        exec_result = _generate_exec_summary(ctx)
        conc_result = _generate_conclusions(ctx)
        assert "minor observations" in exec_result
        assert "meets the requirements" in conc_result

    def test_scan_level_note(self):
        ctx = _make_context(
            passed_categories=["Hardening"],
            scan_level=4,
        )
        result = _generate_conclusions(ctx)
        assert "SAFE Level" in result
        assert "advanced" in result


class TestDescribeAssessment:
    def test_known_category_pass(self):
        assert (
            _describe_assessment("vulnerabilities", "pass", 0)
            == "No known vulnerabilities detected"
        )

    def test_known_category_fail(self):
        result = _describe_assessment("secrets", "fail", 3)
        assert "3 secrets found" in result

    def test_known_category_warning(self):
        result = _describe_assessment("malware", "warning", 1)
        assert "review recommended" in result.lower()

    def test_unknown_category_fallback(self):
        result = _describe_assessment("custom", "fail", 5)
        assert "5 findings" in result

    def test_singular_form(self):
        result = _describe_assessment("secrets", "fail", 1)
        assert "1 secret found" in result
