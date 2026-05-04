"""Tests for rl_pdf.data.quick_wins."""

from __future__ import annotations

from rl_pdf.data.quick_wins import _best_fix_version, _clean_version, build_quick_wins


class TestCleanVersion:
    def test_strips_gte_operator(self):
        assert _clean_version(">=2.0.0") == "2.0.0"

    def test_strips_lt_operator(self):
        assert _clean_version("<3.0.0") == "3.0.0"

    def test_range_picks_lower_bound(self):
        assert _clean_version("<2.6.0##>=2.0.0") == "2.0.0"

    def test_plain_version_unchanged(self):
        assert _clean_version("1.2.3") == "1.2.3"

    def test_empty_string(self):
        assert _clean_version("") == ""


class TestBestFixVersion:
    def test_picks_highest(self):
        assert _best_fix_version(["1.0.0", "2.0.0", "1.5.0"]) == "2.0.0"

    def test_empty_list(self):
        assert _best_fix_version([]) == ""

    def test_single_version(self):
        assert _best_fix_version(["3.2.1"]) == "3.2.1"


def _make_vuln(
    cve_id="CVE-2024-0001",
    cvss_score=9.0,
    fixable=True,
    product_name="openssl",
    product_ver="1.1.1",
    resolved_ver="1.1.1w",
    exploit=False,
    exploit_malware=False,
    patch_mandate=False,
    triaged=False,
):
    return {
        "id": cve_id,
        "cvss_score": cvss_score,
        "fixable": fixable,
        "product_name": product_name,
        "product_ver": product_ver,
        "resolved_ver": resolved_ver,
        "exploit": exploit,
        "exploit_malware": exploit_malware,
        "patch_mandate": patch_mandate,
        "triaged": triaged,
    }


class TestBuildQuickWins:
    def test_groups_by_product(self):
        vulns = [
            _make_vuln(cve_id="CVE-1", cvss_score=9.0),
            _make_vuln(cve_id="CVE-2", cvss_score=8.0),
        ]
        result = build_quick_wins(vulns)
        assert len(result) == 1
        assert result[0]["component"] == "openssl"
        assert result[0]["cve_count"] == 2

    def test_non_fixable_excluded(self):
        vulns = [_make_vuln(fixable=False, cvss_score=9.5)]
        assert build_quick_wins(vulns) == []

    def test_below_threshold_excluded(self):
        vulns = [_make_vuln(cvss_score=3.0)]
        assert build_quick_wins(vulns) == []

    def test_threshold_override_via_cve_count(self):
        vulns = [
            _make_vuln(cve_id="CVE-1", cvss_score=3.0),
            _make_vuln(cve_id="CVE-2", cvss_score=2.0),
            _make_vuln(cve_id="CVE-3", cvss_score=1.0),
        ]
        result = build_quick_wins(vulns)
        assert len(result) == 1
        assert result[0]["cve_count"] == 3

    def test_exploit_flag_includes_entry(self):
        vulns = [_make_vuln(cvss_score=3.0, exploit=True)]
        result = build_quick_wins(vulns)
        assert len(result) == 1

    def test_patch_mandate_flag_includes_entry(self):
        vulns = [_make_vuln(cvss_score=3.0, patch_mandate=True)]
        result = build_quick_wins(vulns)
        assert len(result) == 1

    def test_sort_order(self):
        vulns = [
            _make_vuln(
                cve_id="CVE-1",
                product_name="pkg-a",
                cvss_score=9.0,
                patch_mandate=False,
            ),
            _make_vuln(
                cve_id="CVE-2",
                product_name="pkg-b",
                cvss_score=7.0,
                patch_mandate=True,
            ),
        ]
        result = build_quick_wins(vulns)
        assert result[0]["component"] == "pkg-b"
        assert result[1]["component"] == "pkg-a"

    def test_capped_at_max(self):
        vulns = [
            _make_vuln(cve_id=f"CVE-{i}", product_name=f"pkg-{i}", cvss_score=9.0)
            for i in range(20)
        ]
        result = build_quick_wins(vulns)
        assert len(result) == 15

    def test_triaged_vuln_excluded(self):
        # A single triaged CVE on a component should not appear in Quick Wins.
        vulns = [_make_vuln(cvss_score=9.5, triaged=True)]
        assert build_quick_wins(vulns) == []

    def test_component_with_only_triaged_cves_dropped(self):
        # If every fixable CVE for a component is triaged, the component
        # disappears from Quick Wins entirely.
        vulns = [
            _make_vuln(cve_id="CVE-1", cvss_score=9.0, triaged=True),
            _make_vuln(cve_id="CVE-2", cvss_score=8.0, triaged=True),
            _make_vuln(cve_id="CVE-3", cvss_score=7.0, triaged=True),
        ]
        assert build_quick_wins(vulns) == []

    def test_mixed_triage_keeps_active_only(self):
        # Active CVEs on the same component still drive a Quick Win entry,
        # but the impact count excludes triaged CVEs.
        vulns = [
            _make_vuln(cve_id="CVE-ACTIVE", cvss_score=9.0, triaged=False),
            _make_vuln(cve_id="CVE-TRIAGED", cvss_score=9.5, triaged=True),
        ]
        result = build_quick_wins(vulns)
        assert len(result) == 1
        assert result[0]["cve_count"] == 1
        assert result[0]["cve_ids"] == ["CVE-ACTIVE"]

    def test_recommended_version_set(self):
        vulns = [
            _make_vuln(cve_id="CVE-1", resolved_ver="1.1.1w"),
            _make_vuln(cve_id="CVE-2", resolved_ver="1.1.1x"),
        ]
        result = build_quick_wins(vulns)
        assert result[0]["recommended_ver"] == "1.1.1x"
        assert "fix_versions" not in result[0]
