"""Tests for rl_pdf.data.quick_wins.build_combined_quick_wins."""

from __future__ import annotations

from rl_pdf.data.quick_wins import build_combined_quick_wins


def _v(
    cve_id="CVE-2024-0001",
    cvss_score=9.0,
    fixable=True,
    triaged=False,
    product_name="openssl",
    product_ver="1.1.1",
    resolved_ver="1.1.1w",
    exploit=False,
    exploit_malware=False,
    patch_mandate=False,
):
    return {
        "id": cve_id,
        "cvss_score": cvss_score,
        "fixable": fixable,
        "triaged": triaged,
        "product_name": product_name,
        "product_ver": product_ver,
        "resolved_ver": resolved_ver,
        "exploit": exploit,
        "exploit_malware": exploit_malware,
        "patch_mandate": patch_mandate,
    }


class TestBuildCombinedQuickWins:
    def test_empty_input(self):
        assert build_combined_quick_wins([]) == []

    def test_same_component_across_packages_aggregated(self):
        per_package = [
            ("alpha", [_v(cve_id="CVE-1", cvss_score=8.0)]),
            ("beta", [_v(cve_id="CVE-2", cvss_score=9.0)]),
            ("gamma", [_v(cve_id="CVE-3", cvss_score=7.5)]),
        ]
        result = build_combined_quick_wins(per_package)
        assert len(result) == 1
        entry = result[0]
        assert entry["component"] == "openssl"
        assert entry["cve_count"] == 3
        assert entry["affected_packages"] == ["alpha", "beta", "gamma"]
        assert entry["impact_score"] == 9  # 3 cves * 3 packages
        assert entry["max_cvss"] == 9.0

    def test_dedupe_same_cve_across_packages(self):
        # The same CVE in two packages on the same component+version is one CVE.
        per_package = [
            ("alpha", [_v(cve_id="CVE-1", cvss_score=9.0)]),
            ("beta", [_v(cve_id="CVE-1", cvss_score=9.0)]),
        ]
        result = build_combined_quick_wins(per_package)
        assert result[0]["cve_count"] == 1
        assert result[0]["affected_packages"] == ["alpha", "beta"]
        assert result[0]["impact_score"] == 2

    def test_triaged_excluded_from_count(self):
        per_package = [
            ("alpha", [_v(cve_id="CVE-1", triaged=True), _v(cve_id="CVE-2")]),
        ]
        result = build_combined_quick_wins(per_package)
        assert len(result) == 1
        assert result[0]["cve_count"] == 1
        assert result[0]["cve_ids"] == ["CVE-2"]

    def test_all_triaged_drops_component(self):
        per_package = [
            (
                "alpha",
                [
                    _v(cve_id="CVE-1", triaged=True),
                    _v(cve_id="CVE-2", triaged=True),
                ],
            ),
            ("beta", [_v(cve_id="CVE-3", triaged=True)]),
        ]
        assert build_combined_quick_wins(per_package) == []

    def test_non_fixable_excluded(self):
        per_package = [
            ("alpha", [_v(cvss_score=9.5, fixable=False)]),
        ]
        assert build_combined_quick_wins(per_package) == []

    def test_two_package_threshold_lowers_bar(self):
        # A single low-CVSS CVE that wouldn't survive single-package thresholds
        # is kept when it appears in two packages — that's the cross-package signal.
        per_package = [
            (
                "alpha",
                [_v(cve_id="CVE-1", cvss_score=3.0, product_name="lowsev")],
            ),
            (
                "beta",
                [_v(cve_id="CVE-2", cvss_score=3.5, product_name="lowsev")],
            ),
        ]
        result = build_combined_quick_wins(per_package)
        assert len(result) == 1
        assert result[0]["component"] == "lowsev"
        assert result[0]["impact_score"] == 4

    def test_single_package_low_severity_dropped(self):
        # No cross-package signal AND below all single-package thresholds.
        per_package = [
            ("alpha", [_v(cve_id="CVE-1", cvss_score=3.0, product_name="lowsev")]),
        ]
        assert build_combined_quick_wins(per_package) == []

    def test_different_versions_grouped_separately(self):
        # openssl@1.1.1 and openssl@3.0 are different upgrade targets.
        per_package = [
            ("alpha", [_v(cve_id="CVE-1", product_ver="1.1.1", cvss_score=9.0)]),
            ("beta", [_v(cve_id="CVE-2", product_ver="3.0", cvss_score=9.0)]),
        ]
        result = build_combined_quick_wins(per_package)
        assert len(result) == 2
        versions = sorted(e["current_ver"] for e in result)
        assert versions == ["1.1.1", "3.0"]

    def test_ranking_by_impact_score(self):
        per_package = [
            (
                "alpha",
                [
                    _v(cve_id="CVE-1", product_name="big", cvss_score=8.0),
                    _v(cve_id="CVE-2", product_name="big", cvss_score=8.0),
                ],
            ),
            (
                "beta",
                [
                    _v(cve_id="CVE-3", product_name="big", cvss_score=8.0),
                    _v(cve_id="CVE-9", product_name="small", cvss_score=9.5),
                ],
            ),
        ]
        result = build_combined_quick_wins(per_package)
        # big = 3 cves * 2 packages = 6; small = 1 * 1 = 1
        assert result[0]["component"] == "big"
        assert result[1]["component"] == "small"

    def test_capped_at_max(self):
        # 20 distinct components, each high-CVSS in one package.
        per_package = [
            (
                "alpha",
                [_v(cve_id=f"CVE-{i}", product_name=f"pkg-{i}", cvss_score=9.0) for i in range(20)],
            )
        ]
        result = build_combined_quick_wins(per_package)
        assert len(result) == 15
