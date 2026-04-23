"""Tests for rl_pdf.context.builder.build_combined_context.

These tests exercise the rollup logic against synthetic per-package contexts
rather than loading real rl.json/cve.csv files. The full single→combined
pipeline is exercised separately by an integration smoke test.
"""

from __future__ import annotations

from pathlib import Path
from unittest.mock import patch

import pytest

from rl_pdf.context.builder import (
    _aggregate_top_components,
    _aggregate_top_vulns,
    _aggregate_vuln_stats,
    _build_safe_grid,
    _dedupe_vulns_across_packages,
    _verdict,
    build_combined_context,
)
from rl_pdf.discovery import DiscoveryResult, PackageScan


def _ctx(
    *,
    components=10,
    dependencies=5,
    extracted=100,
    vulns=None,
    assessments=None,
    top_components=None,
    all_components=None,
    licenses=None,
):
    """Build a minimal single-report context dict for rollup tests."""
    vulns = vulns or []
    triaged = sum(1 for v in vulns if v.get("triaged"))
    return {
        "mode": "single",
        "stats": {
            "components": components,
            "dependencies": dependencies,
            "extracted": extracted,
            "total_vulns": len(vulns),
        },
        "vuln_stats": {
            "total": len(vulns),
            "triaged": triaged,
            "active": len(vulns) - triaged,
            "critical": sum(1 for v in vulns if v.get("severity") == "critical"),
            "high": sum(1 for v in vulns if v.get("severity") == "high"),
            "medium": 0,
            "low": 0,
            "exploit": 0,
            "malware": 0,
            "fixable": 0,
            "mandate": 0,
            "active_critical": sum(
                1 for v in vulns if v.get("severity") == "critical" and not v.get("triaged")
            ),
            "active_high": sum(
                1 for v in vulns if v.get("severity") == "high" and not v.get("triaged")
            ),
            "active_medium": 0,
            "active_low": 0,
        },
        "all_vulns": vulns,
        "assessments": assessments or [],
        "top_components": top_components or [],
        "all_components": (
            all_components if all_components is not None else (top_components or [])
        ),
        "licenses": licenses or [],
    }


def _pkg(label, ctx):
    project, rest = label.split("/", 1)
    package, version = rest.split("@", 1)
    return {
        "project": project,
        "package": package,
        "version": version,
        "label": label,
        "scan_date": "2025-01-01",
        "context": ctx,
    }


class TestVerdict:
    def test_all_pass(self):
        per = [_pkg("a/p@1", _ctx(assessments=[{"status": "pass"}]))]
        assert _verdict(per) == "pass"

    def test_warning_present(self):
        per = [
            _pkg("a/p@1", _ctx(assessments=[{"status": "warning"}])),
            _pkg("b/p@1", _ctx(assessments=[{"status": "pass"}])),
        ]
        assert _verdict(per) == "warning"

    def test_fail_wins(self):
        per = [
            _pkg("a/p@1", _ctx(assessments=[{"status": "warning"}])),
            _pkg("b/p@1", _ctx(assessments=[{"status": "fail"}])),
            _pkg("c/p@1", _ctx(assessments=[{"status": "pass"}])),
        ]
        assert _verdict(per) == "fail"


class TestSafeGrid:
    def test_counts_per_category(self):
        per = [
            _pkg(
                "a/p@1",
                _ctx(
                    assessments=[
                        {"category": "Vulnerabilities", "status": "fail"},
                        {"category": "Licenses", "status": "pass"},
                    ]
                ),
            ),
            _pkg(
                "b/p@1",
                _ctx(
                    assessments=[
                        {"category": "Vulnerabilities", "status": "warning"},
                        {"category": "Licenses", "status": "pass"},
                    ]
                ),
            ),
        ]
        grid = _build_safe_grid(per)
        assert grid["Vulnerabilities"] == {"pass": 0, "warning": 1, "fail": 1}
        assert grid["Licenses"] == {"pass": 2, "warning": 0, "fail": 0}


class TestAggregateTopVulns:
    def test_dedupe_by_cve_id(self):
        v = {
            "id": "CVE-1",
            "cvss_score": 9.0,
            "severity": "critical",
            "triaged": False,
            "summary": "",
            "product_name": "openssl",
            "product_ver": "1.1.1",
        }
        per = [
            _pkg("a/p@1", _ctx(vulns=[v])),
            _pkg("b/p@1", _ctx(vulns=[v])),
        ]
        result = _aggregate_top_vulns(_dedupe_vulns_across_packages(per))
        assert len(result) == 1
        assert result[0]["affected_packages"] == ["a/p@1", "b/p@1"]

    def test_active_sorts_above_triaged(self):
        active = {
            "id": "CVE-A",
            "cvss_score": 4.0,
            "severity": "medium",
            "triaged": False,
            "summary": "",
            "product_name": "x",
            "product_ver": "1",
        }
        triaged = {
            "id": "CVE-T",
            "cvss_score": 9.5,
            "severity": "critical",
            "triaged": True,
            "summary": "",
            "product_name": "y",
            "product_ver": "1",
        }
        per = [_pkg("a/p@1", _ctx(vulns=[active, triaged]))]
        result = _aggregate_top_vulns(_dedupe_vulns_across_packages(per))
        assert result[0]["id"] == "CVE-A"
        assert result[1]["id"] == "CVE-T"

    def test_triaged_in_some_packages_treated_as_active(self):
        # CVE triaged in one package but active in another → active in rollup.
        v_active = {
            "id": "CVE-1",
            "cvss_score": 9.0,
            "severity": "critical",
            "triaged": False,
            "summary": "",
            "product_name": "p",
            "product_ver": "1",
        }
        v_triaged = {**v_active, "triaged": True}
        per = [
            _pkg("a/p@1", _ctx(vulns=[v_triaged])),
            _pkg("b/p@1", _ctx(vulns=[v_active])),
        ]
        result = _aggregate_top_vulns(_dedupe_vulns_across_packages(per))
        assert len(result) == 1
        assert result[0]["triaged"] is False

    def test_severity_refreshed_when_cvss_escalates(self):
        # Same CVE seen in two packages with different CVSS scores:
        # the rollup entry must carry the severity derived from the max
        # score, not the severity of the first-seen package.
        v_low = {
            "id": "CVE-1",
            "cvss_score": 7.0,
            "severity": "high",
            "triaged": False,
            "summary": "",
            "product_name": "p",
            "product_ver": "1",
        }
        v_hi = {**v_low, "cvss_score": 9.5, "severity": "critical"}
        per = [
            _pkg("a/p@1", _ctx(vulns=[v_low])),  # seen first: severity=high
            _pkg("b/p@1", _ctx(vulns=[v_hi])),  # escalates to 9.5
        ]
        result = _aggregate_top_vulns(_dedupe_vulns_across_packages(per))
        assert result[0]["cvss_score"] == 9.5
        assert result[0]["severity"] == "critical"


class TestAggregateTopComponents:
    def test_dedupe_by_name_and_version(self):
        per = [
            _pkg(
                "a/p@1",
                _ctx(top_components=[{"name": "openssl", "version": "1.1.1"}]),
            ),
            _pkg(
                "b/p@1",
                _ctx(top_components=[{"name": "openssl", "version": "1.1.1"}]),
            ),
            _pkg(
                "c/p@1",
                _ctx(top_components=[{"name": "openssl", "version": "3.0"}]),
            ),
        ]
        result = _aggregate_top_components(per)
        assert len(result) == 2
        seen_in_111 = next(c for c in result if c["version"] == "1.1.1")["seen_in"]
        assert seen_in_111 == 2
        # Most-seen first
        assert result[0]["seen_in"] == 2

    def test_ranks_from_full_inventory_not_worst_quality_subset(self):
        # A widely-used clean component must outrank a quality-flagged one
        # that appears in fewer packages. Prior behavior iterated only the
        # per-package worst-quality top_components and missed clean libs.
        healthy = {"name": "openssl", "version": "3.0"}
        flagged = {"name": "leftpad", "version": "1.0"}
        per = [
            _pkg(
                "a/p@1",
                _ctx(top_components=[flagged], all_components=[flagged, healthy]),
            ),
            _pkg("b/p@1", _ctx(top_components=[], all_components=[healthy])),
            _pkg("c/p@1", _ctx(top_components=[], all_components=[healthy])),
        ]
        result = _aggregate_top_components(per)
        assert result[0]["name"] == "openssl"
        assert result[0]["seen_in"] == 3
        leftpad_row = next(c for c in result if c["name"] == "leftpad")
        assert leftpad_row["seen_in"] == 1

    def test_duplicate_entries_within_single_package_count_once(self):
        # If a single package's all_components lists (name, ver) twice,
        # the seen_in count should still only increment by 1 for that pkg.
        dup = {"name": "dup", "version": "1"}
        per = [
            _pkg("a/p@1", _ctx(all_components=[dup, dup])),
            _pkg("b/p@1", _ctx(all_components=[dup])),
        ]
        result = _aggregate_top_components(per)
        assert len(result) == 1
        assert result[0]["seen_in"] == 2


class TestAggregateVulnStats:
    def test_counts_deduped_across_packages(self):
        # Two packages share CVE-1 (critical, active): the rollup must
        # count it once, not twice, even though both packages report it.
        v1 = {
            "id": "CVE-1",
            "cvss_score": 9.5,
            "severity": "critical",
            "triaged": False,
            "summary": "",
            "product_name": "p",
            "product_ver": "1",
        }
        v2 = {
            "id": "CVE-2",
            "cvss_score": 7.0,
            "severity": "high",
            "triaged": False,
            "summary": "",
            "product_name": "q",
            "product_ver": "1",
        }
        per = [
            _pkg("a/p@1", _ctx(vulns=[v1, v2])),
            _pkg("b/p@1", _ctx(vulns=[v1])),
        ]
        out = _aggregate_vuln_stats(_dedupe_vulns_across_packages(per))
        assert out["total"] == 2  # CVE-1 + CVE-2, not 3
        assert out["critical"] == 1
        assert out["high"] == 1
        assert out["triaged"] == 0
        assert out["active"] == 2
        assert out["active_critical"] == 1
        assert out["active_high"] == 1

    def test_triaged_rollup_requires_all_packages(self):
        # CVE triaged in one package, active in another → active in rollup.
        v_active = {
            "id": "CVE-1",
            "cvss_score": 9.0,
            "severity": "critical",
            "triaged": False,
        }
        v_triaged = {**v_active, "triaged": True}
        per = [
            _pkg("a/p@1", _ctx(vulns=[v_triaged])),
            _pkg("b/p@1", _ctx(vulns=[v_active])),
        ]
        out = _aggregate_vuln_stats(_dedupe_vulns_across_packages(per))
        assert out["total"] == 1
        assert out["triaged"] == 0
        assert out["active"] == 1


class TestBuildCombinedContextEndToEnd:
    def test_load_paths_called_for_each_scan(self, tmp_path: Path):
        # Use mocks for load_rl_json/load_cve_csv so we don't need real files.
        scan_a = PackageScan(
            project_name="alpha",
            package_name="main",
            version_name="1.0",
            rl_json_path=tmp_path / "a.json",
            cve_csv_path=tmp_path / "a.csv",
            scan_mtime=1_700_000_000.0,
        )
        scan_b = PackageScan(
            project_name="beta",
            package_name="core",
            version_name="2.0",
            rl_json_path=tmp_path / "b.json",
            cve_csv_path=tmp_path / "b.csv",
            scan_mtime=1_700_000_500.0,
        )
        discovery = DiscoveryResult(
            scope="org",
            root_path=tmp_path,
            org_name="ATS",
            scanned=[scan_a, scan_b],
            unscanned=[("gamma", "stub")],
        )

        # Each fake JSON has a different file name so we can detect package separation.
        fake_jsons = {
            str(scan_a.rl_json_path): {
                "report": {
                    "info": {
                        "file": {"name": "alpha-pkg.zip", "identity": {"product": "alpha-pkg"}},
                        "statistics": {
                            "components": 5,
                            "dependencies": 2,
                            "vulnerabilities": {"total": 1, "triaged": 0, "critical": 1},
                        },
                        "inhibitors": {"scan_level": 3},
                    },
                    "metadata": {
                        "assessments": {
                            "vulnerabilities": {"status": "fail", "label": "x", "count": 1}
                        },
                        "vulnerabilities": {},
                    },
                }
            },
            str(scan_b.rl_json_path): {
                "report": {
                    "info": {
                        "file": {"name": "beta-pkg.zip", "identity": {"product": "beta-pkg"}},
                        "statistics": {
                            "components": 3,
                            "dependencies": 1,
                            "vulnerabilities": {"total": 0, "triaged": 0},
                        },
                        "inhibitors": {"scan_level": 3},
                    },
                    "metadata": {
                        "assessments": {
                            "vulnerabilities": {"status": "pass", "label": "OK", "count": 0}
                        },
                        "vulnerabilities": {},
                    },
                }
            },
        }

        def fake_load_json(path):
            return fake_jsons[path]

        def fake_load_csv(path):
            return []  # no CVE rows for either package

        with (
            patch("rl_pdf.context.builder.load_rl_json", side_effect=fake_load_json),
            patch("rl_pdf.context.builder.load_cve_csv", side_effect=fake_load_csv),
        ):
            ctx = build_combined_context(discovery)

        assert ctx["mode"] == "combined"
        assert ctx["scope"] == "org"
        assert ctx["scope_name"] == "ATS"
        assert len(ctx["packages"]) == 2
        assert ctx["unscanned"] == [("gamma", "stub")]

        rollup = ctx["rollup"]
        assert rollup["package_count"] == 2
        # alpha has a failing assessment; beta passes
        assert rollup["passing_count"] == 1
        assert rollup["verdict"] == "fail"
        assert rollup["stats"]["components"] == 8  # 5 + 3
        assert rollup["stats"]["dependencies"] == 3  # 2 + 1
        assert rollup["safe_grid"]["Vulnerabilities"] == {
            "pass": 1,
            "warning": 0,
            "fail": 1,
        }

    def test_project_scope_uses_project_name(self, tmp_path: Path):
        scan = PackageScan(
            project_name="solo",
            package_name="main",
            version_name="1.0",
            rl_json_path=tmp_path / "x.json",
            cve_csv_path=tmp_path / "x.csv",
            scan_mtime=1_700_000_000.0,
        )
        discovery = DiscoveryResult(
            scope="project",
            root_path=tmp_path,
            org_name=None,
            scanned=[scan],
        )
        fake = {
            "report": {
                "info": {
                    "file": {"name": "solo.zip", "identity": {"product": "solo"}},
                    "statistics": {
                        "components": 1,
                        "dependencies": 0,
                        "vulnerabilities": {"total": 0, "triaged": 0},
                    },
                    "inhibitors": {"scan_level": 3},
                },
                "metadata": {"assessments": {}, "vulnerabilities": {}},
            }
        }
        with (
            patch("rl_pdf.context.builder.load_rl_json", return_value=fake),
            patch("rl_pdf.context.builder.load_cve_csv", return_value=[]),
        ):
            ctx = build_combined_context(discovery)
        assert ctx["scope"] == "project"
        assert ctx["scope_name"] == "solo"
        # No org_name in project scope
        assert ctx["org_name"] is None


@pytest.mark.parametrize(
    "verdict,expected",
    [
        ([{"status": "pass"}], "pass"),
        ([{"status": "warning"}], "warning"),
        ([{"status": "fail"}], "fail"),
    ],
)
def test_verdict_single_status(verdict, expected):
    per = [_pkg("a/p@1", _ctx(assessments=verdict))]
    assert _verdict(per) == expected
