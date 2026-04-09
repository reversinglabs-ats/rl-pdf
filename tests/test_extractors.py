"""Tests for rl_pdf.context.extractors."""

from __future__ import annotations

from rl_pdf.context.extractors import _extract_assessments, _extract_vuln_stats


class TestExtractAssessments:
    def test_categories_extracted(self):
        metadata = {
            "assessments": {
                "hardening": {"status": "pass", "label": "OK", "count": 0, "evaluations": []},
                "vulnerabilities": {
                    "status": "fail",
                    "label": "Found",
                    "count": 5,
                    "evaluations": [
                        {"label": "CVEs", "status": "fail", "count": 5},
                    ],
                },
            }
        }
        result = _extract_assessments(metadata)
        assert len(result) == 2
        assert result[0]["category"] == "Hardening"
        assert result[1]["category"] == "Vulnerabilities"
        assert result[1]["status"] == "fail"

    def test_synthesis_from_violations_and_policies(self):
        metadata = {
            "assessments": {
                "malware": {
                    "status": "fail",
                    "label": "Malware detected",
                    "count": 1,
                    "evaluations": [],
                    "violations": ["POL-100"],
                }
            }
        }
        policies = {
            "POL-100": {
                "assessment": {
                    "localization": [{"label": "Trojan found"}],
                }
            }
        }
        result = _extract_assessments(metadata, policies=policies)
        assert len(result) == 1
        assert result[0]["evaluations"][0]["label"] == "Trojan found"

    def test_no_synthesis_without_policies(self):
        metadata = {
            "assessments": {
                "malware": {
                    "status": "fail",
                    "label": "Malware detected",
                    "count": 1,
                    "evaluations": [],
                    "violations": ["POL-100"],
                }
            }
        }
        result = _extract_assessments(metadata)
        assert result[0]["evaluations"] == []


class TestExtractVulnStats:
    def test_raw_stats_only(self):
        # When no merged_vulns is supplied, active counts fall back to raw
        # severity buckets and active = total - triaged.
        stats = {
            "vulnerabilities": {
                "critical": 2,
                "high": 5,
                "medium": 1,
                "low": 0,
                "total": 10,
                "triaged": 2,
                "fixable": 4,
                "exploit": 1,
                "malware": 0,
                "mandate": 0,
            }
        }
        vs = _extract_vuln_stats(stats)
        assert vs["total"] == 10
        assert vs["triaged"] == 2
        assert vs["active"] == 8
        assert vs["active_critical"] == 2
        assert vs["active_high"] == 5

    def test_merged_vulns_recompute_active_per_severity(self):
        stats = {"vulnerabilities": {"total": 4, "triaged": 0}}
        merged = [
            {"severity": "critical", "triaged": False},
            {"severity": "critical", "triaged": True},  # excluded from active
            {"severity": "high", "triaged": False},
            {"severity": "low", "triaged": False},
        ]
        vs = _extract_vuln_stats(stats, merged)
        assert vs["triaged"] == 1
        assert vs["active"] == 3
        assert vs["active_critical"] == 1
        assert vs["active_high"] == 1
        assert vs["active_low"] == 1
        assert vs["active_medium"] == 0

    def test_merged_vulns_empty_list(self):
        stats = {"vulnerabilities": {"total": 0, "triaged": 0}}
        vs = _extract_vuln_stats(stats, [])
        assert vs["active"] == 0
        assert vs["triaged"] == 0
