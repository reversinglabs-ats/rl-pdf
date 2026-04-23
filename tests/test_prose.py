"""Tests for rl_pdf.pdf.prose helpers."""

from __future__ import annotations

from rl_pdf.pdf.prose import _generate_recommendations, _top_offenders_text


class TestTopOffendersText:
    def test_empty_context(self):
        assert _top_offenders_text({}) == ""

    def test_no_quick_wins_no_vulns(self):
        assert _top_offenders_text({"quick_wins": [], "all_vulns": []}) == ""

    def test_from_quick_wins(self):
        ctx = {
            "quick_wins": [
                {"component": "openssl", "cve_count": 5},
                {"component": "zlib", "cve_count": 2},
            ]
        }
        text = _top_offenders_text(ctx)
        assert "openssl" in text
        assert "zlib" in text
        assert "5 CVEs" in text

    def test_single_quick_win(self):
        ctx = {"quick_wins": [{"component": "curl", "cve_count": 1}]}
        text = _top_offenders_text(ctx)
        assert "curl" in text
        assert "1 CVE)" in text  # singular

    def test_fallback_to_all_vulns(self):
        ctx = {
            "quick_wins": [],
            "all_vulns": [
                {"id": "CVE-1", "product_name": "openssl", "triaged": False},
                {"id": "CVE-2", "product_name": "openssl", "triaged": False},
                {"id": "CVE-3", "product_name": "zlib", "triaged": False},
            ],
        }
        text = _top_offenders_text(ctx)
        assert "openssl" in text
        assert "2 CVEs" in text

    def test_triaged_vulns_excluded_in_fallback(self):
        ctx = {
            "quick_wins": [],
            "all_vulns": [
                {"id": "CVE-1", "product_name": "openssl", "triaged": True},
            ],
        }
        assert _top_offenders_text(ctx) == ""

    def test_max_items_respected(self):
        ctx = {"quick_wins": [{"component": f"pkg{i}", "cve_count": 10 - i} for i in range(10)]}
        text = _top_offenders_text(ctx, max_items=2)
        assert "pkg0" in text
        assert "pkg1" in text
        assert "pkg2" not in text


class TestGenerateRecommendations:
    def test_no_failures_returns_ongoing(self):
        ctx = {"assessments": [{"status": "pass"}], "vuln_stats": {}, "quick_wins": []}
        sections = _generate_recommendations(ctx)
        assert len(sections) == 1
        heading, bullets = sections[0]
        assert heading == "Ongoing Security Practices"
        assert len(bullets) > 0

    def test_failures_returns_two_tiers(self):
        ctx = {
            "assessments": [
                {"status": "fail", "category": "Vulnerabilities", "evaluations": []},
            ],
            "vuln_stats": {"total": 5, "fixable": 3, "triaged": 0},
            "quick_wins": [{"component": "openssl", "cve_count": 3}],
        }
        sections = _generate_recommendations(ctx)
        assert len(sections) == 2
        assert sections[0][0] == "Immediate Priorities"
        assert sections[1][0] == "Long-Term Security Governance"

    def test_immediate_names_specific_libraries(self):
        ctx = {
            "assessments": [
                {"status": "fail", "category": "Vulnerabilities", "evaluations": []},
            ],
            "vuln_stats": {"total": 5, "fixable": 3, "triaged": 0},
            "quick_wins": [
                {"component": "openssl", "cve_count": 3},
                {"component": "zlib", "cve_count": 1},
            ],
        }
        sections = _generate_recommendations(ctx)
        immediate_bullets = sections[0][1]
        upgrade_bullet = immediate_bullets[0]
        assert "openssl" in upgrade_bullet
        assert "zlib" in upgrade_bullet

    def test_no_quick_wins_generic_upgrade(self):
        ctx = {
            "assessments": [
                {"status": "fail", "category": "Vulnerabilities", "evaluations": []},
            ],
            "vuln_stats": {"total": 5, "fixable": 0, "triaged": 0},
            "quick_wins": [],
        }
        sections = _generate_recommendations(ctx)
        upgrade_bullet = sections[0][1][0]
        assert "Upgrade all vulnerable" in upgrade_bullet
