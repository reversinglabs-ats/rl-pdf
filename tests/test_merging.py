"""Tests for rl_pdf.data.merging."""

from __future__ import annotations

from rl_pdf.data.merging import aggregate_cve_rows, merge_vulnerabilities


def _make_row(
    cve_id="CVE-2024-0001",
    score="9.1",
    product="openssl",
    version="1.1.1",
    exploit="false",
    exploit_malware="false",
    fixable="false",
    triaged="false",
    patch_mandate="false",
    resolved_ver="",
):
    return {
        "id": cve_id,
        "cvss-score": score,
        "cvss-ver": "3.1",
        "marketing-name": "Test",
        "exploit-exists": exploit,
        "exploit-malware": exploit_malware,
        "patch-mandate": patch_mandate,
        "fixable": fixable,
        "triaged": triaged,
        "product-name": product,
        "product-ver": version,
        "resolved-ver": resolved_ver,
        "cpe": "",
        "purl": "",
        "type": "library",
    }


class TestAggregateCveRows:
    def test_empty_input(self):
        assert aggregate_cve_rows([]) == {}

    def test_row_with_empty_id_skipped(self):
        row = _make_row(cve_id="")
        assert aggregate_cve_rows([row]) == {}

    def test_single_row(self):
        row = _make_row()
        result = aggregate_cve_rows([row])
        assert "CVE-2024-0001" in result
        assert result["CVE-2024-0001"]["cvss_score"] == 9.1

    def test_two_rows_same_cve_highest_cvss_wins(self):
        rows = [
            _make_row(score="7.5"),
            _make_row(score="9.1"),
        ]
        result = aggregate_cve_rows(rows)
        assert len(result) == 1
        assert result["CVE-2024-0001"]["cvss_score"] == 9.1

    def test_boolean_flag_escalation(self):
        rows = [
            _make_row(exploit="false", fixable="false"),
            _make_row(exploit="true", fixable="true"),
        ]
        result = aggregate_cve_rows(rows)
        entry = result["CVE-2024-0001"]
        assert entry["exploit"] is True
        assert entry["fixable"] is True

    def test_products_collected_as_set(self):
        rows = [
            _make_row(product="openssl", version="1.1.1"),
            _make_row(product="nginx", version="1.20"),
        ]
        result = aggregate_cve_rows(rows)
        products = result["CVE-2024-0001"]["products"]
        assert isinstance(products, set)
        assert products == {"openssl@1.1.1", "nginx@1.20"}

    def test_invalid_cvss_defaults_to_zero(self):
        row = _make_row(score="not-a-number")
        result = aggregate_cve_rows([row])
        assert result["CVE-2024-0001"]["cvss_score"] == 0.0


class TestMergeVulnerabilities:
    def test_sorted_by_cvss_descending(self):
        csv_cves = {
            "CVE-A": {
                "cvss_score": 5.0,
                "products": {"curl@7.80"},
                "product_name": "curl",
            },
            "CVE-B": {
                "cvss_score": 9.0,
                "products": {"openssl@1.1.1"},
                "product_name": "openssl",
            },
        }
        result = merge_vulnerabilities({}, csv_cves)
        assert result[0]["id"] == "CVE-B"
        assert result[1]["id"] == "CVE-A"

    def test_severity_computed_correctly(self):
        csv_cves = {
            "CVE-A": {
                "cvss_score": 9.1,
                "products": set(),
                "product_name": "pkg",
            },
        }
        result = merge_vulnerabilities({}, csv_cves)
        assert result[0]["severity"] == "critical"

    def test_json_summary_merged(self):
        json_vulns = {"CVE-A": {"summary": "A buffer overflow."}}
        csv_cves = {
            "CVE-A": {
                "cvss_score": 7.5,
                "products": set(),
                "product_name": "pkg",
            },
        }
        result = merge_vulnerabilities(json_vulns, csv_cves)
        assert result[0]["summary"] == "A buffer overflow."

    def test_missing_json_entry_gets_empty_summary(self):
        csv_cves = {
            "CVE-A": {
                "cvss_score": 7.5,
                "products": set(),
                "product_name": "pkg",
            },
        }
        result = merge_vulnerabilities({}, csv_cves)
        assert result[0]["summary"] == ""

    def test_products_converted_to_sorted_list(self):
        csv_cves = {
            "CVE-A": {
                "cvss_score": 7.5,
                "products": {"zlib@1.2", "curl@7.80"},
                "product_name": "pkg",
            },
        }
        result = merge_vulnerabilities({}, csv_cves)
        assert result[0]["products"] == ["curl@7.80", "zlib@1.2"]
