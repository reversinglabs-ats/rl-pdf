"""Tests for rl_pdf.context.extractors."""

from __future__ import annotations

from rl_pdf.context.extractors import (
    _extract_assessments,
    _extract_components,
    _extract_dependencies,
    _extract_file_info,
    _extract_licenses,
    _extract_quality,
    _extract_vuln_stats,
    _format_size,
)


class TestFormatSize:
    def test_zero_bytes(self):
        assert _format_size(0) == "0.0 B"

    def test_kilobytes(self):
        assert _format_size(1024) == "1.0 KB"

    def test_megabytes(self):
        assert _format_size(1048576) == "1.0 MB"

    def test_fractional(self):
        assert _format_size(1536) == "1.5 KB"


class TestExtractFileInfo:
    def test_minimal_valid_input(self):
        info = {
            "file": {
                "name": "test.tar.gz",
                "format": "TAR",
                "type": "Archive",
                "size": 1024,
                "hashes": [["md5", "abc123"], ["sha1", "def456"]],
                "identity": {"product": "my-package"},
                "classification": {"status": "Goodware"},
                "quality": {"status": "pass", "priority": 5, "severity": "low"},
            }
        }
        result = _extract_file_info(info, {"timestamp": "2024-01-01", "version": "1.0"})
        assert result["package_name"] == "my-package"
        assert result["file_name"] == "test.tar.gz"
        assert result["md5"] == "abc123"
        assert result["sha1"] == "def456"
        assert result["timestamp"] == "2024-01-01"

    def test_empty_dict_returns_safe_defaults(self):
        result = _extract_file_info({}, {})
        assert result["package_name"] == "Unknown Package"
        assert result["file_name"] == ""
        assert result["md5"] == ""
        assert result["sha256"] == ""
        assert result["classification_status"] == "Unknown"

    def test_product_defaults_to_file_name(self):
        info = {
            "file": {
                "name": "fallback.zip",
                "identity": {"product": ""},
            }
        }
        result = _extract_file_info(info, {})
        assert result["package_name"] == "fallback.zip"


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
    def test_all_fields_present(self):
        stats = {
            "vulnerabilities": {
                "critical": 1,
                "high": 2,
                "medium": 3,
                "low": 4,
                "total": 10,
                "exploit": 1,
                "malware": 0,
                "fixable": 5,
                "triaged": 2,
                "mandate": 1,
            }
        }
        result = _extract_vuln_stats(stats)
        assert result["critical"] == 1
        assert result["total"] == 10
        assert result["mandate"] == 1

    def test_defaults_to_zero(self):
        result = _extract_vuln_stats({})
        assert result["critical"] == 0
        assert result["total"] == 0
        assert result["exploit"] == 0


class TestExtractComponents:
    def test_returns_tuple(self):
        metadata = {
            "components": {
                "c1": {
                    "name": "openssl",
                    "type": "Library",
                    "identity": {"version": "1.1.1"},
                    "quality": {"status": "fail", "priority": 1, "severity": "critical"},
                },
                "c2": {
                    "name": "curl",
                    "type": "Library",
                    "identity": {"version": "7.80"},
                    "quality": {"status": "pass", "priority": 5, "severity": "low"},
                },
            }
        }
        top_comps, type_breakdown = _extract_components(metadata)
        assert len(top_comps) == 2
        assert top_comps[0]["name"] == "openssl"
        assert len(type_breakdown) == 1
        assert type_breakdown[0]["type"] == "Library"
        assert type_breakdown[0]["count"] == 2
        assert type_breakdown[0]["pct"] == 100.0

    def test_sorted_by_quality_priority(self):
        metadata = {
            "components": {
                "c1": {
                    "name": "low-risk",
                    "type": "Lib",
                    "identity": {},
                    "quality": {"priority": 5, "severity": "low"},
                },
                "c2": {
                    "name": "high-risk",
                    "type": "Lib",
                    "identity": {},
                    "quality": {"priority": 1, "severity": "critical"},
                },
            }
        }
        top_comps, _ = _extract_components(metadata)
        assert top_comps[0]["name"] == "high-risk"

    def test_subtype_appended_to_type(self):
        metadata = {
            "components": {
                "c1": {
                    "name": "lib",
                    "type": "Library",
                    "subtype": "Shared",
                    "identity": {},
                    "quality": {},
                },
            }
        }
        top_comps, type_breakdown = _extract_components(metadata)
        assert top_comps[0]["type"] == "Library (Shared)"


class TestExtractDependencies:
    def test_sorted_alphabetically(self):
        metadata = {
            "dependencies": {
                "d1": {"product": "zlib", "version": "1.2"},
                "d2": {"product": "bzip2", "version": "1.0"},
            }
        }
        result = _extract_dependencies(metadata)
        assert result[0]["product"] == "bzip2"
        assert result[1]["product"] == "zlib"

    def test_empty_deps(self):
        assert _extract_dependencies({}) == []


class TestExtractLicenses:
    def test_sorted_by_family_then_name(self):
        metadata = {
            "licenses": {
                "MIT": {"family": "Permissive"},
                "Apache-2.0": {"family": "Apache"},
                "BSD-2-Clause": {"family": "Permissive"},
            }
        }
        licenses, families, assessment = _extract_licenses(metadata)
        assert licenses[0]["name"] == "Apache-2.0"
        assert licenses[1]["name"] == "BSD-2-Clause"
        assert licenses[2]["name"] == "MIT"

    def test_family_breakdown_with_percentages(self):
        metadata = {
            "licenses": {
                "MIT": {"family": "Permissive"},
                "Apache-2.0": {"family": "Apache"},
            }
        }
        _, families, _ = _extract_licenses(metadata)
        assert len(families) == 2
        for f in families:
            assert f["pct"] == 50.0

    def test_license_assessment_populated(self):
        metadata = {
            "licenses": {},
            "assessments": {
                "licenses": {
                    "status": "warning",
                    "label": "Review needed",
                    "count": 1,
                    "evaluations": [{"label": "Copyleft", "status": "warning", "count": 1}],
                }
            },
        }
        _, _, assessment = _extract_licenses(metadata)
        assert assessment is not None
        assert assessment["status"] == "warning"

    def test_license_assessment_none_when_missing(self):
        metadata = {"licenses": {}}
        _, _, assessment = _extract_licenses(metadata)
        assert assessment is None


class TestExtractQuality:
    def test_pass_when_no_failures(self):
        stats = {
            "quality": {
                "issues": {"high": 0, "medium": 1, "low": 2, "total": 3, "pass": 3, "fail": 0},
                "metrics": {"high": 0, "medium": 0, "low": 0, "total": 0, "pass": 0, "fail": 0},
            }
        }
        result = _extract_quality(stats)
        assert result["issues"]["status"] == "pass"
        assert result["metrics"]["status"] == "pass"

    def test_fail_when_failures_exist(self):
        stats = {
            "quality": {
                "issues": {"high": 1, "medium": 0, "low": 0, "total": 1, "pass": 0, "fail": 1},
                "metrics": {"high": 0, "medium": 0, "low": 0, "total": 0, "pass": 0, "fail": 0},
            }
        }
        result = _extract_quality(stats)
        assert result["issues"]["status"] == "fail"
        assert result["metrics"]["status"] == "pass"

    def test_empty_stats(self):
        result = _extract_quality({})
        assert result["issues"]["total"] == 0
        assert result["metrics"]["total"] == 0
        assert result["issues"]["status"] == "pass"
