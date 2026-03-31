"""Tests for rl_pdf.context.extractors."""

from __future__ import annotations

from rl_pdf.context.extractors import _extract_assessments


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
