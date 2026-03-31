"""Tests for rl_pdf.constants."""

from __future__ import annotations

import pytest

from rl_pdf.constants import (
    cvss_to_severity,
    filter_and_sort_evaluations,
    partition_assessments,
)


class TestCvssToSeverity:
    @pytest.mark.parametrize(
        ("score", "expected"),
        [
            (-1.0, "info"),
            (0.0, "info"),
            (0.1, "low"),
            (3.9, "low"),
            (4.0, "medium"),
            (6.9, "medium"),
            (7.0, "high"),
            (8.9, "high"),
            (9.0, "critical"),
            (10.0, "critical"),
        ],
    )
    def test_boundaries(self, score, expected):
        assert cvss_to_severity(score) == expected


class TestFilterAndSortEvaluations:
    def test_pass_status_excluded(self):
        evals = [
            {"status": "pass", "policy_id": "POL-1", "priority": 1},
            {"status": "fail", "policy_id": "POL-2", "priority": 2},
        ]
        result = filter_and_sort_evaluations(evals)
        assert len(result) == 1
        assert result[0]["policy_id"] == "POL-2"

    def test_missing_policy_id_excluded(self):
        evals = [
            {"status": "fail", "priority": 1},
        ]
        result = filter_and_sort_evaluations(evals)
        assert result == []

    def test_sorted_by_priority_then_status(self):
        evals = [
            {"status": "warning", "policy_id": "POL-A", "priority": 2},
            {"status": "fail", "policy_id": "POL-B", "priority": 2},
            {"status": "fail", "policy_id": "POL-C", "priority": 1},
        ]
        result = filter_and_sort_evaluations(evals)
        assert result[0]["policy_id"] == "POL-C"
        assert result[1]["policy_id"] == "POL-B"
        assert result[2]["policy_id"] == "POL-A"

    def test_empty_input(self):
        assert filter_and_sort_evaluations([]) == []


class TestPartitionAssessments:
    def test_partitions_correctly(self):
        assessments = [
            {"status": "fail", "category": "Vulnerabilities"},
            {"status": "pass", "category": "Hardening"},
            {"status": "warning", "category": "Licenses"},
            {"status": "pass", "category": "Malware"},
        ]
        failed, warned, passed = partition_assessments(assessments)
        assert len(failed) == 1
        assert len(warned) == 1
        assert len(passed) == 2
        assert failed[0]["category"] == "Vulnerabilities"
        assert warned[0]["category"] == "Licenses"

    def test_empty_input(self):
        failed, warned, passed = partition_assessments([])
        assert failed == []
        assert warned == []
        assert passed == []
