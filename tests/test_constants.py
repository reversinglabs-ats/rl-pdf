"""Tests for rl_pdf.constants."""

from __future__ import annotations

import pytest

from rl_pdf.constants import cvss_to_severity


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
