"""Tests for rl_pdf.data.loaders."""

from __future__ import annotations

from pathlib import Path

import pytest

from rl_pdf.data.loaders import load_cve_csv, load_rl_json

FIXTURES = Path(__file__).parent / "fixtures"


def test_load_rl_json_valid():
    data = load_rl_json(str(FIXTURES / "report.rl.json"))
    assert isinstance(data, dict)
    assert "report" in data


def test_load_rl_json_missing_file():
    with pytest.raises(SystemExit, match="could not read"):
        load_rl_json("/nonexistent/path/report.rl.json")


def test_load_rl_json_malformed(tmp_path):
    bad = FIXTURES / "bad.json"
    with pytest.raises(SystemExit, match="failed to parse JSON"):
        load_rl_json(str(bad))


def test_load_cve_csv_valid():
    rows = load_cve_csv(str(FIXTURES / "report.cve.csv"))
    assert isinstance(rows, list)
    assert len(rows) == 4
    assert rows[0]["id"] == "CVE-2024-0001"


def test_load_cve_csv_missing_file():
    with pytest.raises(SystemExit, match="could not read"):
        load_cve_csv("/nonexistent/path/report.cve.csv")


def test_load_cve_csv_headers_only(tmp_path):
    csv_file = tmp_path / "empty.csv"
    csv_file.write_text("id,cvss-score,product-name\n", encoding="utf-8")
    rows = load_cve_csv(str(csv_file))
    assert rows == []
