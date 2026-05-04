"""Tests for rl_pdf.cli mode classification, validation, and helpers."""

from __future__ import annotations

import datetime

import pytest

from rl_pdf.cli import (
    _build_parser,
    _classify_mode,
    _default_output_path,
    _parse_csv_set,
    _parse_sections,
    _validate_scope_flags,
)


def _parse(*argv):
    return _build_parser().parse_args(list(argv))


class TestClassifyMode:
    def test_single_mode_happy_path(self):
        args = _parse("--rl-json", "x.json", "--cve-csv", "x.csv")
        assert _classify_mode(args) == "single"

    def test_combined_mode_org(self):
        args = _parse("--scope", "org", "--path", "/store")
        assert _classify_mode(args) == "combined"

    def test_combined_mode_project(self):
        args = _parse("--scope", "project", "--path", "/proj")
        assert _classify_mode(args) == "combined"

    def test_mixing_modes_errors(self):
        args = _parse(
            "--rl-json",
            "x.json",
            "--cve-csv",
            "x.csv",
            "--scope",
            "org",
            "--path",
            "/store",
        )
        with pytest.raises(SystemExit, match="cannot be used together"):
            _classify_mode(args)

    def test_single_missing_csv_errors(self):
        args = _parse("--rl-json", "x.json")
        with pytest.raises(SystemExit, match="must be provided together"):
            _classify_mode(args)

    def test_single_missing_json_errors(self):
        args = _parse("--cve-csv", "x.csv")
        with pytest.raises(SystemExit, match="must be provided together"):
            _classify_mode(args)

    def test_combined_missing_path_errors(self):
        args = _parse("--scope", "org")
        with pytest.raises(SystemExit, match="must be provided together"):
            _classify_mode(args)

    def test_combined_missing_scope_errors(self):
        args = _parse("--path", "/store")
        with pytest.raises(SystemExit, match="must be provided together"):
            _classify_mode(args)

    def test_no_input_errors(self):
        args = _parse()
        with pytest.raises(SystemExit, match="no input given"):
            _classify_mode(args)


class TestValidateScopeFlags:
    def test_single_mode_rejects_filters(self):
        args = _parse("--rl-json", "x.json", "--cve-csv", "x.csv", "--include-package", "p")
        with pytest.raises(SystemExit, match="not valid in single mode"):
            _validate_scope_flags("single", args)

    def test_single_mode_rejects_version(self):
        args = _parse("--rl-json", "x.json", "--cve-csv", "x.csv", "--version", "1.0")
        with pytest.raises(SystemExit, match="not valid in single mode"):
            _validate_scope_flags("single", args)

    def test_project_scope_rejects_project_filters(self):
        args = _parse("--scope", "project", "--path", "/p", "--include-project", "alpha")
        with pytest.raises(SystemExit, match="only valid in --scope org"):
            _validate_scope_flags("combined", args)

    def test_org_scope_rejects_version_pin(self):
        args = _parse("--scope", "org", "--path", "/store", "--version", "1.0")
        with pytest.raises(SystemExit, match="only valid in --scope project"):
            _validate_scope_flags("combined", args)

    def test_org_mode_accepts_all_filters(self):
        args = _parse(
            "--scope",
            "org",
            "--path",
            "/store",
            "--include-project",
            "alpha,beta",
            "--exclude-package",
            "stub",
            "--org-name",
            "ATS",
        )
        # Should not raise
        _validate_scope_flags("combined", args)

    def test_project_mode_accepts_version_pin(self):
        args = _parse(
            "--scope",
            "project",
            "--path",
            "/p",
            "--version",
            "1.0",
            "--include-package",
            "main",
        )
        _validate_scope_flags("combined", args)

    def test_project_mode_warns_on_org_name(self, capsys):
        args = _parse("--scope", "project", "--path", "/p", "--org-name", "ATS")
        _validate_scope_flags("combined", args)
        err = capsys.readouterr().err
        assert "ignored in --scope project" in err


class TestParseCsvSet:
    def test_none_returns_none(self):
        assert _parse_csv_set(None) is None

    def test_empty_returns_none(self):
        assert _parse_csv_set("") is None

    def test_basic_split(self):
        assert _parse_csv_set("a,b,c") == {"a", "b", "c"}

    def test_strips_whitespace(self):
        assert _parse_csv_set(" a , b ") == {"a", "b"}

    def test_drops_empties(self):
        assert _parse_csv_set("a,,b,") == {"a", "b"}


class TestDefaultOutputPath:
    def test_single_mode(self):
        assert _default_output_path("single", None, None) == "report.pdf"

    def test_combined_org(self):
        out = _default_output_path("combined", "org", "ATS")
        date = datetime.date.today().isoformat()
        assert out == f"ATS_combined_{date}.pdf"

    def test_combined_project(self):
        out = _default_output_path("combined", "project", "concerto")
        date = datetime.date.today().isoformat()
        assert out == f"concerto_combined_{date}.pdf"

    def test_unsafe_chars_replaced(self):
        out = _default_output_path("combined", "org", "Some Org/Name")
        assert "/" not in out
        assert " " not in out


class TestParseSections:
    def test_none_returns_none(self):
        assert _parse_sections(None, {"a", "b"}) is None

    def test_valid_subset(self):
        result = _parse_sections("a", {"a", "b", "c"})
        assert result == {"a": True, "b": False, "c": False}

    def test_invalid_section_errors(self):
        with pytest.raises(SystemExit, match="invalid section"):
            _parse_sections("a,bogus", {"a", "b"})

    def test_multiple_valid(self):
        result = _parse_sections("a,c", {"a", "b", "c"})
        assert result["a"] is True
        assert result["b"] is False
        assert result["c"] is True
