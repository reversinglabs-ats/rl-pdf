"""Tests for rl_pdf.discovery."""

from __future__ import annotations

import os
from pathlib import Path

import pytest

from rl_pdf.discovery import (
    DiscoveryError,
    _pick_latest_version,
    discover_org,
    discover_project,
)


def _make_scan(
    project_dir: Path,
    package: str,
    version: str,
    *,
    rl_json: str = "{}",
    cve_csv: str = "id,cvss-score\n",
    mtime: float | None = None,
) -> Path:
    """Materialize a fake rl-secure scan under <project>/packages/<pkg>/versions/<ver>/reports."""
    reports = project_dir / "packages" / package / "versions" / version / "reports"
    reports.mkdir(parents=True, exist_ok=True)
    rl = reports / "report.rl.json"
    csv = reports / "report.cve.csv"
    rl.write_text(rl_json, encoding="utf-8")
    csv.write_text(cve_csv, encoding="utf-8")
    if mtime is not None:
        os.utime(rl, (mtime, mtime))
        os.utime(csv, (mtime, mtime))
    return reports.parent  # the version dir


class TestDiscoverProject:
    def test_single_package_single_version(self, tmp_path: Path):
        proj = tmp_path / "alpha"
        _make_scan(proj, "main", "1.0")
        result = discover_project(proj)
        assert result.scope == "project"
        assert len(result.scanned) == 1
        scan = result.scanned[0]
        assert scan.project_name == "alpha"
        assert scan.package_name == "main"
        assert scan.version_name == "1.0"
        assert scan.rl_json_path.is_file()
        assert scan.cve_csv_path.is_file()
        assert result.unscanned == []

    def test_unscanned_package_listed(self, tmp_path: Path):
        proj = tmp_path / "alpha"
        _make_scan(proj, "scanned", "1.0")
        # Create a stub package with no versions/ subtree
        (proj / "packages" / "stub").mkdir(parents=True)
        result = discover_project(proj)
        assert len(result.scanned) == 1
        assert ("alpha", "stub") in result.unscanned

    def test_latest_version_picked_by_mtime(self, tmp_path: Path):
        proj = tmp_path / "beta"
        # Create three versions with explicit, ordered mtimes.
        _make_scan(proj, "main", "old", mtime=1_000_000)
        _make_scan(proj, "main", "mid", mtime=2_000_000)
        _make_scan(proj, "main", "newest", mtime=3_000_000)
        result = discover_project(proj)
        assert len(result.scanned) == 1
        assert result.scanned[0].version_name == "newest"

    def test_explicit_version_override(self, tmp_path: Path):
        proj = tmp_path / "beta"
        _make_scan(proj, "main", "old", mtime=1_000_000)
        _make_scan(proj, "main", "newest", mtime=3_000_000)
        result = discover_project(proj, version="old")
        assert result.scanned[0].version_name == "old"

    def test_explicit_version_not_found_falls_through_unscanned(self, tmp_path: Path):
        proj = tmp_path / "beta"
        _make_scan(proj, "main", "1.0")
        # The package exists but the requested version does not.
        with pytest.raises(DiscoveryError):
            discover_project(proj, version="bogus")

    def test_include_packages_filter(self, tmp_path: Path):
        proj = tmp_path / "alpha"
        _make_scan(proj, "keep", "1.0")
        _make_scan(proj, "drop", "1.0")
        result = discover_project(proj, include_packages={"keep"})
        names = [s.package_name for s in result.scanned]
        assert names == ["keep"]

    def test_exclude_packages_filter(self, tmp_path: Path):
        proj = tmp_path / "alpha"
        _make_scan(proj, "keep", "1.0")
        _make_scan(proj, "drop", "1.0")
        result = discover_project(proj, exclude_packages={"drop"})
        names = [s.package_name for s in result.scanned]
        assert names == ["keep"]

    def test_missing_packages_dir_raises(self, tmp_path: Path):
        proj = tmp_path / "broken"
        proj.mkdir()
        with pytest.raises(DiscoveryError, match="No packages/ directory"):
            discover_project(proj)

    def test_nonexistent_path_raises(self, tmp_path: Path):
        with pytest.raises(DiscoveryError, match="does not exist"):
            discover_project(tmp_path / "nope")

    def test_all_packages_unscanned_raises(self, tmp_path: Path):
        proj = tmp_path / "empty"
        (proj / "packages" / "stub1").mkdir(parents=True)
        (proj / "packages" / "stub2").mkdir(parents=True)
        with pytest.raises(DiscoveryError, match="No scanned packages"):
            discover_project(proj)

    def test_missing_csv_treated_as_unscanned(self, tmp_path: Path):
        proj = tmp_path / "partial"
        reports = proj / "packages" / "main" / "versions" / "1.0" / "reports"
        reports.mkdir(parents=True)
        (reports / "report.rl.json").write_text("{}", encoding="utf-8")
        # No report.cve.csv → not a usable scan.
        with pytest.raises(DiscoveryError):
            discover_project(proj)


class TestDiscoverOrg:
    def test_multiple_projects(self, tmp_path: Path):
        org = tmp_path / "store"
        org.mkdir()
        _make_scan(org / "alpha", "main", "1.0")
        _make_scan(org / "beta", "core", "2.0")
        result = discover_org(org)
        assert result.scope == "org"
        assert len(result.scanned) == 2
        names = sorted((s.project_name, s.package_name) for s in result.scanned)
        assert names == [("alpha", "main"), ("beta", "core")]

    def test_org_name_default(self, tmp_path: Path):
        org = tmp_path / "store"
        org.mkdir()
        _make_scan(org / "alpha", "main", "1.0")
        result = discover_org(org)
        assert result.org_name == "Organization"

    def test_org_name_override(self, tmp_path: Path):
        org = tmp_path / "store"
        org.mkdir()
        _make_scan(org / "alpha", "main", "1.0")
        result = discover_org(org, org_name="ATS")
        assert result.org_name == "ATS"

    def test_unscanned_projects_collected(self, tmp_path: Path):
        org = tmp_path / "store"
        org.mkdir()
        _make_scan(org / "alpha", "main", "1.0")
        # gamma has packages dir but no scans
        (org / "gamma" / "packages" / "stub").mkdir(parents=True)
        result = discover_org(org)
        assert len(result.scanned) == 1
        assert ("gamma", "stub") in result.unscanned

    def test_include_projects_filter(self, tmp_path: Path):
        org = tmp_path / "store"
        org.mkdir()
        _make_scan(org / "keep", "main", "1.0")
        _make_scan(org / "drop", "main", "1.0")
        result = discover_org(org, include_projects={"keep"})
        assert [s.project_name for s in result.scanned] == ["keep"]

    def test_exclude_projects_filter(self, tmp_path: Path):
        org = tmp_path / "store"
        org.mkdir()
        _make_scan(org / "keep", "main", "1.0")
        _make_scan(org / "drop", "main", "1.0")
        result = discover_org(org, exclude_projects={"drop"})
        assert [s.project_name for s in result.scanned] == ["keep"]

    def test_package_filter_applies_across_projects(self, tmp_path: Path):
        org = tmp_path / "store"
        org.mkdir()
        _make_scan(org / "alpha", "shared", "1.0")
        _make_scan(org / "alpha", "other", "1.0")
        _make_scan(org / "beta", "shared", "1.0")
        result = discover_org(org, include_packages={"shared"})
        assert len(result.scanned) == 2
        assert all(s.package_name == "shared" for s in result.scanned)

    def test_empty_org_raises_loud(self, tmp_path: Path):
        org = tmp_path / "store"
        org.mkdir()
        with pytest.raises(DiscoveryError, match="No projects with scanned packages"):
            discover_org(org)

    def test_org_with_only_stub_projects_raises(self, tmp_path: Path):
        org = tmp_path / "store"
        org.mkdir()
        (org / "stub" / "packages" / "p").mkdir(parents=True)
        with pytest.raises(DiscoveryError, match="No projects with scanned packages"):
            discover_org(org)

    def test_skips_dirs_without_packages_subdir(self, tmp_path: Path):
        # A random directory at org level that isn't a project should be ignored.
        org = tmp_path / "store"
        org.mkdir()
        _make_scan(org / "alpha", "main", "1.0")
        (org / "not_a_project").mkdir()
        (org / "not_a_project" / "random_file.txt").write_text("hi")
        result = discover_org(org)
        assert len(result.scanned) == 1


class TestPickLatestVersion:
    def test_no_versions_returns_none(self, tmp_path: Path):
        pkg = tmp_path / "pkg"
        pkg.mkdir()
        assert _pick_latest_version(pkg) is None

    def test_versions_dir_without_reports_returns_none(self, tmp_path: Path):
        pkg = tmp_path / "pkg"
        (pkg / "versions" / "1.0").mkdir(parents=True)
        assert _pick_latest_version(pkg) is None

    def test_lex_tiebreaker_when_mtimes_equal(self, tmp_path: Path):
        proj = tmp_path / "p"
        _make_scan(proj, "main", "aaa", mtime=1_000_000)
        _make_scan(proj, "main", "zzz", mtime=1_000_000)
        latest = _pick_latest_version(proj / "packages" / "main")
        assert latest is not None
        assert latest.name == "zzz"
