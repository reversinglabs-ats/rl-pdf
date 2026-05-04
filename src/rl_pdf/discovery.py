"""Walk the rl-secure project store to discover scan reports.

The rl-secure CLI persists scans under a fixed directory layout:

    <store>/projects/<project>/packages/<package>/versions/<version>/reports/
        ├── report.rl.json
        ├── report.cve.csv
        └── ...

This module turns that layout into a list of :class:`PackageScan` records
that the context layer can consume. It supports two scopes:

- ``discover_project`` - one project directory, one or more packages.
- ``discover_org``     - a directory of project directories.

Version selection is "latest" by default, picked by the mtime of
``report.rl.json`` (set by rl-secure when the report is written).
Version directory names are not assumed to follow any naming
convention - semver, dates, hashes, and free-form labels all work.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from pathlib import Path
from typing import Literal


class DiscoveryError(Exception):
    """Raised when no usable scan reports can be discovered."""


@dataclass
class PackageScan:
    """A single scanned package version with paths to its reports."""

    project_name: str
    package_name: str
    version_name: str
    rl_json_path: Path
    cve_csv_path: Path
    scan_mtime: float


@dataclass
class DiscoveryResult:
    """Outcome of walking the store at either project or org scope."""

    scope: Literal["project", "org"]
    root_path: Path
    org_name: str | None = None
    scanned: list[PackageScan] = field(default_factory=list)
    unscanned: list[tuple[str, str]] = field(default_factory=list)


def _pick_latest_version(package_dir: Path) -> Path | None:
    """Return the version dir with the most recent complete scan.

    Only version dirs containing **both** ``report.rl.json`` and
    ``report.cve.csv`` are considered, so a partial/interrupted scan on
    the newest version does not mask a valid older one.

    Tie-breaker (rare): when two versions share an identical mtime, the
    lexicographically greater version-directory name wins so that the
    pick is deterministic across runs.
    """
    versions_dir = package_dir / "versions"
    if not versions_dir.is_dir():
        return None
    candidates: list[tuple[Path, float]] = []
    for v in versions_dir.iterdir():
        if not v.is_dir():
            continue
        rl_json = v / "reports" / "report.rl.json"
        cve_csv = v / "reports" / "report.cve.csv"
        if rl_json.is_file() and cve_csv.is_file():
            candidates.append((v, rl_json.stat().st_mtime))
    if not candidates:
        return None
    # Highest mtime wins; on ties, lexicographically greater name wins.
    candidates.sort(key=lambda t: (t[1], t[0].name))
    return candidates[-1][0]


def _resolve_version(package_dir: Path, version_name: str | None) -> Path | None:
    """Pick a version dir: explicit ``--version`` override or latest by mtime."""
    if version_name:
        candidate = package_dir / "versions" / version_name
        if (candidate / "reports" / "report.rl.json").is_file():
            return candidate
        return None
    return _pick_latest_version(package_dir)


def _scan_for_package(
    project_name: str,
    package_dir: Path,
    version_name: str | None,
) -> PackageScan | None:
    """Build a :class:`PackageScan` for one package, or ``None`` if unscanned."""
    version_dir = _resolve_version(package_dir, version_name)
    if version_dir is None:
        return None
    rl_json = version_dir / "reports" / "report.rl.json"
    cve_csv = version_dir / "reports" / "report.cve.csv"
    if not rl_json.is_file() or not cve_csv.is_file():
        return None
    return PackageScan(
        project_name=project_name,
        package_name=package_dir.name,
        version_name=version_dir.name,
        rl_json_path=rl_json,
        cve_csv_path=cve_csv,
        scan_mtime=rl_json.stat().st_mtime,
    )


def _name_passes(name: str, include: set[str] | None, exclude: set[str] | None) -> bool:
    """Apply include/exclude filters; exclude wins over include."""
    if exclude and name in exclude:
        return False
    if include and name not in include:
        return False
    return True


def discover_project(
    path: Path,
    *,
    include_packages: set[str] | None = None,
    exclude_packages: set[str] | None = None,
    version: str | None = None,
) -> DiscoveryResult:
    """Discover scanned packages within a single project directory.

    Expected layout::

        <path>/packages/<package>/versions/<version>/reports/report.rl.json

    Raises :class:`DiscoveryError` when the directory layout is wrong or
    when filters leave nothing to report on.
    """
    if not path.is_dir():
        raise DiscoveryError(f"Project path does not exist or is not a directory: {path}")
    packages_dir = path / "packages"
    if not packages_dir.is_dir():
        raise DiscoveryError(
            f"No packages/ directory under project: {path}\n"
            f"Expected: {path}/packages/<package>/versions/<version>/"
            "reports/report.rl.json"
        )

    result = DiscoveryResult(scope="project", root_path=path, org_name=None)
    project_name = path.name

    for pkg_dir in sorted(packages_dir.iterdir()):
        if not pkg_dir.is_dir():
            continue
        if not _name_passes(pkg_dir.name, include_packages, exclude_packages):
            continue
        scan = _scan_for_package(project_name, pkg_dir, version)
        if scan is not None:
            result.scanned.append(scan)
        else:
            result.unscanned.append((project_name, pkg_dir.name))

    if not result.scanned:
        pin_note = f"Version pin: {version}\n" if version else ""
        raise DiscoveryError(
            f"No scanned packages found under project: {path}\n"
            + pin_note
            + f"Expected: {path}/packages/<package>/versions/<version>/"
            "reports/report.rl.json\n"
            f"Saw {len(result.unscanned)} package directory(ies) "
            "without usable reports."
        )

    return result


def discover_org(
    path: Path,
    *,
    org_name: str = "Organization",
    include_projects: set[str] | None = None,
    exclude_projects: set[str] | None = None,
    include_packages: set[str] | None = None,
    exclude_packages: set[str] | None = None,
) -> DiscoveryResult:
    """Discover scanned packages across all projects in an org store.

    ``path`` is the directory that *contains* project directories - for a
    standard rl-secure store this is ``<store>/.rl-secure/projects``.

    Raises :class:`DiscoveryError` when no projects with usable reports
    exist under the path (after filters are applied).
    """
    if not path.is_dir():
        raise DiscoveryError(f"Org path does not exist or is not a directory: {path}")

    result = DiscoveryResult(scope="org", root_path=path, org_name=org_name)

    project_dirs_seen = 0
    project_dirs_after_filter = 0
    for proj_dir in sorted(path.iterdir()):
        if not proj_dir.is_dir():
            continue
        if not (proj_dir / "packages").is_dir():
            continue  # not a project directory
        project_dirs_seen += 1
        if not _name_passes(proj_dir.name, include_projects, exclude_projects):
            continue
        project_dirs_after_filter += 1
        for pkg_dir in sorted((proj_dir / "packages").iterdir()):
            if not pkg_dir.is_dir():
                continue
            if not _name_passes(pkg_dir.name, include_packages, exclude_packages):
                continue
            scan = _scan_for_package(proj_dir.name, pkg_dir, None)
            if scan is not None:
                result.scanned.append(scan)
            else:
                result.unscanned.append((proj_dir.name, pkg_dir.name))

    if not result.scanned:
        raise DiscoveryError(
            f"No projects with scanned packages found under: {path}\n"
            f"Expected: {path}/<project>/packages/<package>/versions/"
            "<version>/reports/report.rl.json\n"
            f"Saw {project_dirs_seen} project directory(ies); "
            f"{project_dirs_after_filter} passed filters; "
            "0 had usable reports."
        )

    return result
