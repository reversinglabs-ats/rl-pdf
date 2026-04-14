"""CLI entry point for rl-pdf.

Two operating modes:

- **Single mode** (back-compat): ``--rl-json`` + ``--cve-csv`` produce one
  per-package PDF, exactly as the original CLI. Default output: ``report.pdf``.

- **Combined mode**: ``--scope project|org`` + ``--path <dir>`` walk an
  rl-secure project store, build a multi-package rollup, and produce one
  combined PDF with rollup, per-package detail, and cross-package
  Quick Wins. Default output: ``<scope-name>_combined_<YYYY-MM-DD>.pdf``.

Filtering flags only apply in their matching scope:

- ``--include-project`` / ``--exclude-project``  → org scope only
- ``--include-package`` / ``--exclude-package``  → project or org scope
- ``--version``                                  → project scope only
"""

from __future__ import annotations

import argparse
import datetime
import os
import sys
from pathlib import Path


def _build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="rl-pdf",
        description=(
            "rl-pdf: Generate a branded PDF report from ReversingLabs Spectra Assure CLI outputs."
        ),
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""\
Examples:
  Single package:
    rl-pdf --rl-json report.rl.json --cve-csv report.cve.csv

  All packages in one project:
    rl-pdf --scope project --path .rl-secure/projects/concerto

  Whole org store:
    rl-pdf --scope org --path .rl-secure/projects --org-name ATS

  Org with filters:
    rl-pdf --scope org --path .rl-secure/projects --org-name ATS \\
           --include-project Zzip,concerto --exclude-package x64
""",
    )

    # --- Single-mode inputs ---
    parser.add_argument("--rl-json", help="Path to the report.rl.json file (single mode)")
    parser.add_argument("--cve-csv", help="Path to the report.cve.csv file (single mode)")

    # --- Combined-mode inputs ---
    parser.add_argument(
        "--scope",
        choices=["project", "org"],
        help="Combined mode scope: 'project' (one project dir) or 'org' (a dir of projects)",
    )
    parser.add_argument(
        "--path",
        help="Combined mode root path (project dir or org dir, depending on --scope)",
    )
    parser.add_argument(
        "--org-name",
        default="Organization",
        help="Display name for the org in --scope org reports (default: Organization)",
    )

    # --- Filters ---
    parser.add_argument(
        "--include-project",
        help="Comma-separated project names to include (org scope only)",
    )
    parser.add_argument(
        "--exclude-project",
        help="Comma-separated project names to exclude (org scope only)",
    )
    parser.add_argument(
        "--include-package",
        help="Comma-separated package names to include (project or org scope)",
    )
    parser.add_argument(
        "--exclude-package",
        help="Comma-separated package names to exclude (project or org scope)",
    )
    parser.add_argument(
        "--version",
        dest="version_pin",
        help="Pin to a specific version dir name (project scope, single package)",
    )

    # --- Output ---
    parser.add_argument(
        "--output",
        help="Output PDF file path (default: report.pdf or <scope>_combined_<date>.pdf)",
    )
    parser.add_argument(
        "--sections",
        default=None,
        help=(
            "Comma-separated list of sections to include (default: all). "
            "Valid keys depend on mode - see DEFAULT_SECTIONS / "
            "COMBINED_DEFAULT_SECTIONS in pdf/renderer.py."
        ),
    )
    return parser


def _classify_mode(args: argparse.Namespace) -> str:
    """Decide whether the user wants single or combined mode.

    Returns 'single' or 'combined'. Raises SystemExit on invalid combinations
    so misuse fails loud and constructive.
    """
    has_single = bool(args.rl_json or args.cve_csv)
    has_combined = bool(args.scope or args.path)

    if has_single and has_combined:
        sys.exit(
            "Error: --rl-json/--cve-csv (single mode) and --scope/--path "
            "(combined mode) cannot be used together."
        )
    if has_combined:
        if not (args.scope and args.path):
            sys.exit("Error: --scope and --path must be provided together.")
        return "combined"
    if has_single:
        if not (args.rl_json and args.cve_csv):
            sys.exit("Error: --rl-json and --cve-csv must be provided together.")
        return "single"
    sys.exit(
        "Error: no input given. Provide either --rl-json + --cve-csv "
        "(single mode) or --scope + --path (combined mode). "
        "See --help for examples."
    )


def _validate_scope_flags(mode: str, args: argparse.Namespace) -> None:
    """Reject flags that don't apply to the chosen mode."""
    if mode == "single":
        # No combined-only flag should be set.
        bad = []
        if args.scope or args.path:
            bad.append("--scope/--path")
        if args.include_project or args.exclude_project:
            bad.append("--include-project/--exclude-project")
        if args.include_package or args.exclude_package:
            bad.append("--include-package/--exclude-package")
        if args.version_pin:
            bad.append("--version")
        if args.org_name and args.org_name != "Organization":
            bad.append("--org-name")
        if bad:
            sys.exit(f"Error: {', '.join(bad)} not valid in single mode.")
        return

    # Combined mode
    if args.scope == "org":
        if args.version_pin:
            sys.exit("Error: --version is only valid in --scope project.")
    else:  # project
        if args.include_project or args.exclude_project:
            sys.exit("Error: --include-project/--exclude-project are only valid in --scope org.")
        if args.org_name and args.org_name != "Organization":
            # Harmless but confusing; warn instead of error.
            print(
                "Warning: --org-name is ignored in --scope project.",
                file=sys.stderr,
            )


def _parse_csv_set(value: str | None) -> set[str] | None:
    if not value:
        return None
    return {s.strip() for s in value.split(",") if s.strip()}


def _default_output_path(mode: str, scope: str | None, scope_name: str | None) -> str:
    if mode == "single":
        return "report.pdf"
    date = datetime.date.today().isoformat()
    safe_name = (scope_name or "report").replace("/", "_").replace(" ", "_")
    return f"{safe_name}_combined_{date}.pdf"


def _parse_sections(sections_arg: str | None, valid_keys: set[str]) -> dict | None:
    """Convert --sections CSV into a {key: bool} dict, or None for default-all."""
    if not sections_arg:
        return None
    requested = {s.strip() for s in sections_arg.split(",") if s.strip()}
    invalid = requested - valid_keys
    if invalid:
        sys.exit(
            f"Error: invalid section(s): {', '.join(sorted(invalid))}\n"
            f"Valid: {', '.join(sorted(valid_keys))}"
        )
    return dict.fromkeys(valid_keys, False) | {k: True for k in requested}


def _run_single(args: argparse.Namespace) -> None:
    """Single-package report flow (back-compat path)."""
    for label, path in [("rl-json", args.rl_json), ("cve-csv", args.cve_csv)]:
        if not os.path.isfile(path):
            sys.exit(f"Error: {label} file not found: {path}")

    from .context import build_report_context
    from .data import load_cve_csv, load_rl_json
    from .metadata import build_label_index, load_all_policies
    from .pdf import render_pdf
    from .pdf.renderer import DEFAULT_SECTIONS

    sections = _parse_sections(args.sections, set(DEFAULT_SECTIONS.keys()))

    output = args.output or _default_output_path("single", None, None)

    print(f"Loading RL JSON: {args.rl_json}")
    rl_data = load_rl_json(args.rl_json)
    print(f"Loading CVE CSV: {args.cve_csv}")
    csv_rows = load_cve_csv(args.cve_csv)
    print(f"  -> {len(csv_rows)} CVE rows loaded")

    print("Loading scanner metadata...")
    policies = load_all_policies()
    label_index = build_label_index(policies)
    if policies:
        print(f"  -> {len(policies)} policy definitions loaded")
    else:
        print("  -> No metadata found, using built-in prose")

    print("Building report context...")
    context = build_report_context(rl_data, csv_rows, policies, label_index)
    print(
        f"  -> {context['stats']['components']} components, "
        f"{context['vuln_stats']['total']} vulnerabilities"
    )

    render_pdf(context, output, sections=sections)


def _run_combined(args: argparse.Namespace) -> None:
    """Combined (multi-package) report flow."""
    from .context import build_combined_context
    from .discovery import DiscoveryError, discover_org, discover_project
    from .metadata import build_label_index, load_all_policies
    from .pdf import render_pdf
    from .pdf.renderer import COMBINED_DEFAULT_SECTIONS

    sections = _parse_sections(args.sections, set(COMBINED_DEFAULT_SECTIONS.keys()))

    path = Path(args.path)
    include_project = _parse_csv_set(args.include_project)
    exclude_project = _parse_csv_set(args.exclude_project)
    include_package = _parse_csv_set(args.include_package)
    exclude_package = _parse_csv_set(args.exclude_package)

    try:
        if args.scope == "project":
            print(f"Discovering scans in project: {path}")
            discovery = discover_project(
                path,
                include_packages=include_package,
                exclude_packages=exclude_package,
                version=args.version_pin,
            )
        else:
            print(f"Discovering scans in org store: {path}")
            discovery = discover_org(
                path,
                org_name=args.org_name,
                include_projects=include_project,
                exclude_projects=exclude_project,
                include_packages=include_package,
                exclude_packages=exclude_package,
            )
    except DiscoveryError as exc:
        sys.exit(f"Error: {exc}")

    print(f"  -> {len(discovery.scanned)} scanned package(s), {len(discovery.unscanned)} unscanned")

    print("Loading scanner metadata...")
    policies = load_all_policies()
    label_index = build_label_index(policies)
    if policies:
        print(f"  -> {len(policies)} policy definitions loaded")
    else:
        print("  -> No metadata found, using built-in prose")

    print("Building combined report context...")
    context = build_combined_context(discovery, policies, label_index)
    rollup = context["rollup"]
    print(
        f"  -> verdict={rollup['verdict']}, "
        f"{rollup['passing_count']}/{rollup['package_count']} passing, "
        f"{rollup['vuln_stats']['active']} active CVEs "
        f"({rollup['vuln_stats']['triaged']} triaged), "
        f"{len(rollup['quick_wins'])} cross-package quick wins"
    )

    output = args.output or _default_output_path("combined", args.scope, context["scope_name"])
    render_pdf(context, output, sections=sections)


def main():
    """CLI entry point."""
    parser = _build_parser()
    args = parser.parse_args()

    mode = _classify_mode(args)
    _validate_scope_flags(mode, args)

    try:
        if mode == "single":
            _run_single(args)
        else:
            _run_combined(args)
    except SystemExit:
        raise
    except Exception as exc:
        print(f"Error: report generation failed: {exc}", file=sys.stderr)
        sys.exit(1)
