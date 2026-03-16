"""CLI entry point for rl-pdf."""

from __future__ import annotations

import argparse
import os
import sys


def main():
    """CLI entry point."""
    parser = argparse.ArgumentParser(
        description=(
            "rl-pdf: Generate a branded PDF report from ReversingLabs Spectra Assure CLI outputs."
        ),
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""\
Examples:
  python -m rl_pdf --rl-json report.rl.json --cve-csv report.cve.csv
  python -m rl_pdf --rl-json report.rl.json --cve-csv report.cve.csv --output my_report.pdf
        """,
    )
    parser.add_argument(
        "--rl-json",
        required=True,
        help="Path to the report.rl.json file from Spectra Assure CLI",
    )
    parser.add_argument(
        "--cve-csv",
        required=True,
        help="Path to the report.cve.csv file from Spectra Assure CLI",
    )
    parser.add_argument(
        "--output",
        default="report.pdf",
        help="Output PDF file path (default: report.pdf)",
    )
    parser.add_argument(
        "--sections",
        default=None,
        help=(
            "Comma-separated list of sections to include (default: all). "
            "Valid: executive_summary, apps_reviewed, findings, "
            "recommendations, quick_wins, conclusions, appendix_safe, "
            "appendix_method, appendix_vulns, appendix_components, "
            "appendix_deps, appendix_licenses"
        ),
    )

    args = parser.parse_args()

    for label, path in [("rl-json", args.rl_json), ("cve-csv", args.cve_csv)]:
        if not os.path.isfile(path):
            print(
                f"Error: {label} file not found: {path}",
                file=sys.stderr,
            )
            sys.exit(1)

    from .context import build_report_context
    from .data import load_cve_csv, load_rl_json
    from .metadata import build_label_index, load_all_policies
    from .pdf import render_pdf
    from .pdf.renderer import DEFAULT_SECTIONS

    # Parse --sections into a dict: all False, then True for listed ones
    sections = None
    if args.sections:
        requested = {s.strip() for s in args.sections.split(",")}
        invalid = requested - DEFAULT_SECTIONS.keys()
        if invalid:
            print(
                f"Error: invalid section(s): {', '.join(sorted(invalid))}\n"
                f"Valid: {', '.join(sorted(DEFAULT_SECTIONS))}",
                file=sys.stderr,
            )
            sys.exit(1)
        sections = {k: (k in requested) for k in DEFAULT_SECTIONS}

    try:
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

        render_pdf(context, args.output, sections=sections)
    except SystemExit:
        raise
    except Exception as exc:
        print(f"Error: report generation failed: {exc}", file=sys.stderr)
        sys.exit(1)
