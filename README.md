# rl-pdf

PDF report generator for [ReversingLabs Spectra Assure](https://www.reversinglabs.com/products/software-supply-chain-security) CLI outputs. Converts `report.rl.json` and `report.cve.csv` into branded, NTIA SBOM-aligned Spectra Assure PDF reports. Optionally enriches findings with canonical policy metadata from `rl-scanner-metadata`.

## Disclaimer of Warranty

This application is provided "as is" and "as available" without any warranties of any kind, either express or implied.

Reversing Labs make no representations or warranties of any kind, including but not limited to:

- The accuracy, completeness, or timeliness of the information submitted or received via this application;
- The functionality, availability, or performance of the application;
- The security, integrity, or confidentiality of submitted files or user data; or
- The fitness of this application for any particular purpose.

Use of this application is at your own risk. By using this application, you acknowledge that any data submitted to third-party services (e.g., ReversingLabs Spectra Assure) may be subject to their own terms and conditions.

In no event shall the developer be liable for any direct, indirect, incidental, special, exemplary, or consequential damages arising out of or in any way connected with the use or misuse of this application.

## Installation

```bash
pip install -e .
```

No system-level dependencies required — ReportLab is pure Python.

**Requirements:** Python 3.10+

## Usage

rl-pdf has two modes:

- **Single mode** — point at one `report.rl.json` + `report.cve.csv` pair. Default behavior.
- **Combined mode** — point at an rl-secure project store (single project or whole org) and produce a multi-package rollup PDF with cross-package Quick Wins.

```bash
# Single package
rl-pdf --rl-json report.rl.json --cve-csv report.cve.csv

# All packages in one project
rl-pdf --scope project --path .rl-secure/projects/concerto

# Whole org store
rl-pdf --scope org --path .rl-secure/projects --org-name ATS
```

### Single-mode options

| Flag         | Required | Default      | Description                              |
|--------------|----------|--------------|------------------------------------------|
| `--rl-json`  | Yes      | —            | Path to `report.rl.json` from Spectra Assure CLI |
| `--cve-csv`  | Yes      | —            | Path to `report.cve.csv` from Spectra Assure CLI |
| `--output`   | No       | `report.pdf` | Output PDF file path                     |
| `--sections` | No       | all          | Comma-separated single-mode section keys |

Single-mode sections: `executive_summary`, `apps_reviewed`, `findings`, `recommendations`, `quick_wins`, `conclusions`, `appendix_safe`, `appendix_method`, `appendix_vulns`, `appendix_components`, `appendix_deps`, `appendix_licenses`.

### Combined-mode options

| Flag                | Required | Default                                  | Description |
|---------------------|----------|------------------------------------------|-------------|
| `--scope`           | Yes      | —                                        | `project` or `org` |
| `--path`            | Yes      | —                                        | Root directory matching the chosen scope |
| `--org-name`        | No       | `Organization`                           | Display name for the org (`--scope org` only) |
| `--include-project` | No       | —                                        | Comma-separated project names to include (`--scope org` only) |
| `--exclude-project` | No       | —                                        | Comma-separated project names to exclude (`--scope org` only) |
| `--include-package` | No       | —                                        | Comma-separated package names to include |
| `--exclude-package` | No       | —                                        | Comma-separated package names to exclude |
| `--version`         | No       | latest by `report.rl.json` mtime         | Pin a specific version dir (`--scope project` only) |
| `--output`          | No       | `<scope-name>_combined_<YYYY-MM-DD>.pdf` | Output PDF file path |
| `--sections`        | No       | all                                      | Comma-separated combined-mode section keys |

Combined-mode sections: `executive_summary`, `packages_reviewed`, `safe_grid`, `quick_wins`, `appendix_safe`, `appendix_method`, `appendix_vulns`, `appendix_components`, `appendix_licenses`, `appendix_per_package`, `appendix_unscanned`.

The two modes are mutually exclusive — mixing single and combined flags errors out.

### Examples

```bash
# Single — default output (report.pdf)
rl-pdf --rl-json report.rl.json --cve-csv report.cve.csv

# Single — custom path, only specific sections
rl-pdf --rl-json report.rl.json --cve-csv report.cve.csv \
       --output dashboard.pdf --sections executive_summary,findings

# Combined project — pin a specific version
rl-pdf --scope project --path .rl-secure/projects/concerto --version 13.1.1

# Combined org — filter projects, custom org name
rl-pdf --scope org --path .rl-secure/projects --org-name ATS \
       --include-project Zzip,concerto

# Combined org — exclude noisy stub packages
rl-pdf --scope org --path .rl-secure/projects --org-name ATS \
       --exclude-package x64,stub
```

### Triage handling

A CVE flagged as `TRIAGED` in `report.rl.json` (typically `vulnerable-code-absent` or another VEX justification) is recognised as analyst-dismissed:

- Counted separately ("X active, Y triaged") in the executive summary and vuln finding prose.
- Sorted to the bottom of capped views so actionable findings surface first.
- **Excluded** from Quick Wins entirely. A component whose only fixable CVEs are all triaged drops out — no recommendation noise.
- Verdict (single or combined) uses **active** counts only; triaged CVEs never push a package into "fail".

## Report Contents

### Single mode

| Section | Content |
|---------|---------|
| **Cover Page** | Full-page cover with RL branding, title, package name, date |
| **Table of Contents** | Auto-generated page references |
| **Executive Summary** | Template-driven prose (adapts to pass/fail/warning) + 4 stat cards. Calls out triaged CVEs separately when present. |
| **Applications Reviewed** | Product/version/platform table |
| **Findings** | SAFE Assessment grid, per-category subsections (Licenses, Secrets, Vulnerabilities, Hardening, Tampering, Malware) with prose, evaluation tables, and remediation steps |
| **Recommendations** | Conditional bullets with policy-specific remediation steps |
| **Quick Wins** | High-impact component updates that fix multiple CVEs (conditional; triaged CVEs excluded) |
| **Conclusions** | Conditional summary prose |
| **Appendix A** | Understanding SAFE Levels |
| **Appendix B** | Assessment Methodology |
| **Appendix C** | Vulnerability Details — top 50 CVEs with CVSS, severity, exploit/fixable/triaged flags (triaged shown in muted color) |
| **Appendix D** | Component Inventory — type distribution chart + top 25 components by risk |
| **Appendix E** | Top 25 Dependencies |
| **Appendix F** | License Analysis — family chart, assessment results, declared licenses |
| **Back Cover** | ReversingLabs branding |

### Combined mode

| Section | Content |
|---------|---------|
| **Cover Page** | Title, scope name, package count, neutral *"X of Y passing"* pill |
| **Table of Contents** | Auto-generated page references |
| **Executive Summary** | Rollup prose ("X of Y passing", active vs triaged CVEs, quick-wins lead-in, unscanned packages note) + 4 stat cards (verdict / components / active vulns / quick-win CVEs) |
| **Packages Reviewed** | One row per scanned package: project, package, version, scan date, verdict badge, active CVEs (+ triaged) |
| **SAFE Assessment Rollup** | Per-category pass/warn/fail counts across all packages |
| **Quick Wins: Cross-Package Remediation** | Component upgrades aggregated across packages, ranked by `impact_score = unique_cves × packages_affected`. The Affected Packages column shows where each upgrade would land. |
| **Appendix A / B** | SAFE Levels / Methodology (reused from single mode) |
| **Appendix C** | Vulnerability Details — deduped by CVE id, with Affected Packages column |
| **Appendix D** | Component Inventory — deduped, with `Seen In` count column |
| **Appendix F** | License Analysis — deduped, with `Seen In` count column |
| **Appendix G** | Per-Package Detail — compact summary row per package |
| **Appendix H** | Unscanned Packages — only emitted when discovery flagged any |
| **Back Cover** | ReversingLabs branding |

## Development

```bash
pip install -e ".[dev]"
ruff check .              # lint
ruff format --check .     # format check
mypy src                  # type check
pytest                    # test
```

## License

MIT — see [LICENSE](LICENSE).
