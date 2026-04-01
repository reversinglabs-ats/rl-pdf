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

```bash
# Via CLI entry point (after pip install)
rl-pdf --rl-json report.rl.json --cve-csv report.cve.csv

# Via module
python -m rl_pdf --rl-json report.rl.json --cve-csv report.cve.csv
```

### Options

| Flag         | Required | Default      | Description                              |
|--------------|----------|--------------|------------------------------------------|
| `--rl-json`  | Yes      | —            | Path to `report.rl.json` from Spectra Assure CLI |
| `--cve-csv`  | Yes      | —            | Path to `report.cve.csv` from Spectra Assure CLI |
| `--output`   | No       | `report.pdf` | Output PDF file path                     |
| `--sections` | No       | all          | Comma-separated list of sections to include |

Available sections for `--sections`:

`executive_summary`, `apps_reviewed`, `findings`, `recommendations`, `quick_wins`, `conclusions`, `appendix_safe`, `appendix_method`, `appendix_vulns`, `appendix_components`, `appendix_deps`, `appendix_licenses`

By default, all sections are included. To generate a report with only specific sections:

```bash
rl-pdf --rl-json report.rl.json --cve-csv report.cve.csv --sections findings,appendix_vulns
```

### Examples

```bash
# Default output (report.pdf in the current directory)
rl-pdf --rl-json report.rl.json --cve-csv report.cve.csv

# Custom output path
rl-pdf --rl-json report.rl.json --cve-csv report.cve.csv --output dashboard.pdf

# Only executive summary and findings
rl-pdf --rl-json report.rl.json --cve-csv report.cve.csv --sections executive_summary,findings
```

## Report Contents

The generated PDF includes the following sections:

| Section | Content |
|---------|---------|
| **Cover Page** | Full-page cover with RL branding, title, package name, date |
| **Table of Contents** | Auto-generated page references |
| **Executive Summary** | Template-driven prose (adapts to pass/fail/warning) + 4 stat cards |
| **Applications Reviewed** | Product/version/platform table |
| **Findings** | SAFE Assessment grid, per-category subsections (Licenses, Secrets, Vulnerabilities, Hardening, Tampering, Malware) with prose, evaluation tables, and remediation steps |
| **Recommendations** | Conditional bullets with policy-specific remediation steps |
| **Quick Wins** | High-impact component updates that fix multiple CVEs (conditional) |
| **Conclusions** | Conditional summary prose |
| **Appendix A** | Understanding SAFE Levels |
| **Appendix B** | Assessment Methodology |
| **Appendix C** | Vulnerability Details — top 50 CVEs with CVSS, severity, exploit/fixable/triaged flags |
| **Appendix D** | Component Inventory — type distribution chart + top 25 components by risk |
| **Appendix E** | Top 25 Dependencies |
| **Appendix F** | License Analysis — family chart, assessment results, declared licenses |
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
