"""Load report.rl.json and report.cve.csv input files."""

from __future__ import annotations

import csv
import json
import sys


def load_rl_json(path: str) -> dict:
    """Load and parse the report.rl.json file."""
    try:
        with open(path, encoding="utf-8") as f:
            return json.load(f)
    except json.JSONDecodeError as exc:
        sys.exit(f"Error: failed to parse JSON from {path}: {exc}")
    except OSError as exc:
        sys.exit(f"Error: could not read {path}: {exc}")


def load_cve_csv(path: str) -> list[dict]:
    """Load and parse the report.cve.csv file, returning a list of row dicts."""
    try:
        with open(path, encoding="utf-8", newline="") as f:
            return list(csv.DictReader(f))
    except csv.Error as exc:
        sys.exit(f"Error: failed to parse CSV from {path}: {exc}")
    except OSError as exc:
        sys.exit(f"Error: could not read {path}: {exc}")
