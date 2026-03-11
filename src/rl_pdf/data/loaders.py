"""Load report.rl.json and report.cve.csv input files."""

from __future__ import annotations

import csv
import json


def load_rl_json(path: str) -> dict:
    """Load and parse the report.rl.json file."""
    with open(path, encoding="utf-8") as f:
        return json.load(f)


def load_cve_csv(path: str) -> list[dict]:
    """Load and parse the report.cve.csv file, returning a list of row dicts."""
    with open(path, encoding="utf-8", newline="") as f:
        return list(csv.DictReader(f))
