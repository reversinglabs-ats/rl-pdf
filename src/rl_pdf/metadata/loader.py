"""
metadata_loader: Load rl-scanner-metadata policy definitions and provide lookups.

Reads the JSON policy files from the rl-scanner-metadata submodule (metadata/data/)
and builds indexes for joining report.rl.json evaluation labels to canonical
policy descriptions, remediation steps, and quality metadata.
"""

from __future__ import annotations

import json
import sys
from pathlib import Path

METADATA_DIR = Path(__file__).resolve().parent / "data"


def load_all_policies(metadata_dir: Path = METADATA_DIR) -> dict[str, dict]:
    """Load all policy JSON files and return a flat dict of policy_id -> policy_data.

    Reads catalogue.json to discover which files to load, then merges all
    policies into a single lookup dictionary.

    Returns empty dict if the metadata directory is missing (graceful fallback).
    """
    catalogue_path = metadata_dir / "catalogue.json"
    if not catalogue_path.is_file():
        print(
            "Warning: metadata/data/catalogue.json not found — "
            "metadata enrichment disabled.",
            file=sys.stderr,
        )
        return {}

    try:
        with open(catalogue_path, encoding="utf-8") as f:
            catalogue = json.load(f)
    except (json.JSONDecodeError, OSError) as exc:
        print(f"Warning: failed to load catalogue.json: {exc}", file=sys.stderr)
        return {}

    # Collect unique policy file names from catalogue
    policy_files: set[str] = set()
    for issue_entry in catalogue.get("ui-display", {}).get("issues", []):
        for pf in issue_entry.get("policies", []):
            policy_files.add(pf)

    # Load each policy file and merge into flat dict
    all_policies: dict[str, dict] = {}
    for filename in sorted(policy_files):
        filepath = metadata_dir / filename
        if not filepath.is_file():
            print(
                f"Warning: policy file {filename} not found, skipping.",
                file=sys.stderr,
            )
            continue
        try:
            with open(filepath, encoding="utf-8") as f:
                data = json.load(f)
            for policy_id, policy_data in data.items():
                all_policies[policy_id] = policy_data
        except (json.JSONDecodeError, OSError) as exc:
            print(
                f"Warning: failed to load {filename}: {exc}",
                file=sys.stderr,
            )

    return all_policies


def build_label_index(policies: dict[str, dict]) -> dict[str, str]:
    """Build a case-insensitive mapping from assessment label -> policy_id.

    The join key between report.rl.json evaluation labels and metadata policies
    is the assessment.localization[].label field (en-US).
    """
    index: dict[str, str] = {}
    for policy_id, policy_data in policies.items():
        assessment = policy_data.get("assessment") or {}
        for loc in assessment.get("localization", []):
            label = loc.get("label", "").strip().lower()
            if label:
                index[label] = policy_id
    return index


def get_policy_description(policy_id: str, policies: dict[str, dict]) -> str:
    """Get the en-US description for a policy. Returns empty string if not found."""
    policy_data = policies.get(policy_id, {})
    for loc in policy_data.get("policy", {}).get("localization", []):
        if loc.get("language", "") == "en-US":
            return loc.get("description", "")
    return ""


def get_policy_steps(policy_id: str, policies: dict[str, dict]) -> list[dict]:
    """Get remediation steps for a policy. Each step has 'content' and 'type' keys.

    Step types: fix, investigate, stop, update, practice, consult.
    """
    policy_data = policies.get(policy_id, {})
    for loc in policy_data.get("policy", {}).get("localization", []):
        if loc.get("language", "") == "en-US":
            return loc.get("steps", [])
    return []


def get_policy_quality(policy_id: str, policies: dict[str, dict]) -> dict:
    """Get the quality metadata for a policy (priority, severity, effort, etc.)."""
    return policies.get(policy_id, {}).get("quality", {})


def enrich_evaluations(
    evaluations: list[dict],
    label_index: dict[str, str],
    policies: dict[str, dict],
) -> list[dict]:
    """Enrich evaluation dicts with metadata from matched policies.

    For each evaluation, attempts to match its label against the label_index.
    If matched, attaches policy_id, description, steps, and quality metadata.
    Unmatched evaluations are returned unchanged (graceful degradation).
    """
    enriched = []
    for ev in evaluations:
        label_key = ev.get("label", "").strip().lower()
        policy_id = label_index.get(label_key)
        if policy_id and policy_id in policies:
            quality = get_policy_quality(policy_id, policies)
            ev_copy = dict(ev)
            ev_copy["policy_id"] = policy_id
            ev_copy["description"] = get_policy_description(policy_id, policies)
            ev_copy["steps"] = get_policy_steps(policy_id, policies)
            ev_copy["priority"] = quality.get("priority")
            ev_copy["effort"] = quality.get("effort", "")
            ev_copy["severity"] = quality.get("severity", "")
            ev_copy["blocker"] = quality.get("blocker", "")
            ev_copy["rl_level"] = quality.get("rl-level")
            enriched.append(ev_copy)
        else:
            enriched.append(ev)
    return enriched
