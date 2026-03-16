"""Color palette, page dimensions, and shared constants."""

from __future__ import annotations

from pathlib import Path

from reportlab.lib import colors
from reportlab.lib.pagesizes import A4
from reportlab.lib.units import cm

# ---------------------------------------------------------------------------
# Asset paths
# ---------------------------------------------------------------------------
PACKAGE_DIR = Path(__file__).resolve().parent
DEFAULT_ASSETS = PACKAGE_DIR / "assets"

# ---------------------------------------------------------------------------
# Color palette
# ---------------------------------------------------------------------------
RL_DARK = colors.HexColor("#110330")
RL_CRITICAL = colors.HexColor("#9b0000")
RL_HIGH = colors.HexColor("#c20000")
RL_MEDIUM = colors.HexColor("#f2930d")
RL_LOW = colors.HexColor("#4a96e8")
RL_PASS = colors.HexColor("#2f6d22")
RL_FAIL = colors.HexColor("#c20000")
RL_WARN = colors.HexColor("#f2930d")
RL_MUTED = colors.HexColor("#867d79")
RL_BORDER = colors.HexColor("#e5e5e1")
RL_BG_ALT = colors.HexColor("#fafafa")
RL_BG_HEADER = colors.HexColor("#f0f0f0")
WHITE = colors.white
BLACK = colors.black

# ---------------------------------------------------------------------------
# Page dimensions
# ---------------------------------------------------------------------------
PAGE_W, PAGE_H = A4
MARGIN_LEFT = 1.5 * cm
MARGIN_RIGHT = 1.5 * cm
MARGIN_TOP = 1.8 * cm
MARGIN_BOTTOM = 2.2 * cm
FRAME_W = PAGE_W - MARGIN_LEFT - MARGIN_RIGHT

# ---------------------------------------------------------------------------
# Step type constants
# ---------------------------------------------------------------------------
_STEP_TYPE_ORDER = {
    "stop": 0,
    "fix": 1,
    "update": 2,
    "investigate": 3,
    "practice": 4,
    "consult": 5,
}

_STEP_TYPE_COLORS = {
    "stop": (RL_FAIL, WHITE),
    "fix": (RL_MEDIUM, RL_DARK),
    "update": (RL_LOW, WHITE),
    "investigate": (RL_BG_HEADER, RL_DARK),
    "practice": (RL_PASS, WHITE),
    "consult": (RL_MUTED, WHITE),
}

# ---------------------------------------------------------------------------
# Severity thresholds & helpers
# ---------------------------------------------------------------------------
SEVERITY_THRESHOLDS = [
    (9.0, "critical"),
    (7.0, "high"),
    (4.0, "medium"),
    (0.0, "low"),  # score > 0
]


def cvss_to_severity(score: float) -> str:
    """Map a CVSS score to a severity label."""
    for threshold, label in SEVERITY_THRESHOLDS:
        if label == "low":
            if score > 0:
                return "low"
        elif score >= threshold:
            return label
    return "info"


# ---------------------------------------------------------------------------
# Assessment categories (canonical order)
# ---------------------------------------------------------------------------
CATEGORY_ORDER = [
    "Licenses",
    "Secrets",
    "Vulnerabilities",
    "Hardening",
    "Tampering",
    "Malware",
]

# ---------------------------------------------------------------------------
# Report list caps
# ---------------------------------------------------------------------------
MAX_VULNS = 50
MAX_COMPONENTS = 25
MAX_DEPENDENCIES = 25
MAX_COMPONENT_TYPES = 15
MAX_QUICK_WINS = 15

# ---------------------------------------------------------------------------
# Evaluation sort helpers
# ---------------------------------------------------------------------------
STATUS_RANK = {"fail": 0, "warning": 1, "pass": 2}  # nosec B105


def filter_and_sort_evaluations(evaluations: list[dict]) -> list[dict]:
    """Filter to triggered evaluations with policy IDs and sort by priority."""
    triggered = [ev for ev in evaluations if ev.get("status") != "pass" and ev.get("policy_id")]
    triggered.sort(
        key=lambda ev: (
            ev.get("priority") if ev.get("priority") is not None else 99,
            STATUS_RANK.get(ev.get("status", "pass"), 2),
        )
    )
    return triggered


def partition_assessments(assessments: list[dict]) -> tuple[list, list, list]:
    """Split assessments into (failed, warned, passed) lists."""
    failed = [a for a in assessments if a.get("status") == "fail"]
    warned = [a for a in assessments if a.get("status") == "warning"]
    passed = [a for a in assessments if a.get("status") == "pass"]
    return failed, warned, passed
