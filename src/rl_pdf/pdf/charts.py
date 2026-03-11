"""Bar chart and stacked bar Drawing builders."""

from __future__ import annotations

from reportlab.graphics.shapes import Drawing, Rect, String
from reportlab.lib import colors

from ..constants import (
    FRAME_W,
    RL_BG_HEADER,
    RL_CRITICAL,
    RL_DARK,
    RL_HIGH,
    RL_LOW,
    RL_MEDIUM,
    WHITE,
)


def _bar_chart(
    items: list[dict],
    label_key: str,
    value_key: str,
    pct_key: str,
    color_fn=None,
    chart_width: float | None = None,
) -> Drawing:
    """Build a horizontal bar chart as a Drawing."""
    if chart_width is None:
        chart_width = FRAME_W
    row_h = 16
    label_w = 130
    value_w = 45
    bar_w = chart_width - label_w - value_w - 10
    d = Drawing(chart_width, row_h * len(items))

    for i, item in enumerate(items):
        y = (len(items) - 1 - i) * row_h
        d.add(
            String(
                label_w - 8,
                y + 4,
                str(item[label_key]),
                fontName="Helvetica",
                fontSize=8,
                fillColor=colors.HexColor("#504b49"),
                textAnchor="end",
            )
        )
        d.add(
            Rect(
                label_w,
                y + 2,
                bar_w,
                12,
                fillColor=RL_BG_HEADER,
                strokeColor=None,
            )
        )
        fill_w = max(bar_w * item[pct_key] / 100, 0) if item[pct_key] > 0 else 0
        fill_color = color_fn(item) if color_fn else colors.HexColor("#353c64")
        if fill_w > 0:
            d.add(
                Rect(
                    label_w,
                    y + 2,
                    fill_w,
                    12,
                    fillColor=fill_color,
                    strokeColor=None,
                )
            )
        d.add(
            String(
                label_w + bar_w + 8,
                y + 4,
                str(item[value_key]),
                fontName="Helvetica-Bold",
                fontSize=8,
                fillColor=RL_DARK,
                textAnchor="start",
            )
        )
    return d


def _stacked_pct_bar(vuln_pct: dict, vuln_stats: dict, width: float | None = None) -> Drawing:
    """Build a stacked percentage bar for vulnerability distribution."""
    if width is None:
        width = FRAME_W
    d = Drawing(width, 22)
    x = 0
    segments = [
        ("critical", RL_CRITICAL, vuln_pct["critical"], vuln_stats["critical"]),
        ("high", RL_HIGH, vuln_pct["high"], vuln_stats["high"]),
        ("medium", RL_MEDIUM, vuln_pct["medium"], vuln_stats["medium"]),
        ("low", RL_LOW, vuln_pct["low"], vuln_stats["low"]),
    ]
    for _sev, color, pct, count in segments:
        seg_w = width * pct / 100
        if seg_w > 0:
            d.add(Rect(x, 0, seg_w, 20, fillColor=color, strokeColor=None))
            if seg_w > 20:
                d.add(
                    String(
                        x + seg_w / 2,
                        6,
                        str(count),
                        fontName="Helvetica-Bold",
                        fontSize=6.5,
                        fillColor=WHITE,
                        textAnchor="middle",
                    )
                )
            x += seg_w
    return d
