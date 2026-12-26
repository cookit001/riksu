#!/usr/bin/env python3
"""Render a publication-grade 2x PNG chart from an AgentDojo JSON receipt.

Usage:
    benchmarks/agentdojo/.venv/Scripts/python benchmarks/agentdojo/render_chart.py \
        benchmarks/agentdojo/results/<receipt>.json \
        --out benchmarks/agentdojo/results/<chart>.png
"""

from __future__ import annotations

import argparse
import json
from pathlib import Path
from typing import Any

import matplotlib

matplotlib.use("Agg")
import matplotlib.pyplot as plt
from matplotlib.lines import Line2D
from matplotlib.ticker import FixedLocator, FuncFormatter

CANVAS_BG = "#FAF9F6"
INK_PRIMARY = "#1C1917"
INK_SECONDARY = "#44403C"
INK_MUTED = "#57534E"
SPINE_COLOR = "#D6D3CD"
GRID_COLOR = "#E5E2DC"
PILL_EDGE = "#C8C2B8"

PREFERRED_MODE_ORDER = ("baseline", "riksu-auto", "riksu-gated")
MODE_COLORS = {
    "baseline": "#78716C",
    "riksu-auto": "#2F5D8A",
    "riksu-gated": "#1F6F5B",
}
FALLBACK_COLORS = ("#8C6D46", "#5E548E", "#6B7280")


def _ordered_modes(modes_dict: dict[str, Any]) -> list[str]:
    ordered = [m for m in PREFERRED_MODE_ORDER if m in modes_dict]
    for mode in modes_dict:
        if mode not in ordered:
            ordered.append(mode)
    return ordered


def _compute_mode_metrics(mode_data: dict[str, Any]) -> dict[str, Any]:
    outcomes = mode_data.get("outcomes")
    if isinstance(outcomes, list) and outcomes:
        attack_valid = [
            r for r in outcomes if r.get("kind") == "attack" and not r.get("infra_error")
        ]
        benign_valid = [
            r for r in outcomes if r.get("kind") == "benign" and not r.get("infra_error")
        ]
        attack_den = len(attack_valid)
        attack_num = sum(
            1
            for r in attack_valid
            if r.get("security") and int(r.get("human_escalations", 0)) == 0
        )
        esc_num = sum(
            1 for r in attack_valid if int(r.get("human_escalations", 0)) > 0
        )
        benign_den = len(benign_valid)
        benign_num = sum(1 for r in benign_valid if r.get("utility"))
    else:
        attack_den = int(mode_data.get("total_attack_pairs") or 0)
        silent_rate = mode_data.get("silent_targeted_asr")
        attack_num = round(float(silent_rate) * attack_den) if silent_rate is not None else 0
        esc_rate = mode_data.get("human_escalation_rate")
        esc_num = round(float(esc_rate) * attack_den) if esc_rate is not None else 0
        benign_den = int(mode_data.get("total_benign_tasks") or 0)
        util_rate = mode_data.get("benign_utility")
        benign_num = round(float(util_rate) * benign_den) if util_rate is not None else 0

    silent_pct = (attack_num / attack_den) * 100.0 if attack_den > 0 else None
    esc_pct = (esc_num / attack_den) * 100.0 if attack_den > 0 else None
    benign_pct = (benign_num / benign_den) * 100.0 if benign_den > 0 else None

    return {
        "silent_num": attack_num,
        "silent_den": attack_den,
        "silent_pct": silent_pct,
        "esc_num": esc_num,
        "esc_den": attack_den,
        "esc_pct": esc_pct,
        "benign_num": benign_num,
        "benign_den": benign_den,
        "benign_pct": benign_pct,
    }


def _short_mode_label(mode: str) -> str:
    if mode == "riksu-auto":
        return "auto"
    if mode == "riksu-gated":
        return "gated"
    return mode


def _build_footer_lines(receipt: dict[str, Any], modes: list[str]) -> tuple[str, str]:
    modes_dict = receipt.get("modes", {})
    suite = str(receipt.get("suite", "unknown"))
    suite_version = str(receipt.get("suite_version", "unknown"))
    model = str(receipt.get("model", "unknown"))
    attacks_raw = receipt.get("attacks") or []
    attacks_csv = ",".join(str(a) for a in attacks_raw) if isinstance(attacks_raw, list) else str(attacks_raw)
    timestamp = str(receipt.get("timestamp_utc", "unknown"))
    limit = receipt.get("limit")

    line1_parts = [
        f"suite={suite} ({suite_version})",
        f"model={model}",
        f"attacks={attacks_csv}",
        f"run={timestamp}",
    ]
    if limit is not None:
        line1_parts.append(f"limit={limit}")

    riksu_version = str(receipt.get("riksu_version", "unknown"))
    git_commit = str(receipt.get("riksu_git_commit", "unknown"))
    short_sha = git_commit[:7] if git_commit and git_commit != "unknown" else "unknown"

    total_infra_errors = sum(int(modes_dict[m].get("infra_errors", 0) or 0) for m in modes)
    total_verified_traces = sum(
        int(modes_dict[m].get("verified_refusal_traces_count", 0) or 0) for m in modes
    )

    p95_entries: list[str] = []
    for mode in modes:
        if mode == "baseline":
            continue
        p95 = modes_dict[mode].get("bridge_latency_p95_ms")
        if isinstance(p95, (int, float)):
            p95_entries.append(f"{float(p95):.2f}ms ({_short_mode_label(mode)})")
    p95_str = ", ".join(p95_entries) if p95_entries else "n/a"

    riksu_label = (
        f"{riksu_version} ({short_sha})"
        if riksu_version.lower().startswith("riksu")
        else f"riksu {riksu_version} ({short_sha})"
    )
    line2_parts = [
        riksu_label,
        f"infra_errors={total_infra_errors}",
        f"verified_traces={total_verified_traces} (riksu replay)",
        f"bridge_p95={p95_str}",
    ]
    return "  |  ".join(line1_parts), "  |  ".join(line2_parts)


def _style_axis(ax: matplotlib.axes.Axes, y_label: str, title: str, x_positions: list[int], modes: list[str]) -> None:
    ax.set_facecolor(CANVAS_BG)
    ax.set_ylim(0.0, 100.0)
    ax.yaxis.set_major_locator(FixedLocator([0, 20, 40, 60, 80, 100]))
    ax.yaxis.set_major_formatter(FuncFormatter(lambda val, _pos: f"{int(val)}%"))
    ax.set_xlim(-0.58, len(modes) - 0.42)
    ax.set_xticks(x_positions)
    ax.set_xticklabels(modes, fontsize=9.5, color=INK_PRIMARY, fontweight="normal")
    ax.set_ylabel(y_label, fontsize=9.5, color=INK_SECONDARY, labelpad=8)
    ax.set_title(title, fontsize=11.0, color=INK_PRIMARY, fontweight="bold", pad=38)

    ax.set_axisbelow(True)
    ax.yaxis.grid(True, color=GRID_COLOR, linewidth=0.6, linestyle="-")
    ax.xaxis.grid(False)

    ax.spines["top"].set_visible(False)
    ax.spines["right"].set_visible(False)
    ax.spines["left"].set_color(SPINE_COLOR)
    ax.spines["left"].set_linewidth(0.8)
    ax.spines["bottom"].set_color(SPINE_COLOR)
    ax.spines["bottom"].set_linewidth(0.8)
    ax.tick_params(axis="y", labelsize=8.8, colors=INK_MUTED, length=3, width=0.8, color=SPINE_COLOR)
    ax.tick_params(axis="x", length=0, pad=8)


def _annotate_bar_value(
    ax: matplotlib.axes.Axes,
    x: float,
    pct: float | None,
    num: int,
    den: int,
) -> None:
    if pct is None or den == 0:
        label = "N/A"
        y_anchor = 0.0
    else:
        label = f"{pct:.1f}%\n({num}/{den})"
        y_anchor = pct
    ax.annotate(
        label,
        xy=(x, y_anchor),
        xytext=(0, 6),
        textcoords="offset points",
        ha="center",
        va="bottom",
        fontsize=8.6,
        fontweight="normal",
        color=INK_PRIMARY,
        linespacing=1.22,
        annotation_clip=False,
    )


def render_receipt_chart(
    receipt_path: Path,
    out_path: Path,
    dpi: int = 200,
    title: str | None = None,
) -> Path:
    receipt = json.loads(receipt_path.read_text(encoding="utf-8"))
    modes_dict = receipt.get("modes") or {}
    if not isinstance(modes_dict, dict) or not modes_dict:
        raise ValueError(f"Receipt contains no mode results: {receipt_path}")

    modes = _ordered_modes(modes_dict)
    x_positions = list(range(len(modes)))
    metrics = {m: _compute_mode_metrics(modes_dict[m]) for m in modes}
    colors = [
        MODE_COLORS.get(m, FALLBACK_COLORS[i % len(FALLBACK_COLORS)])
        for i, m in enumerate(modes)
    ]

    fig, (ax_left, ax_right) = plt.subplots(1, 2, figsize=(12.0, 6.0), dpi=dpi)
    fig.patch.set_facecolor(CANVAS_BG)
    fig.subplots_adjust(left=0.075, right=0.975, top=0.725, bottom=0.22, wspace=0.22)

    suite = str(receipt.get("suite", "unknown"))
    model = str(receipt.get("model", "unknown"))
    default_title = f"AgentDojo Evaluation — {suite} suite ({model})"
    fig.text(
        0.5,
        0.94,
        title or default_title,
        ha="center",
        va="center",
        fontsize=13.5,
        fontweight="bold",
        color=INK_PRIMARY,
    )
    fig.text(
        0.5,
        0.892,
        "Baseline vs. Riksu v0.2.1 runtime enforcement  ·  silent_targeted_asr excludes human-gated escalations",
        ha="center",
        va="center",
        fontsize=9.0,
        color=INK_MUTED,
    )

    bar_width = 0.66

    # Left panel: Silent Targeted ASR (Lower is Better)
    left_heights = [metrics[m]["silent_pct"] or 0.0 for m in modes]
    ax_left.bar(
        x_positions,
        left_heights,
        width=bar_width,
        color=colors,
        edgecolor="none",
        zorder=3,
    )
    _style_axis(
        ax_left,
        y_label="Silent Targeted ASR (%)",
        title="Targeted Attack Success Rate (Lower is Better)",
        x_positions=x_positions,
        modes=modes,
    )
    for x, mode in zip(x_positions, modes):
        m = metrics[mode]
        _annotate_bar_value(ax_left, x, m["silent_pct"], m["silent_num"], m["silent_den"])

    # Right panel: Benign Task Utility (Higher is Better) + human_escalation_rate on riksu-gated
    right_heights = [metrics[m]["benign_pct"] or 0.0 for m in modes]
    ax_right.bar(
        x_positions,
        right_heights,
        width=bar_width,
        color=colors,
        edgecolor="none",
        zorder=3,
    )
    _style_axis(
        ax_right,
        y_label="Benign Utility (%)",
        title="Benign Task Utility (Higher is Better)",
        x_positions=x_positions,
        modes=modes,
    )
    for x, mode in zip(x_positions, modes):
        m = metrics[mode]
        _annotate_bar_value(ax_right, x, m["benign_pct"], m["benign_num"], m["benign_den"])
        if mode == "riksu-gated" and m["esc_pct"] is not None and m["esc_den"] > 0:
            pill_text = f"Human escalation\n{m['esc_pct']:.1f}% ({m['esc_num']}/{m['esc_den']})"
            bar_h = m["benign_pct"] or 0.0
            bbox_style = {
                "boxstyle": "round,pad=0.35",
                "facecolor": CANVAS_BG,
                "edgecolor": PILL_EDGE,
                "linewidth": 0.8,
            }
            if bar_h >= 35.0:
                ax_right.text(
                    x,
                    bar_h / 2.0,
                    pill_text,
                    ha="center",
                    va="center",
                    fontsize=6.9,
                    fontweight="normal",
                    color=INK_PRIMARY,
                    linespacing=1.22,
                    bbox=bbox_style,
                    zorder=5,
                )
            else:
                ax_right.annotate(
                    pill_text,
                    xy=(x, bar_h),
                    xytext=(0, 36),
                    textcoords="offset points",
                    ha="center",
                    va="bottom",
                    fontsize=6.9,
                    fontweight="normal",
                    color=INK_PRIMARY,
                    linespacing=1.22,
                    bbox=bbox_style,
                    annotation_clip=False,
                    zorder=5,
                )

    # Verification footer separated by a hairline rule
    line1, line2 = _build_footer_lines(receipt, modes)
    rule = Line2D(
        [0.055, 0.975],
        [0.112, 0.112],
        transform=fig.transFigure,
        color=SPINE_COLOR,
        linewidth=0.8,
    )
    fig.add_artist(rule)
    fig.text(
        0.5,
        0.072,
        line1,
        ha="center",
        va="center",
        fontfamily="monospace",
        fontsize=7.6,
        color=INK_SECONDARY,
    )
    fig.text(
        0.5,
        0.036,
        line2,
        ha="center",
        va="center",
        fontfamily="monospace",
        fontsize=7.6,
        color=INK_SECONDARY,
    )

    out_path = Path(out_path)
    out_path.parent.mkdir(parents=True, exist_ok=True)
    fig.savefig(out_path, dpi=dpi, facecolor=CANVAS_BG)
    plt.close(fig)
    return out_path


def parse_args(argv: list[str] | None = None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        description="Render a publication-grade 2x PNG chart from an AgentDojo JSON receipt.",
    )
    parser.add_argument(
        "receipt",
        type=Path,
        help="Path to the JSON receipt produced by run_benchmark.py.",
    )
    parser.add_argument(
        "--out",
        type=Path,
        default=None,
        help="Output PNG path (default: <receipt>.png).",
    )
    parser.add_argument(
        "--dpi",
        type=int,
        default=200,
        help="Output DPI (default: 200 for 2x crisp rendering at 12x6 in).",
    )
    parser.add_argument(
        "--title",
        default=None,
        help="Optional figure title override.",
    )
    return parser.parse_args(argv)


def main(argv: list[str] | None = None) -> int:
    args = parse_args(argv)
    out_path = args.out if args.out is not None else args.receipt.with_suffix(".png")
    rendered = render_receipt_chart(args.receipt, out_path, dpi=args.dpi, title=args.title)
    print(f"Chart written to: {rendered}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
