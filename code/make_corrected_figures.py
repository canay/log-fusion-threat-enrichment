"""Generate empirical figures from the corrected and sensitivity runs.

The workflow diagram is source-native TikZ and is compiled separately.  This
script reads only aggregate JSON produced by the corrected 1,233-positive run,
the reviewer-directed sensitivity run, and the round-2 linkage audit.  It never
reads restricted row-level telemetry.
"""

from __future__ import annotations

import argparse
import json
from pathlib import Path

import matplotlib.pyplot as plt
import numpy as np
import pandas as pd

from fig_style import ACCENT, C1, C2, C3, GRID, INK, NEUTRAL, save, set_style


ROOT = Path(__file__).resolve().parents[1]
# Date-prefixed run folders sort chronologically; take the newest canonical
# output so a superseded run can never silently feed the figures again
# (FIG-01, 2026-07-23: figures pinned to the retired 2026-07-12 run while the
# tables reported the 2026-07-17 strict run).
LOCAL_CANDIDATES = sorted(
    ROOT.glob("experiments/*/out/corrected_linkage_results.json")
)
LOCAL_RESULTS = LOCAL_CANDIDATES[-1] if LOCAL_CANDIDATES else Path("__missing_local_results__")
PUBLIC_RESULTS = ROOT / "results" / "corrected_linkage_results.json"
DEFAULT_RESULTS = LOCAL_RESULTS if LOCAL_RESULTS.exists() else PUBLIC_RESULTS

# The archived reviewer-sensitivity curve is not distributed. Supply an
# authorized aggregate curve explicitly to regenerate that optional figure.
DEFAULT_SENSITIVITY_PR = None

LOCAL_ROUND2_CANDIDATES = sorted(
    ROOT.glob("experiments/*/out/reviewer_major_round2_results.json")
)
LOCAL_ROUND2_RESULTS = (
    LOCAL_ROUND2_CANDIDATES[-1]
    if LOCAL_ROUND2_CANDIDATES
    else Path("__missing_local_round2_results__")
)
PUBLIC_ROUND2_RESULTS = ROOT / "results" / "reviewer_major_round2_results.json"
DEFAULT_ROUND2_RESULTS = (
    LOCAL_ROUND2_RESULTS
    if LOCAL_ROUND2_RESULTS.exists()
    else PUBLIC_ROUND2_RESULTS
)


def panel_label(ax, label: str, size: float = 9.5) -> None:
    ax.annotate(
        f"({label})",
        xy=(0.5, 0),
        xycoords="axes fraction",
        xytext=(0, -38),
        textcoords="offset points",
        ha="center",
        va="top",
        fontsize=size,
        color=INK,
    )


def linkage(data: dict, round2: dict, out: Path) -> None:
    audit = data["label_audit"]
    exact = round2["exact_set_audit"]
    comparison = exact["strict_window_membership_versus_zero_tolerance_canonical"]
    mechanism = exact["mechanism"]
    shared = comparison["both"]
    restored = comparison["left_only"]
    per_session_only = comparison["right_only"]
    strict_rows = mechanism["strict_window_membership_rows"]
    zero_second_rows = mechanism["zero_tolerance_canonical_rows"]
    canonical_rows = mechanism["thirty_second_canonical_rows"]
    if shared + restored != strict_rows:
        raise ValueError("Strict-window exact-set decomposition is inconsistent")
    if shared + per_session_only != zero_second_rows:
        raise ValueError("Zero-tolerance exact-set decomposition is inconsistent")
    if shared + restored + per_session_only != canonical_rows:
        raise ValueError("Thirty-second exact-set decomposition is inconsistent")
    if canonical_rows != audit["corrected_positive_rows"]:
        raise ValueError("Round-2 and canonical positive counts disagree")
    old_rc = plt.rcParams.copy()
    plt.rcParams.update({"axes.labelsize": 9.5, "xtick.labelsize": 9.0, "ytick.labelsize": 9.0})
    fig, ax = plt.subplots(1, 1, figsize=(8.25, 2.45))
    labels = [
        "Strict-window ID membership (S)",
        "Per-session target at 0 s (C0)",
        "Per-session target at 30 s (C30)",
    ]
    y = np.arange(len(labels))[::-1]
    shared_values = np.array([shared, shared, shared])
    restored_values = np.array([restored, 0, restored])
    per_session_values = np.array([0, per_session_only, per_session_only])
    totals = np.array([strict_rows, zero_second_rows, canonical_rows])

    ax.barh(
        y,
        shared_values,
        height=0.48,
        color=C1,
        edgecolor="white",
        linewidth=0.7,
        label=f"Shared at 0 s ({shared:,})",
        zorder=3,
    )
    ax.barh(
        y,
        restored_values,
        left=shared_values,
        height=0.48,
        color=ACCENT,
        edgecolor="white",
        linewidth=0.7,
        label=f"Recovered into C30 ({restored:,})",
        zorder=3,
    )
    ax.barh(
        y,
        per_session_values,
        left=shared_values + restored_values,
        height=0.48,
        color=NEUTRAL,
        edgecolor="white",
        linewidth=0.7,
        label=f"Outside global envelope ({per_session_only:,})",
        zorder=3,
    )
    for yi, total in zip(y, totals):
        ax.annotate(
            f"{total:,}",
            (total, yi),
            xytext=(6, 0),
            textcoords="offset points",
            ha="left",
            va="center",
            fontsize=8.6,
            color=INK,
        )
    ax.set_yticks(y, labels)
    ax.set_xlabel("Traffic rows")
    ax.set_xlim(0, 1325)
    ax.grid(axis="x", color=GRID, linewidth=0.7, zorder=0)
    ax.spines["left"].set_visible(False)
    ax.tick_params(axis="y", length=0)
    ax.legend(
        frameon=False,
        loc="lower center",
        bbox_to_anchor=(0.5, 1.01),
        ncol=3,
        fontsize=8.0,
        columnspacing=1.5,
        handlelength=1.8,
    )
    fig.tight_layout(pad=0.45)
    save(fig, out, "fig_corrected_linkage_audit")
    plt.rcParams.update(old_rc)


def primary_rows(data: dict) -> list[dict]:
    rows = [
        row
        for row in data["results"]
        if row["evaluation"] == "primary_later_20pct" and row["seed"] == 42
    ]
    desired = [
        ("XGBoost", "full_core"),
        ("XGBoost", "no_outcome"),
        ("XGBoost", "hard_proxy"),
        ("Extra Trees", "no_outcome"),
        ("LightGBM", "no_outcome"),
        ("CatBoost", "no_outcome"),
        ("Logistic Regression", "no_outcome"),
    ]
    lookup = {(row["model"], row["feature_set"]): row for row in rows}
    return [lookup[key] for key in desired]


def model_evidence(data: dict, out: Path) -> None:
    rows = primary_rows(data)
    top100 = {
        (row["model"], row["feature_set"], row["seed"]): row["precision"]
        for row in data["topk"]
        if row["evaluation"] == "primary_later_20pct" and row["k"] == 100
    }
    labels = [
        "XGBoost / full core",
        "XGBoost / App-ID-retaining completed session",
        "XGBoost / exposure only",
        "Extra Trees / App-ID-retaining completed session",
        "LightGBM / App-ID-retaining completed session",
        "CatBoost / App-ID-retaining completed session",
        "Linear / App-ID-retaining completed session",
    ]
    colors = [ACCENT, C1, C2, C3, C3, C3, NEUTRAL]
    metrics = [
        ("average_precision", "Average precision", "a"),
        ("macro_f1", "Macro-F1", "b"),
        ("p100", "Precision at 100", "c"),
    ]
    values = {
        "average_precision": [row["average_precision"] for row in rows],
        "macro_f1": [row["macro_f1"] for row in rows],
        "p100": [
            top100[(row["model"], row["feature_set"], row["seed"])] for row in rows
        ],
    }

    fig, axes = plt.subplots(1, 3, figsize=(10.17, 4.1), sharey=True)
    y = np.arange(len(rows))
    for ax, (key, title, letter) in zip(axes, metrics):
        bars = ax.barh(y, values[key], color=colors, height=0.58, zorder=3)
        ax.set_xlim(0, 1.10)
        ax.set_xlabel(title)
        ax.grid(axis="x", color=GRID, linewidth=0.7, zorder=0)
        ax.invert_yaxis()
        for bar, value in zip(bars, values[key]):
            ax.text(
                value + 0.018,
                bar.get_y() + bar.get_height() / 2,
                f"{value:.3f}",
                va="center",
                fontsize=7.1,
            )
        panel_label(ax, letter)
    axes[0].set_yticks(y, labels)
    axes[0].tick_params(axis="y", length=0)
    for ax in axes[1:]:
        ax.tick_params(axis="y", length=0)
    axes[0].axvline(
        data["random_ranking_average_precision"],
        color=INK,
        linestyle=":",
        linewidth=1.0,
    )
    axes[0].text(
        0.015,
        6.50,
        f"Random AP {data['random_ranking_average_precision']:.4f}",
        fontsize=6.9,
        color=NEUTRAL,
    )
    fig.tight_layout(w_pad=4.6)
    save(fig, out, "fig_corrected_model_ap")


def topk_budget(data: dict, out: Path) -> None:
    rows = [
        row
        for row in data["topk"]
        if row["evaluation"] == "primary_later_20pct"
        and row["model"] == "XGBoost"
        and row["seed"] == 42
        and row["feature_set"] in {"full_core", "no_outcome", "hard_proxy"}
    ]
    styles = {
        "full_core": ("Outcome-inclusive full core", ACCENT, "o"),
        "no_outcome": ("App-ID-retaining completed session", C1, "s"),
        "hard_proxy": ("Exposure only", C2, "^"),
    }
    fig, axes = plt.subplots(1, 2, figsize=(8.25, 3.25), sharex=True)
    for feature_set, (label, color, marker) in styles.items():
        subset = sorted(
            [row for row in rows if row["feature_set"] == feature_set],
            key=lambda row: row["k"],
        )
        k = np.array([row["k"] for row in subset])
        precision = np.array([row["precision"] for row in subset])
        recall = np.array([row["recall"] for row in subset])
        axes[0].plot(k, precision, marker=marker, color=color, linewidth=1.65, label=label)
        axes[1].plot(k, recall, marker=marker, color=color, linewidth=1.65, label=label)
    for ax in axes:
        ax.set_xscale("log")
        ax.set_xticks([50, 100, 250, 500, 1000], ["50", "100", "250", "500", "1,000"])
        ax.set_xlabel("Review budget $k$ (unique groups)")
        ax.set_ylim(0, 1.03)
        ax.grid(color=GRID, linewidth=0.7)
    axes[0].set_ylabel("Precision")
    axes[1].set_ylabel("Recall")
    handles, legend_labels = axes[0].get_legend_handles_labels()
    fig.legend(
        handles,
        legend_labels,
        frameon=False,
        loc="upper center",
        bbox_to_anchor=(0.5, 1.01),
        ncol=3,
        fontsize=7.0,
        columnspacing=1.5,
        handlelength=2.5,
    )
    panel_label(axes[0], "a")
    panel_label(axes[1], "b")
    fig.tight_layout(rect=(0, 0, 1, 0.91), w_pad=4.4)
    save(fig, out, "fig_corrected_topk_budget")


def stability(data: dict, out: Path) -> None:
    seed_rows = sorted(
        [
            row
            for row in data["results"]
            if row["evaluation"] == "primary_later_20pct"
            and row["model"] == "XGBoost"
            and row["feature_set"] == "no_outcome"
        ],
        key=lambda row: row["seed"],
    )
    rolling = sorted(
        [row for row in data["results"] if row["evaluation"].startswith("rolling_origin_fold_")],
        key=lambda row: row["evaluation"],
    )
    seed_top100 = {
        row["seed"]: row["precision"]
        for row in data["topk"]
        if row["evaluation"] == "primary_later_20pct"
        and row["model"] == "XGBoost"
        and row["feature_set"] == "no_outcome"
        and row["k"] == 100
    }
    rolling_top100 = {
        row["evaluation"]: row["precision"]
        for row in data["topk"]
        if row["evaluation"].startswith("rolling_origin_fold_") and row["k"] == 100
    }

    fig, axes = plt.subplots(1, 2, figsize=(8.25, 3.2), sharey=True)
    axes[0].plot(
        [row["seed"] for row in seed_rows],
        [row["average_precision"] for row in seed_rows],
        "o-",
        color=C1,
        linewidth=1.7,
        label="AP",
    )
    axes[0].plot(
        [row["seed"] for row in seed_rows],
        [seed_top100[row["seed"]] for row in seed_rows],
        "s--",
        color=ACCENT,
        linewidth=1.5,
        label="P@100",
    )
    axes[0].set_xlabel("Complete-fit seed")
    axes[0].set_ylabel("Score")

    axes[1].plot(
        range(1, 4),
        [row["average_precision"] for row in rolling],
        "o-",
        color=C1,
        linewidth=1.7,
        label="AP",
    )
    axes[1].plot(
        range(1, 4),
        [rolling_top100[row["evaluation"]] for row in rolling],
        "s--",
        color=ACCENT,
        linewidth=1.5,
        label="P@100",
    )
    axes[1].set_xticks([1, 2, 3])
    axes[1].set_xlabel("Ordered test block")
    for ax in axes:
        ax.set_ylim(0.45, 1.02)
        ax.grid(color=GRID, linewidth=0.7)
    axes[0].legend(frameon=False, loc="lower right")
    panel_label(axes[0], "a")
    panel_label(axes[1], "b")
    fig.tight_layout(w_pad=4.4)
    save(fig, out, "fig_corrected_stability")


def sensitivity_pr_curve(path: Path, out: Path) -> None:
    frame = pd.read_csv(path)
    styles = {
        "Direct-outcome-excluded XGBoost": (
            C1,
            "-",
            2.0,
            "App-ID-retaining completed-session XGBoost",
        ),
        "Hard-proxy XGBoost": (C2, "--", 1.8, "Exposure-only XGBoost"),
        "Balanced direct-outcome-excluded XGBoost": (
            ACCENT,
            "-.",
            1.6,
            "Balanced App-ID-retaining XGBoost",
        ),
        "One-hot balanced linear": (NEUTRAL, ":", 1.8, "One-hot balanced linear"),
    }
    fig, ax = plt.subplots(1, 1, figsize=(5.7, 3.65))
    for analysis, (color, line_style, width, display_label) in styles.items():
        subset = frame.loc[frame["analysis"].eq(analysis)].sort_values(
            "recall", kind="mergesort"
        )
        if subset.empty:
            raise ValueError(f"Missing sensitivity curve: {analysis}")
        ax.plot(
            subset["recall"],
            subset["precision"],
            color=color,
            linestyle=line_style,
            linewidth=width,
            label=display_label,
        )
    ax.axhline(
        0.0009531707224080905,
        color=INK,
        linestyle=(0, (1, 2)),
        linewidth=1.0,
        label="Test prevalence",
    )
    ax.set_xlabel("Recall")
    ax.set_ylabel("Precision")
    ax.set_xlim(0, 1.0)
    ax.set_ylim(0, 1.02)
    ax.grid(color=GRID, linewidth=0.7)
    ax.legend(frameon=False, loc="upper right", fontsize=7.0)
    fig.tight_layout()
    save(fig, out, "fig_reviewer_sensitivity_pr_curve")


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--results", type=Path, default=DEFAULT_RESULTS)
    parser.add_argument("--round2-results", type=Path, default=DEFAULT_ROUND2_RESULTS)
    parser.add_argument("--sensitivity-pr", type=Path, default=DEFAULT_SENSITIVITY_PR)
    parser.add_argument("--output-dir", type=Path, required=True)
    parser.add_argument("--only-linkage", action="store_true")
    args = parser.parse_args()
    args.output_dir.mkdir(parents=True, exist_ok=True)
    print(f"figure data source: {args.results.resolve()}")
    data = json.loads(args.results.read_text(encoding="utf-8"))
    print(f"round-2 data source: {args.round2_results.resolve()}")
    round2 = json.loads(args.round2_results.read_text(encoding="utf-8"))
    set_style()
    linkage(data, round2, args.output_dir)
    if args.only_linkage:
        return
    model_evidence(data, args.output_dir)
    topk_budget(data, args.output_dir)
    stability(data, args.output_dir)
    if args.sensitivity_pr is not None:
        sensitivity_pr_curve(args.sensitivity_pr, args.output_dir)


if __name__ == "__main__":
    main()
