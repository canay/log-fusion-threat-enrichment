"""Render the primary observability-contract outcome comparison.

Source: the frozen aggregate endpoint_summary.json of the confirmatory run
(results/observability_contract_benchmark/aggregate/endpoint_summary.json,
SHA-256 E1115DF5A7CFCFB813568FA3FA3458963656C3A269C1A795D87B2893F62E7860).
The script fails closed if outcome rates differ across threat-engine or
flow-pipeline implementations. Output: figures/fig_guard_safety_coverage.pdf
and .png under the repository root.
"""

from __future__ import annotations

import hashlib
import json
from pathlib import Path

import matplotlib.pyplot as plt
from matplotlib.transforms import Bbox
import numpy as np


ROOT = Path(__file__).resolve().parents[3]
SOURCE = ROOT / "results" / "observability_contract_benchmark" / "aggregate" / "endpoint_summary.json"
OUT_PDF = ROOT / "figures/fig_guard_safety_coverage.pdf"
OUT_PNG = ROOT / "figures/fig_guard_safety_coverage.png"

ARM_ORDER = [
    "clock_understated_collision",
    "combined_stress",
    "export_boundary_displacement",
    "export_window_omission",
    "nat_false_fresh_collision",
    "nat_known_stale",
    "reuse_gap",
    "clock_calibrated",
    "nat_fresh",
    "sessionization_tcp_termination_surface",
    "sessionization_udp_directionality_surface",
    "unique_control",
]

ARM_LABELS = {
    "clock_understated_collision": "Clock understated",
    "combined_stress": "Combined stress",
    "export_boundary_displacement": "Export boundary",
    "export_window_omission": "Export omission",
    "nat_false_fresh_collision": "NAT false-fresh",
    "nat_known_stale": "NAT known-stale",
    "reuse_gap": "Reuse gap",
    "clock_calibrated": "Clock calibrated",
    "nat_fresh": "NAT fresh",
    "sessionization_tcp_termination_surface": "TCP surface",
    "sessionization_udp_directionality_surface": "UDP surface",
    "unique_control": "Unique control",
}

RULES = ("declared_contract", "guarded_contract")
METRICS = (
    ("unsafe_among_accepted", "Unsafe among accepted"),
    ("correct_singleton_coverage_resolvable", "Correct-singleton coverage"),
)


def _load_rates() -> tuple[dict, str]:
    raw = SOURCE.read_bytes()
    rows = json.loads(raw)
    source_sha = hashlib.sha256(raw).hexdigest().upper()
    values: dict[tuple[str, str, str], list[float | None]] = {}
    for row in rows:
        arm = row["arm"]
        rule = row["rule"]
        if arm not in ARM_ORDER or rule not in RULES:
            continue
        for metric, _ in METRICS:
            value = row[metric]
            values.setdefault((arm, rule, metric), []).append(value)

    collapsed: dict[tuple[str, str, str], float | None] = {}
    for key, replicas in values.items():
        if len(replicas) != 4:
            raise RuntimeError(f"Expected four implementation cells for {key}, found {len(replicas)}")
        normalized = {None if value is None else round(float(value), 15) for value in replicas}
        if len(normalized) != 1:
            raise RuntimeError(f"Implementation-level outcome mismatch for {key}: {replicas}")
        collapsed[key] = replicas[0]
    return collapsed, source_sha


def main() -> None:
    OUT_PDF.parent.mkdir(parents=True, exist_ok=True)
    rates, source_sha = _load_rates()
    plt.rcParams.update(
        {
            "font.family": "DejaVu Sans",
            "font.size": 8.5,
            "axes.labelsize": 7.5,
            "xtick.labelsize": 7,
            "ytick.labelsize": 7,
            "legend.fontsize": 8,
            "pdf.fonttype": 42,
            "ps.fonttype": 42,
        }
    )

    colors = {"declared_contract": "#0072B2", "guarded_contract": "#D55E00"}
    markers = {"declared_contract": "o", "guarded_contract": "D"}
    labels = {"declared_contract": "Declared", "guarded_contract": "Guarded"}
    y = np.arange(len(ARM_ORDER))

    fig, axes = plt.subplots(1, 2, figsize=(7.25, 3.92), sharey=True)
    for ax, (metric, xlabel) in zip(axes, METRICS):
        for row_index, arm in enumerate(ARM_ORDER):
            declared = rates[(arm, "declared_contract", metric)]
            guarded = rates[(arm, "guarded_contract", metric)]
            if declared is not None and guarded is not None:
                ax.plot(
                    [declared, guarded],
                    [row_index - 0.10, row_index + 0.10],
                    color="#B0B0B0",
                    linewidth=0.8,
                    zorder=1,
                )
            elif declared is None and guarded is None:
                ax.text(0.5, row_index, "undefined", ha="center", va="center", color="#666666", fontsize=7)

        for rule in RULES:
            xs = [rates[(arm, rule, metric)] for arm in ARM_ORDER]
            valid = [(idx, value) for idx, value in enumerate(xs) if value is not None]
            offset = -0.10 if rule == "declared_contract" else 0.10
            ax.scatter(
                [value for _, value in valid],
                [idx + offset for idx, _ in valid],
                s=26,
                marker=markers[rule],
                color=colors[rule],
                edgecolor="white",
                linewidth=0.45,
                label=labels[rule],
                zorder=2,
            )

        ax.set_xlim(-0.03, 1.03)
        ax.set_xticks(np.linspace(0, 1, 6))
        ax.set_xlabel(xlabel)
        ax.grid(axis="x", color="#D9D9D9", linewidth=0.55)
        ax.set_axisbelow(True)
        ax.spines[["top", "right", "left"]].set_visible(False)
        ax.tick_params(axis="y", length=0)

    axes[0].set_yticks(y, [ARM_LABELS[arm] for arm in ARM_ORDER])
    axes[0].invert_yaxis()
    axes[0].legend(loc="lower left", bbox_to_anchor=(0.0, 1.01), ncol=2, frameon=False)
    axes[1].legend(loc="lower left", bbox_to_anchor=(0.0, 1.01), ncol=2, frameon=False)
    axes[0].text(0.5, -0.13, "(a)", transform=axes[0].transAxes, ha="center", va="top")
    axes[1].text(0.5, -0.13, "(b)", transform=axes[1].transAxes, ha="center", va="top")
    fig.subplots_adjust(left=0.245, right=0.99, top=0.90, bottom=0.16, wspace=0.34)

    metadata = {
        "Creator": "plot_observability_contract_outcomes.py",
        "Subject": f"Frozen endpoint_summary.json SHA-256 {source_sha}",
    }
    # Keep the previous 467-point displayed width and retain all legend glyphs.
    crop = Bbox.from_extents(55 / 72, 0, 7.25, 3.92 - 5 / 72)
    fig.savefig(OUT_PDF, metadata=metadata, bbox_inches=crop)
    fig.savefig(OUT_PNG, dpi=600, metadata={"SourceSHA256": source_sha}, bbox_inches=crop)
    plt.close(fig)
    print(f"SOURCE_SHA256={source_sha}")
    print(f"PDF={OUT_PDF}")
    print(f"PNG={OUT_PNG}")


if __name__ == "__main__":
    main()
