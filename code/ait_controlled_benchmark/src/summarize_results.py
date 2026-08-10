#!/usr/bin/env python3
"""Create compact machine-readable views used by the closing evidence report."""

from __future__ import annotations

import csv
import json
import os
from collections import defaultdict
from datetime import datetime
from pathlib import Path


def rows(path: Path) -> list[dict[str, str]]:
    with path.open("r", encoding="utf-8", newline="") as handle:
        return list(csv.DictReader(handle))


def f(row: dict[str, str], key: str) -> float | None:
    return None if row[key] == "" else float(row[key])


def compact(row: dict[str, str]) -> dict[str, object]:
    return {
        "precision": f(row, "precision"),
        "recall": f(row, "recall"),
        "f1": f(row, "f1"),
        "false_link_rate": f(row, "false_link_rate"),
        "acceptance_rate": f(row, "acceptance_rate"),
        "rejection_rate": f(row, "rejection_rate"),
        "ambiguity_rate": f(row, "ambiguity_rate"),
        "candidate_multiplicity_mean": f(row, "candidate_multiplicity_mean"),
    }


def mean(values: list[float | None]) -> float | None:
    finite = [value for value in values if value is not None]
    return sum(finite) / len(finite) if finite else None


def main() -> int:
    root = Path(__file__).resolve().parents[1]
    exp = root / "out" / "experiment"
    scenario = rows(exp / "condition_scenario_metrics.csv")
    pooled = rows(exp / "condition_pooled_metrics.csv")
    feasibility = json.loads((root / "out" / "feasibility_report.json").read_text(encoding="utf-8"))
    baseline_scenario = {
        r["scenario"]: {m["method"]: compact(m) for m in scenario if m["phase"] == "baseline" and m["scenario"] == r["scenario"]}
        for r in scenario if r["phase"] == "baseline"
    }
    baseline_pooled = {r["method"]: compact(r) for r in pooled if r["phase"] == "baseline"}

    factor_rows: list[dict[str, object]] = []
    group: dict[tuple[str, float, float, float, str, float, str], list[dict[str, str]]] = defaultdict(list)
    for r in pooled:
        if r["phase"] in {"baseline", "reuse_x_window"}:
            continue
        key = (
            r["phase"], float(r["collision_rate"]), float(r["missingness"]), float(r["retention"]),
            r["crop_direction"], float(r["jitter_seconds"]), r["method"],
        )
        group[key].append(r)
    for key, members in sorted(group.items(), key=lambda item: tuple(map(str, item[0]))):
        factor_rows.append(
            {
                "phase": key[0], "collision_rate": key[1], "missingness": key[2], "retention": key[3],
                "crop_direction": key[4], "jitter_seconds": key[5], "method": key[6], "replicates": len(members),
                **{metric: mean([f(r, metric) for r in members]) for metric in (
                    "precision", "recall", "f1", "false_link_rate", "acceptance_rate", "rejection_rate", "ambiguity_rate", "candidate_multiplicity_mean"
                )},
            }
        )

    interaction: list[dict[str, object]] = []
    interaction_group: dict[tuple[float, float, str, str], list[dict[str, str]]] = defaultdict(list)
    for r in pooled:
        if r["phase"] == "reuse_x_window":
            interaction_group[(float(r["collision_rate"]), float(r["retention"]), r["crop_direction"], r["method"])].append(r)
    for key, members in sorted(interaction_group.items(), key=lambda item: tuple(map(str, item[0]))):
        interaction.append(
            {
                "collision_rate": key[0], "retention": key[1], "crop_direction": key[2], "method": key[3],
                "replicates": len(members),
                **{metric: mean([f(r, metric) for r in members]) for metric in (
                    "precision", "recall", "f1", "false_link_rate", "acceptance_rate", "ambiguity_rate"
                )},
            }
        )
    preflight = {}
    for scenario_name, record in feasibility["route_a_summary_by_scenario"].items():
        alerts = int(record["complete_suricata_alerts"])
        preflight[scenario_name] = {
            **record,
            "unique_reference_coverage": record["unique_exact"] / alerts,
            "candidate_producing_coverage": record["candidate_producing"] / alerts,
        }
    total_alerts = sum(v["complete_suricata_alerts"] for v in preflight.values())
    total_unique = sum(v["unique_exact"] for v in preflight.values())
    total_ambiguous = sum(v["ambiguous_exact"] for v in preflight.values())
    total_zero = sum(v["zero_candidate"] for v in preflight.values())
    summary = {
        "generated_at": datetime.now().astimezone().isoformat(),
        "preflight_by_scenario": preflight,
        "preflight_pooled": {
            "complete_suricata_alerts": total_alerts,
            "unique_exact": total_unique,
            "ambiguous_exact": total_ambiguous,
            "zero_candidate": total_zero,
            "unique_reference_coverage": total_unique / total_alerts,
            "candidate_producing_coverage": (total_unique + total_ambiguous) / total_alerts,
            "unique_share_among_candidate_producing": total_unique / (total_unique + total_ambiguous),
        },
        "baseline_scenario": baseline_scenario,
        "baseline_pooled": baseline_pooled,
        "factor_pooled_seed_means": factor_rows,
        "reuse_x_window_pooled_seed_means": interaction,
    }
    target = root / "out" / "result_summary.json"
    tmp = target.with_suffix(".json.tmp")
    tmp.write_text(json.dumps(summary, ensure_ascii=False, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    os.replace(tmp, target)
    print(json.dumps(summary, ensure_ascii=False, indent=2, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
