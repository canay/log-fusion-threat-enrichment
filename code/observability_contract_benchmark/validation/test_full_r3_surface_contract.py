#!/usr/bin/env python3
"""Synthetic contract test for primary/independent r3 surface inference."""

from __future__ import annotations

import argparse
import importlib.util
import json
from pathlib import Path


ROOT = Path(__file__).resolve().parents[1]


def module(name: str, path: Path):
    spec = importlib.util.spec_from_file_location(name, path)
    value = importlib.util.module_from_spec(spec)
    assert spec.loader is not None
    spec.loader.exec_module(value)
    return value


def fixture(config: dict) -> list[dict]:
    rows = []
    engines = ("T1", "T2")
    rules = ("tuple_unique", "nearest_time", "declared_contract", "guarded_contract")
    levels = {
        "sessionization_udp_directionality_surface": list(config["udp_reverse_tail_levels_s"]),
        "sessionization_tcp_termination_surface": list(config["tcp_termination_levels"])
    }
    for arm, arm_levels in levels.items():
        for level in arm_levels:
            for seed in config["seeds"]:
                for pair in range(config["sessions_per_surface_level_per_seed"]):
                    nonce = f"{arm}:{level}:{seed}:{pair}"
                    for engine in engines:
                        for rule in rules:
                            for pipeline in ("F1", "F2"):
                                rows.append({
                                    "seed": seed, "arm": arm, "surface_level": level, "nonce": nonce,
                                    "threat_engine": engine, "traffic_pipeline": pipeline, "rule": rule,
                                    "outcome": "UNIQUE_CORRECT",
                                    "target_record_count": 1,
                                    "target_record_mixed": False,
                                    "target_record_distance_s": 0.0,
                                    "target_record_start_epoch": 100.0 if pipeline == "F1" else 100.010,
                                    "target_record_end_epoch": 101.0 if pipeline == "F1" else 101.010,
                                    "target_record_start_precision_digits": 0 if pipeline == "F1" else 3,
                                    "target_record_end_precision_digits": 0 if pipeline == "F1" else 3
                                })
    return rows


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--output", type=Path)
    args = parser.parse_args()
    config = json.loads((ROOT / "configs/full_r3_execution.json").read_text(encoding="utf-8"))
    primary_module = module("full_r3_primary", ROOT / "src/analyze_full_r3.py")
    independent_module = module("full_r3_independent", ROOT / "src/validate_full_r3_independent.py")
    rows = fixture(config)
    primary = primary_module.surface_level_report(rows, config)
    independent = independent_module.independent_surface_summary(rows, config)
    assert primary["status"] == independent["status"] == "PASS"
    assert len(primary["levels"]) == len(independent["levels"]) == 8
    assert all(row["n_unique_pairs"] == 72 for row in primary["levels"])
    assert all(row["outcome_divergent_pairs"] == 0 for row in primary["levels"])
    assert all(row["pair_level_margin_closed"] is True for row in primary["levels"])
    assert all(row["seed_cluster_margin_closed"] is False for row in primary["levels"])
    assert all(abs(row["pair_level_one_sided_95_upper"] - 0.04075368623063991) < 1e-14 for row in primary["levels"])
    mutated = [dict(row) for row in rows]
    target = next(
        row for row in mutated
        if row["arm"] == "sessionization_udp_directionality_surface"
        and row["surface_level"] == "none"
        and row["traffic_pipeline"] == "F2"
    )
    target["outcome"] = "EMPTY_UNRESOLVED"
    one_event = primary_module.surface_level_report(mutated, config)
    none_level = next(
        row for row in one_event["levels"]
        if row["arm"] == "sessionization_udp_directionality_surface" and row["surface_level"] == "none"
    )
    assert none_level["outcome_divergent_pairs"] == 1
    assert none_level["pair_level_margin_closed"] is False
    assert abs(none_level["pair_level_one_sided_95_upper"] - 0.0641985427052436) < 1e-14
    report = {
        "status": "PASS",
        "zero_event_upper_n72": primary["levels"][0]["pair_level_one_sided_95_upper"],
        "one_event_upper_n72": none_level["pair_level_one_sided_95_upper"],
        "seed_cluster_margin_closed": primary["levels"][0]["seed_cluster_margin_closed"],
        "primary_independent_level_count": len(primary["levels"])
    }
    rendered = json.dumps(report, indent=2, sort_keys=True)
    if args.output:
        args.output.parent.mkdir(parents=True, exist_ok=True)
        args.output.write_text(rendered + "\n", encoding="utf-8")
    print(rendered)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
