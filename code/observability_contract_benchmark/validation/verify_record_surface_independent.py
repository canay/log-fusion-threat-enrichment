#!/usr/bin/env python3
"""Verify F1/F2 record selection and surface divergence without gate imports."""

from __future__ import annotations

import argparse
import collections
import json
import math
from pathlib import Path
from typing import Any


FIELDS = (
    "target_record_count",
    "target_record_mixed",
    "target_record_distance_s",
    "target_record_start_epoch",
    "target_record_end_epoch",
)


def differs(left: dict[str, Any], right: dict[str, Any]) -> tuple[bool, list[str]]:
    changed: list[str] = []
    for field in FIELDS:
        a, b = left.get(field), right.get(field)
        if field in {"target_record_count", "target_record_mixed"}:
            if a != b:
                changed.append(field)
        elif (a is None) != (b is None) or (
            a is not None
            and b is not None
            and not math.isclose(float(a), float(b), rel_tol=0.0, abs_tol=0.001)
        ):
            changed.append(field)
    return bool(changed), changed


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--analysis-root", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    decisions = json.loads((args.analysis_root / "private/decision_rows.json").read_text(encoding="utf-8"))
    traffic_truth = json.loads((args.analysis_root / "private/traffic_truth.json").read_text(encoding="utf-8"))
    truth_by_id = {
        (row["pool_id"], row["pipeline"], row["traffic_id"]): set(row["_truth_nonces"])
        for row in traffic_truth
    }
    udp = [row for row in decisions if row["arm"] == "sessionization_udp_multi_record"]
    groups: dict[tuple[Any, ...], dict[str, dict[str, Any]]] = collections.defaultdict(dict)
    for row in udp:
        key = (row["seed"], row["nonce"], row["threat_engine"], row["rule"])
        if row["traffic_pipeline"] in groups[key]:
            raise AssertionError(("duplicate pipeline row", key, row["traffic_pipeline"]))
        groups[key][row["traffic_pipeline"]] = row

    missing = [list(key) for key, values in groups.items() if set(values) != {"F1", "F2"}]
    outcome_divergences = 0
    selected_identity_divergences = 0
    surface_divergences = 0
    field_counts: collections.Counter[str] = collections.Counter()
    unique_pairs: set[tuple[int, str]] = set()
    divergent_unique_pairs: set[tuple[int, str]] = set()
    selection_failures: list[dict[str, Any]] = []
    paired_abstentions = 0
    for key, values in sorted(groups.items()):
        if set(values) != {"F1", "F2"}:
            continue
        left, right = values["F1"], values["F2"]
        pair = (int(left["seed"]), str(left["nonce"]))
        unique_pairs.add(pair)
        if left["outcome"] != right["outcome"]:
            outcome_divergences += 1
        identities: dict[str, set[str]] = {}
        for pipeline, row in (("F1", left), ("F2", right)):
            selected = str(row["selected_traffic_id"])
            identities[pipeline] = truth_by_id.get((row["pool_id"], pipeline, selected), set())
        expected_identity = {str(left["nonce"])}
        paired_abstention = (
            left["outcome"] == "CONTRACT_ABSTAIN"
            and right["outcome"] == "CONTRACT_ABSTAIN"
            and not str(left["selected_traffic_id"])
            and not str(right["selected_traffic_id"])
        )
        if paired_abstention:
            paired_abstentions += 1
        elif identities["F1"] != expected_identity or identities["F2"] != expected_identity:
            selected_identity_divergences += 1
            if len(selection_failures) < 20:
                selection_failures.append(
                    {"key": list(key), "expected": sorted(expected_identity), "observed": {name: sorted(value) for name, value in identities.items()}}
                )
        changed, fields = differs(left, right)
        if changed:
            surface_divergences += 1
            divergent_unique_pairs.add(pair)
            field_counts.update(fields)

    checks = {
        "decision_rows_9600": len(decisions) == 9600,
        "udp_rows_1920": len(udp) == 1920,
        "comparison_rows_960": len(groups) == 960,
        "unique_traffic_pairs_120": len(unique_pairs) == 120,
        "no_missing_or_duplicate_pipeline_rows": not missing and len(udp) == 2 * len(groups),
        "zero_outcome_divergence": outcome_divergences == 0,
        "selected_ground_truth_identity_matches": selected_identity_divergences == 0,
        "all_comparisons_have_surface_divergence": surface_divergences == 960,
        "all_unique_pairs_have_surface_divergence": len(divergent_unique_pairs) == 120,
    }
    report = {
        "schema_version": 1,
        "operation_id": "fw3-observability-contract-full-benchmark-20260826",
        "status": "PASS" if all(checks.values()) else "FAIL",
        "imports_primary_analyzer": False,
        "imports_gate_evaluator": False,
        "checks": checks,
        "counts": {
            "decision_rows": len(decisions),
            "udp_rows": len(udp),
            "comparison_rows": len(groups),
            "unique_traffic_pairs": len(unique_pairs),
            "surface_divergence_comparisons": surface_divergences,
            "surface_divergence_unique_pairs": len(divergent_unique_pairs),
            "outcome_divergences": outcome_divergences,
            "selected_identity_divergences": selected_identity_divergences,
            "paired_contract_abstentions": paired_abstentions,
        },
        "surface_divergence_field_counts": dict(sorted(field_counts.items())),
        "selection_failures": selection_failures,
        "interpretation": "The inferential unit is the 120 unique traffic pairs; 960 is the within-pair expansion over two threat engines and four linkage rules.",
    }
    args.output.parent.mkdir(parents=True, exist_ok=True)
    args.output.write_text(json.dumps(report, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    print(json.dumps(report, indent=2, sort_keys=True))
    return 0 if report["status"] == "PASS" else 1


if __name__ == "__main__":
    raise SystemExit(main())
