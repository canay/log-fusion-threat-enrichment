"""Aggregate-only fixed-budget score-tie audit for the two primary XGBoost views."""

from __future__ import annotations

import argparse
import importlib.util
import json
from pathlib import Path

import numpy as np
import pandas as pd


ROOT = Path(__file__).resolve().parents[1]
CANONICAL_SCRIPT = ROOT / "code" / "strict_temporal_exposure_uncertainty_pipeline.py"


def load_module():
    spec = importlib.util.spec_from_file_location("strict_pipeline", CANONICAL_SCRIPT)
    if spec is None or spec.loader is None:
        raise RuntimeError("Cannot import canonical pipeline")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--traffic", default="data/restricted_source_data/raw/trafik.csv")
    parser.add_argument("--threat", default="data/restricted_source_data/raw/threat.csv")
    parser.add_argument("--output", required=True)
    args = parser.parse_args()
    module = load_module()
    traffic = pd.read_csv(args.traffic, usecols=module.TRAFFIC_COLS, low_memory=False)
    threat = pd.read_csv(args.threat, usecols=module.THREAT_COLS, low_memory=False)
    target, _ = module.construct_label(traffic, threat)
    groups, train, test, _, _ = module.split_invariants(traffic, target)
    predictors = traffic[module.CORE].copy()

    records = []
    for feature_set in ("no_outcome", "hard_proxy"):
        print(f"RUN tie audit {feature_set}", flush=True)
        _, _, scores = module.evaluate(
            "XGBoost",
            feature_set,
            predictors,
            target,
            groups,
            train,
            test,
            42,
            "topk_tie_audit",
            True,
        )
        cases = (
            pd.DataFrame({"group": groups[test], "y": target[test], "score": scores})
            .groupby("group", sort=False)
            .agg(y=("y", "max"), score=("score", "max"))
            .sort_values("score", ascending=False, kind="mergesort")
        )
        values = cases["score"].to_numpy()
        for budget in (50, 100, 250, 500, 1000):
            threshold = values[budget - 1]
            tied_total = int(np.sum(values == threshold))
            above = int(np.sum(values > threshold))
            included_from_tie = int(budget - above)
            above_hits = int(cases.iloc[:above]["y"].sum())
            tie_hits = int(cases.loc[cases["score"].eq(threshold), "y"].sum())
            minimum_tie_hits = max(0, included_from_tie - (tied_total - tie_hits))
            maximum_tie_hits = min(included_from_tie, tie_hits)
            records.append(
                {
                    "feature_set": feature_set,
                    "budget": budget,
                    "groups_above_boundary_score": above,
                    "groups_equal_boundary_score": tied_total,
                    "groups_from_boundary_tie_in_budget": included_from_tie,
                    "boundary_splits_tie": bool(0 < included_from_tie < tied_total),
                    "tie_agnostic_precision_range": [
                        float((above_hits + minimum_tie_hits) / budget),
                        float((above_hits + maximum_tie_hits) / budget),
                    ],
                }
            )
    payload = {
        "status": "COMPLETE_TOPK_TIE_AUDIT",
        "privacy": "aggregate_only_no_scores_groups_labels_or_thresholds_serialized",
        "tie_definition": "exact equality of float32 group-maximum model scores",
        "records": records,
    }
    output = Path(args.output)
    output.parent.mkdir(parents=True, exist_ok=True)
    output.write_text(json.dumps(payload, indent=2), encoding="utf-8")
    print(json.dumps(payload, indent=2), flush=True)


if __name__ == "__main__":
    main()
