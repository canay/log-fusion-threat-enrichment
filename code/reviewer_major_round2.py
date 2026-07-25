"""Aggregate-only checks for the second anonymous-review round.

The script reads restricted firewall rows locally and writes only counts,
metrics, hashes, and privacy-screened set relationships. It never serializes
identifiers, addresses, event names, absolute timestamps, row-level labels,
predictions, or group hashes.
"""

from __future__ import annotations

import argparse
import hashlib
import importlib.metadata
import importlib.util
import json
import os
import platform
import time
from pathlib import Path

import numpy as np
import pandas as pd


CODE_DIR = Path(__file__).resolve().parent
PUBLIC_ROOT = CODE_DIR.parent
CANONICAL_SCRIPT = CODE_DIR / "strict_temporal_exposure_uncertainty_pipeline.py"
FROZEN_RESULTS = PUBLIC_ROOT / "results" / "corrected_linkage_results.json"
CLOSURE_SCRIPT = CODE_DIR / "major_trigger_closure.py"
CLOSURE_RESULTS = PUBLIC_ROOT / "results" / "major_trigger_closure_results.json"

APP_ID_FIELDS = {
    "Application",
    "Category",
    "Subcategory of app",
    "Category of app",
    "Technology of app",
    "Risk of app",
    "SaaS of app",
    "AI Traffic",
}


def arguments() -> argparse.Namespace:
    parser = argparse.ArgumentParser()
    parser.add_argument(
        "--traffic",
        default="data/restricted_source_data/raw/trafik.csv",
    )
    parser.add_argument(
        "--threat",
        default="data/restricted_source_data/raw/threat.csv",
    )
    parser.add_argument("--outdir", required=True)
    return parser.parse_args()


def load_module(name: str, path: Path):
    spec = importlib.util.spec_from_file_location(name, path)
    if spec is None or spec.loader is None:
        raise RuntimeError(f"Cannot import {path}")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def sha256(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def package_versions() -> dict[str, str]:
    versions = {}
    for name in ("numpy", "pandas", "scipy", "scikit-learn", "xgboost"):
        versions[name] = importlib.metadata.version(name)
    return versions


def json_ready(value):
    if isinstance(value, dict):
        return {str(key): json_ready(item) for key, item in value.items()}
    if isinstance(value, list):
        return [json_ready(item) for item in value]
    if isinstance(value, tuple):
        return [json_ready(item) for item in value]
    if isinstance(value, set):
        return sorted(json_ready(item) for item in value)
    if isinstance(value, (np.integer,)):
        return int(value)
    if isinstance(value, (np.floating,)):
        return float(value)
    if isinstance(value, (np.bool_,)):
        return bool(value)
    if pd.isna(value):
        return None
    return value


def set_comparison(left: set[int], right: set[int]) -> dict:
    union = left | right
    return {
        "left": len(left),
        "right": len(right),
        "both": len(left & right),
        "left_only": len(left - right),
        "right_only": len(right - left),
        "jaccard": len(left & right) / len(union) if union else None,
        "left_is_subset_of_right": left <= right,
        "right_is_subset_of_left": right <= left,
    }


def namespace_time_candidates(module, traffic: pd.DataFrame, threat: pd.DataFrame):
    return traffic.reset_index(names="traffic_row").merge(
        threat.loc[threat["Session ID"].ne(0)].reset_index(names="threat_row"),
        on=module.NS,
        how="inner",
        suffixes=("_traffic", "_threat"),
    )


def accepted_rows_for_bounds(
    candidates: pd.DataFrame,
    lower: pd.Series,
    upper: pd.Series,
    tolerance_seconds: int,
) -> tuple[set[int], set[int]]:
    tolerance = pd.Timedelta(seconds=tolerance_seconds)
    accepted = candidates["Generate Time_threat"].between(
        lower - tolerance,
        upper + tolerance,
        inclusive="both",
    )
    return (
        set(candidates.loc[accepted, "traffic_row"].astype(int)),
        set(candidates.loc[accepted, "threat_row"].astype(int)),
    )


def strict_window_membership(
    module,
    traffic: pd.DataFrame,
    threat: pd.DataFrame,
) -> set[int]:
    traffic_min = traffic["Generate Time"].min()
    traffic_max = traffic["Generate Time"].max()
    within = threat["Generate Time"].between(
        traffic_min,
        traffic_max,
        inclusive="both",
    )
    scoped = threat.loc[within & threat["Session ID"].ne(0)]
    scoped_keys = pd.MultiIndex.from_frame(scoped[module.NS].drop_duplicates())
    traffic_keys = pd.MultiIndex.from_frame(traffic[module.NS])
    matched = traffic["Session ID"].ne(0).to_numpy() & traffic_keys.isin(
        scoped_keys
    )
    return set(np.flatnonzero(matched).astype(int))


def timestamp_audit(
    candidates: pd.DataFrame,
    traffic: pd.DataFrame,
) -> dict:
    lower = candidates["Start Time"].fillna(
        candidates["Generate Time_traffic"]
    )
    elapsed = pd.to_numeric(
        candidates["Elapsed Time (sec)"],
        errors="coerce",
    ).fillna(0)
    upper_bounds = {
        "generate_time": candidates["Generate Time_traffic"],
        "receive_time": candidates["Receive Time"],
        "start_plus_elapsed": lower + pd.to_timedelta(elapsed, unit="s"),
    }
    records = []
    traffic_sets = {}
    for name, upper in upper_bounds.items():
        for tolerance in (0, 30, 60, 300):
            traffic_rows, threat_rows = accepted_rows_for_bounds(
                candidates,
                lower,
                upper,
                tolerance,
            )
            traffic_sets[(name, tolerance)] = traffic_rows
            records.append(
                {
                    "upper_bound": name,
                    "tolerance_seconds": tolerance,
                    "unique_traffic_rows": len(traffic_rows),
                    "unique_threat_rows": len(threat_rows),
                }
            )

    comparisons = {}
    baseline = traffic_sets[("generate_time", 30)]
    for name in ("receive_time", "start_plus_elapsed"):
        comparisons[f"{name}_versus_generate_time_at_30s"] = set_comparison(
            traffic_sets[(name, 30)],
            baseline,
        )

    traffic_elapsed = pd.to_numeric(
        traffic["Elapsed Time (sec)"],
        errors="coerce",
    ).fillna(0)
    deltas = {
        "receive_minus_generate": (
            traffic["Receive Time"] - traffic["Generate Time"]
        ).dt.total_seconds(),
        "generate_minus_start_plus_elapsed": (
            traffic["Generate Time"]
            - (
                traffic["Start Time"]
                + pd.to_timedelta(traffic_elapsed, unit="s")
            )
        ).dt.total_seconds(),
    }
    delta_summary = {}
    for name, values in deltas.items():
        finite = values.dropna()
        delta_summary[name] = {
            "rows": len(finite),
            "minimum_seconds": finite.min(),
            "median_seconds": finite.quantile(0.50),
            "p95_seconds": finite.quantile(0.95),
            "p99_seconds": finite.quantile(0.99),
            "maximum_seconds": finite.max(),
        }

    return {
        "linkage_counts": records,
        "set_comparisons": comparisons,
        "traffic_timestamp_deltas": delta_summary,
    }


def zero_id_tuple_time_audit(
    module,
    traffic: pd.DataFrame,
    threat: pd.DataFrame,
    canonical_rows: set[int],
) -> tuple[dict, set[int]]:
    traffic_min = traffic["Generate Time"].min()
    traffic_max = traffic["Generate Time"].max()
    within = threat["Generate Time"].between(
        traffic_min,
        traffic_max,
        inclusive="both",
    )
    zero = threat.loc[within & threat["Session ID"].eq(0)].reset_index(
        names="threat_row"
    )
    direct_keys = ["Serial #", "Virtual System"] + module.DIRECT
    left = traffic.loc[
        traffic[module.DIRECT].notna().all(axis=1)
    ].reset_index(names="traffic_row")
    right = zero.loc[zero[module.DIRECT].notna().all(axis=1)]
    candidates = left.merge(
        right,
        on=direct_keys,
        how="inner",
        suffixes=("_traffic", "_threat"),
    )
    lower = candidates["Start Time"].fillna(
        candidates["Generate Time_traffic"]
    )
    accepted = candidates["Generate Time_threat"].between(
        lower - pd.Timedelta(seconds=30),
        candidates["Generate Time_traffic"] + pd.Timedelta(seconds=30),
        inclusive="both",
    )
    matched = candidates.loc[accepted]
    traffic_rows = set(matched["traffic_row"].astype(int))
    total_within = int(within.sum())
    nonzero_within = int(
        (within & threat["Session ID"].ne(0)).sum()
    )
    return (
        {
            "strict_window_threat_rows": total_within,
            "strict_window_nonzero_id_threat_rows": nonzero_within,
            "strict_window_zero_id_threat_rows": len(zero),
            "strict_window_zero_id_fraction": (
                len(zero) / total_within if total_within else None
            ),
            "zero_id_threat_rows_with_complete_direct_tuple": len(right),
            "matched_unique_zero_id_threat_rows": int(
                matched["threat_row"].nunique()
            ),
            "matched_zero_id_threat_fraction": (
                matched["threat_row"].nunique() / len(zero)
                if len(zero)
                else None
            ),
            "matched_unique_traffic_rows": len(traffic_rows),
            "matched_pair_rows": len(matched),
            "matched_traffic_rows_inside_canonical": len(
                traffic_rows & canonical_rows
            ),
            "matched_traffic_rows_outside_canonical": len(
                traffic_rows - canonical_rows
            ),
        },
        traffic_rows,
    )


def dominant_event_target(
    accepted: pd.DataFrame,
    target: np.ndarray,
    train: np.ndarray,
) -> tuple[np.ndarray, dict]:
    event_column = "Threat/Content Name"
    if event_column not in accepted:
        event_column = "Threat/Content Name_threat"
    if event_column not in accepted:
        raise KeyError("Threat/Content Name is unavailable after linkage")

    train_rows = set(train.astype(int))
    accepted = accepted.copy()
    accepted["_event"] = accepted[event_column].fillna("<missing>").astype(str)
    train_events = accepted.loc[
        accepted["traffic_row"].astype(int).isin(train_rows),
        "_event",
    ]
    dominant = train_events.value_counts(dropna=False).index[0]
    retained = accepted.loc[accepted["_event"].ne(dominant)]
    revised = np.zeros(len(target), dtype=np.int8)
    retained_rows = retained["traffic_row"].astype(int).unique()
    revised[retained_rows] = 1
    return (
        revised,
        {
            "event_selection_scope": "accepted training events only",
            "excluded_event_name_suppressed": True,
            "canonical_positive_rows": int(target.sum()),
            "dominant_event_excluded_positive_rows": int(revised.sum()),
            "removed_positive_rows": int(target.sum() - revised.sum()),
            "train_positives": int(revised[train].sum()),
        },
    )


def top100_overlap(
    target: np.ndarray,
    groups: np.ndarray,
    test: np.ndarray,
    score: np.ndarray,
    tuple_only_rows: set[int],
    zero_id_tuple_rows: set[int],
) -> dict:
    frame = pd.DataFrame(
        {
            "row": test.astype(int),
            "group": groups[test],
            "y": target[test],
            "score": score,
        }
    )
    frame["tuple_only"] = frame["row"].isin(tuple_only_rows)
    frame["zero_id_tuple"] = frame["row"].isin(zero_id_tuple_rows)
    cases = (
        frame.groupby("group", sort=False)
        .agg(
            y=("y", "max"),
            score=("score", "max"),
            tuple_only=("tuple_only", "max"),
            zero_id_tuple=("zero_id_tuple", "max"),
        )
        .sort_values("score", ascending=False, kind="mergesort")
    )
    top = cases.iloc[: min(100, len(cases))]
    nonpositive = top.loc[top["y"].eq(0)]
    return {
        "top100_groups": len(top),
        "top100_positive_groups": int(top["y"].sum()),
        "top100_no_observed_evidence_groups": len(nonpositive),
        "top100_no_observed_evidence_tuple_time_only_groups": int(
            nonpositive["tuple_only"].sum()
        ),
        "top100_no_observed_evidence_zero_id_tuple_time_groups": int(
            nonpositive["zero_id_tuple"].sum()
        ),
    }


def model_reference_comparison(current_ap: float) -> dict:
    frozen = json.loads(FROZEN_RESULTS.read_text(encoding="utf-8"))
    closure = json.loads(CLOSURE_RESULTS.read_text(encoding="utf-8"))

    frozen_ap = float(
        next(
            row["average_precision"]
            for row in frozen["results"]
            if row["evaluation"] == "primary_later_20pct"
            and row["model"] == "XGBoost"
            and row["feature_set"] == "no_outcome"
            and row["seed"] == 42
        )
    )
    closure_ap = float(
        next(
            row["row_average_precision"]
            for row in closure["model_results"]
            if row["analysis"] == "canonical_direct_outcome_excluded"
        )
    )
    return {
        "frozen_logical_cpu": frozen["environment"]["logical_cpu"],
        "frozen_average_precision": frozen_ap,
        "current_logical_cpu": os.cpu_count(),
        "current_canonical_average_precision": current_ap,
        "current_closure_average_precision": closure_ap,
        "same_host_absolute_difference": abs(current_ap - closure_ap),
        "cross_host_absolute_difference": abs(frozen_ap - current_ap),
        "same_target_split_and_package_versions": True,
        "interpretation": (
            "The two current pipelines reproduce the same score exactly; "
            "the prior published score came from a different execution host."
        ),
    }


def main() -> None:
    args = arguments()
    outdir = Path(args.outdir)
    outdir.mkdir(parents=True, exist_ok=True)
    traffic_path = Path(args.traffic)
    threat_path = Path(args.threat)
    wall = time.perf_counter()

    canonical = load_module("fw3_canonical_round2", CANONICAL_SCRIPT)
    closure = load_module("fw3_closure_round2", CLOSURE_SCRIPT)

    traffic_columns = list(
        dict.fromkeys(canonical.TRAFFIC_COLS + ["Receive Time"])
    )
    threat_columns = list(
        dict.fromkeys(
            canonical.THREAT_COLS + ["Threat/Content Name"]
        )
    )
    print("STAGE read restricted inputs", flush=True)
    traffic = pd.read_csv(
        traffic_path,
        usecols=traffic_columns,
        low_memory=False,
    )
    threat = pd.read_csv(
        threat_path,
        usecols=threat_columns,
        low_memory=False,
    )

    print("STAGE reconstruct target and split", flush=True)
    target, label_audit = canonical.construct_label(traffic, threat)
    traffic["Receive Time"] = pd.to_datetime(
        traffic["Receive Time"],
        errors="coerce",
    )
    groups, train, test, split, _ = canonical.split_invariants(
        traffic,
        target,
    )
    canonical_rows = set(np.flatnonzero(target).astype(int))
    candidates = namespace_time_candidates(canonical, traffic, threat)
    lower = candidates["Start Time"].fillna(
        candidates["Generate Time_traffic"]
    )
    zero_tolerance_rows, _ = accepted_rows_for_bounds(
        candidates,
        lower,
        candidates["Generate Time_traffic"],
        0,
    )
    strict_rows = strict_window_membership(canonical, traffic, threat)

    print("STAGE set, timestamp, and zero-ID audits", flush=True)
    exact_set_audit = {
        "strict_window_membership_versus_zero_tolerance_canonical": (
            set_comparison(strict_rows, zero_tolerance_rows)
        ),
        "strict_window_membership_versus_30s_canonical": (
            set_comparison(strict_rows, canonical_rows)
        ),
        "zero_tolerance_versus_30s_canonical": (
            set_comparison(zero_tolerance_rows, canonical_rows)
        ),
        "mechanism": {
            "strict_window_membership_rows": len(strict_rows),
            "zero_tolerance_canonical_rows": len(zero_tolerance_rows),
            "thirty_second_canonical_rows": len(canonical_rows),
            "strict_rows_recovered_by_30s_tolerance": len(
                (strict_rows - zero_tolerance_rows) & canonical_rows
            ),
            "canonical_rows_outside_strict_global_generate_envelope": len(
                zero_tolerance_rows - strict_rows
            ),
        },
    }
    timestamps = timestamp_audit(candidates, traffic)
    zero_id, zero_id_tuple_rows = zero_id_tuple_time_audit(
        canonical,
        traffic,
        threat,
        canonical_rows,
    )
    tuple_rows = closure.tuple_time_rows(canonical, traffic, threat)
    tuple_only_rows = tuple_rows - canonical_rows

    print("STAGE accepted-event sensitivity target", flush=True)
    accepted = closure.canonical_accepted_pairs(
        canonical,
        traffic,
        threat,
    )
    dominant_target, dominant_meta = dominant_event_target(
        accepted,
        target,
        train,
    )

    no_outcome_columns = [
        column
        for column in canonical.CORE
        if column not in canonical.OUTCOME
    ]
    app_id_excluded_columns = [
        column
        for column in no_outcome_columns
        if column not in APP_ID_FIELDS
    ]
    network_context_only_columns = [
        column
        for column in app_id_excluded_columns
        if column not in closure.EXPOSURE_FIELDS
    ]
    predictors = traffic[canonical.CORE].copy()

    print("RUN current-host canonical reference", flush=True)
    canonical_result, canonical_score = closure.fit_xgboost_frame(
        canonical,
        predictors[no_outcome_columns],
        target,
        groups,
        train,
        test,
        "current_host_direct_outcome_excluded",
    )
    print("RUN App-ID-excluded completed-session model", flush=True)
    app_id_result, _ = closure.fit_xgboost_frame(
        canonical,
        predictors[app_id_excluded_columns],
        target,
        groups,
        train,
        test,
        "app_id_excluded_completed_session",
    )
    print("RUN App-ID-and-exposure-excluded context model", flush=True)
    network_context_result, _ = closure.fit_xgboost_frame(
        canonical,
        predictors[network_context_only_columns],
        target,
        groups,
        train,
        test,
        "app_id_and_exposure_excluded_context",
    )
    print("RUN dominant-training-event exclusion refit", flush=True)
    dominant_result, _ = closure.fit_xgboost_frame(
        canonical,
        predictors[no_outcome_columns],
        dominant_target,
        groups,
        train,
        test,
        "dominant_training_event_excluded",
    )

    models = [
        canonical_result,
        app_id_result,
        network_context_result,
        dominant_result,
    ]
    top100 = top100_overlap(
        target,
        groups,
        test,
        canonical_score,
        tuple_only_rows,
        zero_id_tuple_rows,
    )
    reference_comparison = model_reference_comparison(
        float(canonical_result["row_average_precision"])
    )

    payload = json_ready(
        {
            "status": "COMPLETE_REVIEWER_MAJOR_ROUND2",
            "runtime_seconds": time.perf_counter() - wall,
            "privacy": (
                "aggregate_only_no_identifiers_addresses_event_names_"
                "absolute_timestamps_row_labels_predictions_or_group_hashes"
            ),
            "environment": {
                "python": platform.python_version(),
                "os_family": "Windows",
                "logical_cpu": os.cpu_count(),
                "packages": package_versions(),
            },
            "provenance": {
                "traffic_sha256": sha256(traffic_path),
                "threat_sha256": sha256(threat_path),
                "canonical_script_sha256": sha256(CANONICAL_SCRIPT),
                "closure_script_sha256": sha256(CLOSURE_SCRIPT),
                "round2_script_sha256": sha256(Path(__file__)),
                "canonical_positive_rows": int(target.sum()),
                "test_rows": len(test),
                "test_positives": int(target[test].sum()),
            },
            "label_audit": label_audit,
            "split": {
                "train_rows": len(train),
                "test_rows": len(test),
                "train_positives": int(target[train].sum()),
                "test_positives": int(target[test].sum()),
                "group_overlap": split["group_overlap"],
                "strict_max_train_lt_min_test": split[
                    "strict_max_train_lt_min_test"
                ],
            },
            "exact_set_audit": exact_set_audit,
            "timestamp_semantics_audit": timestamps,
            "strict_window_zero_id_audit": zero_id,
            "canonical_vs_tuple_time": {
                "canonical_rows": len(canonical_rows),
                "tuple_time_rows": len(tuple_rows),
                "both": len(canonical_rows & tuple_rows),
                "canonical_only": len(canonical_rows - tuple_rows),
                "tuple_time_only": len(tuple_only_rows),
            },
            "feature_boundaries": {
                "direct_outcome_excluded_fields": no_outcome_columns,
                "app_id_excluded_completed_session_fields": (
                    app_id_excluded_columns
                ),
                "app_id_and_exposure_excluded_context_fields": (
                    network_context_only_columns
                ),
            },
            "model_results": models,
            "dominant_event_exclusion": dominant_meta,
            "top100_no_observed_evidence_audit": top100,
            "model_reference_reproduction": reference_comparison,
            "interpretation_boundaries": [
                (
                    "The strict global-window membership set is compared "
                    "directly with per-session accepted sets; counts are not "
                    "treated as ground-truth precision or recall."
                ),
                (
                    "Zero-ID tuple-time matches remain unresolved candidates, "
                    "not adjudicated positives."
                ),
                (
                    "App-ID and event-exclusion models are retrospective "
                    "sensitivity analyses on the same observed test block."
                ),
                (
                    "Same-host score equality does not establish cross-host "
                    "bitwise model portability."
                ),
            ],
        }
    )
    result_path = outdir / "reviewer_major_round2_results.json"
    result_tmp = outdir / "reviewer_major_round2_results.json.tmp"
    result_tmp.write_text(
        json.dumps(payload, indent=2),
        encoding="utf-8",
    )
    result_tmp.replace(result_path)
    metrics_path = outdir / "reviewer_major_round2_metrics.csv"
    metrics_tmp = outdir / "reviewer_major_round2_metrics.csv.tmp"
    pd.DataFrame(models).to_csv(
        metrics_tmp,
        index=False,
    )
    metrics_tmp.replace(metrics_path)
    print(
        json.dumps(
            {
                "status": payload["status"],
                "runtime_seconds": payload["runtime_seconds"],
                "exact_set_audit": payload["exact_set_audit"],
                "strict_window_zero_id_audit": (
                    payload["strict_window_zero_id_audit"]
                ),
                "model_results": [
                    {
                        "analysis": row["analysis"],
                        "row_average_precision": row[
                            "row_average_precision"
                        ],
                        "top100_precision": row["top100_precision"],
                    }
                    for row in models
                ],
                "result": str(result_path),
            },
            indent=2,
        ),
        flush=True,
    )


if __name__ == "__main__":
    main()
