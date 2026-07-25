"""Aggregate-only closure analyses for recurring anonymous-review concerns.

Restricted firewall rows are read locally. Every artifact written to ``out/``
contains aggregate counts, metrics, hashes, or privacy-screened concentration
statistics. No address, identifier, absolute timestamp, row-level label,
prediction, group hash, event name, or policy value is serialized.
"""

from __future__ import annotations

import argparse
import gc
import hashlib
import importlib.util
import json
import os
import platform
import time
from importlib.metadata import version
from pathlib import Path

import numpy as np
import pandas as pd
from sklearn.metrics import (
    average_precision_score,
    confusion_matrix,
    precision_score,
    recall_score,
    roc_auc_score,
)
from sklearn.pipeline import Pipeline


CODE_DIR = Path(__file__).resolve().parent
PUBLIC_ROOT = CODE_DIR.parent
CANONICAL_SCRIPT = CODE_DIR / "strict_temporal_exposure_uncertainty_pipeline.py"
CANONICAL_RESULTS = PUBLIC_ROOT / "results" / "corrected_linkage_results.json"
EVENT_FIELDS = [
    "Threat/Content Type",
    "Threat/Content Name",
    "Category",
    "Severity",
    "Application",
    "Action",
    "Repeat Count",
]
EXPOSURE_FIELDS = [
    "Bytes",
    "Bytes Sent",
    "Bytes Received",
    "Packets",
    "Packets Sent",
    "Packets Received",
    "Elapsed Time (sec)",
]
CANONICAL_XGBOOST_THREADS = 12


def arguments() -> argparse.Namespace:
    parser = argparse.ArgumentParser()
    parser.add_argument("--traffic", default="data/restricted_source_data/raw/trafik.csv")
    parser.add_argument("--threat", default="data/restricted_source_data/raw/threat.csv")
    parser.add_argument("--outdir", required=True)
    return parser.parse_args()


def load_canonical_module():
    spec = importlib.util.spec_from_file_location("fw3_canonical_strict", CANONICAL_SCRIPT)
    if spec is None or spec.loader is None:
        raise RuntimeError(f"Cannot load canonical module: {CANONICAL_SCRIPT}")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def sha256(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def json_ready(value):
    if isinstance(value, dict):
        return {str(key): json_ready(item) for key, item in value.items()}
    if isinstance(value, list):
        return [json_ready(item) for item in value]
    if isinstance(value, tuple):
        return [json_ready(item) for item in value]
    if isinstance(value, (np.integer,)):
        return int(value)
    if isinstance(value, (np.floating,)):
        return float(value)
    if isinstance(value, (np.bool_,)):
        return bool(value)
    if pd.isna(value):
        return None
    return value


def concentration(values: pd.Series) -> dict:
    clean = values.fillna("<missing>").astype(str).str.strip().replace("", "<empty>")
    counts = clean.value_counts(dropna=False)
    total = int(counts.sum())
    shares = counts.to_numpy(dtype=float) / total if total else np.array([], dtype=float)
    return {
        "rows": total,
        "unique_values": int(len(counts)),
        "dominant_share": float(shares[0]) if len(shares) else None,
        "top3_share": float(shares[:3].sum()) if len(shares) else None,
        "top5_share": float(shares[:5].sum()) if len(shares) else None,
        "hhi": float(np.square(shares).sum()) if len(shares) else None,
        "effective_categories_inverse_hhi": (
            float(1.0 / np.square(shares).sum()) if len(shares) and np.square(shares).sum() else None
        ),
        "missing_or_empty_rows": int(clean.isin(["<missing>", "<empty>"]).sum()),
        "privacy": "category labels suppressed",
    }


def grouped_ranking(
    observed: np.ndarray,
    score: np.ndarray,
    groups: np.ndarray,
) -> pd.DataFrame:
    return (
        pd.DataFrame({"group": groups, "y": observed, "score": score})
        .groupby("group", sort=False)
        .agg(y=("y", "max"), score=("score", "max"))
        .sort_values("score", ascending=False, kind="mergesort")
    )


def score_summary(
    analysis: str,
    observed: np.ndarray,
    score: np.ndarray,
    groups: np.ndarray,
    fit_seconds: float,
    features: int,
) -> dict:
    predicted = (score >= 0.5).astype(np.int8)
    tn, fp, fn, tp = confusion_matrix(observed, predicted, labels=[0, 1]).ravel()
    ranked = grouped_ranking(observed, score, groups)
    top = ranked.iloc[: min(100, len(ranked))]
    positives = int(ranked["y"].sum())
    return {
        "analysis": analysis,
        "features": int(features),
        "fit_seconds": float(fit_seconds),
        "test_rows": int(len(observed)),
        "test_positives": int(observed.sum()),
        "test_prevalence": float(observed.mean()),
        "test_groups": int(len(ranked)),
        "row_average_precision": float(average_precision_score(observed, score)),
        "group_average_precision": float(
            average_precision_score(ranked["y"].to_numpy(), ranked["score"].to_numpy())
        ),
        "roc_auc": float(roc_auc_score(observed, score)),
        "positive_precision_at_0_5": float(
            precision_score(observed, predicted, zero_division=0)
        ),
        "positive_recall_at_0_5": float(
            recall_score(observed, predicted, zero_division=0)
        ),
        "tn": int(tn),
        "fp": int(fp),
        "fn": int(fn),
        "tp": int(tp),
        "top100_precision": float(top["y"].sum() / len(top)),
        "top100_recall": float(top["y"].sum() / positives) if positives else None,
    }


def fit_xgboost_frame(
    module,
    frame: pd.DataFrame,
    target: np.ndarray,
    groups: np.ndarray,
    train: np.ndarray,
    test: np.ndarray,
    analysis: str,
) -> tuple[dict, np.ndarray]:
    from xgboost import XGBClassifier

    pipeline = Pipeline(
        [
            ("preprocess", module.preprocessor(frame, False)),
            (
                "model",
                XGBClassifier(
                    n_estimators=300,
                    max_depth=6,
                    learning_rate=0.08,
                    subsample=0.9,
                    colsample_bytree=0.9,
                    eval_metric="logloss",
                    tree_method="hist",
                    random_state=42,
                    n_jobs=CANONICAL_XGBOOST_THREADS,
                ),
            ),
        ]
    )
    started = time.perf_counter()
    pipeline.fit(frame.iloc[train], target[train])
    fit_seconds = time.perf_counter() - started
    score = pipeline.predict_proba(frame.iloc[test])[:, 1]
    return (
        score_summary(
            analysis,
            target[test],
            score,
            groups[test],
            fit_seconds,
            frame.shape[1],
        ),
        score,
    )


def canonical_accepted_pairs(module, traffic: pd.DataFrame, threat: pd.DataFrame) -> pd.DataFrame:
    threat_indexed = threat.reset_index(names="threat_row")
    candidates = traffic.reset_index(names="traffic_row").merge(
        threat_indexed.loc[threat_indexed["Session ID"].ne(0)],
        on=module.NS,
        how="inner",
        suffixes=("_traffic", "_threat"),
    )
    start = candidates["Start Time"].fillna(candidates["Generate Time_traffic"])
    accepted = candidates["Generate Time_threat"].between(
        start - pd.Timedelta(seconds=30),
        candidates["Generate Time_traffic"] + pd.Timedelta(seconds=30),
        inclusive="both",
    )
    return candidates.loc[accepted].copy()


def tuple_time_rows(module, traffic: pd.DataFrame, threat: pd.DataFrame) -> set[int]:
    keys = ["Serial #", "Virtual System"] + module.DIRECT
    left = traffic.loc[traffic[module.DIRECT].notna().all(axis=1)].reset_index(
        names="traffic_row"
    )
    right = threat.loc[threat[module.DIRECT].notna().all(axis=1)].reset_index(
        names="threat_row"
    )
    candidates = left.merge(
        right,
        on=keys,
        how="inner",
        suffixes=("_traffic", "_threat"),
    )
    start = candidates["Start Time"].fillna(candidates["Generate Time_traffic"])
    accepted = candidates["Generate Time_threat"].between(
        start - pd.Timedelta(seconds=30),
        candidates["Generate Time_traffic"] + pd.Timedelta(seconds=30),
        inclusive="both",
    )
    return set(candidates.loc[accepted, "traffic_row"].astype(int))


def window_scope_audit(
    module,
    traffic: pd.DataFrame,
    threat: pd.DataFrame,
    accepted: pd.DataFrame,
) -> dict:
    traffic_min = traffic["Generate Time"].min()
    traffic_max = traffic["Generate Time"].max()
    threat_min = threat["Generate Time"].min()
    threat_max = threat["Generate Time"].max()
    traffic_index = pd.MultiIndex.from_frame(traffic[module.NS])
    records = []
    for label, margin in (
        ("traffic_window", pd.Timedelta(0)),
        ("traffic_window_plus_minus_30m", pd.Timedelta(minutes=30)),
        ("traffic_window_plus_minus_1h", pd.Timedelta(hours=1)),
        ("traffic_window_plus_minus_2h", pd.Timedelta(hours=2)),
        ("full_threat_export", None),
    ):
        if margin is None:
            subset = threat.loc[threat["Session ID"].ne(0)]
        else:
            subset = threat.loc[
                threat["Session ID"].ne(0)
                & threat["Generate Time"].between(
                    traffic_min - margin,
                    traffic_max + margin,
                    inclusive="both",
                )
            ]
        keys = pd.MultiIndex.from_frame(subset[module.NS].drop_duplicates())
        matched = traffic["Session ID"].ne(0).to_numpy() & traffic_index.isin(keys)
        records.append(
            {
                "threat_scope": label,
                "nonzero_threat_rows": int(len(subset)),
                "unrestricted_membership_traffic_rows": int(matched.sum()),
            }
        )

    within = threat["Generate Time"].between(traffic_min, traffic_max, inclusive="both")
    within_nonzero = within & threat["Session ID"].ne(0)
    accepted_within = accepted["Generate Time_threat"].between(
        traffic_min, traffic_max, inclusive="both"
    )
    matched_within = int(accepted.loc[accepted_within, "threat_row"].nunique())
    denominator = int(within_nonzero.sum())
    return {
        "traffic_export_duration_seconds": float((traffic_max - traffic_min).total_seconds()),
        "threat_export_duration_seconds": float((threat_max - threat_min).total_seconds()),
        "traffic_rows": int(len(traffic)),
        "threat_rows": int(len(threat)),
        "traffic_zero_session_id_rows": int(traffic["Session ID"].eq(0).sum()),
        "traffic_zero_session_id_fraction": float(traffic["Session ID"].eq(0).mean()),
        "threat_zero_session_id_rows": int(threat["Session ID"].eq(0).sum()),
        "threat_zero_session_id_fraction": float(threat["Session ID"].eq(0).mean()),
        "threat_rows_inside_strict_traffic_window": int(within.sum()),
        "nonzero_threat_rows_inside_strict_traffic_window": denominator,
        "canonical_matched_threat_rows_inside_strict_traffic_window": matched_within,
        "within_window_matched_fraction_of_nonzero_threat_rows": (
            float(matched_within / denominator) if denominator else None
        ),
        "unrestricted_membership_by_threat_scope": records,
        "privacy": "durations and counts only; absolute timestamps suppressed",
    }


def event_heterogeneity(
    accepted: pd.DataFrame,
    traffic_min: pd.Timestamp,
) -> dict:
    fields = {}
    for field in EVENT_FIELDS[:-1]:
        candidate = f"{field}_threat"
        if candidate not in accepted:
            candidate = field
        fields[field] = concentration(accepted[candidate])

    repeat_column = (
        "Repeat Count_threat" if "Repeat Count_threat" in accepted else "Repeat Count"
    )
    repeat = pd.to_numeric(accepted[repeat_column], errors="coerce")
    raw_start = accepted["Start Time"].fillna(accepted["Generate Time_traffic"])
    raw_end = accepted["Generate Time_traffic"]
    threat_time = accepted["Generate Time_threat"]
    start_offset_seconds = (threat_time - raw_start).dt.total_seconds()
    end_offset_seconds = (threat_time - raw_end).dt.total_seconds()
    before_start = start_offset_seconds < 0
    after_end = end_offset_seconds > 0
    within_raw = ~(before_start | after_end)

    def quantiles(values: pd.Series) -> dict:
        clean = values.dropna()
        return {
            str(q): float(clean.quantile(q)) if len(clean) else None
            for q in (0.0, 0.05, 0.5, 0.95, 1.0)
        }

    relative_minutes = (
        accepted["Generate Time_threat"] - traffic_min
    ).dt.total_seconds() / 60.0
    five_minute_bin = np.floor(relative_minutes / 5.0).astype(int)
    time_counts = pd.Series(five_minute_bin).value_counts()
    time_shares = time_counts.to_numpy(dtype=float) / len(accepted)

    name_column = (
        "Threat/Content Name_threat"
        if "Threat/Content Name_threat" in accepted
        else "Threat/Content Name"
    )
    per_name_traffic = (
        accepted.assign(_event_name=accepted[name_column].fillna("<missing>").astype(str))
        .groupby("_event_name", sort=False)["traffic_row"]
        .nunique()
        .sort_values(ascending=False)
    )
    top_five_names = set(per_name_traffic.index[:5])
    top_five_traffic_rows = accepted.loc[
        accepted[name_column].fillna("<missing>").astype(str).isin(top_five_names),
        "traffic_row",
    ].nunique()
    return {
        "accepted_pairs": int(len(accepted)),
        "unique_traffic_rows": int(accepted["traffic_row"].nunique()),
        "unique_threat_rows": int(accepted["threat_row"].nunique()),
        "field_concentration": fields,
        "dominant_event_name_unique_traffic_row_share": float(
            per_name_traffic.iloc[0] / accepted["traffic_row"].nunique()
        ),
        "top5_event_names_unique_traffic_row_share": float(
            top_five_traffic_rows / accepted["traffic_row"].nunique()
        ),
        "relative_five_minute_bins_with_events": int(len(time_counts)),
        "dominant_relative_five_minute_bin_share": float(time_shares[0]),
        "top3_relative_five_minute_bins_share": float(time_shares[:3].sum()),
        "repeat_count_nonmissing_rows": int(repeat.notna().sum()),
        "repeat_count_rows_above_one": int((repeat > 1).sum()),
        "repeat_count_median": float(repeat.median()) if repeat.notna().any() else None,
        "repeat_count_maximum": float(repeat.max()) if repeat.notna().any() else None,
        "boundary_tolerance_audit": {
            "within_raw_session_rows": int(within_raw.sum()),
            "before_raw_start_rows": int(before_start.sum()),
            "after_raw_end_rows": int(after_end.sum()),
            "rows_requiring_nonzero_tolerance": int((before_start | after_end).sum()),
            "threat_minus_session_start_seconds_quantiles": quantiles(
                start_offset_seconds
            ),
            "threat_minus_session_end_seconds_quantiles": quantiles(
                end_offset_seconds
            ),
            "interpretation": (
                "Negative start offsets and positive end offsets identify rows admitted "
                "only by the fixed boundary tolerance; no absolute time is serialized."
            ),
        },
        "privacy": "event, policy, address, identifier, and absolute-time values suppressed",
    }


def hash_overlap(
    frame: pd.DataFrame,
    train: np.ndarray,
    test: np.ndarray,
    columns: list[str],
    target: np.ndarray,
    score: np.ndarray,
) -> dict:
    train_hash = pd.util.hash_pandas_object(
        frame.iloc[train][columns], index=False
    ).to_numpy(dtype=np.uint64)
    test_hash = pd.util.hash_pandas_object(
        frame.iloc[test][columns], index=False
    ).to_numpy(dtype=np.uint64)
    seen = np.isin(test_hash, np.unique(train_hash), assume_unique=False)
    unseen = ~seen
    observed = target[test][unseen]
    result = {
        "columns": len(columns),
        "train_unique_hashes": int(np.unique(train_hash).size),
        "test_rows": int(len(test_hash)),
        "test_rows_seen_in_train": int(seen.sum()),
        "test_seen_fraction": float(seen.mean()),
        "test_rows_unseen_in_train": int(unseen.sum()),
        "unseen_test_positives": int(observed.sum()),
        "hash_note": "pandas uint64 row hash; values and hashes are not serialized",
    }
    if len(observed) and observed.sum() and observed.sum() < len(observed):
        result["unseen_subset_average_precision"] = float(
            average_precision_score(observed, score[unseen])
        )
    else:
        result["unseen_subset_average_precision"] = None
    return result


def entity_overlap_audit(
    traffic: pd.DataFrame,
    train: np.ndarray,
    test: np.ndarray,
    target: np.ndarray,
    score: np.ndarray,
) -> dict:
    definitions = {
        "source_address": ["Source address"],
        "destination_address": ["Destination address"],
        "endpoint_pair": ["Source address", "Destination address"],
        "five_tuple": [
            "Source address",
            "Destination address",
            "Source Port",
            "Destination Port",
            "IP Protocol",
        ],
        "policy_rule": ["Rule"],
    }
    records = {
        name: hash_overlap(traffic, train, test, cols, target, score)
        for name, cols in definitions.items()
    }
    all_five = pd.util.hash_pandas_object(
        traffic[definitions["five_tuple"]], index=False
    ).to_numpy(dtype=np.uint64)
    consistency = (
        pd.DataFrame({"key": all_five, "y": target})
        .groupby("key", sort=False)["y"]
        .agg(["min", "max", "size"])
    )
    mixed = consistency["min"].ne(consistency["max"])
    records["five_tuple_label_consistency"] = {
        "unique_five_tuple_hashes": int(len(consistency)),
        "hashes_with_both_labels": int(mixed.sum()),
        "rows_in_hashes_with_both_labels": int(consistency.loc[mixed, "size"].sum()),
        "interpretation": (
            "Repeated five-tuples can legitimately span distinct temporal sessions; "
            "this is a descriptive identity-overlap audit, not a relabeling rule."
        ),
    }
    return {
        "split_scope": (
            "The reference split is session-instance-disjoint and chronological; "
            "it is not host-, endpoint-, five-tuple-, or policy-disjoint."
        ),
        "overlap": records,
    }


def exposure_stratum_ap(
    predictors: pd.DataFrame,
    target: np.ndarray,
    train: np.ndarray,
    test: np.ndarray,
    score_map: dict[str, np.ndarray],
) -> list[dict]:
    train_duration = np.log1p(
        pd.to_numeric(
            predictors.iloc[train]["Elapsed Time (sec)"], errors="coerce"
        ).fillna(0).clip(lower=0)
    )
    test_duration = np.log1p(
        pd.to_numeric(
            predictors.iloc[test]["Elapsed Time (sec)"], errors="coerce"
        ).fillna(0).clip(lower=0)
    )
    edges = np.unique(np.quantile(train_duration, [0.0, 0.5, 0.9, 1.0]))
    edges[0] = -np.inf
    edges[-1] = np.inf
    bins = np.digitize(test_duration, edges[1:-1], right=False)
    records = []
    for index in range(len(edges) - 1):
        mask = bins == index
        observed = target[test][mask]
        record = {
            "train_defined_duration_stratum": int(index + 1),
            "test_rows": int(mask.sum()),
            "test_positives": int(observed.sum()),
            "test_prevalence": float(observed.mean()) if len(observed) else None,
        }
        for name, score in score_map.items():
            key = f"{name}_average_precision"
            record[key] = (
                float(average_precision_score(observed, score[mask]))
                if len(observed) and observed.sum() and observed.sum() < len(observed)
                else None
            )
        records.append(record)
    return records


def shifted_partition_target(
    base_target: np.ndarray,
    groups: np.ndarray,
    times: pd.Series,
    train: np.ndarray,
    test: np.ndarray,
    fraction: float,
) -> tuple[np.ndarray, dict]:
    shifted = base_target.copy()
    metadata = {}
    for name, indices in (("train", train), ("test", test)):
        frame = pd.DataFrame(
            {
                "group": groups[indices],
                "time": times.iloc[indices].to_numpy(),
                "y": base_target[indices],
            }
        )
        ordered = (
            frame.groupby("group", sort=False)
            .agg(time=("time", "min"), y=("y", "max"))
            .sort_values("time", kind="mergesort")
        )
        offset = max(1, int(round(len(ordered) * fraction)))
        rolled = np.roll(ordered["y"].to_numpy(dtype=np.int8), offset)
        mapping = pd.Series(rolled, index=ordered.index)
        shifted[indices] = pd.Series(groups[indices]).map(mapping).to_numpy(dtype=np.int8)
        metadata[name] = {
            "groups": int(len(ordered)),
            "offset_groups": int(offset),
            "positive_groups_before": int(ordered["y"].sum()),
            "positive_groups_after": int(rolled.sum()),
            "positive_rows_after": int(shifted[indices].sum()),
        }
    return shifted, metadata


def group_score_heterogeneity(
    target: np.ndarray,
    groups: np.ndarray,
    test: np.ndarray,
    score: np.ndarray,
) -> dict:
    frame = pd.DataFrame(
        {"group": groups[test], "y": target[test], "score": score}
    )
    grouped = frame.groupby("group", sort=False).agg(
        rows=("group", "size"),
        y=("y", "max"),
        score_min=("score", "min"),
        score_max=("score", "max"),
    )
    multi = grouped["rows"] > 1
    spread = grouped.loc[multi, "score_max"] - grouped.loc[multi, "score_min"]
    row_ap = float(average_precision_score(target[test], score))
    group_ap = float(average_precision_score(grouped["y"], grouped["score_max"]))
    return {
        "test_rows": int(len(test)),
        "test_groups": int(len(grouped)),
        "multirow_groups": int(multi.sum()),
        "multirow_groups_with_score_spread_above_1e_12": int((spread > 1e-12).sum()),
        "multirow_positive_groups": int(grouped.loc[multi, "y"].sum()),
        "median_score_spread_among_multirow_groups": (
            float(spread.median()) if len(spread) else None
        ),
        "maximum_score_spread_among_multirow_groups": (
            float(spread.max()) if len(spread) else None
        ),
        "row_average_precision": row_ap,
        "max_aggregated_group_average_precision": group_ap,
        "absolute_ap_difference": float(abs(row_ap - group_ap)),
    }


def write_summary(payload: dict, path: Path) -> None:
    window = payload["window_scope_audit"]
    two = payload["canonical_vs_tuple_time_2x2"]
    hetero = payload["event_heterogeneity"]
    boundary = hetero["boundary_tolerance_audit"]
    models = {row["analysis"]: row for row in payload["model_results"]}
    circular = payload["circular_group_label_refit_controls"]
    name_conc = hetero["field_concentration"]["Threat/Content Name"]
    lines = [
        "# Major-Trigger Closure Summary",
        "",
        "## Window and target coverage",
        "",
        f"- Traffic duration: {window['traffic_export_duration_seconds'] / 60:.2f} min; "
        f"threat duration: {window['threat_export_duration_seconds'] / 3600:.2f} h.",
        f"- Zero session IDs: traffic {window['traffic_zero_session_id_fraction']:.2%}; "
        f"threat {window['threat_zero_session_id_fraction']:.2%}.",
        f"- Strict traffic-window nonzero threat denominator: "
        f"{window['nonzero_threat_rows_inside_strict_traffic_window']:,}; "
        f"matched {window['canonical_matched_threat_rows_inside_strict_traffic_window']:,} "
        f"({window['within_window_matched_fraction_of_nonzero_threat_rows']:.2%}).",
        f"- Canonical/tuple-time 2x2: both {two['both']:,}; canonical only "
        f"{two['canonical_only']:,}; tuple-time only {two['tuple_time_only']:,}; "
        f"neither {two['neither']:,}.",
        "",
        "## Construct and exposure sensitivities",
        "",
        f"- Canonical target AP: {models['canonical_direct_outcome_excluded']['row_average_precision']:.4f}.",
        f"- Candidate-expanded target AP: "
        f"{models['candidate_expanded_direct_outcome_excluded']['row_average_precision']:.4f}.",
        f"- Ambiguous-candidate-excluded AP: "
        f"{models['ambiguous_candidate_excluded_direct_outcome_excluded']['row_average_precision']:.4f}.",
        f"- Exposure-only AP: {models['canonical_exposure_only']['row_average_precision']:.4f}; "
        f"context-only AP: {models['canonical_context_only']['row_average_precision']:.4f}.",
        "",
        "## Geometry-preserving refit nulls",
        "",
    ]
    for row in circular:
        lines.append(
            f"- {row['shift_fraction']:.0%} circular group-label shift: "
            f"AP {row['metrics']['row_average_precision']:.6f}; "
            f"P@100 {row['metrics']['top100_precision']:.3f}."
        )
    lines.extend(
        [
            "",
            "## Threat-event heterogeneity",
            "",
            f"- Accepted threat rows: {hetero['unique_threat_rows']:,}; "
            f"unique event-name values: {name_conc['unique_values']:,}.",
            f"- Dominant event-name share: {name_conc['dominant_share']:.2%}; "
            f"top-five share: {name_conc['top5_share']:.2%}.",
            f"- Dominant relative five-minute bin share: "
            f"{hetero['dominant_relative_five_minute_bin_share']:.2%}; "
            f"top-three bins: {hetero['top3_relative_five_minute_bins_share']:.2%}.",
            f"- Accepted rows requiring the nonzero boundary tolerance: "
            f"{boundary['rows_requiring_nonzero_tolerance']:,} of "
            f"{hetero['accepted_pairs']:,}.",
            "",
            "All outputs are aggregate-only. Category labels, addresses, identifiers, "
            "absolute timestamps, row-level targets, scores, and group hashes are suppressed.",
            "",
        ]
    )
    path.write_text("\n".join(lines), encoding="utf-8")


def main() -> None:
    args = arguments()
    outdir = Path(args.outdir)
    outdir.mkdir(parents=True, exist_ok=True)
    traffic_path = Path(args.traffic)
    threat_path = Path(args.threat)
    module = load_canonical_module()
    wall = time.perf_counter()

    traffic_columns = list(dict.fromkeys(module.TRAFFIC_COLS + ["Rule"]))
    threat_columns = list(dict.fromkeys(module.THREAT_COLS + EVENT_FIELDS))
    print("STAGE read restricted inputs", flush=True)
    traffic = pd.read_csv(traffic_path, usecols=traffic_columns, low_memory=False)
    threat = pd.read_csv(threat_path, usecols=threat_columns, low_memory=False)

    print("STAGE reconstruct canonical target and strict split", flush=True)
    target, label_audit = module.construct_label(traffic, threat)
    groups, train, test, split, _ = module.split_invariants(traffic, target)
    predictors = traffic[module.CORE].copy()
    times = traffic["Generate Time"].copy()

    print("STAGE window, tuple, and threat-event audits", flush=True)
    accepted = canonical_accepted_pairs(module, traffic, threat)
    window_audit = window_scope_audit(module, traffic, threat, accepted)
    heterogeneity = event_heterogeneity(accepted, traffic["Generate Time"].min())
    tuple_rows = tuple_time_rows(module, traffic, threat)
    canonical_rows = set(np.flatnonzero(target).astype(int))
    both = canonical_rows & tuple_rows
    canonical_only = canonical_rows - tuple_rows
    tuple_only = tuple_rows - canonical_rows
    two_by_two = {
        "universe": "traffic rows",
        "both": int(len(both)),
        "canonical_only": int(len(canonical_only)),
        "tuple_time_only": int(len(tuple_only)),
        "neither": int(len(traffic) - len(canonical_rows | tuple_rows)),
        "canonical_total": int(len(canonical_rows)),
        "tuple_time_total": int(len(tuple_rows)),
        "interpretation": (
            "Tuple-time-only rows are optimistic unresolved candidates; "
            "they are not adjudicated positives."
        ),
    }
    expanded_target = np.zeros(len(target), dtype=np.int8)
    expanded_target[list(canonical_rows | tuple_rows)] = 1
    ambiguous_rows = np.fromiter(sorted(tuple_only), dtype=np.int64)
    ambiguity_excluded_train = train[~np.isin(train, ambiguous_rows)]
    ambiguity_excluded_test = test[~np.isin(test, ambiguous_rows)]

    no_outcome_columns = [
        column for column in module.CORE if column not in module.OUTCOME
    ]
    context_columns = [
        column for column in no_outcome_columns if column not in EXPOSURE_FIELDS
    ]
    no_outcome = predictors[no_outcome_columns]
    exposure_only = predictors[EXPOSURE_FIELDS]
    context_only = predictors[context_columns]

    model_results = []
    print("RUN canonical full-core XGBoost warm-up and ceiling", flush=True)
    full_result, _ = fit_xgboost_frame(
        module,
        predictors,
        target,
        groups,
        train,
        test,
        "canonical_full_core",
    )
    model_results.append(full_result)

    print("RUN canonical direct-outcome-excluded XGBoost", flush=True)
    canonical_result, canonical_score = fit_xgboost_frame(
        module,
        no_outcome,
        target,
        groups,
        train,
        test,
        "canonical_direct_outcome_excluded",
    )
    model_results.append(canonical_result)

    print("RUN canonical exposure-only XGBoost", flush=True)
    exposure_result, exposure_score = fit_xgboost_frame(
        module,
        exposure_only,
        target,
        groups,
        train,
        test,
        "canonical_exposure_only",
    )
    model_results.append(exposure_result)

    print("RUN canonical context-only XGBoost", flush=True)
    context_result, context_score = fit_xgboost_frame(
        module,
        context_only,
        target,
        groups,
        train,
        test,
        "canonical_context_only",
    )
    model_results.append(context_result)

    print("RUN candidate-expanded target XGBoost", flush=True)
    expanded_result, _ = fit_xgboost_frame(
        module,
        no_outcome,
        expanded_target,
        groups,
        train,
        test,
        "candidate_expanded_direct_outcome_excluded",
    )
    model_results.append(expanded_result)

    print("RUN ambiguous-candidate-excluded XGBoost", flush=True)
    ambiguity_excluded_result, _ = fit_xgboost_frame(
        module,
        no_outcome,
        target,
        groups,
        ambiguity_excluded_train,
        ambiguity_excluded_test,
        "ambiguous_candidate_excluded_direct_outcome_excluded",
    )
    model_results.append(ambiguity_excluded_result)

    print("STAGE conditional exposure and entity overlap audits", flush=True)
    conditional_ap = exposure_stratum_ap(
        predictors,
        target,
        train,
        test,
        {
            "direct_outcome_excluded": canonical_score,
            "exposure_only": exposure_score,
            "context_only": context_score,
        },
    )
    entity_overlap = entity_overlap_audit(
        traffic, train, test, target, canonical_score
    )
    group_scores = group_score_heterogeneity(
        target, groups, test, canonical_score
    )

    print("RUN circular group-label full-refit controls", flush=True)
    circular_results = []
    for fraction in (0.10, 0.25, 0.50):
        shifted_target, shift_meta = shifted_partition_target(
            target, groups, times, train, test, fraction
        )
        result, _ = fit_xgboost_frame(
            module,
            no_outcome,
            shifted_target,
            groups,
            train,
            test,
            f"circular_group_label_shift_{int(fraction * 100)}pct",
        )
        circular_results.append(
            {
                "shift_fraction": fraction,
                "partition_metadata": shift_meta,
                "metrics": result,
                "scope": (
                    "Group labels are circularly shifted separately within train and "
                    "test group-time order, preserving split prevalence and label clustering "
                    "while breaking feature-label alignment; the full fit is repeated."
                ),
            }
        )
        del shifted_target
        gc.collect()

    model_by_name = {row["analysis"]: row for row in model_results}
    frozen_results = json.loads(CANONICAL_RESULTS.read_text(encoding="utf-8"))
    frozen_reference = next(
        row
        for row in frozen_results["results"]
        if row["evaluation"] == "primary_later_20pct"
        and row["model"] == "XGBoost"
        and row["feature_set"] == "no_outcome"
        and row["seed"] == 42
    )

    payload = json_ready(
        {
            "status": "COMPLETE_MAJOR_TRIGGER_CLOSURE",
            "runtime_seconds": time.perf_counter() - wall,
            "privacy": (
                "aggregate_only_no_row_level_labels_predictions_addresses_identifiers_"
                "group_hashes_event_names_policy_values_or_absolute_timestamps"
            ),
            "environment": {
                "python": platform.python_version(),
                "os_family": "Windows",
                "logical_cpu": os.cpu_count(),
                "canonical_xgboost_threads": CANONICAL_XGBOOST_THREADS,
                "packages": {
                    "numpy": version("numpy"),
                    "pandas": version("pandas"),
                    "scipy": version("scipy"),
                    "scikit-learn": version("scikit-learn"),
                    "xgboost": version("xgboost"),
                },
            },
            "provenance": {
                "traffic_sha256": sha256(traffic_path),
                "threat_sha256": sha256(threat_path),
                "canonical_script_sha256": sha256(CANONICAL_SCRIPT),
                "canonical_results_sha256": sha256(CANONICAL_RESULTS),
                "closure_script_sha256": sha256(Path(__file__)),
                "canonical_target_positive_rows": int(label_audit["corrected_positive_rows"]),
                "canonical_split_test_rows": int(split["test_rows"]),
                "canonical_split_test_positives": int(split["test_positives"]),
                "frozen_reference_average_precision": float(
                    frozen_reference["average_precision"]
                ),
                "closure_reference_average_precision": float(
                    model_by_name[
                        "canonical_direct_outcome_excluded"
                    ]["row_average_precision"]
                ),
                "reference_average_precision_absolute_difference": float(
                    abs(
                        frozen_reference["average_precision"]
                        - model_by_name[
                            "canonical_direct_outcome_excluded"
                        ]["row_average_precision"]
                    )
                ),
            },
            "window_scope_audit": window_audit,
            "canonical_vs_tuple_time_2x2": two_by_two,
            "candidate_expanded_target": {
                "definition": (
                    "canonical session-ID-and-time positives union all direct-tuple-and-time "
                    "candidates, including zero-ID and disagreeing-ID rows"
                ),
                "total_positive_rows": int(expanded_target.sum()),
                "additional_positive_rows": int(expanded_target.sum() - target.sum()),
                "train_positive_rows": int(expanded_target[train].sum()),
                "test_positive_rows": int(expanded_target[test].sum()),
                "scope": (
                    "Optimistic construct sensitivity only; additional rows remain unadjudicated."
                ),
            },
            "ambiguous_candidate_excluded_target": {
                "definition": (
                    "canonical target after removing all tuple-time-only unresolved "
                    "candidate rows from fitting and evaluation"
                ),
                "excluded_rows": int(len(ambiguous_rows)),
                "excluded_train_rows": int(np.isin(train, ambiguous_rows).sum()),
                "excluded_test_rows": int(np.isin(test, ambiguous_rows).sum()),
                "scope": (
                    "Conservative ambiguity sensitivity only; exclusion does not "
                    "adjudicate the removed rows."
                ),
            },
            "event_heterogeneity": heterogeneity,
            "feature_family_definitions": {
                "direct_outcome_excluded_fields": no_outcome_columns,
                "exposure_only_fields": EXPOSURE_FIELDS,
                "context_only_field_count": len(context_columns),
                "context_only_fields": context_columns,
            },
            "model_results": model_results,
            "duration_stratum_average_precision": conditional_ap,
            "circular_group_label_refit_controls": circular_results,
            "group_score_heterogeneity": group_scores,
            "entity_overlap_audit": entity_overlap,
            "interpretation_boundaries": [
                "All performance analyses characterize one capped traffic window.",
                "The candidate-expanded target is an optimistic ambiguity stress test, not new ground truth.",
                "Circular shifts are geometry-preserving full-refit null controls, not external validation.",
                "Entity overlap is descriptive because raw addresses and five-tuples are not predictors.",
                "Threat-event category labels are suppressed; concentration statistics do not establish event severity or maliciousness.",
            ],
        }
    )
    result_path = outdir / "major_trigger_closure_results.json"
    result_path.write_text(json.dumps(payload, indent=2), encoding="utf-8")
    pd.DataFrame(model_results).to_csv(
        outdir / "major_trigger_closure_metrics.csv", index=False
    )
    pd.DataFrame(conditional_ap).to_csv(
        outdir / "duration_stratum_average_precision.csv", index=False
    )
    pd.DataFrame(
        [
            {
                "shift_fraction": row["shift_fraction"],
                **row["metrics"],
            }
            for row in circular_results
        ]
    ).to_csv(outdir / "circular_group_label_refit_metrics.csv", index=False)
    write_summary(payload, outdir / "major_trigger_closure_summary.md")
    print(
        f"COMPLETE runtime_seconds={payload['runtime_seconds']:.3f} "
        f"result={result_path}",
        flush=True,
    )


if __name__ == "__main__":
    main()
