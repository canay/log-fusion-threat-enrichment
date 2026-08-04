"""Aggregate-only reviewer-directed sensitivity analyses for the fw3 manuscript.

The script imports the frozen strict-temporal pipeline so that target
construction, group construction, feature definitions, and the primary split
remain identical to the canonical experiment. Restricted row-level data and
predictions are kept in memory and are never serialized.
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
from pathlib import Path

import numpy as np
import pandas as pd
from sklearn.compose import ColumnTransformer
from sklearn.impute import SimpleImputer
from sklearn.linear_model import SGDClassifier
from sklearn.metrics import (
    average_precision_score,
    balanced_accuracy_score,
    confusion_matrix,
    f1_score,
    precision_recall_curve,
    precision_score,
    recall_score,
    roc_auc_score,
)
from sklearn.pipeline import Pipeline
from sklearn.preprocessing import OneHotEncoder, StandardScaler


ROOT = Path(__file__).resolve().parents[1]
CANONICAL_SCRIPT = ROOT / "code" / "strict_temporal_exposure_uncertainty_pipeline.py"
CANONICAL_RESULTS = ROOT / "results" / "corrected_linkage_results.json"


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
    parser.add_argument("--bootstrap-reps", type=int, default=2000)
    parser.add_argument("--permutation-reps", type=int, default=500)
    return parser.parse_args()


def load_canonical_module():
    spec = importlib.util.spec_from_file_location("strict_pipeline", CANONICAL_SCRIPT)
    if spec is None or spec.loader is None:
        raise RuntimeError(f"Cannot import canonical pipeline: {CANONICAL_SCRIPT}")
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
    if isinstance(value, (list, tuple)):
        return [json_ready(item) for item in value]
    if isinstance(value, np.ndarray):
        return [json_ready(item) for item in value.tolist()]
    if isinstance(value, (np.integer,)):
        return int(value)
    if isinstance(value, (np.floating,)):
        return float(value)
    if isinstance(value, (np.bool_,)):
        return bool(value)
    return value


def group_cases(
    observed: np.ndarray,
    score: np.ndarray,
    group: np.ndarray,
) -> pd.DataFrame:
    return (
        pd.DataFrame({"group": group, "y": observed, "score": score})
        .groupby("group", sort=False)
        .agg(y=("y", "max"), score=("score", "max"))
    )


def summarize_score(
    name: str,
    observed: np.ndarray,
    score: np.ndarray,
    group: np.ndarray,
    fit_seconds: float,
) -> dict:
    predicted = (score >= 0.5).astype(np.int8)
    tn, fp, fn, tp = confusion_matrix(observed, predicted, labels=[0, 1]).ravel()
    cases = group_cases(observed, score, group)
    ranked = cases.sort_values("score", ascending=False, kind="mergesort")
    top100 = ranked.iloc[: min(100, len(ranked))]
    return {
        "analysis": name,
        "fit_seconds": float(fit_seconds),
        "test_rows": int(len(observed)),
        "test_positives": int(observed.sum()),
        "test_prevalence": float(observed.mean()),
        "test_groups": int(len(cases)),
        "test_positive_groups": int(cases["y"].sum()),
        "row_average_precision": float(average_precision_score(observed, score)),
        "group_average_precision": float(
            average_precision_score(cases["y"].to_numpy(), cases["score"].to_numpy())
        ),
        "roc_auc": float(roc_auc_score(observed, score)),
        "balanced_accuracy": float(balanced_accuracy_score(observed, predicted)),
        "macro_f1": float(f1_score(observed, predicted, average="macro", zero_division=0)),
        "positive_precision": float(precision_score(observed, predicted, zero_division=0)),
        "positive_recall": float(recall_score(observed, predicted, zero_division=0)),
        "tn": int(tn),
        "fp": int(fp),
        "fn": int(fn),
        "tp": int(tp),
        "top100_precision": float(top100["y"].sum() / len(top100)),
        "top100_recall": float(top100["y"].sum() / cases["y"].sum()),
    }


def fit_xgboost(
    module,
    predictors: pd.DataFrame,
    target: np.ndarray,
    groups: np.ndarray,
    train: np.ndarray,
    test: np.ndarray,
    feature_set: str,
    weighted: bool,
    analysis: str,
) -> tuple[dict, np.ndarray]:
    from xgboost import XGBClassifier

    features = module.feature_view(predictors, feature_set)
    positives = int(target[train].sum())
    negatives = int(len(train) - positives)
    model_args = {
        "n_estimators": 300,
        "max_depth": 6,
        "learning_rate": 0.08,
        "subsample": 0.9,
        "colsample_bytree": 0.9,
        "eval_metric": "logloss",
        "tree_method": "hist",
        "random_state": 42,
        "n_jobs": -1,
    }
    if weighted:
        model_args["scale_pos_weight"] = negatives / positives
    pipeline = Pipeline(
        [
            ("preprocess", module.preprocessor(features, False)),
            ("model", XGBClassifier(**model_args)),
        ]
    )
    started = time.perf_counter()
    pipeline.fit(features.iloc[train], target[train])
    fit_seconds = time.perf_counter() - started
    score = pipeline.predict_proba(features.iloc[test])[:, 1]
    summary = summarize_score(
        analysis,
        target[test],
        score,
        groups[test],
        fit_seconds,
    )
    summary["feature_set"] = feature_set
    summary["class_weighting"] = (
        f"scale_pos_weight={negatives / positives:.6f}" if weighted else "none"
    )
    return summary, score


def fit_onehot_linear(
    module,
    predictors: pd.DataFrame,
    target: np.ndarray,
    groups: np.ndarray,
    train: np.ndarray,
    test: np.ndarray,
) -> tuple[dict, np.ndarray, dict]:
    features = module.feature_view(predictors, "no_outcome")
    categorical = [
        column
        for column in features.columns
        if not pd.api.types.is_numeric_dtype(features[column])
    ]
    numeric = [column for column in features.columns if column not in categorical]
    transformers = []
    if categorical:
        transformers.append(
            (
                "cat",
                Pipeline(
                    [
                        ("imputer", SimpleImputer(strategy="most_frequent")),
                        (
                            "onehot",
                            OneHotEncoder(
                                handle_unknown="ignore",
                                dtype=np.float32,
                                sparse_output=True,
                            ),
                        ),
                    ]
                ),
                categorical,
            )
        )
    if numeric:
        transformers.append(
            (
                "num",
                Pipeline(
                    [
                        ("imputer", SimpleImputer(strategy="median")),
                        ("scale", StandardScaler()),
                    ]
                ),
                numeric,
            )
        )
    preprocess = ColumnTransformer(
        transformers,
        verbose_feature_names_out=False,
        sparse_threshold=1.0,
    )
    model = SGDClassifier(
        loss="log_loss",
        penalty="l2",
        alpha=1e-4,
        class_weight="balanced",
        max_iter=2000,
        tol=1e-4,
        random_state=42,
        average=True,
    )
    pipeline = Pipeline([("preprocess", preprocess), ("model", model)])
    started = time.perf_counter()
    pipeline.fit(features.iloc[train], target[train])
    fit_seconds = time.perf_counter() - started
    score = pipeline.predict_proba(features.iloc[test])[:, 1]
    summary = summarize_score(
        "onehot_linear_balanced",
        target[test],
        score,
        groups[test],
        fit_seconds,
    )
    summary["feature_set"] = "no_outcome"
    summary["class_weighting"] = "balanced"
    fitted_onehot = pipeline.named_steps["preprocess"].named_transformers_["cat"].named_steps[
        "onehot"
    ]
    representation = {
        "categorical_fields": len(categorical),
        "numeric_fields": len(numeric),
        "onehot_output_columns": int(sum(len(values) for values in fitted_onehot.categories_)),
        "unknown_category_policy": "ignore",
    }
    return summary, score, representation


def group_size_audit(groups: np.ndarray, target: np.ndarray, indices: np.ndarray) -> dict:
    frame = pd.DataFrame({"group": groups[indices], "y": target[indices]})
    sizes = frame.groupby("group", sort=False).size()
    labels = frame.groupby("group", sort=False)["y"].max()
    return {
        "rows": int(len(indices)),
        "groups": int(len(sizes)),
        "positive_rows": int(target[indices].sum()),
        "positive_groups": int(labels.sum()),
        "singleton_groups": int((sizes == 1).sum()),
        "singleton_group_fraction": float((sizes == 1).mean()),
        "groups_with_multiple_rows": int((sizes > 1).sum()),
        "maximum_rows_per_group": int(sizes.max()),
        "group_size_quantiles": {
            str(q): float(sizes.quantile(q)) for q in (0.5, 0.9, 0.99, 1.0)
        },
    }


def canonical_reverse_linkage_audit(
    module,
    traffic: pd.DataFrame,
    threat: pd.DataFrame,
) -> tuple[dict, pd.DataFrame]:
    threat_indexed = threat.reset_index(names="threat_row")
    threat_nonzero = threat_indexed.loc[threat_indexed["Session ID"].ne(0)].copy()
    candidates = traffic.reset_index(names="traffic_row").merge(
        threat_nonzero,
        on=module.NS,
        how="inner",
        suffixes=("_traffic", "_threat"),
    )
    start = candidates["Start Time"].fillna(candidates["Generate Time_traffic"])
    temporal = candidates["Generate Time_threat"].between(
        start - pd.Timedelta(seconds=30),
        candidates["Generate Time_traffic"] + pd.Timedelta(seconds=30),
        inclusive="both",
    )
    timed = candidates.loc[temporal].copy()
    traffic_degree = timed.groupby("traffic_row").size()
    threat_degree = timed.groupby("threat_row").size()
    timed["traffic_degree"] = timed["traffic_row"].map(traffic_degree)
    timed["threat_degree"] = timed["threat_row"].map(threat_degree)
    matched_threat = int(timed["threat_row"].nunique())
    nonzero_threat = int(threat["Session ID"].ne(0).sum())
    audit = {
        "candidate_pairs_before_time_filter": int(len(candidates)),
        "accepted_pairs": int(len(timed)),
        "unique_matched_traffic_rows": int(timed["traffic_row"].nunique()),
        "unique_matched_threat_rows": matched_threat,
        "nonzero_threat_rows": nonzero_threat,
        "unmatched_nonzero_threat_rows": int(nonzero_threat - matched_threat),
        "matched_fraction_of_nonzero_threat_rows": float(matched_threat / nonzero_threat),
        "traffic_rows_with_multiple_threat_events": int((traffic_degree > 1).sum()),
        "threat_rows_linked_to_multiple_traffic_rows": int((threat_degree > 1).sum()),
        "maximum_threat_events_per_traffic_row": int(traffic_degree.max()),
        "maximum_traffic_rows_per_threat_event": int(threat_degree.max()),
        "one_to_one_pairs": int(
            ((timed["traffic_degree"] == 1) & (timed["threat_degree"] == 1)).sum()
        ),
        "one_traffic_to_many_threat_pairs": int(
            ((timed["traffic_degree"] > 1) & (timed["threat_degree"] == 1)).sum()
        ),
        "many_traffic_to_one_threat_pairs": int(
            ((timed["traffic_degree"] == 1) & (timed["threat_degree"] > 1)).sum()
        ),
        "many_to_many_pairs": int(
            ((timed["traffic_degree"] > 1) & (timed["threat_degree"] > 1)).sum()
        ),
        "interpretation": (
            "The matched fraction is export coverage, not linkage recall, because "
            "the threat export spans a wider interval and no complete event ground truth exists."
        ),
    }
    return audit, candidates


def time_shift_placebos(candidates: pd.DataFrame) -> list[dict]:
    start = candidates["Start Time"].fillna(candidates["Generate Time_traffic"])
    records = []
    for shift_seconds in (-7200, -3600, 0, 3600, 7200):
        shifted = candidates["Generate Time_threat"] + pd.Timedelta(seconds=shift_seconds)
        accepted = shifted.between(
            start - pd.Timedelta(seconds=30),
            candidates["Generate Time_traffic"] + pd.Timedelta(seconds=30),
            inclusive="both",
        )
        records.append(
            {
                "threat_time_shift_seconds": int(shift_seconds),
                "accepted_pairs": int(accepted.sum()),
                "unique_traffic_rows": int(candidates.loc[accepted, "traffic_row"].nunique()),
                "unique_threat_rows": int(candidates.loc[accepted, "threat_row"].nunique()),
            }
        )
    return records


def session_independent_tuple_audit(module, traffic: pd.DataFrame, threat: pd.DataFrame) -> dict:
    keys = ["Serial #", "Virtual System"] + module.DIRECT
    traffic_complete = traffic.loc[traffic[module.DIRECT].notna().all(axis=1)].reset_index(
        names="traffic_row"
    )
    threat_complete = threat.loc[threat[module.DIRECT].notna().all(axis=1)].reset_index(
        names="threat_row"
    )
    candidates = traffic_complete.merge(
        threat_complete,
        on=keys,
        how="inner",
        suffixes=("_traffic", "_threat"),
    )
    start = candidates["Start Time"].fillna(candidates["Generate Time_traffic"])
    temporal = candidates["Generate Time_threat"].between(
        start - pd.Timedelta(seconds=30),
        candidates["Generate Time_traffic"] + pd.Timedelta(seconds=30),
        inclusive="both",
    )
    timed = candidates.loc[temporal].copy()
    same_nonzero = (
        timed["Session ID_traffic"].eq(timed["Session ID_threat"])
        & timed["Session ID_traffic"].ne(0)
    )
    both_zero = timed["Session ID_traffic"].eq(0) & timed["Session ID_threat"].eq(0)
    disagreement = ~(same_nonzero | both_zero)
    traffic_degree = timed.groupby("traffic_row").size()
    threat_degree = timed.groupby("threat_row").size()
    canonical_like_rows = set(timed.loc[same_nonzero, "traffic_row"].astype(int))
    all_rows = set(timed["traffic_row"].astype(int))
    zero_rows = set(timed.loc[both_zero, "traffic_row"].astype(int))
    disagreement_rows = set(timed.loc[disagreement, "traffic_row"].astype(int))
    return {
        "candidate_pairs_before_time_filter": int(len(candidates)),
        "accepted_pairs": int(len(timed)),
        "unique_traffic_rows": int(len(all_rows)),
        "unique_threat_rows": int(timed["threat_row"].nunique()),
        "pairs_same_nonzero_session_id": int(same_nonzero.sum()),
        "pairs_both_zero_session_id": int(both_zero.sum()),
        "pairs_session_id_disagreement": int(disagreement.sum()),
        "unique_traffic_rows_same_nonzero_session_id": int(len(canonical_like_rows)),
        "unique_zero_id_traffic_rows": int(len(zero_rows)),
        "unique_disagreement_traffic_rows": int(len(disagreement_rows)),
        "additional_unique_traffic_rows_beyond_same_nonzero_set": int(
            len(all_rows - canonical_like_rows)
        ),
        "maximum_threat_events_per_traffic_row": int(traffic_degree.max()),
        "maximum_traffic_rows_per_threat_event": int(threat_degree.max()),
        "interpretation": (
            "This is a candidate sensitivity audit rather than an alternative target: "
            "tuple-time coincidence cannot adjudicate repeated or ambiguous identifiers."
        ),
    }


def fast_fixed_score_permutation(
    observed: np.ndarray,
    score: np.ndarray,
    repetitions: int,
) -> tuple[dict, np.ndarray]:
    order = np.argsort(-score, kind="mergesort")
    positives = int(observed.sum())
    rng = np.random.default_rng(20260724)
    null = np.empty(repetitions, dtype=float)
    for index in range(repetitions):
        permuted = rng.permutation(observed)[order]
        cumulative = np.cumsum(permuted)
        positive_positions = np.flatnonzero(permuted)
        null[index] = float(
            np.sum(cumulative[positive_positions] / (positive_positions + 1)) / positives
        )
    observed_ap = float(average_precision_score(observed, score))
    return (
        {
            "method": "fixed-score test-label permutation with positive count preserved",
            "repetitions": int(repetitions),
            "observed_average_precision": observed_ap,
            "null_median": float(np.median(null)),
            "null_percentile_95": [
                float(np.quantile(null, 0.025)),
                float(np.quantile(null, 0.975)),
            ],
            "upper_tail_p_value": float((1 + np.sum(null >= observed_ap)) / (repetitions + 1)),
            "test_prevalence": float(observed.mean()),
            "scope": (
                "Association sanity check for fixed test scores; it is not a refit "
                "permutation test or an external-validation result."
            ),
        },
        null,
    )


def pr_curve_frame(
    observed: np.ndarray,
    score_map: dict[str, np.ndarray],
    max_points: int = 250,
) -> pd.DataFrame:
    records = []
    for name, score in score_map.items():
        precision, recall, thresholds = precision_recall_curve(observed, score)
        indices = np.unique(
            np.linspace(0, len(precision) - 1, min(max_points, len(precision))).astype(int)
        )
        for index in indices:
            records.append(
                {
                    "analysis": name,
                    "precision": float(precision[index]),
                    "recall": float(recall[index]),
                    "threshold": (
                        float(thresholds[index]) if index < len(thresholds) else None
                    ),
                }
            )
    return pd.DataFrame(records)


def main() -> None:
    args = arguments()
    outdir = Path(args.outdir)
    outdir.mkdir(parents=True, exist_ok=True)
    traffic_path = Path(args.traffic)
    threat_path = Path(args.threat)
    module = load_canonical_module()
    wall = time.perf_counter()

    print("STAGE read restricted inputs", flush=True)
    traffic = pd.read_csv(traffic_path, usecols=module.TRAFFIC_COLS, low_memory=False)
    threat = pd.read_csv(threat_path, usecols=module.THREAT_COLS, low_memory=False)

    print("STAGE reconstruct canonical target and strict split", flush=True)
    target, label_audit = module.construct_label(traffic, threat)
    groups, train, test, split, _ = module.split_invariants(traffic, target)
    predictors = traffic[module.CORE].copy()
    times = traffic["Generate Time"].copy()

    print("STAGE reverse linkage, tuple, group-size, and placebo audits", flush=True)
    reverse_linkage, canonical_candidates = canonical_reverse_linkage_audit(
        module, traffic, threat
    )
    shift_placebos = time_shift_placebos(canonical_candidates)
    tuple_audit = session_independent_tuple_audit(module, traffic, threat)
    group_sizes = {
        "all": group_size_audit(groups, target, np.arange(len(target))),
        "train": group_size_audit(groups, target, train),
        "test": group_size_audit(groups, target, test),
    }
    del canonical_candidates, threat
    gc.collect()

    model_results: list[dict] = []
    scores: dict[str, np.ndarray] = {}

    print("RUN XGBoost direct-outcome-excluded unweighted", flush=True)
    result, score = fit_xgboost(
        module,
        predictors,
        target,
        groups,
        train,
        test,
        "no_outcome",
        False,
        "xgboost_direct_outcome_excluded_unweighted",
    )
    model_results.append(result)
    scores["direct_outcome_excluded"] = score

    print("RUN XGBoost hard-proxy unweighted", flush=True)
    result, score = fit_xgboost(
        module,
        predictors,
        target,
        groups,
        train,
        test,
        "hard_proxy",
        False,
        "xgboost_hard_proxy_unweighted",
    )
    model_results.append(result)
    scores["hard_proxy"] = score

    print("RUN XGBoost direct-outcome-excluded balanced", flush=True)
    result, score = fit_xgboost(
        module,
        predictors,
        target,
        groups,
        train,
        test,
        "no_outcome",
        True,
        "xgboost_direct_outcome_excluded_balanced",
    )
    model_results.append(result)
    scores["direct_outcome_excluded_balanced"] = score

    print("RUN one-hot balanced linear comparator", flush=True)
    result, score, onehot_representation = fit_onehot_linear(
        module,
        predictors,
        target,
        groups,
        train,
        test,
    )
    model_results.append(result)
    scores["onehot_linear"] = score

    print("RUN nonzero-session-ID XGBoost sensitivity", flush=True)
    session_ids = traffic["Session ID"].to_numpy()
    nonzero_train = train[session_ids[train] != 0]
    nonzero_test = test[session_ids[test] != 0]
    result, score = fit_xgboost(
        module,
        predictors,
        target,
        groups,
        nonzero_train,
        nonzero_test,
        "no_outcome",
        False,
        "xgboost_direct_outcome_excluded_nonzero_id_only",
    )
    model_results.append(result)
    scores["nonzero_id_only"] = score
    nonzero_sensitivity = {
        "train_rows_retained": int(len(nonzero_train)),
        "test_rows_retained": int(len(nonzero_test)),
        "train_rows_removed_zero_id": int(len(train) - len(nonzero_train)),
        "test_rows_removed_zero_id": int(len(test) - len(nonzero_test)),
        "train_positives_retained": int(target[nonzero_train].sum()),
        "test_positives_retained": int(target[nonzero_test].sum()),
        "target_definition": (
            "Canonical nonzero-session target retained; zero-ID rows excluded "
            "from both fitting and evaluation."
        ),
    }

    print("STAGE bootstrap block-count and fixed-score permutation sensitivity", flush=True)
    bootstrap_sensitivity = {}
    for blocks in (10, 20, 40, 80):
        bootstrap_sensitivity[str(blocks)] = module.block_bootstrap_ap(
            target,
            test,
            groups,
            times,
            scores["direct_outcome_excluded"],
            scores["hard_proxy"],
            args.bootstrap_reps,
            blocks,
        )
    permutation, null_values = fast_fixed_score_permutation(
        target[test],
        scores["direct_outcome_excluded"],
        args.permutation_reps,
    )

    print("STAGE aggregate precision-recall curves and outputs", flush=True)
    pr_frame = pr_curve_frame(
        target[test],
        {
            "Direct-outcome-excluded XGBoost": scores["direct_outcome_excluded"],
            "Hard-proxy XGBoost": scores["hard_proxy"],
            "Balanced direct-outcome-excluded XGBoost": scores[
                "direct_outcome_excluded_balanced"
            ],
            "One-hot balanced linear": scores["onehot_linear"],
        },
    )
    model_frame = pd.DataFrame(model_results)
    current_canonical = json.loads(CANONICAL_RESULTS.read_text(encoding="utf-8"))
    ordinal_linear = next(
        row
        for row in current_canonical["results"]
        if row["evaluation"] == "primary_later_20pct"
        and row["model"] == "Logistic Regression"
        and row["feature_set"] == "no_outcome"
        and row["seed"] == 42
    )

    payload = {
        "status": "COMPLETE_REVIEWER_SENSITIVITY_CLOSURE",
        "runtime_seconds": time.perf_counter() - wall,
        "privacy": "aggregate_only_no_row_level_labels_groups_predictions_or_timestamps",
        "environment": {
            "python": platform.python_version(),
            "logical_cpu": os.cpu_count(),
        },
        "provenance": {
            "traffic_sha256": sha256(traffic_path),
            "threat_sha256": sha256(threat_path),
            "canonical_script_sha256": sha256(CANONICAL_SCRIPT),
            "canonical_results_sha256": sha256(CANONICAL_RESULTS),
            "sensitivity_script_sha256": sha256(Path(__file__)),
            "canonical_target_positive_rows": int(label_audit["corrected_positive_rows"]),
            "canonical_split_test_rows": int(split["test_rows"]),
            "canonical_split_test_positives": int(split["test_positives"]),
        },
        "group_size_audit": group_sizes,
        "reverse_linkage_audit": reverse_linkage,
        "session_independent_direct_tuple_time_audit": tuple_audit,
        "time_shift_placebos": shift_placebos,
        "model_sensitivities": model_results,
        "nonzero_id_sensitivity": nonzero_sensitivity,
        "onehot_linear_representation": onehot_representation,
        "canonical_ordinal_linear_reference": {
            "source": "immutable 2026-07-17 canonical aggregate result",
            "average_precision": ordinal_linear["average_precision"],
            "macro_f1": ordinal_linear["macro_f1"],
            "positive_precision": ordinal_linear["positive_precision"],
            "positive_recall": ordinal_linear["positive_recall"],
        },
        "bootstrap_block_count_sensitivity": bootstrap_sensitivity,
        "fixed_score_label_permutation": permutation,
        "interpretation_boundaries": [
            "Row-level and group-level metrics use the same held-out rows and differ only in aggregation unit.",
            "The zero-ID sensitivity excludes zero-ID rows; it does not relabel them as positive or establish ground truth for unknown identifiers.",
            "The reverse matched fraction is export coverage rather than linkage recall because the threat export spans a wider interval.",
            "Time shifts and fixed-score label permutation are negative controls, not external validation.",
            "The balanced XGBoost and one-hot linear analyses test weighting and representation sensitivity; they do not create an algorithmic contribution.",
        ],
    }
    payload = json_ready(payload)
    (outdir / "reviewer_sensitivity_results.json").write_text(
        json.dumps(payload, indent=2),
        encoding="utf-8",
    )
    model_frame.to_csv(outdir / "reviewer_sensitivity_metrics.csv", index=False)
    pr_frame.to_csv(outdir / "reviewer_sensitivity_pr_curve.csv", index=False)
    pd.DataFrame({"null_average_precision": null_values}).to_csv(
        outdir / "fixed_score_label_permutation_null.csv",
        index=False,
    )

    primary = model_frame.set_index("analysis")
    direct = primary.loc["xgboost_direct_outcome_excluded_unweighted"]
    hard = primary.loc["xgboost_hard_proxy_unweighted"]
    weighted = primary.loc["xgboost_direct_outcome_excluded_balanced"]
    onehot = primary.loc["onehot_linear_balanced"]
    nonzero = primary.loc["xgboost_direct_outcome_excluded_nonzero_id_only"]
    block_rows = []
    for blocks, item in bootstrap_sensitivity.items():
        interval = item["paired_ap_difference_no_outcome_minus_hard_proxy"][
            "percentile_95"
        ]
        block_rows.append(f"- {blocks} blocks: [{interval[0]:.4f}, {interval[1]:.4f}]")
    lines = [
        "# Reviewer-Directed Sensitivity Closure",
        "",
        "## Unit and identifier sensitivity",
        "",
        f"- Test groups: {group_sizes['test']['groups']:,} for {group_sizes['test']['rows']:,} rows; {100 * group_sizes['test']['singleton_group_fraction']:.3f}% of groups are singletons.",
        f"- Direct-outcome-excluded XGBoost row AP: {direct['row_average_precision']:.4f}; group AP: {direct['group_average_precision']:.4f}.",
        f"- Excluding zero-session-ID rows from fitting and evaluation gives AP {nonzero['row_average_precision']:.4f} on {int(nonzero['test_rows']):,} test rows.",
        "",
        "## Linkage-direction and negative-control audits",
        "",
        f"- Canonical accepted pairs: {reverse_linkage['accepted_pairs']:,}; unique traffic rows: {reverse_linkage['unique_matched_traffic_rows']:,}; unique threat rows: {reverse_linkage['unique_matched_threat_rows']:,}.",
        f"- Traffic rows with multiple matched threat events: {reverse_linkage['traffic_rows_with_multiple_threat_events']:,}; threat rows linked to multiple traffic rows: {reverse_linkage['threat_rows_linked_to_multiple_traffic_rows']:,}.",
        f"- Fixed-score label-permutation AP 95% interval: [{permutation['null_percentile_95'][0]:.6f}, {permutation['null_percentile_95'][1]:.6f}]; observed AP: {permutation['observed_average_precision']:.4f}.",
        "",
        "## Weighting, representation, and uncertainty",
        "",
        f"- Unweighted XGBoost AP: {direct['row_average_precision']:.4f}; balanced XGBoost AP: {weighted['row_average_precision']:.4f}.",
        f"- One-hot balanced linear AP: {onehot['row_average_precision']:.4f}; canonical ordinal balanced linear AP: {ordinal_linear['average_precision']:.4f}.",
        *block_rows,
        "",
        "All values are aggregate-only sensitivity results on the same corrected target and strict split. They do not extend the study beyond one organization, one firewall, or the approximately 47-minute capped traffic window.",
    ]
    (outdir / "reviewer_sensitivity_summary.md").write_text(
        "\n".join(lines) + "\n",
        encoding="utf-8",
    )
    print(
        json.dumps(
            {
                "status": payload["status"],
                "runtime_seconds": payload["runtime_seconds"],
                "direct_outcome_excluded": direct.to_dict(),
                "nonzero_id_only": nonzero.to_dict(),
                "onehot_linear": onehot.to_dict(),
                "reverse_linkage": reverse_linkage,
                "time_shift_placebos": shift_placebos,
                "permutation": permutation,
            },
            indent=2,
            default=json_ready,
        ),
        flush=True,
    )


if __name__ == "__main__":
    main()
