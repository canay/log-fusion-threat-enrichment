"""Aggregate-only one-hot XGBoost representation sensitivity.

The run reconstructs the frozen corrected target and strict primary split from
the restricted local exports, then fits one unweighted XGBoost model on the
16-field App-ID-excluded completed-session feature boundary. Categorical
predictors are imputed and one-hot encoded from training data only. Outputs
contain aggregate metrics, counts, hashes, and configuration metadata only.
No category value, identifier, address, timestamp, row label, prediction, or
group hash is serialized.
"""

from __future__ import annotations

import argparse
import gc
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
from sklearn.compose import ColumnTransformer
from sklearn.impute import SimpleImputer
from sklearn.pipeline import Pipeline
from sklearn.preprocessing import OneHotEncoder
from xgboost import XGBClassifier


CODE_DIR = Path(__file__).resolve().parent
PUBLIC_ROOT = CODE_DIR.parent
CANONICAL_SCRIPT = CODE_DIR / "strict_temporal_exposure_uncertainty_pipeline.py"
CLOSURE_SCRIPT = CODE_DIR / "major_trigger_closure.py"
ROUND2_RESULTS = PUBLIC_ROOT / "results" / "reviewer_major_round2_results.json"

EXPECTED_HASHES = {
    "traffic": "bd51c9a249b13220dd5c1b3d4c6e52d19178c0ee7bf85fac1cae110d445b4fe4",
    "threat": "9df84bc33c7cf090b05b015f7aafb98a4354cc5a4f3f8938fde77ff6cd8ae00f",
}
EXPECTED_SPLIT = {
    "target_positive_rows": 1233,
    "train_rows": 838748,
    "test_rows": 209826,
    "train_positives": 1033,
    "test_positives": 200,
    "group_overlap": 0,
    "strict_max_train_lt_min_test": True,
}
EXPECTED_FIELDS = [
    "Source Zone",
    "Destination Zone",
    "Inbound Interface",
    "Outbound Interface",
    "IP Protocol",
    "Source Port",
    "Destination Port",
    "Source Country",
    "Destination Country",
    "Bytes",
    "Bytes Sent",
    "Bytes Received",
    "Packets",
    "Packets Sent",
    "Packets Received",
    "Elapsed Time (sec)",
]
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
EXPECTED_CATEGORICAL_FIELDS = 7
EXPECTED_NUMERIC_FIELDS = 9
EXPECTED_ORDINAL_AP = 0.5108183509195907
EXPECTED_ORDINAL_GROUP_AP = 0.5108187514006737
EXPECTED_ORDINAL_TOP100_PRECISION = 0.66
XGBOOST_THREADS = 12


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


def category_order_sha256(values: np.ndarray) -> str:
    """Hash ordered fitted categories without serializing category values."""
    digest = hashlib.sha256()
    for value in values:
        encoded = f"{type(value).__name__}:{value}".encode(
            "utf-8",
            errors="surrogatepass",
        )
        digest.update(len(encoded).to_bytes(8, "big"))
        digest.update(encoded)
    return digest.hexdigest()


def package_versions() -> dict[str, str]:
    return {
        name: importlib.metadata.version(name)
        for name in ("numpy", "pandas", "scipy", "scikit-learn", "xgboost")
    }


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


def atomic_json(path: Path, payload: dict) -> None:
    temporary = path.with_suffix(path.suffix + ".tmp")
    with temporary.open("w", encoding="utf-8") as handle:
        json.dump(json_ready(payload), handle, indent=2, sort_keys=True)
        handle.flush()
        os.fsync(handle.fileno())
    temporary.replace(path)


def atomic_csv(path: Path, frame: pd.DataFrame) -> None:
    temporary = path.with_suffix(path.suffix + ".tmp")
    frame.to_csv(temporary, index=False)
    temporary.replace(path)


def assert_hash(label: str, path: Path) -> str:
    observed = sha256(path)
    expected = EXPECTED_HASHES[label]
    if observed != expected:
        raise RuntimeError(
            f"{label} SHA256 mismatch: expected {expected}, observed {observed}"
        )
    return observed


def load_ordinal_reference() -> tuple[dict, dict]:
    payload = json.loads(ROUND2_RESULTS.read_text(encoding="utf-8"))
    rows = [
        row
        for row in payload["model_results"]
        if row["analysis"] == "app_id_excluded_completed_session"
    ]
    if len(rows) != 1:
        raise RuntimeError("Expected one App-ID-excluded ordinal reference row")
    reference = rows[0]
    checks = {
        "row_average_precision": EXPECTED_ORDINAL_AP,
        "group_average_precision": EXPECTED_ORDINAL_GROUP_AP,
        "top100_precision": EXPECTED_ORDINAL_TOP100_PRECISION,
        "test_rows": EXPECTED_SPLIT["test_rows"],
        "test_positives": EXPECTED_SPLIT["test_positives"],
        "features": len(EXPECTED_FIELDS),
    }
    for key, expected in checks.items():
        if reference[key] != expected:
            raise RuntimeError(
                f"Ordinal reference {key} mismatch: "
                f"expected {expected}, observed {reference[key]}"
            )
    return payload, reference


def make_preprocessor(
    frame: pd.DataFrame,
) -> tuple[ColumnTransformer, list[str], list[str]]:
    categorical = [
        column
        for column in frame.columns
        if not pd.api.types.is_numeric_dtype(frame[column])
    ]
    numeric = [
        column for column in frame.columns if column not in categorical
    ]
    if len(categorical) != EXPECTED_CATEGORICAL_FIELDS:
        raise RuntimeError(
            f"Expected {EXPECTED_CATEGORICAL_FIELDS} categorical fields, "
            f"observed {len(categorical)}: {categorical}"
        )
    if len(numeric) != EXPECTED_NUMERIC_FIELDS:
        raise RuntimeError(
            f"Expected {EXPECTED_NUMERIC_FIELDS} numeric fields, "
            f"observed {len(numeric)}: {numeric}"
        )
    preprocessor = ColumnTransformer(
        [
            (
                "cat",
                Pipeline(
                    [
                        (
                            "imputer",
                            SimpleImputer(strategy="most_frequent"),
                        ),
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
            ),
            (
                "num",
                Pipeline(
                    [("imputer", SimpleImputer(strategy="median"))]
                ),
                numeric,
            ),
        ],
        verbose_feature_names_out=False,
        sparse_threshold=1.0,
    )
    return preprocessor, categorical, numeric


def representation_audit(
    pipeline: Pipeline,
    frame: pd.DataFrame,
    test: np.ndarray,
    categorical: list[str],
    numeric: list[str],
) -> dict:
    fitted_cat = pipeline.named_steps["preprocess"].named_transformers_["cat"]
    imputer = fitted_cat.named_steps["imputer"]
    encoder = fitted_cat.named_steps["onehot"]
    test_imputed = imputer.transform(frame.iloc[test][categorical])
    unknown_by_field: dict[str, int] = {}
    unknown_rows = np.zeros(len(test), dtype=bool)
    category_counts: dict[str, int] = {}
    for index, field in enumerate(categorical):
        values = encoder.categories_[index]
        unknown = ~np.isin(test_imputed[:, index], values)
        unknown_by_field[field] = int(unknown.sum())
        unknown_rows |= unknown
        category_counts[field] = int(len(values))

    categorical_output_columns = int(sum(category_counts.values()))
    transformed_output_columns = int(
        len(pipeline.named_steps["preprocess"].get_feature_names_out())
    )
    expected_total = categorical_output_columns + len(numeric)
    if transformed_output_columns != expected_total:
        raise RuntimeError(
            "Transformed feature dimension mismatch: "
            f"expected {expected_total}, observed {transformed_output_columns}"
        )
    return {
        "fit_scope": "training_rows_only",
        "categorical_fields": categorical,
        "numeric_fields": numeric,
        "categorical_field_count": len(categorical),
        "numeric_field_count": len(numeric),
        "onehot_categorical_output_columns": categorical_output_columns,
        "numeric_output_columns": len(numeric),
        "transformed_output_columns": transformed_output_columns,
        "sparse_output_requested": True,
        "onehot_dtype": "float32",
        "unknown_category_policy": "ignore",
        "training_category_count_by_field": category_counts,
        "test_unknown_category_cells_by_field": unknown_by_field,
        "test_unknown_category_cells_total": int(
            sum(unknown_by_field.values())
        ),
        "test_rows_with_any_unknown_category": int(unknown_rows.sum()),
        "category_values_serialized": False,
    }


def main() -> None:
    args = arguments()
    outdir = Path(args.outdir)
    outdir.mkdir(parents=True, exist_ok=True)
    traffic_path = Path(args.traffic)
    threat_path = Path(args.threat)
    wall = time.perf_counter()

    print("STAGE validate frozen provenance", flush=True)
    provenance = {
        "traffic_sha256": assert_hash("traffic", traffic_path),
        "threat_sha256": assert_hash("threat", threat_path),
        "canonical_script_sha256": sha256(CANONICAL_SCRIPT),
        "round2_results_sha256": sha256(ROUND2_RESULTS),
    }
    canonical = load_module("fw3_canonical_onehot", CANONICAL_SCRIPT)
    closure = load_module("fw3_closure_onehot", CLOSURE_SCRIPT)
    round2_payload, ordinal_reference = load_ordinal_reference()

    print("STAGE read restricted inputs", flush=True)
    traffic = pd.read_csv(
        traffic_path,
        usecols=canonical.TRAFFIC_COLS,
        low_memory=False,
    )
    threat = pd.read_csv(
        threat_path,
        usecols=canonical.THREAT_COLS,
        low_memory=False,
    )

    print("STAGE reconstruct frozen target and primary split", flush=True)
    target, label_audit = canonical.construct_label(traffic, threat)
    groups, train, test, split, _ = canonical.split_invariants(
        traffic,
        target,
    )
    observed_split = {
        "target_positive_rows": int(target.sum()),
        "train_rows": int(len(train)),
        "test_rows": int(len(test)),
        "train_positives": int(target[train].sum()),
        "test_positives": int(target[test].sum()),
        "group_overlap": int(split["group_overlap"]),
        "strict_max_train_lt_min_test": bool(
            split["strict_max_train_lt_min_test"]
        ),
    }
    if observed_split != EXPECTED_SPLIT:
        raise RuntimeError(
            "Frozen target/split invariant mismatch: "
            f"expected {EXPECTED_SPLIT}, observed {observed_split}"
        )

    no_outcome = [
        column
        for column in canonical.CORE
        if column not in canonical.OUTCOME
    ]
    app_id_excluded = [
        column for column in no_outcome if column not in APP_ID_FIELDS
    ]
    if app_id_excluded != EXPECTED_FIELDS:
        raise RuntimeError(
            "App-ID-excluded feature boundary mismatch: "
            f"expected {EXPECTED_FIELDS}, observed {app_id_excluded}"
        )
    predictors = traffic[app_id_excluded].copy()
    del traffic
    del threat
    gc.collect()

    preprocessor, categorical, numeric = make_preprocessor(predictors)
    model_parameters = {
        "n_estimators": 300,
        "max_depth": 6,
        "learning_rate": 0.08,
        "subsample": 0.9,
        "colsample_bytree": 0.9,
        "eval_metric": "logloss",
        "tree_method": "hist",
        "random_state": 42,
        "n_jobs": XGBOOST_THREADS,
    }
    pipeline = Pipeline(
        [
            ("preprocess", preprocessor),
            ("model", XGBClassifier(**model_parameters)),
        ]
    )

    print("RUN one-hot App-ID-excluded XGBoost", flush=True)
    fit_started = time.perf_counter()
    pipeline.fit(predictors.iloc[train], target[train])
    fit_seconds = time.perf_counter() - fit_started
    score = pipeline.predict_proba(predictors.iloc[test])[:, 1]
    metrics = closure.score_summary(
        "onehot_xgboost_app_id_excluded_completed_session",
        target[test],
        score,
        groups[test],
        fit_seconds,
        len(app_id_excluded),
    )
    metrics["top100_retrieved_positive_groups"] = int(
        round(metrics["top100_precision"] * 100)
    )
    representation = representation_audit(
        pipeline,
        predictors,
        test,
        categorical,
        numeric,
    )
    del score
    gc.collect()

    comparison = {
        "reference_analysis": ordinal_reference["analysis"],
        "reference_artifact": "results/reviewer_major_round2_results.json",
        "reference_artifact_sha256": provenance[
            "round2_results_sha256"
        ],
        "same_target_split_packages_and_xgboost_parameters": True,
        "only_intended_change": (
            "training-only sparse one-hot encoding replaces ordinal encoding "
            "for categorical fields"
        ),
        "ordinal_row_average_precision": ordinal_reference[
            "row_average_precision"
        ],
        "onehot_row_average_precision": metrics[
            "row_average_precision"
        ],
        "onehot_minus_ordinal_row_average_precision": (
            metrics["row_average_precision"]
            - ordinal_reference["row_average_precision"]
        ),
        "ordinal_group_average_precision": ordinal_reference[
            "group_average_precision"
        ],
        "onehot_group_average_precision": metrics[
            "group_average_precision"
        ],
        "onehot_minus_ordinal_group_average_precision": (
            metrics["group_average_precision"]
            - ordinal_reference["group_average_precision"]
        ),
        "ordinal_top100_precision": ordinal_reference[
            "top100_precision"
        ],
        "onehot_top100_precision": metrics["top100_precision"],
        "onehot_minus_ordinal_top100_precision": (
            metrics["top100_precision"]
            - ordinal_reference["top100_precision"]
        ),
        "ordinal_top100_retrieved_positive_groups": int(
            round(ordinal_reference["top100_precision"] * 100)
        ),
        "onehot_top100_retrieved_positive_groups": metrics[
            "top100_retrieved_positive_groups"
        ],
    }
    runtime_seconds = time.perf_counter() - wall
    payload = {
        "status": "COMPLETE_ONEHOT_XGBOOST_SENSITIVITY",
        "runtime_seconds": runtime_seconds,
        "privacy": (
            "aggregate_only_no_category_values_identifiers_addresses_"
            "timestamps_row_labels_predictions_or_group_hashes"
        ),
        "environment": {
            "python": platform.python_version(),
            "os_family": "Windows",
            "logical_cpu": os.cpu_count(),
            "packages": package_versions(),
        },
        "provenance": provenance,
        "target_and_split": observed_split,
        "label_audit_subset": {
            "corrected_positive_rows": label_audit[
                "corrected_positive_rows"
            ],
            "corrected_prevalence": label_audit[
                "corrected_prevalence"
            ],
            "fail_closed_required_fields": label_audit[
                "fail_closed_required_fields"
            ],
        },
        "feature_boundary": {
            "name": "App-ID-excluded completed-session",
            "fields": app_id_excluded,
            "field_count": len(app_id_excluded),
            "excluded_app_id_fields": sorted(APP_ID_FIELDS),
        },
        "representation": representation,
        "model": {
            "estimator": "XGBClassifier",
            "parameters": model_parameters,
            "class_weighting": "none",
        },
        "metrics": metrics,
        "ordinal_comparison": comparison,
        "interpretation_boundary": (
            "This is a representation sensitivity on one fixed target and "
            "split; it does not establish portability to another day, device, "
            "or independently adjudicated outcome."
        ),
        "source_reference_environment": round2_payload["environment"],
    }
    result_path = outdir / "onehot_xgboost_sensitivity_results.json"
    metrics_path = outdir / "onehot_xgboost_sensitivity_metrics.csv"
    atomic_json(result_path, payload)
    flat = {
        "analysis": metrics["analysis"],
        "features": metrics["features"],
        "categorical_fields": representation[
            "categorical_field_count"
        ],
        "numeric_fields": representation["numeric_field_count"],
        "onehot_categorical_output_columns": representation[
            "onehot_categorical_output_columns"
        ],
        "transformed_output_columns": representation[
            "transformed_output_columns"
        ],
        "test_unknown_category_cells_total": representation[
            "test_unknown_category_cells_total"
        ],
        "test_rows_with_any_unknown_category": representation[
            "test_rows_with_any_unknown_category"
        ],
        "fit_seconds": metrics["fit_seconds"],
        "test_rows": metrics["test_rows"],
        "test_positives": metrics["test_positives"],
        "test_groups": metrics["test_groups"],
        "row_average_precision": metrics["row_average_precision"],
        "group_average_precision": metrics["group_average_precision"],
        "roc_auc": metrics["roc_auc"],
        "top100_precision": metrics["top100_precision"],
        "top100_retrieved_positive_groups": metrics[
            "top100_retrieved_positive_groups"
        ],
        "top100_recall": metrics["top100_recall"],
        "ordinal_row_average_precision": comparison[
            "ordinal_row_average_precision"
        ],
        "onehot_minus_ordinal_row_average_precision": comparison[
            "onehot_minus_ordinal_row_average_precision"
        ],
        "ordinal_top100_precision": comparison[
            "ordinal_top100_precision"
        ],
        "onehot_minus_ordinal_top100_precision": comparison[
            "onehot_minus_ordinal_top100_precision"
        ],
        "runtime_seconds": runtime_seconds,
    }
    atomic_csv(metrics_path, pd.DataFrame([flat]))
    print(
        "COMPLETE "
        f"AP={metrics['row_average_precision']:.12f} "
        f"group_AP={metrics['group_average_precision']:.12f} "
        f"P@100={metrics['top100_precision']:.4f} "
        f"OHE_columns={representation['transformed_output_columns']}",
        flush=True,
    )


if __name__ == "__main__":
    main()
