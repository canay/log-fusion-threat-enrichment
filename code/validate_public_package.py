"""Fail-closed checks for the curated aggregate public package."""

from __future__ import annotations

import csv
import hashlib
import json
import re
import sys
from pathlib import Path


FORBIDDEN_TEXT = [
    "[withheld]",
    "[withheld]",
    "[withheld]",
    "[withheld]",
    "[withheld]",
    "session_id_" + "hash",
    "0.071" + "801",
    "0.071" + "054",
    "54-" + "fold",
]
FORBIDDEN_JSON_KEYS = {
    "host",
    "created_at",
    "started_at",
    "cutoff_time",
    "training_category_order_sha256_by_field",
}
TEXT_SUFFIXES = {".cff", ".csv", ".json", ".md", ".py", ".tex", ".txt"}
TEXT_FILENAMES = {".gitattributes", ".gitignore", "LICENSE"}


def manifest_identity(path: Path) -> tuple[str, int]:
    data = path.read_bytes()
    if path.suffix.lower() in TEXT_SUFFIXES or path.name in TEXT_FILENAMES:
        data = data.replace(b"\r\n", b"\n").replace(b"\r", b"\n")
    return hashlib.sha256(data).hexdigest(), len(data)


def flatten_keys(value):
    if isinstance(value, dict):
        for key, child in value.items():
            yield key
            yield from flatten_keys(child)
    elif isinstance(value, list):
        for child in value:
            yield from flatten_keys(child)


def key(row: dict) -> tuple:
    return (
        row["evaluation"],
        row["model"],
        row["feature_set"],
        int(row["seed"]),
    )


def main() -> int:
    root = Path(sys.argv[1] if len(sys.argv) > 1 else ".").resolve()
    errors: list[str] = []
    results = root / "results"

    required = [
        root / "README.md",
        root / "CORRECTION_NOTICE.md",
        root / "TRACEABILITY.md",
        root / "CITATION.cff",
        root / "requirements.txt",
        root / "code" / "strict_temporal_exposure_uncertainty_pipeline.py",
        root / "code" / "major_trigger_closure.py",
        root / "code" / "reviewer_major_round2.py",
        root / "code" / "onehot_xgboost_sensitivity.py",
        root / "code" / "make_corrected_figures.py",
        root / "requirements-model.lock.txt",
        results / "corrected_linkage_results.json",
        results / "corrected_linkage_metrics.csv",
        results / "corrected_linkage_topk.csv",
        results / "exposure_strata.csv",
        results / "paired_seed_configuration_ap.csv",
        results / "uncertainty_summary.json",
        results / "major_trigger_closure_results.json",
        results / "major_trigger_closure_metrics.csv",
        results / "duration_stratum_average_precision.csv",
        results / "circular_group_label_refit_metrics.csv",
        results / "major_trigger_closure_summary.md",
        results / "reviewer_major_round2_results.json",
        results / "reviewer_major_round2_metrics.csv",
        results / "onehot_xgboost_sensitivity_results.json",
        results / "onehot_xgboost_sensitivity_metrics.csv",
        results / "PUBLIC_MANIFEST.json",
    ]
    for path in required:
        if not path.is_file():
            errors.append(f"missing required file: {path.relative_to(root)}")

    if errors:
        print("\n".join(f"FAIL: {item}" for item in errors))
        return 1

    citation_text = (root / "CITATION.cff").read_text(encoding="utf-8")
    expected_citation_title = (
        'title: "The Echo in the Traffic: Auditing Identifier Reuse and '
        'Export-Window Asymmetry in Firewall Cross-Log Linkage"'
    )
    if expected_citation_title not in citation_text:
        errors.append("CITATION.cff title is not aligned with the manuscript")

    rerun_scripts = [
        root / "code" / "strict_temporal_exposure_uncertainty_pipeline.py",
        root / "code" / "major_trigger_closure.py",
        root / "code" / "reviewer_major_round2.py",
        root / "code" / "onehot_xgboost_sensitivity.py",
    ]
    forbidden_output_fragments = [
        '"host": platform.node()',
        '"platform": platform.platform()',
        '"created_at": pd.Timestamp.now(',
        '"started_at": started_at',
        '"started_at": started',
    ]
    for script in rerun_scripts:
        script_text = script.read_text(encoding="utf-8")
        for fragment in forbidden_output_fragments:
            if fragment in script_text:
                errors.append(
                    "rerun script can emit restricted execution metadata: "
                    f"{script.relative_to(root)}"
                )

    public_json = json.loads((results / "corrected_linkage_results.json").read_text(encoding="utf-8"))
    closure_json = json.loads(
        (results / "major_trigger_closure_results.json").read_text(encoding="utf-8")
    )
    round2_json = json.loads(
        (results / "reviewer_major_round2_results.json").read_text(encoding="utf-8")
    )
    onehot_json = json.loads(
        (results / "onehot_xgboost_sensitivity_results.json").read_text(
            encoding="utf-8"
        )
    )
    all_keys = (
        set(flatten_keys(public_json))
        | set(flatten_keys(closure_json))
        | set(flatten_keys(round2_json))
        | set(flatten_keys(onehot_json))
    )
    leaked_keys = sorted(
        key
        for key in all_keys
        if (
            key in FORBIDDEN_JSON_KEYS
            or key.lower().endswith("_host")
            or "time_restricted" in key
        )
    )
    if leaked_keys:
        errors.append(f"forbidden JSON keys: {', '.join(leaked_keys)}")

    with (results / "corrected_linkage_metrics.csv").open(encoding="utf-8", newline="") as handle:
        metric_csv = list(csv.DictReader(handle))
    metric_json = public_json["results"]
    if len(metric_csv) != len(metric_json):
        errors.append(f"metric row count mismatch: CSV={len(metric_csv)} JSON={len(metric_json)}")
    else:
        lookup = {key(row): row for row in metric_json}
        for row in metric_csv:
            candidate = lookup.get(key(row))
            if candidate is None:
                errors.append(f"metric key missing in JSON: {key(row)}")
                continue
            for field in ("macro_f1", "average_precision", "roc_auc", "positive_precision", "positive_recall"):
                if abs(float(row[field]) - float(candidate[field])) > 1e-12:
                    errors.append(f"metric mismatch {key(row)} {field}")

    with (results / "corrected_linkage_topk.csv").open(encoding="utf-8", newline="") as handle:
        topk_csv = list(csv.DictReader(handle))
    topk_json = public_json["topk"]
    if len(topk_csv) != len(topk_json):
        errors.append(f"top-k row count mismatch: CSV={len(topk_csv)} JSON={len(topk_json)}")
    else:
        lookup = {
            (row["evaluation"], row["model"], row["feature_set"], int(row["seed"]), int(row["k"])): row
            for row in topk_json
        }
        for row in topk_csv:
            row_key = (
                row["evaluation"],
                row["model"],
                row["feature_set"],
                int(row["seed"]),
                int(row["k"]),
            )
            candidate = lookup.get(row_key)
            if candidate is None:
                errors.append(f"top-k key missing in JSON: {row_key}")
                continue
            for field in ("precision", "recall"):
                if abs(float(row[field]) - float(candidate[field])) > 1e-12:
                    errors.append(f"top-k mismatch {row_key} {field}")

    with (results / "exposure_strata.csv").open(encoding="utf-8", newline="") as handle:
        exposure_csv = list(csv.DictReader(handle))
    if len(exposure_csv) != len(public_json.get("exposure_strata", [])):
        errors.append("exposure-strata row count mismatch")

    with (results / "paired_seed_configuration_ap.csv").open(
        encoding="utf-8", newline=""
    ) as handle:
        paired_seed_csv = list(csv.DictReader(handle))
    if len(paired_seed_csv) != len(public_json.get("seed_paired_configuration_ap", [])):
        errors.append("paired-seed row count mismatch")

    uncertainty_file = json.loads(
        (results / "uncertainty_summary.json").read_text(encoding="utf-8")
    )
    if uncertainty_file != public_json.get("uncertainty"):
        errors.append("uncertainty summary mismatch")

    with (results / "major_trigger_closure_metrics.csv").open(
        encoding="utf-8", newline=""
    ) as handle:
        closure_metric_csv = list(csv.DictReader(handle))
    closure_metric_json = closure_json.get("model_results", [])
    closure_lookup = {row["analysis"]: row for row in closure_metric_json}
    if len(closure_metric_csv) != len(closure_metric_json):
        errors.append("closure metric row count mismatch")
    else:
        for row in closure_metric_csv:
            candidate = closure_lookup.get(row["analysis"])
            if candidate is None:
                errors.append(f"closure metric missing in JSON: {row['analysis']}")
                continue
            for field in (
                "test_rows",
                "test_positives",
                "test_groups",
                "row_average_precision",
                "group_average_precision",
                "top100_precision",
            ):
                if abs(float(row[field]) - float(candidate[field])) > 1e-12:
                    errors.append(f"closure metric mismatch {row['analysis']} {field}")

    with (results / "reviewer_major_round2_metrics.csv").open(
        encoding="utf-8", newline=""
    ) as handle:
        round2_metric_csv = list(csv.DictReader(handle))
    round2_metric_json = round2_json.get("model_results", [])
    round2_lookup = {row["analysis"]: row for row in round2_metric_json}
    if len(round2_metric_csv) != len(round2_metric_json):
        errors.append("round-2 metric row count mismatch")
    else:
        for row in round2_metric_csv:
            candidate = round2_lookup.get(row["analysis"])
            if candidate is None:
                errors.append(f"round-2 metric missing in JSON: {row['analysis']}")
                continue
            for field in (
                "features",
                "test_rows",
                "test_positives",
                "test_groups",
                "row_average_precision",
                "group_average_precision",
                "top100_precision",
            ):
                if abs(float(row[field]) - float(candidate[field])) > 1e-12:
                    errors.append(f"round-2 metric mismatch {row['analysis']} {field}")

    with (results / "onehot_xgboost_sensitivity_metrics.csv").open(
        encoding="utf-8", newline=""
    ) as handle:
        onehot_metric_csv = list(csv.DictReader(handle))
    if len(onehot_metric_csv) != 1:
        errors.append("one-hot metric CSV must contain exactly one row")
    else:
        row = onehot_metric_csv[0]
        candidate = onehot_json.get("metrics", {})
        for field in (
            "features",
            "test_rows",
            "test_positives",
            "test_groups",
            "row_average_precision",
            "group_average_precision",
            "top100_precision",
            "top100_retrieved_positive_groups",
        ):
            if abs(float(row[field]) - float(candidate[field])) > 1e-12:
                errors.append(f"one-hot metric mismatch {field}")

    with (results / "duration_stratum_average_precision.csv").open(
        encoding="utf-8", newline=""
    ) as handle:
        duration_csv = list(csv.DictReader(handle))
    if len(duration_csv) != len(
        closure_json.get("duration_stratum_average_precision", [])
    ):
        errors.append("duration-stratum row count mismatch")

    with (results / "circular_group_label_refit_metrics.csv").open(
        encoding="utf-8", newline=""
    ) as handle:
        circular_csv = list(csv.DictReader(handle))
    circular_json = closure_json.get("circular_group_label_refit_controls", [])
    if len(circular_csv) != len(circular_json):
        errors.append("circular-refit row count mismatch")
    else:
        for row, candidate in zip(circular_csv, circular_json, strict=True):
            metrics = candidate["metrics"]
            if abs(float(row["shift_fraction"]) - float(candidate["shift_fraction"])) > 1e-12:
                errors.append("circular-refit shift mismatch")
            for field in ("row_average_precision", "top100_precision"):
                if abs(float(row[field]) - float(metrics[field])) > 1e-12:
                    errors.append(f"circular-refit metric mismatch {field}")

    split = public_json.get("split", {})
    if split.get("group_overlap") != 0 or not split.get("strict_max_train_lt_min_test"):
        errors.append("strict primary split invariant failed")
    label_audit = public_json.get("label_audit", {})
    if label_audit.get("direct_rows_added_only_by_missing_missing_equality") != 0:
        errors.append("direct tuple missing-equals-missing invariant failed")
    if label_audit.get("nat_aware_rows_added_only_by_missing_missing_equality") != 0:
        errors.append("NAT-aware tuple missing-equals-missing invariant failed")

    closure_provenance = closure_json.get("provenance", {})
    if closure_provenance.get("canonical_target_positive_rows") != 1233:
        errors.append("closure target count invariant failed")
    if closure_provenance.get("canonical_split_test_rows") != 209826:
        errors.append("closure test-row invariant failed")
    if closure_provenance.get("canonical_split_test_positives") != 200:
        errors.append("closure test-positive invariant failed")
    tuple_audit = closure_json.get("canonical_vs_tuple_time_2x2", {})
    if tuple_audit.get("both") != 1233 or tuple_audit.get("tuple_time_only") != 68:
        errors.append("closure tuple-time invariant failed")

    exact_mechanism = round2_json.get("exact_set_audit", {}).get("mechanism", {})
    if (
        exact_mechanism.get("strict_window_membership_rows") != 1205
        or exact_mechanism.get("zero_tolerance_canonical_rows") != 1213
        or exact_mechanism.get("thirty_second_canonical_rows") != 1233
        or exact_mechanism.get("strict_rows_recovered_by_30s_tolerance") != 20
        or exact_mechanism.get(
            "canonical_rows_outside_strict_global_generate_envelope"
        )
        != 28
    ):
        errors.append("round-2 exact-set mechanism invariant failed")
    strict_zero = round2_json.get("strict_window_zero_id_audit", {})
    if (
        strict_zero.get("strict_window_threat_rows") != 7987
        or strict_zero.get("strict_window_zero_id_threat_rows") != 6704
        or strict_zero.get("matched_unique_zero_id_threat_rows") != 54
        or strict_zero.get("matched_unique_traffic_rows") != 39
        or strict_zero.get("matched_traffic_rows_inside_canonical") != 0
    ):
        errors.append("round-2 strict-window zero-ID invariant failed")
    round2_split = round2_json.get("split", {})
    if (
        round2_split.get("group_overlap") != 0
        or not round2_split.get("strict_max_train_lt_min_test")
    ):
        errors.append("round-2 strict split invariant failed")

    onehot_split = onehot_json.get("target_and_split", {})
    onehot_metrics = onehot_json.get("metrics", {})
    onehot_representation = onehot_json.get("representation", {})
    if (
        onehot_split.get("target_positive_rows") != 1233
        or onehot_split.get("test_rows") != 209826
        or onehot_split.get("test_positives") != 200
        or onehot_split.get("group_overlap") != 0
        or not onehot_split.get("strict_max_train_lt_min_test")
    ):
        errors.append("one-hot target or split invariant failed")
    if (
        onehot_metrics.get("features") != 16
        or abs(onehot_metrics.get("row_average_precision", 0.0) - 0.55490656431367)
        > 1e-12
        or abs(onehot_metrics.get("top100_precision", 0.0) - 0.68) > 1e-12
        or onehot_representation.get("onehot_categorical_output_columns") != 217
        or onehot_representation.get("transformed_output_columns") != 226
        or onehot_representation.get("test_unknown_category_cells_total") != 57
    ):
        errors.append("one-hot representation or metric invariant failed")
    public_round2_sha256, _ = manifest_identity(
        results / "reviewer_major_round2_results.json"
    )
    ordinal_reference = onehot_json.get("ordinal_comparison", {})
    if (
        ordinal_reference.get("reference_artifact")
        != "results/reviewer_major_round2_results.json"
        or ordinal_reference.get("reference_artifact_sha256")
        != public_round2_sha256
    ):
        errors.append("one-hot public round-2 reference identity failed")

    timestamp_pattern = re.compile(r'"[^"]*time[^"]*"\s*:\s*"\d{4}-\d{2}-\d{2}[ T]')
    for path in root.rglob("*"):
        if not path.is_file() or ".git" in path.parts:
            continue
        if path.stat().st_size > 5 * 1024 * 1024:
            errors.append(f"file exceeds 5 MiB: {path.relative_to(root)}")
        if path.resolve() == Path(__file__).resolve():
            continue
        if path.suffix.lower() in {".md", ".txt", ".json", ".cff", ".py", ".csv", ".tex"}:
            text = path.read_text(encoding="utf-8", errors="replace")
            for needle in FORBIDDEN_TEXT:
                if needle.lower() in text.lower():
                    errors.append(f"forbidden text {needle!r} in {path.relative_to(root)}")
            if timestamp_pattern.search(text):
                errors.append(f"absolute timestamp field in {path.relative_to(root)}")

    data_csv = [path for path in (root / "data").rglob("*.csv")]
    if data_csv:
        errors.extend(f"row-like data file present: {path.relative_to(root)}" for path in data_csv)

    manifest = json.loads((results / "PUBLIC_MANIFEST.json").read_text(encoding="utf-8"))
    if manifest.get("text_identity") != (
        "SHA-256 and byte counts use LF-normalized bytes for text files"
    ):
        errors.append("manifest text-identity rule missing or unsupported")
    listed_paths = {entry["path"] for entry in manifest["files"]}
    actual_paths = {
        path.relative_to(root).as_posix()
        for path in root.rglob("*")
        if path.is_file()
        and ".git" not in path.parts
        and "__pycache__" not in path.parts
        and path.suffix.lower() != ".pyc"
        and path.name != "PUBLIC_MANIFEST.json"
    }
    if listed_paths != actual_paths:
        missing_from_manifest = sorted(actual_paths - listed_paths)
        absent_from_package = sorted(listed_paths - actual_paths)
        if missing_from_manifest:
            errors.append(
                "files missing from manifest: " + ", ".join(missing_from_manifest)
            )
        if absent_from_package:
            errors.append(
                "manifest entries absent from package: "
                + ", ".join(absent_from_package)
            )
    for entry in manifest["files"]:
        path = root / entry["path"]
        if not path.is_file():
            errors.append(f"manifest file missing: {entry['path']}")
            continue
        actual_sha256, actual_bytes = manifest_identity(path)
        if actual_sha256 != entry["sha256"]:
            errors.append(f"manifest hash mismatch: {entry['path']}")
        if actual_bytes != entry["bytes"]:
            errors.append(f"manifest size mismatch: {entry['path']}")

    if errors:
        for item in errors:
            print(f"FAIL: {item}")
        return 1
    print(
        "PASS: corrected aggregate package; "
        f"metrics={len(metric_json)} topk={len(topk_json)} "
        f"round2_metrics={len(round2_metric_json)} "
        f"onehot_metrics={len(onehot_metric_csv)} "
        f"manifest_files={len(manifest['files'])}"
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
