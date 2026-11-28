"""Fail-closed checks for the curated aggregate public package."""

from __future__ import annotations

import csv
import hashlib
import json
import re
import sys
from collections import defaultdict
from pathlib import Path


# Host and deployment identifiers of the study environment are checked by a private scan before every
# update of this repository; they are not listed in this public file.
FORBIDDEN_TEXT = [
    "session_id_" + "hash",
    "0.071" + "801",
    "0.071" + "054",
    "54-" + "fold",
]
FORBIDDEN_JSON_KEYS = {
    "host",
    "created_at",
    "started_at",
    "platform",
    "cutoff_time",
    "training_category_order_sha256_by_field",
}
TEXT_SUFFIXES = {".cff", ".csv", ".json", ".md", ".py", ".tex", ".txt"}
TEXT_FILENAMES = {".gitattributes", ".gitignore", "LICENSE"}
SKIP_PARTS = {".git", "__pycache__", ".pytest_cache", ".mypy_cache", ".ruff_cache", ".ipynb_checkpoints"}
SKIP_NAMES = {".DS_Store", "Thumbs.db", "desktop.ini"}
BENCHMARK_TOP = ("code", "data", "results")
BENCHMARK_NAME = "observability_contract_benchmark"
# Frozen identities named in the manuscript: the Figure 2 source and Data S1.
ENDPOINT_SUMMARY_SHA256 = "e1115df5a7cfcfb813568fa3fa3458963656c3a269c1a795d87b2893f62e7860"
DATA_S1_SHA256 = "6560ca7a11021eb6ec6ff8996c137c1137cb7063f164d0404f11a889829c6fa7"


def manifest_identity(path: Path) -> tuple[str, int]:
    """SHA-256 and size of the stored bytes (.gitattributes declares * -text)."""
    data = path.read_bytes()
    return hashlib.sha256(data).hexdigest(), len(data)


def is_package_file(path: Path, root: Path) -> bool:
    relative = path.relative_to(root)
    return (
        path.is_file()
        and not (SKIP_PARTS & set(relative.parts))
        and path.name not in SKIP_NAMES
        and path.suffix.lower() not in {".pyc", ".pyo"}
    )


def in_benchmark(relative: Path) -> bool:
    """Files of the constructed observability-contract benchmark (no operational telemetry)."""
    parts = relative.parts
    return len(parts) > 1 and parts[0] in BENCHMARK_TOP and parts[1] == BENCHMARK_NAME


def sha256_file(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def check_observability_benchmark(root: Path, errors: list[str]) -> dict:
    """Fail-closed invariants of the constructed benchmark that the manuscript reports."""
    bench = root / "results" / BENCHMARK_NAME
    data = root / "data" / BENCHMARK_NAME
    endpoint_path = bench / "aggregate" / "endpoint_summary.json"
    if sha256_file(endpoint_path) != ENDPOINT_SUMMARY_SHA256:
        errors.append("benchmark endpoint_summary.json is not the frozen Figure 2 source")
    endpoint = json.loads(endpoint_path.read_text(encoding="utf-8"))
    outcomes = ("UNIQUE_CORRECT", "UNIQUE_MIXED", "UNIQUE_WRONG", "EMPTY_UNRESOLVED",
                "MULTIPLE_ABSTAIN", "CONTRACT_ABSTAIN")
    cells = defaultdict(list)
    for row in endpoint:
        cells[(row["arm"], row["rule"])].append(row)
        if sum(row[name] for name in outcomes) != row["n"]:
            errors.append(f"benchmark outcome counts do not sum to n: {row['arm']} {row['rule']}")
    if len(endpoint) != 192 or len(cells) != 48:
        errors.append("benchmark endpoint summary must hold 12 arms x 4 rules x 4 engine/pipeline cells")
    for key, rows in sorted(cells.items()):
        first = tuple(rows[0][name] for name in outcomes)
        if len(rows) != 4 or any(tuple(r[name] for name in outcomes) != first for r in rows):
            errors.append(f"benchmark outcomes differ across engine/pipeline cells: {key}")
    pairs = sum(rows[0]["n"] for (arm, rule), rows in cells.items() if rule == "declared_contract")
    multiple = sum(row["MULTIPLE_ABSTAIN"] for row in endpoint)
    contract_abstain = sum(rows[0]["CONTRACT_ABSTAIN"] for (arm, rule), rows in cells.items()
                           if rule == "guarded_contract")
    if pairs != 3456 or multiple != 0 or contract_abstain != 497:
        errors.append(f"benchmark pair, multiplicity or guard counts differ: {pairs}, {multiple}, {contract_abstain}")
    provenance = json.loads((bench / "run_record" / "RUN_PROVENANCE.json").read_text(encoding="utf-8"))
    if (provenance.get("completed_engine_invocations") != 576
            or provenance.get("engine_counts") != {"F1": 144, "F2": 144, "T1": 144, "T2": 144}):
        errors.append("benchmark invocation record is not 576 = 4 x 144")
    expected_inputs = {"contract.json", "threat_T1.csv", "threat_T2.csv", "traffic_F1.csv", "traffic_F2.csv"}
    pools = [p for p in (bench / "public_inputs").iterdir() if p.is_dir()]
    if len(pools) != 144 or any({f.name for f in p.iterdir()} != expected_inputs for p in pools):
        errors.append("benchmark public inputs are not 144 pools of five files")
    exporter_files = list((bench / "exporter_records").rglob("nfdump_private.psv"))
    captures = list((data / "corpus" / "pcap").rglob("*.pcap"))
    if len(exporter_files) != 288 or len(captures) != 288:
        errors.append(f"benchmark exporter outputs or captures are not 288: {len(exporter_files)}, {len(captures)}")
    label = json.loads((bench / "membership_rederivation" / "label.json").read_text(encoding="utf-8"))
    if (label.get("records") != 23040 or label["i_membership"].get("equal") != 22896
            or label["i_membership"].get("t_prime_strictly_contained") != 144):
        errors.append("benchmark membership re-derivation counts differ from 22,896 of 23,040")
    twin = json.loads((bench / "twin_witness" / "record_comparison.json").read_text(encoding="utf-8"))
    if len(twin["pairs"]) != 576 or any(pair["class"] != "identical" for pair in twin["pairs"]):
        errors.append("benchmark twin-witness pairs are not 576 identical pairs")
    units = []
    for path in sorted((bench / "default_profile" / "by_arm").glob("*/default_comparison.json")):
        units.extend(json.loads(path.read_text(encoding="utf-8")))
    if len(units) != 288 or not all(unit["identical"] for unit in units):
        errors.append("benchmark default-profile units are not 288 identical units")
    surface = json.loads((bench / "aggregate" / "surface_level_summary.json").read_text(encoding="utf-8"))
    divergent = sum(level["record_surface_divergent_pairs"] for level in surface["levels"])
    outcome_divergent = sum(level["outcome_divergent_pairs"] for level in surface["levels"])
    if divergent != 432 or outcome_divergent != 0:
        errors.append(f"benchmark surface divergence differs: {divergent} record, {outcome_divergent} outcome")
    if sha256_file(bench / "seed_stability" / "Data_S1_seed_stability.csv") != DATA_S1_SHA256:
        errors.append("benchmark Data S1 is not the published Data S1")
    return {"pairs": pairs, "pools": len(pools), "exporter_outputs": len(exporter_files),
            "captures": len(captures), "twin_pairs": len(twin["pairs"]), "default_units": len(units)}


RAW_LIST_PREFIX = "confirmatory_run/full_run/attempt22_full_r3_single_revision_relaunch2/raw/"


RAW_OUTPUTS = 864
RAW_SHIPPED = {"engine_records": 288, "exporter_records": 576}


def check_raw_output_bindings(root: Path, errors: list[str]) -> dict:
    """The shipped raw Suricata and exporter outputs and the run's raw-file list match one to one.

    Three counts are checked separately: the valid lines of the list, the distinct targets that they name (a target
    named again is an error at the line where it is read, whatever its digest), and the one-to-one match between the
    listed targets and the shipped files (every shipped file is listed with its digest, and every listed target is
    shipped).
    """
    bench = root / "results" / BENCHMARK_NAME
    listed: dict[str, str] = {}
    valid_lines = 0
    raw_list = (bench / "run_record" / "RAW_HASHES.sha256").read_text(encoding="utf-8").splitlines()
    for line_no, line in enumerate(raw_list, 1):
        digest, separator, name = line.partition("  ")
        if not separator or not re.fullmatch(r"[0-9a-f]{64}", digest) or not name.startswith(RAW_LIST_PREFIX):
            errors.append(f"RAW_HASHES.sha256:{line_no}: not a relative entry of the confirmatory run")
            continue
        valid_lines += 1
        target = name[len(RAW_LIST_PREFIX):]
        if target in listed:
            errors.append(f"RAW_HASHES.sha256:{line_no}: duplicate target {target}")
            continue
        listed[target] = digest
    if valid_lines != RAW_OUTPUTS:
        errors.append(f"RAW_HASHES.sha256 has {valid_lines} valid lines, not {RAW_OUTPUTS}")
    if len(listed) != RAW_OUTPUTS:
        errors.append(f"RAW_HASHES.sha256 names {len(listed)} distinct targets, not {RAW_OUTPUTS}")
    shipped = {folder: 0 for folder in RAW_SHIPPED}
    seen: set[str] = set()
    matched = 0
    for folder in RAW_SHIPPED:
        for path in sorted((bench / folder).rglob("*")):
            if not path.is_file():
                continue
            name = path.relative_to(bench / folder).as_posix()
            shipped[folder] += 1
            if name in seen:
                errors.append(f"{folder}/{name} is shipped twice")
                continue
            seen.add(name)
            if name not in listed:
                errors.append(f"{folder}/{name} is not listed in RAW_HASHES.sha256")
            elif listed[name] != sha256_file(path):
                errors.append(f"{folder}/{name} does not equal its RAW_HASHES.sha256 entry")
            else:
                matched += 1
    unshipped = sorted(set(listed) - seen)
    for name in unshipped[:10]:
        errors.append(f"RAW_HASHES.sha256 target is not shipped: {name}")
    if len(unshipped) > 10:
        errors.append(f"RAW_HASHES.sha256: {len(unshipped) - 10} more targets are not shipped")
    if shipped != RAW_SHIPPED:
        errors.append(f"raw outputs shipped are not {RAW_SHIPPED}: {shipped}")
    if matched != RAW_OUTPUTS:
        errors.append(f"{matched} shipped raw outputs match their entries one to one, not {RAW_OUTPUTS}")
    return {**shipped, "valid_lines": valid_lines, "distinct_targets": len(listed), "one_to_one": matched}


def check_inventories(root: Path, errors: list[str]) -> tuple[int, int, int]:
    """SHA256SUMS lists every package file once and matches; public copies and adapted files match their record."""
    listed: dict[str, str] = {}
    for line_no, line in enumerate((root / "SHA256SUMS").read_text(encoding="utf-8").splitlines(), 1):
        if not line.strip():
            continue
        digest, separator, name = line.partition("  ")
        if not separator or not re.fullmatch(r"[0-9a-f]{64}", digest):
            errors.append(f"SHA256SUMS:{line_no}: unparseable line")
            continue
        if name in listed:
            errors.append(f"SHA256SUMS:{line_no}: duplicate entry {name}")
        listed[name] = digest
    expected = {
        path.relative_to(root).as_posix()
        for path in root.rglob("*")
        if is_package_file(path, root) and path.relative_to(root).as_posix() != "SHA256SUMS"
    }
    for name in sorted(expected - set(listed)):
        errors.append(f"file missing from SHA256SUMS: {name}")
    for name in sorted(set(listed) - expected):
        errors.append(f"SHA256SUMS entry absent from package: {name}")
    for name, digest in sorted(listed.items()):
        path = root / name
        if path.is_file() and sha256_file(path) != digest:
            errors.append(f"SHA256SUMS digest mismatch: {name}")
    sanitization = json.loads((root / "SANITIZATION_MANIFEST.json").read_text(encoding="utf-8"))
    adapted = sanitization.get("adapted_files", [])
    for entry in sanitization["entries"] + adapted:
        path = root / entry["path"]
        if not path.is_file() or sha256_file(path) != entry["public_sha256"]:
            errors.append(f"SANITIZATION_MANIFEST entry does not match: {entry['path']}")
    return len(listed), len(sanitization["entries"]), len(adapted)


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
        root / "code" / "archive" / "README.md",
        root
        / "code"
        / "archive"
        / "strict_temporal_exposure_uncertainty_pipeline_locked_20260717.py",
        root / "code" / "strict_temporal_exposure_uncertainty_pipeline.py",
        root / "code" / "major_trigger_closure.py",
        root / "code" / "reviewer_major_round2.py",
        root / "code" / "reviewer_sensitivity_pipeline.py",
        root / "code" / "topk_tie_audit.py",
        root / "code" / "onehot_xgboost_sensitivity.py",
        root / "code" / "make_corrected_figures.py",
        root / "code" / "update_public_manifest.py",
        root / "code" / "ait_controlled_benchmark" / "README.md",
        root / "code" / "ait_controlled_benchmark" / "src" / "linkage_preflight.py",
        root / "code" / "ait_controlled_benchmark" / "src" / "run_factor_sweep.py",
        root / "code" / "ait_controlled_benchmark" / "src" / "summarize_results.py",
        root / "code" / "ait_controlled_benchmark" / "src" / "validate_results.py",
        root / "code" / "ait_controlled_benchmark" / "src" / "audit_leakage_circularity.py",
        root / "code" / "ait_controlled_benchmark" / "src" / "compare_deterministic_rerun.py",
        root / "code" / "ait_controlled_benchmark" / "tests" / "test_matching.py",
        root / "data" / "ait_controlled_benchmark" / "README.md",
        root / "requirements-model.lock.txt",
        results / "current_host_locked_reproduction.json",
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
        results / "reviewer_sensitivity_results.json",
        results / "topk_tie_audit.json",
        results / "onehot_xgboost_sensitivity_results.json",
        results / "onehot_xgboost_sensitivity_metrics.csv",
        results / "ait_controlled_benchmark" / "RESULT_SUMMARY.md",
        results / "ait_controlled_benchmark" / "reference_feasibility.csv",
        results / "ait_controlled_benchmark" / "baseline_metrics.csv",
        results / "ait_controlled_benchmark" / "baseline_bootstrap_ci.csv",
        results / "ait_controlled_benchmark" / "factor_seed_summary.csv",
        results / "ait_controlled_benchmark" / "reuse_x_window_summary.csv",
        results / "ait_controlled_benchmark" / "validation" / "independent_recompute_report.json",
        results / "ait_controlled_benchmark" / "validation" / "deterministic_rerun_report.json",
        results / "ait_controlled_benchmark" / "validation" / "leakage_circularity_audit.json",
        results / "PUBLIC_MANIFEST.json",
        root / "SHA256SUMS",
        root / "SANITIZATION_MANIFEST.json",
        root / "code" / BENCHMARK_NAME / "README.md",
        root / "code" / BENCHMARK_NAME / "generator" / "generate_full_r3.py",
        root / "code" / BENCHMARK_NAME / "analysis" / "analyze_full_r3.py",
        root / "code" / BENCHMARK_NAME / "validation" / "validate_full_r3_independent.py",
        root / "code" / BENCHMARK_NAME / "figures" / "plot_observability_contract_outcomes.py",
        root / "data" / BENCHMARK_NAME / "README.md",
        root / "data" / BENCHMARK_NAME / "config" / "full_r3_execution_relaunch2.json",
        root / "data" / BENCHMARK_NAME / "protocols" / "matched_coverage_protocol.md",
        results / BENCHMARK_NAME / "RESULT_SUMMARY.md",
        results / BENCHMARK_NAME / "aggregate" / "endpoint_summary.json",
        results / BENCHMARK_NAME / "aggregate" / "surface_level_summary.json",
        results / BENCHMARK_NAME / "run_record" / "RUN_PROVENANCE.json",
        results / BENCHMARK_NAME / "membership_rederivation" / "label.json",
        results / BENCHMARK_NAME / "seed_stability" / "Data_S1_seed_stability.csv",
        results / BENCHMARK_NAME / "twin_witness" / "record_comparison.json",
    ]
    for path in required:
        if not path.is_file():
            errors.append(f"missing required file: {path.relative_to(root)}")

    if errors:
        print("\n".join(f"FAIL: {item}" for item in errors))
        return 1

    citation_text = (root / "CITATION.cff").read_text(encoding="utf-8")
    expected_citation_title = (
        'title: "Silent Mixed-Record Linkage in Network Security Telemetry: '
        'Packet-Truth Evaluation of Flow and Alert Correlation Under '
        'Observability Contracts"'
    )
    if expected_citation_title not in citation_text:
        errors.append("CITATION.cff title is not aligned with the manuscript")

    rerun_scripts = [
        root / "code" / "strict_temporal_exposure_uncertainty_pipeline.py",
        root / "code" / "major_trigger_closure.py",
        root / "code" / "reviewer_major_round2.py",
        root / "code" / "reviewer_sensitivity_pipeline.py",
        root / "code" / "topk_tie_audit.py",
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
    current_host_json = json.loads(
        (results / "current_host_locked_reproduction.json").read_text(encoding="utf-8")
    )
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
    reviewer_sensitivity_json = json.loads(
        (results / "reviewer_sensitivity_results.json").read_text(encoding="utf-8")
    )
    tie_json = json.loads(
        (results / "topk_tie_audit.json").read_text(encoding="utf-8")
    )
    ait_validation_dir = results / "ait_controlled_benchmark" / "validation"
    ait_recompute_json = json.loads(
        (ait_validation_dir / "independent_recompute_report.json").read_text(
            encoding="utf-8"
        )
    )
    ait_rerun_json = json.loads(
        (ait_validation_dir / "deterministic_rerun_report.json").read_text(
            encoding="utf-8"
        )
    )
    ait_circularity_json = json.loads(
        (ait_validation_dir / "leakage_circularity_audit.json").read_text(
            encoding="utf-8"
        )
    )
    all_keys = (
        set(flatten_keys(public_json))
        | set(flatten_keys(current_host_json))
        | set(flatten_keys(closure_json))
        | set(flatten_keys(round2_json))
        | set(flatten_keys(onehot_json))
        | set(flatten_keys(reviewer_sensitivity_json))
        | set(flatten_keys(tie_json))
        | set(flatten_keys(ait_recompute_json))
        | set(flatten_keys(ait_rerun_json))
        | set(flatten_keys(ait_circularity_json))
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

    archived_locked_script = (
        root
        / "code"
        / "archive"
        / "strict_temporal_exposure_uncertainty_pipeline_locked_20260717.py"
    )
    archived_locked_sha256, _ = manifest_identity(archived_locked_script)
    current_provenance = current_host_json.get("provenance", {})
    current_target = current_host_json.get("target_acceptance", {})
    current_metrics = current_host_json.get("metrics", {})
    current_rolling = current_metrics.get("rolling_origin_average_precision", {})
    if archived_locked_sha256 != (
        "94742674c8e5a5757a65879b5a540bd5885520aa395d21e36386d12a5cb3a20e"
    ):
        errors.append("archived locked script identity failed")
    if (
        current_provenance.get("locked_script_sha256") != archived_locked_sha256
        or current_provenance.get("target_positive_rows") != 1233
        or current_provenance.get("test_rows") != 209826
        or current_provenance.get("test_positives") != 200
        or current_provenance.get("group_overlap") != 0
        or not current_provenance.get("strict_temporal_order")
        or current_target.get("tolerance_positive_rows")
        != {"0": 1213, "30": 1233, "60": 1233, "300": 1233}
        or not current_target.get("released_set_comparison_scope", {}).get(
            "thirty_second_upper_bound_set_identity"
        )
        or abs(
            current_metrics.get("primary_24_field_average_precision", 0.0)
            - 0.5544703157128473
        )
        > 1e-12
        or abs(current_rolling.get("fold_1", 0.0) - 0.6806052652360635)
        > 1e-12
        or abs(current_rolling.get("fold_2", 0.0) - 0.6294241062093112)
        > 1e-12
        or abs(current_rolling.get("fold_3", 0.0) - 0.5544703157128473)
        > 1e-12
    ):
        errors.append("current-host locked reproduction invariant failed")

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

    reviewer_provenance = reviewer_sensitivity_json.get("provenance", {})
    reviewer_group_test = reviewer_sensitivity_json.get("group_size_audit", {}).get(
        "test", {}
    )
    reviewer_models = {
        row.get("analysis"): row
        for row in reviewer_sensitivity_json.get("model_sensitivities", [])
    }
    if (
        reviewer_provenance.get("canonical_target_positive_rows") != 1233
        or reviewer_provenance.get("canonical_split_test_rows") != 209826
        or reviewer_provenance.get("canonical_split_test_positives") != 200
        or reviewer_group_test.get("groups") != 209444
        or reviewer_group_test.get("maximum_rows_per_group") != 3
    ):
        errors.append("reviewer-sensitivity target, split, or group invariant failed")
    reviewer_expected = {
        "xgboost_direct_outcome_excluded_balanced": (0.5299396823410899, 0.68),
        "onehot_linear_balanced": (0.011838744984669162, 0.08),
        "xgboost_direct_outcome_excluded_nonzero_id_only": (
            0.5566248010547111,
            0.68,
        ),
    }
    for analysis, (expected_ap, expected_p100) in reviewer_expected.items():
        row = reviewer_models.get(analysis, {})
        if (
            abs(row.get("row_average_precision", 0.0) - expected_ap) > 1e-12
            or abs(row.get("top100_precision", 0.0) - expected_p100) > 1e-12
        ):
            errors.append(f"reviewer-sensitivity metric invariant failed: {analysis}")
    permutation = reviewer_sensitivity_json.get("fixed_score_label_permutation", {})
    permutation_interval = permutation.get("null_percentile_95", [])
    if (
        permutation.get("repetitions") != 500
        or len(permutation_interval) != 2
        or abs(permutation_interval[0] - 0.0008596084825148372) > 1e-12
        or abs(permutation_interval[1] - 0.0012563822592652637) > 1e-12
    ):
        errors.append("fixed-score permutation invariant failed")
    bootstrap_expected = {
        "10": (0.0044708970126988885, 0.08801843167804696),
        "20": (-0.026377810137202997, 0.12014634154613808),
        "40": (-0.027730643322031772, 0.11873962394102099),
        "80": (-0.022836921644905177, 0.111901923871959),
    }
    bootstrap = reviewer_sensitivity_json.get("bootstrap_block_count_sensitivity", {})
    for blocks, expected in bootstrap_expected.items():
        interval = bootstrap.get(blocks, {}).get(
            "paired_ap_difference_no_outcome_minus_hard_proxy", {}
        ).get("percentile_95", [])
        if (
            len(interval) != 2
            or abs(interval[0] - expected[0]) > 1e-12
            or abs(interval[1] - expected[1]) > 1e-12
        ):
            errors.append(f"bootstrap block-count invariant failed: {blocks}")
    tie_records = {
        (row.get("feature_set"), int(row.get("budget", -1))): row
        for row in tie_json.get("records", [])
    }
    reference_ties_clean = all(
        not tie_records.get(("no_outcome", budget), {}).get("boundary_splits_tie", True)
        for budget in (50, 100, 250, 500, 1000)
    )
    exposure_500 = tie_records.get(("hard_proxy", 500), {})
    if (
        len(tie_records) != 10
        or not reference_ties_clean
        or exposure_500.get("groups_equal_boundary_score") != 16
        or not exposure_500.get("boundary_splits_tie")
        or exposure_500.get("tie_agnostic_precision_range") != [0.296, 0.296]
    ):
        errors.append("fixed-budget score-tie invariant failed")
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
        if not path.is_file() or ".git" in path.relative_to(root).parts:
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
            # The constructed benchmark keeps the process time stamps of its frozen run
            # records; they are not operational telemetry, so the rule is scoped out there.
            if timestamp_pattern.search(text) and not in_benchmark(path.relative_to(root)):
                errors.append(f"absolute timestamp field in {path.relative_to(root)}")

    data_csv = [path for path in (root / "data").rglob("*.csv")]
    if data_csv:
        errors.extend(f"row-like data file present: {path.relative_to(root)}" for path in data_csv)

    raw_suffixes = {".zip", ".gz", ".jsonl", ".parquet", ".xlsx"}
    raw_like = [
        path
        for path in root.rglob("*")
        if path.is_file() and ".git" not in path.parts and path.suffix.lower() in raw_suffixes
    ]
    if raw_like:
        errors.extend(
            f"raw or row-level artifact present: {path.relative_to(root)}"
            for path in raw_like
        )

    with (results / "ait_controlled_benchmark" / "reference_feasibility.csv").open(
        encoding="utf-8", newline=""
    ) as handle:
        feasibility_rows = list(csv.DictReader(handle))
    pooled_feasibility = next(
        (row for row in feasibility_rows if row["scenario"] == "POOLED"), None
    )
    if (
        len(feasibility_rows) != 9
        or pooled_feasibility is None
        or int(pooled_feasibility["eligible_alerts"]) != 306635
        or int(pooled_feasibility["unique_exact"]) != 133248
        or int(pooled_feasibility["ambiguous_exact"]) != 41274
        or int(pooled_feasibility["zero_candidate"]) != 132113
        or abs(float(pooled_feasibility["unique_reference_coverage"]) - 0.4345) > 1e-12
    ):
        errors.append("AIT reference-feasibility invariant failed")
    if (
        ait_recompute_json.get("status") != "PASS"
        or ait_recompute_json.get("metric_formula_rows_recomputed") != 8136
        or ait_recompute_json.get("failure_count") != 0
        or ait_rerun_json.get("status") != "PASS"
        or len(ait_rerun_json.get("comparisons", {})) != 9
        or not all(
            item.get("equal") for item in ait_rerun_json.get("comparisons", {}).values()
        )
        or ait_circularity_json.get("status") != "PASS_WITH_DECLARED_LIMITATION"
    ):
        errors.append("AIT validation-evidence invariant failed")

    manifest = json.loads((results / "PUBLIC_MANIFEST.json").read_text(encoding="utf-8"))
    if manifest.get("text_identity") != (
        "SHA-256 and byte counts describe the stored bytes; .gitattributes "
        "declares * -text, so every checkout reproduces them"
    ):
        errors.append("manifest text-identity rule missing or unsupported")
    listed_paths = {entry["path"] for entry in manifest["files"]}
    actual_paths = {
        path.relative_to(root).as_posix()
        for path in root.rglob("*")
        if is_package_file(path, root)
        and path.relative_to(root).as_posix() not in {"results/PUBLIC_MANIFEST.json", "SHA256SUMS"}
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

    gitattributes = (root / ".gitattributes").read_text(encoding="utf-8").split()
    if gitattributes[:2] != ["*", "-text"]:
        errors.append(".gitattributes must declare * -text")
    benchmark = check_observability_benchmark(root, errors)
    raw_bound = check_raw_output_bindings(root, errors)
    sums_entries, projected, adapted = check_inventories(root, errors)

    if errors:
        for item in errors:
            print(f"FAIL: {item}")
        return 1
    print(
        "PASS: corrected aggregate package; "
        f"metrics={len(metric_json)} topk={len(topk_json)} "
        f"round2_metrics={len(round2_metric_json)} "
        f"onehot_metrics={len(onehot_metric_csv)} "
        f"reviewer_models={len(reviewer_models)} tie_records={len(tie_records)} "
        f"ait_feasibility_rows={len(feasibility_rows)} "
        f"manifest_files={len(manifest['files'])} sha256sums={sums_entries} "
        f"projected={projected} adapted={adapted} benchmark={benchmark} raw_outputs_bound={raw_bound}"
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
