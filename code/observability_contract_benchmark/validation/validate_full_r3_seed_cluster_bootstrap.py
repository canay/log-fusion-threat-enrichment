"""Independently validate the completed full-r3 seed-cluster bootstrap."""

from __future__ import annotations

import argparse
import hashlib
import json
import math
import os
import platform
import random
import sys
from collections import defaultdict
from pathlib import Path
from typing import Any, Iterable


LABEL = b"full-r3-seed-cluster-bootstrap-v1"
UNSAFE = {"UNIQUE_WRONG", "UNIQUE_MIXED"}
ACCEPTED = {"UNIQUE_CORRECT", "UNIQUE_WRONG", "UNIQUE_MIXED"}
ENDPOINT_METRICS = {
    "unsafe_acceptance_all": ("unsafe_n", "n"),
    "correct_singleton_coverage_resolvable": ("correct_n", "resolvable_n"),
    "unsafe_among_accepted": ("unsafe_n", "accepted_n"),
}
SURFACE_METRICS = {
    "record_surface_divergence_rate": ("record_surface_divergent_n", "n"),
    "outcome_divergence_rate": ("outcome_divergent_n", "n"),
}


def long_io_path(path: Path) -> Path:
    """Return a Windows extended path so 260+ character files remain visible."""
    absolute = os.path.abspath(str(path))
    if os.name == "nt" and not absolute.startswith("\\\\?\\"):
        return Path("\\\\?\\" + absolute)
    return Path(absolute)


def sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with long_io_path(path).open("rb") as handle:
        for block in iter(lambda: handle.read(1024 * 1024), b""):
            digest.update(block)
    return digest.hexdigest().upper()


def type7(values: list[float], quantile: float) -> float:
    ordered = sorted(values)
    index = (len(ordered) - 1) * quantile
    lower = math.floor(index)
    upper = math.ceil(index)
    fraction = index - lower
    return ordered[lower] + fraction * (ordered[upper] - ordered[lower])


def resample_plan(config_bytes: bytes, seed_count: int, replicates: int) -> tuple[int, str, list[list[int]], str]:
    material = hashlib.sha256(config_bytes + b"\n" + LABEL).hexdigest().upper()
    rng_seed = int(material[:16], 16)
    rng = random.Random(rng_seed)
    rows = [[rng.randrange(seed_count) for _ in range(seed_count)] for _ in range(replicates)]
    digest = hashlib.sha256()
    for row in rows:
        digest.update(bytes(row))
    return rng_seed, material, rows, digest.hexdigest().upper()


def close_number(actual: Any, expected: Any, label: str) -> None:
    if actual is None or expected is None:
        if actual is not None or expected is not None:
            raise RuntimeError(f"Null mismatch for {label}: {actual!r} != {expected!r}")
        return
    if not math.isclose(float(actual), float(expected), rel_tol=0.0, abs_tol=1e-15):
        raise RuntimeError(f"Numeric mismatch for {label}: {actual!r} != {expected!r}")


def expected_metric(per_seed: list[dict[str, int]], plan: list[list[int]], numerator: str, denominator: str) -> dict[str, Any]:
    observed_num = sum(row[numerator] for row in per_seed)
    observed_den = sum(row[denominator] for row in per_seed)
    values: list[float] = []
    undefined = 0
    for indices in plan:
        num = sum(per_seed[index][numerator] for index in indices)
        den = sum(per_seed[index][denominator] for index in indices)
        if den == 0:
            undefined += 1
        else:
            values.append(num / den)
    return {
        "observed_numerator": observed_num,
        "observed_denominator": observed_den,
        "observed_rate": observed_num / observed_den if observed_den else None,
        "interval_lower_2_5": type7(values, 0.025) if values else None,
        "interval_upper_97_5": type7(values, 0.975) if values else None,
        "effective_replicates": len(values),
        "undefined_replicates": undefined,
    }


def compare_metric(actual: dict[str, Any], expected: dict[str, Any], label: str) -> None:
    for key in ("observed_numerator", "observed_denominator", "effective_replicates", "undefined_replicates"):
        if actual[key] != expected[key]:
            raise RuntimeError(f"Count mismatch for {label}.{key}: {actual[key]} != {expected[key]}")
    for key in ("observed_rate", "interval_lower_2_5", "interval_upper_97_5"):
        close_number(actual[key], expected[key], f"{label}.{key}")


def verify_output_hashes(analysis: Path) -> dict[str, int]:
    manifest = json.loads((analysis / "OUTPUT_HASHES.json").read_text(encoding="utf-8"))
    missing: list[str] = []
    mismatch: list[str] = []
    for relative, expected in manifest.items():
        path = analysis / Path(relative)
        if not long_io_path(path).is_file():
            missing.append(relative)
        elif sha256_file(path) != str(expected).upper():
            mismatch.append(relative)
    if missing or mismatch:
        raise RuntimeError(f"Frozen output hash failure missing={missing[:3]} mismatch={mismatch[:3]}")
    return {"entries": len(manifest), "missing": 0, "mismatch": 0}


def verify_raw_hashes(run_root: Path) -> dict[str, int]:
    manifest = run_root / "RAW_HASHES.sha256"
    marker = "/attempt22_full_r3_single_revision_relaunch2/"
    missing: list[str] = []
    mismatch: list[str] = []
    max_length = 0
    count = 0
    for line in manifest.read_text(encoding="utf-8").splitlines():
        if not line.strip():
            continue
        expected, remote = line.split(maxsplit=1)
        if marker not in remote:
            raise RuntimeError(f"Raw manifest marker absent: {remote}")
        relative = remote.split(marker, 1)[1]
        path = run_root / Path(relative)
        max_length = max(max_length, len(os.path.abspath(str(path))))
        if not long_io_path(path).is_file():
            missing.append(relative)
        elif sha256_file(path) != expected.upper():
            mismatch.append(relative)
        count += 1
    if missing or mismatch:
        raise RuntimeError(f"Frozen raw hash failure missing={missing[:3]} mismatch={mismatch[:3]}")
    return {"entries": count, "missing": 0, "mismatch": 0, "maximum_local_path_length": max_length}


def verify_protected(project: Path, experiment: Path) -> dict[str, str]:
    expected = {
        project / "<earlier-manuscript>/main.tex": "1EA25FF65F7DC7187531ABFCB01A7C1EC416FFB955E8DC3771B72BDB1E376EB8",
        project / "<earlier-manuscript>/main.pdf": "168CC437E8AEEBCC5EE971F9585A825DB2A972B7BD908ABCE604EA4AC82EACF0",
        experiment / "analysis/full_r3_attempt22_relaunch2/INDEPENDENT_VALIDATION_POST_ADJUDICATION_20260828.json": "ED4AE0EA22327BF64F8AC7253B20A9CC69905169979C17D1A5783EA2E06F0760",
        experiment / "analysis_support/post_adjudication_gate_alias/FULL_R3_GATE.json": "27402A548F604D8DE32C5C2D23D4575AEE2B8857FDC004AB6E62EEB19C58BDBA",
        experiment / "analysis_support/post_adjudication_gate_alias/ANALYSIS_PROVENANCE.json": "A6E29D689E9D20646DDB3C747A64987D1D9D0782FF7B60801E0F295BA278DA82",
        experiment / "analysis_support/post_adjudication_gate_alias/INDEPENDENT_VALIDATION.json": "ED4AE0EA22327BF64F8AC7253B20A9CC69905169979C17D1A5783EA2E06F0760",
    }
    actual: dict[str, str] = {}
    for path, wanted in expected.items():
        observed = sha256_file(path)
        if observed != wanted:
            raise RuntimeError(f"Protected artifact drift: {path} {observed} != {wanted}")
        actual[str(path.relative_to(project)).replace("\\", "/")] = observed
    return actual


def validate(args: argparse.Namespace) -> dict[str, Any]:
    if args.validation_output.exists():
        raise RuntimeError(f"Refusing to overwrite validation: {args.validation_output}")
    report = json.loads(args.bootstrap.read_text(encoding="utf-8"))
    config_bytes = args.config.read_bytes()
    config = json.loads(config_bytes.decode("utf-8"))
    decisions = json.loads(args.decisions.read_text(encoding="utf-8"))
    frozen_endpoints = json.loads(args.endpoint_summary.read_text(encoding="utf-8"))
    frozen_surface = json.loads(args.surface_summary.read_text(encoding="utf-8"))
    seeds = [int(value) for value in config["seeds"]]
    replicates = int(config["seed_cluster_bootstrap_replicates"])
    rng_seed, material_sha, plan, plan_sha = resample_plan(config_bytes, len(seeds), replicates)
    if report["rng_seed"] != rng_seed or report["rng_seed_material_sha256"] != material_sha:
        raise RuntimeError("RNG seed derivation mismatch")
    if report["resample_plan_sha256"] != plan_sha:
        raise RuntimeError("Resample plan digest mismatch")

    grouped: dict[tuple[str, str, str, str, int], list[dict[str, Any]]] = defaultdict(list)
    for row in decisions:
        grouped[(row["arm"], row["rule"], row["threat_engine"], row["traffic_pipeline"], int(row["seed"]))].append(row)
    frozen_by_key = {(row["arm"], row["rule"], row["threat_engine"], row["traffic_pipeline"]): row for row in frozen_endpoints}
    output_by_key = {(row["arm"], row["rule"], row["threat_engine"], row["traffic_pipeline"]): row for row in report["endpoint_cells"]}
    if set(output_by_key) != set(frozen_by_key) or len(output_by_key) != 192:
        raise RuntimeError("Endpoint cell key surface mismatch")
    null_coverage = 0
    null_unsafe_accepted = 0
    endpoint_metric_instances = 0
    for key in sorted(frozen_by_key):
        per_seed: list[dict[str, int]] = []
        for seed in seeds:
            rows = grouped[key + (seed,)]
            per_seed.append({
                "seed": seed,
                "n": len(rows),
                "unsafe_n": sum(row["outcome"] in UNSAFE for row in rows),
                "accepted_n": sum(row["outcome"] in ACCEPTED for row in rows),
                "correct_n": sum(row["outcome"] == "UNIQUE_CORRECT" and bool(row["resolvable"]) for row in rows),
                "resolvable_n": sum(bool(row["resolvable"]) for row in rows),
            })
        output_cell = output_by_key[key]
        if output_cell["per_seed_exact"] != per_seed:
            raise RuntimeError(f"Per-seed endpoint count mismatch: {key}")
        for metric, (numerator, denominator) in ENDPOINT_METRICS.items():
            endpoint_metric_instances += 1
            expected = expected_metric(per_seed, plan, numerator, denominator)
            actual = output_cell["metrics"][metric]
            compare_metric(actual, expected, f"endpoint.{key}.{metric}")
            close_number(actual["observed_rate"], frozen_by_key[key][metric], f"frozen_endpoint.{key}.{metric}")
            if metric == "correct_singleton_coverage_resolvable" and actual["observed_rate"] is None:
                null_coverage += 1
            if metric == "unsafe_among_accepted" and actual["observed_rate"] is None:
                null_unsafe_accepted += 1
            if actual["effective_replicates"] + actual["undefined_replicates"] != replicates:
                raise RuntimeError(f"Replicate accounting mismatch: {key} {metric}")

    pair_grouped: dict[tuple[str, str, int], list[dict[str, Any]]] = defaultdict(list)
    for row in frozen_surface["pair_rows"]:
        pair_grouped[(row["arm"], row["surface_level"], int(row["seed"]))].append(row)
    frozen_surface_by_key = {(row["arm"], row["surface_level"]): row for row in frozen_surface["levels"]}
    output_surface_by_key = {(row["arm"], row["surface_level"]): row for row in report["surface_cells"]}
    if set(output_surface_by_key) != set(frozen_surface_by_key) or len(output_surface_by_key) != 8:
        raise RuntimeError("Surface cell key mismatch")
    surface_metric_instances = 0
    for key in sorted(frozen_surface_by_key):
        per_seed = []
        for seed in seeds:
            rows = pair_grouped[key + (seed,)]
            per_seed.append({
                "seed": seed,
                "n": len(rows),
                "record_surface_divergent_n": sum(bool(row["record_surface_divergent"]) for row in rows),
                "outcome_divergent_n": sum(bool(row["outcome_divergent"]) for row in rows),
            })
        output_cell = output_surface_by_key[key]
        if output_cell["per_seed_exact"] != per_seed:
            raise RuntimeError(f"Per-seed surface count mismatch: {key}")
        for metric, (numerator, denominator) in SURFACE_METRICS.items():
            surface_metric_instances += 1
            expected = expected_metric(per_seed, plan, numerator, denominator)
            actual = output_cell["metrics"][metric]
            compare_metric(actual, expected, f"surface.{key}.{metric}")
            close_number(actual["observed_rate"], frozen_surface_by_key[key][metric], f"frozen_surface.{key}.{metric}")
            if actual["effective_replicates"] + actual["undefined_replicates"] != replicates:
                raise RuntimeError(f"Surface replicate accounting mismatch: {key} {metric}")

    if null_coverage != 48 or null_unsafe_accepted != 32:
        raise RuntimeError(f"Whole-cell null count mismatch: coverage={null_coverage} unsafe={null_unsafe_accepted}")
    if endpoint_metric_instances != 576 or surface_metric_instances != 16:
        raise RuntimeError("Metric instance count mismatch")
    if not (report["descriptive_only"] and not report["confirmatory_inference_changed"] and not report["manuscript_evidence"]):
        raise RuntimeError("Scientific-boundary flags changed")
    for key in ("python_implementation", "python_version", "platform", "python_executable_basename"):
        if not report.get(key):
            raise RuntimeError(f"Missing runtime metadata: {key}")
    expected_inputs = {
        "config_sha256": sha256_file(args.config),
        "plan_sha256": sha256_file(args.plan),
        "decisions_sha256": sha256_file(args.decisions),
        "endpoint_summary_sha256": sha256_file(args.endpoint_summary),
        "surface_summary_sha256": sha256_file(args.surface_summary),
        "generator_sha256": sha256_file(args.generator),
    }
    if report["inputs"] != expected_inputs:
        raise RuntimeError("Bootstrap input hash binding mismatch")

    result = {
        "status": "PASS",
        "scope": "independent_full_r3_seed_cluster_bootstrap_validation",
        "bootstrap_sha256": sha256_file(args.bootstrap),
        "bootstrap_bytes": args.bootstrap.stat().st_size,
        "replicates": replicates,
        "seed_clusters": len(seeds),
        "rng_seed": rng_seed,
        "rng_seed_material_sha256": material_sha,
        "resample_plan_sha256": plan_sha,
        "endpoint_cells": len(output_by_key),
        "endpoint_metric_instances": endpoint_metric_instances,
        "surface_cells": len(output_surface_by_key),
        "surface_metric_instances": surface_metric_instances,
        "whole_cell_nulls": {
            "correct_singleton_coverage_resolvable": null_coverage,
            "unsafe_among_accepted": null_unsafe_accepted,
        },
        "runtime_boundary": {
            "validator_python_implementation": platform.python_implementation(),
            "validator_python_version": platform.python_version(),
            "validator_platform": platform.platform(),
            "validator_executable_basename": Path(sys.executable).name,
            "reported_python_implementation": report["python_implementation"],
            "reported_python_version": report["python_version"],
            "reported_platform": report["platform"],
            "reported_executable_basename": report["python_executable_basename"],
        },
        "scientific_boundary": {
            "descriptive_only": report["descriptive_only"],
            "confirmatory_inference_changed": report["confirmatory_inference_changed"],
            "manuscript_evidence": report["manuscript_evidence"],
        },
        "frozen_output_hashes": verify_output_hashes(args.analysis),
        "frozen_raw_hashes": verify_raw_hashes(args.run_root),
        "protected_hashes": verify_protected(args.project, args.experiment),
        "metadata": {
            "date_time": args.date_time,


            "operation_id": args.operation_id,
        },
    }
    args.validation_output.write_text(json.dumps(result, indent=2, sort_keys=True) + "\n", encoding="utf-8", newline="\n")
    return result


def main(argv: Iterable[str] | None = None) -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--project", type=Path, required=True)
    parser.add_argument("--experiment", type=Path, required=True)
    parser.add_argument("--analysis", type=Path, required=True)
    parser.add_argument("--run-root", type=Path, required=True)
    parser.add_argument("--config", type=Path, required=True)
    parser.add_argument("--plan", type=Path, required=True)
    parser.add_argument("--decisions", type=Path, required=True)
    parser.add_argument("--endpoint-summary", type=Path, required=True)
    parser.add_argument("--surface-summary", type=Path, required=True)
    parser.add_argument("--generator", type=Path, required=True)
    parser.add_argument("--bootstrap", type=Path, required=True)
    parser.add_argument("--validation-output", type=Path, required=True)
    parser.add_argument("--date-time", required=True)
    parser.add_argument("--operation-id", required=True)
    args = parser.parse_args(list(argv) if argv is not None else None)
    result = validate(args)
    print(json.dumps({
        "status": result["status"],
        "bootstrap_sha256": result["bootstrap_sha256"],
        "endpoint_metric_instances": result["endpoint_metric_instances"],
        "surface_metric_instances": result["surface_metric_instances"],
        "whole_cell_nulls": result["whole_cell_nulls"],
        "raw_entries": result["frozen_raw_hashes"]["entries"],
        "output_entries": result["frozen_output_hashes"]["entries"],
    }, indent=2, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
