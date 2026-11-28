"""Complete the preregistered descriptive seed-cluster bootstrap."""

from __future__ import annotations

import argparse
import hashlib
import json
import math
import platform
import random
import sys
from collections import defaultdict
from pathlib import Path
from typing import Any, Iterable


UNSAFE = {"UNIQUE_WRONG", "UNIQUE_MIXED"}
ACCEPTED = {"UNIQUE_CORRECT", "UNIQUE_WRONG", "UNIQUE_MIXED"}
LABEL = b"full-r3-seed-cluster-bootstrap-v1"


def sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for block in iter(lambda: handle.read(1024 * 1024), b""):
            digest.update(block)
    return digest.hexdigest().upper()


def percentile_type7(values: list[float], quantile: float) -> float:
    if not values:
        raise ValueError("Cannot compute a percentile of zero values")
    ordered = sorted(values)
    if len(ordered) == 1:
        return ordered[0]
    index = (len(ordered) - 1) * quantile
    lower = math.floor(index)
    upper = math.ceil(index)
    fraction = index - lower
    return ordered[lower] + fraction * (ordered[upper] - ordered[lower])


def derived_seed(config_bytes: bytes) -> tuple[int, str]:
    digest = hashlib.sha256(config_bytes + b"\n" + LABEL).hexdigest().upper()
    return int(digest[:16], 16), digest


def build_resamples(seed_count: int, replicates: int, rng_seed: int) -> tuple[list[list[int]], str]:
    rng = random.Random(rng_seed)
    rows = [[rng.randrange(seed_count) for _ in range(seed_count)] for _ in range(replicates)]
    digest = hashlib.sha256()
    for row in rows:
        digest.update(bytes(row))
    return rows, digest.hexdigest().upper()


def summarize_bootstrap(
    per_seed: list[dict[str, int]],
    resamples: list[list[int]],
    numerator: str,
    denominator: str,
) -> dict[str, Any]:
    observed_num = sum(row[numerator] for row in per_seed)
    observed_den = sum(row[denominator] for row in per_seed)
    observed = observed_num / observed_den if observed_den else None
    values: list[float] = []
    undefined = 0
    for sampled_indices in resamples:
        num = sum(per_seed[index][numerator] for index in sampled_indices)
        den = sum(per_seed[index][denominator] for index in sampled_indices)
        if den == 0:
            undefined += 1
        else:
            values.append(num / den)
    return {
        "observed_numerator": observed_num,
        "observed_denominator": observed_den,
        "observed_rate": observed,
        "interval_lower_2_5": percentile_type7(values, 0.025) if values else None,
        "interval_upper_97_5": percentile_type7(values, 0.975) if values else None,
        "effective_replicates": len(values),
        "undefined_replicates": undefined,
    }


def endpoint_cells(
    decisions: list[dict[str, Any]],
    frozen_summary: list[dict[str, Any]],
    seeds: list[int],
    resamples: list[list[int]],
) -> list[dict[str, Any]]:
    grouped: dict[tuple[str, str, str, str, int], list[dict[str, Any]]] = defaultdict(list)
    for row in decisions:
        key = (
            row["arm"], row["rule"], row["threat_engine"], row["traffic_pipeline"], int(row["seed"])
        )
        grouped[key].append(row)
    frozen_by_key = {
        (row["arm"], row["rule"], row["threat_engine"], row["traffic_pipeline"]): row
        for row in frozen_summary
    }
    output: list[dict[str, Any]] = []
    for key in sorted(frozen_by_key):
        per_seed: list[dict[str, Any]] = []
        for seed in seeds:
            rows = grouped[key + (seed,)]
            outcomes = [row["outcome"] for row in rows]
            per_seed.append(
                {
                    "seed": seed,
                    "n": len(rows),
                    "unsafe_n": sum(value in UNSAFE for value in outcomes),
                    "accepted_n": sum(value in ACCEPTED for value in outcomes),
                    "correct_n": sum(
                        row["outcome"] == "UNIQUE_CORRECT" and bool(row["resolvable"])
                        for row in rows
                    ),
                    "resolvable_n": sum(bool(row["resolvable"]) for row in rows),
                }
            )
        metrics = {
            "unsafe_acceptance_all": summarize_bootstrap(per_seed, resamples, "unsafe_n", "n"),
            "correct_singleton_coverage_resolvable": summarize_bootstrap(
                per_seed, resamples, "correct_n", "resolvable_n"
            ),
            "unsafe_among_accepted": summarize_bootstrap(
                per_seed, resamples, "unsafe_n", "accepted_n"
            ),
        }
        frozen = frozen_by_key[key]
        for metric, summary in metrics.items():
            frozen_value = frozen[metric]
            observed = summary["observed_rate"]
            if observed is None and frozen_value is None:
                continue
            if observed is None or frozen_value is None or not math.isclose(
                observed, float(frozen_value), rel_tol=0.0, abs_tol=1e-15
            ):
                raise RuntimeError(f"Point estimate mismatch for {key} {metric}: {observed} != {frozen_value}")
        output.append(
            {
                "arm": key[0],
                "rule": key[1],
                "threat_engine": key[2],
                "traffic_pipeline": key[3],
                "per_seed_exact": per_seed,
                "metrics": metrics,
            }
        )
    if len(output) != 192:
        raise RuntimeError(f"Expected 192 endpoint cells, observed {len(output)}")
    return output


def surface_cells(
    surface: dict[str, Any],
    seeds: list[int],
    resamples: list[list[int]],
) -> list[dict[str, Any]]:
    grouped: dict[tuple[str, str, int], list[dict[str, Any]]] = defaultdict(list)
    for row in surface["pair_rows"]:
        grouped[(row["arm"], row["surface_level"], int(row["seed"]))].append(row)
    frozen_by_key = {(row["arm"], row["surface_level"]): row for row in surface["levels"]}
    output: list[dict[str, Any]] = []
    for key in sorted(frozen_by_key):
        per_seed: list[dict[str, Any]] = []
        for seed in seeds:
            rows = grouped[key + (seed,)]
            per_seed.append(
                {
                    "seed": seed,
                    "n": len(rows),
                    "record_surface_divergent_n": sum(bool(row["record_surface_divergent"]) for row in rows),
                    "outcome_divergent_n": sum(bool(row["outcome_divergent"]) for row in rows),
                }
            )
        metrics = {
            "record_surface_divergence_rate": summarize_bootstrap(
                per_seed, resamples, "record_surface_divergent_n", "n"
            ),
            "outcome_divergence_rate": summarize_bootstrap(
                per_seed, resamples, "outcome_divergent_n", "n"
            ),
        }
        frozen = frozen_by_key[key]
        for metric, summary in metrics.items():
            observed = summary["observed_rate"]
            if not math.isclose(observed, float(frozen[metric]), rel_tol=0.0, abs_tol=1e-15):
                raise RuntimeError(f"Surface point estimate mismatch for {key} {metric}")
        output.append(
            {
                "arm": key[0],
                "surface_level": key[1],
                "construction_defined_inference": frozen["construction_defined_inference"],
                "per_seed_exact": per_seed,
                "metrics": metrics,
            }
        )
    if len(output) != 8:
        raise RuntimeError(f"Expected 8 surface cells, observed {len(output)}")
    return output


def run(args: argparse.Namespace) -> dict[str, Any]:
    if args.output.exists():
        raise RuntimeError(f"Refusing to overwrite output: {args.output}")
    config_bytes = args.config.read_bytes()
    config = json.loads(config_bytes.decode("utf-8"))
    plan = json.loads(args.plan.read_text(encoding="utf-8"))
    decisions = json.loads(args.decisions.read_text(encoding="utf-8"))
    frozen_summary = json.loads(args.endpoint_summary.read_text(encoding="utf-8"))
    surface = json.loads(args.surface_summary.read_text(encoding="utf-8"))
    seeds = [int(value) for value in config["seeds"]]
    replicates = int(config["seed_cluster_bootstrap_replicates"])
    if replicates != 10000 or len(seeds) != 12:
        raise RuntimeError("Frozen bootstrap replicate/seed contract mismatch")
    estimation = plan["inferential_plan"]["estimation"]
    if "10000-replicate seed-cluster bootstrap" not in estimation:
        raise RuntimeError("Preregistered bootstrap clause missing")
    rng_seed, seed_material_sha = derived_seed(config_bytes)
    resamples, resample_sha = build_resamples(len(seeds), replicates, rng_seed)
    report = {
        "status": "PASS",
        "scope": "preregistered_descriptive_seed_cluster_bootstrap_completion",
        "descriptive_only": True,
        "confirmatory_inference_changed": False,
        "manuscript_evidence": False,
        "cluster": "seed",
        "primary_unit": "unique generator-side target traffic pair",
        "replicates": replicates,
        "confidence": 0.95,
        "interval_method": "two-sided percentile interval; Hyndman-Fan type 7 linear quantiles at 0.025 and 0.975",
        "rng": "Python random.Random MT19937",
        "python_implementation": platform.python_implementation(),
        "python_version": platform.python_version(),
        "platform": platform.platform(),
        "python_executable_basename": Path(sys.executable).name,
        "rng_seed": rng_seed,
        "rng_seed_material_sha256": seed_material_sha,
        "rng_seed_derivation": "first 64 bits of SHA256(config bytes + newline + full-r3-seed-cluster-bootstrap-v1)",
        "common_resample_plan": True,
        "resample_plan_sha256": resample_sha,
        "conditional_zero_denominator_policy": "undefined replicate excluded from that conditional rate only; count reported",
        "endpoint_cells": endpoint_cells(decisions, frozen_summary, seeds, resamples),
        "surface_cells": surface_cells(surface, seeds, resamples),
        "inputs": {
            "config_sha256": sha256_file(args.config),
            "plan_sha256": sha256_file(args.plan),
            "decisions_sha256": sha256_file(args.decisions),
            "endpoint_summary_sha256": sha256_file(args.endpoint_summary),
            "surface_summary_sha256": sha256_file(args.surface_summary),
            "generator_sha256": sha256_file(Path(__file__)),
        },
        "metadata": {
            "date_time": args.date_time,


            "operation_id": args.operation_id,
        },
    }
    args.output.write_text(json.dumps(report, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    return report


def main(argv: Iterable[str] | None = None) -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--config", type=Path, required=True)
    parser.add_argument("--plan", type=Path, required=True)
    parser.add_argument("--decisions", type=Path, required=True)
    parser.add_argument("--endpoint-summary", type=Path, required=True)
    parser.add_argument("--surface-summary", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    parser.add_argument("--date-time", required=True)
    parser.add_argument("--operation-id", required=True)
    args = parser.parse_args(list(argv) if argv is not None else None)
    report = run(args)
    print(json.dumps({
        "status": report["status"],
        "replicates": report["replicates"],
        "endpoint_cells": len(report["endpoint_cells"]),
        "surface_cells": len(report["surface_cells"]),
        "resample_plan_sha256": report["resample_plan_sha256"],
    }, indent=2, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
