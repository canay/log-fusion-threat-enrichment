# AIT Controlled Linkage Benchmark

This directory contains the bounded controlled benchmark used to test linkage
behavior under identifier reuse, missing identifiers, leading or trailing
export retention, timestamp jitter, and candidate multiplicity. It is not an
independent operational validation: the resolved reference set is selected by
directed protocol/5-tuple equality and alert time containment, so tuple/time
comparators reuse reference-construction fields.

## Run layout

Copy this directory to a separate scratch location, preserving `src/` and
`tests/`, then create these sibling directories:

```text
data_inputs/
out/
checkpoints/
logs/
validation/
```

Download the ten source files listed in
[`data/ait_controlled_benchmark/README.md`](../../data/ait_controlled_benchmark/README.md)
into `data_inputs/`. The preflight reads archive members selectively and does
not bulk-extract the archives.

## Execution

From the scratch benchmark root:

```powershell
python -m pytest tests/test_matching.py
python src/linkage_preflight.py
python src/run_factor_sweep.py --run-root . --output-dir out/experiment
python src/summarize_results.py
python src/validate_results.py
python src/audit_leakage_circularity.py
```

For the byte-identical deterministic rerun check, rerun the factor sweep to
`out/rerun` and then execute:

```powershell
python src/compare_deterministic_rerun.py
```

The runner uses five fixed seeds for stochastic perturbation cells, 500
bootstrap replicates for the baseline interval summary, a 5 GiB run-tree
ceiling, and fail-closed resource guards.

<!-- Date/time: 2026-08-10 04:03 +03:00 | Tool: Codex | Model: GPT-5 | Operation ID: fw3-comcom-ait-integration-public-repo-20260810 -->
