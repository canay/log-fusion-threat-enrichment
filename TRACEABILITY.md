# Traceability

## Source runs

The public artifacts are exported from six internal aggregate runs and one
externally sourced controlled benchmark:

```text
2026-07-17 strict-temporal corrected same-session exposure-uncertainty run
2026-07-24 reviewer-sensitivity closure run
2026-07-25 locked-script current-host reproduction run
2026-07-25 major-trigger construct-closure run
2026-07-25 reviewer-major round-2 audit run
2026-07-25 one-hot XGBoost representation-sensitivity run
2026-08-10 AIT controlled-linkage benchmark across eight testbed scenarios
```

The source records are not copied verbatim because their manifests and JSON
contain local host, wall-clock, and internal-path metadata. The public exporter
removes those fields and low-entropy category-order fingerprints without
changing linkage or completeness counts, strict split invariants, model
metrics, top-k records, exposure and uncertainty summaries, event and entity
aggregates, circular-refit metrics, exact-set relationships, timestamp
summaries, representation counts, seeds, feature boundaries, runtime,
dependency versions, or input SHA-256 values.

## Claim-to-file map

| Claim family | Public evidence |
|---|---|
| Corrected target and linkage acceptance | `results/corrected_linkage_results.json` |
| Current-host locked reference, exposure-only, and rolling-origin metrics | `results/current_host_locked_reproduction.json` |
| Primary, seed, and rolling-origin model metrics | `results/corrected_linkage_metrics.csv` |
| Fixed-budget descriptive precision and recall point measurements | `results/corrected_linkage_topk.csv` |
| Exposure strata and exposure-only diagnostics | `results/exposure_strata.csv`, `results/corrected_linkage_metrics.csv` |
| Paired seed-configuration differences | `results/paired_seed_configuration_ap.csv` |
| Paired nonoverlapping-block-bootstrap uncertainty | `results/uncertainty_summary.json` |
| Human-readable result summary | `results/corrected_linkage_summary.md` |
| Window scope, zero-ID, tuple-time, event, and entity audits | `results/major_trigger_closure_results.json` |
| Ambiguous-target and feature-family refits | `results/major_trigger_closure_metrics.csv` |
| Circular full-refit controls | `results/circular_group_label_refit_metrics.csv` |
| Duration-defined conditional diagnostics | `results/duration_stratum_average_precision.csv` |
| Human-readable closure summary | `results/major_trigger_closure_summary.md` |
| Exact-set reconciliation, alternate timestamps, strict-window zero-ID audit, and execution provenance | `results/reviewer_major_round2_results.json` |
| Current-host feature-boundary and dominant-event-exclusion refits | `results/reviewer_major_round2_metrics.csv` |
| Group-size, zero-ID, weighting, linear, block-count, and fixed-score permutation checks | `results/reviewer_sensitivity_results.json` |
| Exact fixed-budget score-tie checks | `results/topk_tie_audit.json` |
| Training-only one-hot representation result and unknown-category counts | `results/onehot_xgboost_sensitivity_results.json` |
| One-hot XGBoost aggregate metric row | `results/onehot_xgboost_sensitivity_metrics.csv` |
| AIT scenario-level reference feasibility | `results/ait_controlled_benchmark/reference_feasibility.csv` |
| AIT baseline metrics and bootstrap intervals | `results/ait_controlled_benchmark/baseline_metrics.csv`, `results/ait_controlled_benchmark/baseline_bootstrap_ci.csv` |
| AIT one-factor and reuse-by-window summaries | `results/ait_controlled_benchmark/factor_seed_summary.csv`, `results/ait_controlled_benchmark/reuse_x_window_summary.csv` |
| AIT independent recomputation, deterministic rerun, and circularity audits | `results/ait_controlled_benchmark/validation/` |
| AIT human-readable controlled-result summary | `results/ait_controlled_benchmark/RESULT_SUMMARY.md` |
| AIT acquisition links and source checksums | `data/ait_controlled_benchmark/README.md` |
| AIT controlled-benchmark implementation | `code/ait_controlled_benchmark/src/` |
| Exact historical producing script | `code/archive/strict_temporal_exposure_uncertainty_pipeline_locked_20260717.py` |
| Forward corrected target, strict split, exposure, and uncertainty implementation | `code/strict_temporal_exposure_uncertainty_pipeline.py` |
| Construct-closure implementation | `code/major_trigger_closure.py` |
| Exact-set, timestamp, zero-ID, feature-boundary, and provenance implementation | `code/reviewer_major_round2.py` |
| One-hot XGBoost representation-sensitivity implementation | `code/onehot_xgboost_sensitivity.py` |
| Reviewer-sensitivity and fixed-score permutation implementation | `code/reviewer_sensitivity_pipeline.py` |
| Exact fixed-budget score-tie implementation | `code/topk_tie_audit.py` |
| Exact modeling dependency lock | `requirements-model.lock.txt` |
| Empirical figure regeneration | `code/make_corrected_figures.py`, `code/fig_style.py` |
| File hashes and byte sizes | `results/PUBLIC_MANIFEST.json` |

## Release boundary

The package is aggregate-only. Session identifiers and identifier hashes are
explicitly excluded even when salted. Publication permission covers anonymized,
aggregate application, category, and policy-pocket labels; it does not authorize
row-level mappings or identifier-level derivatives.

The AIT archive is publicly licensed, but the curated package still excludes
its raw and expanded row-level records. The AIT results remain a separate
controlled evidence stream and are not pooled with private-firewall metrics.

<!-- Date/time: 2026-08-10 04:03 +03:00 | Tool: Codex | Model: GPT-5 | Operation ID: fw3-comcom-ait-integration-public-repo-20260810 -->
