# Traceability

## Source runs

The public artifacts are exported from four internal aggregate runs:

```text
2026-07-17 strict-temporal corrected same-session exposure-uncertainty run
2026-07-25 major-trigger construct-closure run
2026-07-25 reviewer-major round-2 audit run
2026-07-25 one-hot XGBoost representation-sensitivity run
```

The source records are not copied verbatim because their manifests and JSON
contain local host, run-time, and internal-path metadata. The public exporter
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
| Training-only one-hot representation result and unknown-category counts | `results/onehot_xgboost_sensitivity_results.json` |
| One-hot XGBoost aggregate metric row | `results/onehot_xgboost_sensitivity_metrics.csv` |
| Corrected target, strict split, exposure, and uncertainty implementation | `code/strict_temporal_exposure_uncertainty_pipeline.py` |
| Construct-closure implementation | `code/major_trigger_closure.py` |
| Exact-set, timestamp, zero-ID, feature-boundary, and provenance implementation | `code/reviewer_major_round2.py` |
| One-hot XGBoost representation-sensitivity implementation | `code/onehot_xgboost_sensitivity.py` |
| Exact modeling dependency lock | `requirements-model.lock.txt` |
| Empirical figure regeneration | `code/make_corrected_figures.py`, `code/fig_style.py` |
| Source-native workflow figure | `code/fig_methodology_workflow_*.tex` |
| File hashes and byte sizes | `results/PUBLIC_MANIFEST.json` |

## Release boundary

The package is aggregate-only. Session identifiers and identifier hashes are
explicitly excluded even when salted. Publication permission covers anonymized,
aggregate application, category, and policy-pocket labels; it does not authorize
row-level mappings or identifier-level derivatives.
