# The Echo in the Traffic: Auditing Identifier Reuse and Export-Window Asymmetry in Firewall Cross-Log Linkage

Aggregate audit package for the manuscript **“The Echo in the Traffic:
Auditing Identifier Reuse and Export-Window Asymmetry in Firewall Cross-Log
Linkage.”**

This repository represents the corrected same-session study. It does not retain
the predecessor cross-window numeric-identifier task as current evidence. See
[CORRECTION_NOTICE.md](CORRECTION_NOTICE.md) for the distinction.

## Study boundary

The study asks whether attributes recorded for a completed firewall traffic
session rank the presence of threat-log evidence from the same temporal session.
The audited target requires:

1. a common device and virtual-system namespace;
2. a nonzero session identifier;
3. a threat event inside the traffic-session interval with a 30-second boundary
   tolerance.

Direct, NAT-aware, and identifier-independent tuple-time checks audit the
accepted set but do not add rows to it. The identifier-independent check
therefore remains a candidate audit rather than a second acceptance rule.

Evaluation uses composite session-instance groups, a later chronological test
block with cutoff-tie assignment and a boundary purge, train-only preprocessing,
zero group overlap, and a strict latest-train-before-earliest-test invariant.
The 24-field App-ID-retaining configuration is a locked completed-session
reference. Ordinal and training-only one-hot 16-field fits remove application
identity and taxonomy, while a nine-field fit also removes completed-session
exposure measurements. Ambiguous-target scenarios, event-composition checks,
entity overlap, and circular full-refit controls delimit the within-window
association.

## Canonical aggregate results

| Quantity | Value |
|---|---:|
| Traffic / threat rows | 1,048,576 / 186,271 |
| Traffic / threat zero session IDs | 21.95% / 87.83% |
| Full-export identifier membership | 19,311 |
| Strict-window identifier membership | 1,205 |
| Audited target at 0 s / 30 s | 1,213 / 1,233 |
| Shared at 0 s / restored by 30 s / outside global envelope | 1,185 / 20 / 28 |
| Strict-window zero-ID threat events | 6,704 / 7,987 (83.94%) |
| Direct / NAT-aware tuple audit | 1,233 / 1,233 |
| Tuple-time-only traffic rows | 68 |
| Zero-ID tuple-time events / outside-set traffic rows | 54 / 39 |
| Train/test composite-group overlap | 0 |
| Strict temporal boundary | PASS |
| Current-host 24-field reference AP / P@100 | 0.554470 / 0.70 |
| 16-field ordinal AP / P@100 | 0.510818 / 0.66 |
| 16-field one-hot AP / P@100 | 0.554907 / 0.68 |
| Nine-field network-context AP / P@100 | 0.041774 / 0.13 |
| Dominant-training-event-excluded AP / P@100 | 0.468142 / 0.55 |
| Prior-host 24-field reference AP | 0.559456 |
| Circular full-refit AP range | 0.000910-0.001051 |
| Circular full-refit P@100 | 0 in all three controls |

The locked reference script and a separate closure refit that reuses the
canonical target, split, and preprocessing implementation reproduce AP
0.5544703157 exactly on the current execution environment. The earlier host produced AP
0.5594559714 under the same target, split, package versions, and model
parameters. Recorded comparisons localize this variation to XGBoost-derived
scores across the observed execution configurations, but they do not isolate a
single execution mechanism. The forward rerun path fixes `n_jobs=2` and
`OMP_NUM_THREADS=2`; recorded metrics remain attached to their original
executions. All measurements are retrospective and within one export. They do
not establish maliciousness, future prediction, analyst-effort reduction,
deployment utility, or cross-organization generalization.

Erratum: the free-text `method` field in the frozen archival uncertainty JSON
describes a "moving-block bootstrap." The implementation and manuscript use
sampling with replacement from contiguous, nonoverlapping session-group
blocks. This terminology correction does not change the frozen numerical
results.

## Repository contents

```text
code/
  strict_temporal_exposure_uncertainty_pipeline.py
  archive/
    strict_temporal_exposure_uncertainty_pipeline_locked_20260717.py
    README.md
  major_trigger_closure.py
  reviewer_major_round2.py
  reviewer_sensitivity_pipeline.py
  topk_tie_audit.py
  onehot_xgboost_sensitivity.py
  make_corrected_figures.py
  fig_style.py
  validate_public_package.py
data/processed/
  README.md
results/
  current_host_locked_reproduction.json
  corrected_linkage_results.json
  corrected_linkage_metrics.csv
  corrected_linkage_topk.csv
  corrected_linkage_summary.md
  exposure_strata.csv
  paired_seed_configuration_ap.csv
  uncertainty_summary.json
  major_trigger_closure_results.json
  major_trigger_closure_metrics.csv
  circular_group_label_refit_metrics.csv
  duration_stratum_average_precision.csv
  major_trigger_closure_summary.md
  reviewer_major_round2_results.json
  reviewer_major_round2_metrics.csv
  reviewer_sensitivity_results.json
  topk_tie_audit.json
  onehot_xgboost_sensitivity_results.json
  onehot_xgboost_sensitivity_metrics.csv
  PUBLIC_MANIFEST.json
CORRECTION_NOTICE.md
TRACEABILITY.md
requirements-model.lock.txt
```

The archived script is the byte-exact historical producing source with SHA-256
`94742674c8e5a5757a65879b5a540bd5885520aa395d21e36386d12a5cb3a20e`.
The root-level strict pipeline is the forward rerun path with fixed two-thread
execution. The current-host aggregate record preserves the locked AP,
exposure-only AP, rolling-origin AP, target, and split values without exposing
row-level telemetry or recomputing results.

## Reproduce on authorized local data

Python 3.12 is recommended. Install the pinned environment:

```powershell
python -m pip install -r requirements-model.lock.txt
```

Run the corrected pipeline only in an authorized workspace containing the
restricted traffic and threat exports:

```powershell
$env:OMP_NUM_THREADS = "2"
python code/strict_temporal_exposure_uncertainty_pipeline.py `
  --traffic C:\authorized\traffic.csv `
  --threat C:\authorized\threat.csv `
  --derived C:\authorized\corrected_linkage_predictors.csv `
  --outdir out `
  --bootstrap-reps 500 `
  --bootstrap-blocks 20
```

Run the construct-closure sensitivities after the canonical aggregate JSON is
available at `results/corrected_linkage_results.json`:

```powershell
python code/major_trigger_closure.py `
  --traffic C:\authorized\traffic.csv `
  --threat C:\authorized\threat.csv `
  --outdir closure-out
```

Run the exact-set, timestamp-semantics, zero-ID, feature-boundary, and
execution-provenance audit:

```powershell
python code/reviewer_major_round2.py `
  --traffic C:\authorized\traffic.csv `
  --threat C:\authorized\threat.csv `
  --outdir round2-out
```

Run the training-only one-hot representation sensitivity:

```powershell
python code/onehot_xgboost_sensitivity.py `
  --traffic C:\authorized\traffic.csv `
  --threat C:\authorized\threat.csv `
  --outdir onehot-out
```

Run the reviewer-directed group, weighting, linear, block-count, and
fixed-score permutation sensitivities on authorized local data:

```powershell
python code/reviewer_sensitivity_pipeline.py `
  --traffic C:\authorized\traffic.csv `
  --threat C:\authorized\threat.csv `
  --outdir reviewer-sensitivity-out `
  --bootstrap-reps 2000 `
  --permutation-reps 500
```

Run the exact fixed-budget score-tie audit:

```powershell
python code/topk_tie_audit.py `
  --traffic C:\authorized\traffic.csv `
  --threat C:\authorized\threat.csv `
  --output reviewer-sensitivity-out\topk_tie_audit.json
```

Regenerate the empirical figures from the published aggregate JSON:

```powershell
python code/make_corrected_figures.py `
  --results results/corrected_linkage_results.json `
  --round2-results results/reviewer_major_round2_results.json `
  --output-dir figures
```

The archived reviewer-sensitivity precision-recall curve is not distributed.
Its optional figure is generated only when an authorized aggregate curve is
passed with `--sensitivity-pr`.

Validate the curated package before release:

```powershell
python code/validate_public_package.py .
```

## Data and privacy boundary

Raw firewall telemetry is not distributed. The necessary institutional
permissions were obtained for the master's thesis from which the study was
developed. The public package excludes raw or processed row-level records, IP
addresses, hostnames, usernames, session identifiers, session hashes, group
hashes, absolute timestamps, row-level labels, predictions, category values,
category-order fingerprints, and sensitive deployment details.

Input SHA-256 values are retained so an authorized same-data reproduction can
confirm file identity without publishing the files themselves. The retained
event and entity evidence consists only of privacy-screened counts,
concentration measures, overlap fractions, and metrics.

## Citation and license

Citation metadata are in [CITATION.cff](CITATION.cff). Code and curated aggregate
artifacts are provided under the [MIT License](LICENSE).
