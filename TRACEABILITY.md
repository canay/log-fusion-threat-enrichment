# Traceability

## Source runs

The public artifacts are exported from six internal aggregate runs of the
firewall audit, one externally sourced controlled benchmark, and the runs of the
constructed observability-contract benchmark:

```text
2026-07-17 strict-temporal corrected same-session exposure-uncertainty run
2026-07-24 reviewer-sensitivity closure run
2026-07-25 locked-script current-host reproduction run
2026-07-25 major-trigger construct-closure run
2026-07-25 reviewer-major round-2 audit run
2026-07-25 one-hot XGBoost representation-sensitivity run
2026-08-10 AIT controlled-linkage benchmark across eight testbed scenarios
2026-08-28 observability-contract benchmark, confirmatory run (576 invocations; label confirmatory_run_relaunch2)
2026-11-01 matched-coverage comparison, capture-based membership re-derivation and seed-level report (label matched_coverage_comparison)
2026-11-18 twin-witness arm and default-profile arm (labels twin_witness_arm, default_profile_arm)
2026-11-19 second evaluations, recount, third count and audit-code correction (labels twin_witness_evaluation_v1, twin_witness_evaluation_d1, default_profile_evaluation, split_session_evaluation, recount, third_count, recount_adjudication, audit_code_correction)
```

The firewall-audit records are not copied verbatim because their manifests and
JSON contain local host, wall-clock, and internal-path metadata. The public
exporter removes those fields and low-entropy category-order fingerprints without
changing linkage or completeness counts, strict split invariants, model
metrics, top-k records, exposure and uncertainty summaries, event and entity
aggregates, circular-refit metrics, exact-set relationships, timestamp
summaries, representation counts, seeds, feature boundaries, runtime,
dependency versions, or input SHA-256 values.

The benchmark files are byte copies of the frozen run records, except the
public copies and the adapted Figure 2 source that `SANITIZATION_MANIFEST.json`
lists, whose changes README.md describes ("Public copies of the benchmark
records"). The README files,
`RESULT_SUMMARY.md` and `requirements.txt` of the benchmark folders were written
for this release.

## Claim-to-file map: observability-contract benchmark

Paths are relative to the repository root; `B` stands for
`results/observability_contract_benchmark`, `D` for
`data/observability_contract_benchmark` and `C` for
`code/observability_contract_benchmark`.

| Manuscript location | Claim | Public evidence |
|---|---|---|
| Section 3.1, Figure 1 | 12 seeds, 12 arms, T1 and T2, F1 and F2, four rules; 144 pools, 3,456 pairs, 288 captures, 576 invocations | `D/config/full_r3_execution_relaunch2.json`, `D/config/full_r3_preregistered_plan_relaunch2.json`, `D/corpus/jobs.json`, `D/corpus/pcap/`, `B/run_record/RUN_PROVENANCE.json` |
| Section 3.1 | preregistration and the protocol of the matched-coverage comparison, with SHA-256 | `D/preregistration/`, `D/config/full_r3_preregistered_plan.json`, `D/protocols/matched_coverage_protocol.md`, `D/config/PACKAGE_MANIFEST.json`, `SANITIZATION_MANIFEST.json` |
| Section 3.2 | public surface: contract, threat and traffic tables per pool; twelve decoded exporter fields | `B/public_inputs/`, `B/exporter_records/`, `D/config/frozen_harness_commands.json` |
| Section 3.2, Section S13 | 23,040 exported records, 1,440 mixed, 53,064 traffic-capture packets; packet-count and duration checks | `B/membership_rederivation/label.json`, `B/recount/recount_summary.md`, `B/recount/third_count_summary.md`, `B/recount/reporting_step.json`, `B/recount/ADJUDICATION_R1C_R1D.json` |
| Section 3.2, Section S4, Table S8 | capture-based re-derivation: 22,896 of 23,040 records equal, 144 strictly contained, label partial | `B/membership_rederivation/label.json`, `B/membership_rederivation/disagreements.csv` |
| Section 3.3, Table 2, Section S9 | arm definitions, mechanism magnitudes, exporter settings | `D/config/full_r3_execution_relaunch2.json`, `D/corpus/jobs.json`, `D/private_truth/realized_factors.json` |
| Section 3.4, Table 3, Eqs. 1 to 4 | the four truth-blind rules and the guard | `C/analysis/analyze_full_r3.py` |
| Section 3.5, Eqs. 5 to 7 | outcome taxonomy, resolvability, the three rates | `C/analysis/analyze_full_r3.py`, `B/aggregate/endpoint_summary.json` |
| Section 3.6, Section S7 | comparators L1 to L5 and check D with their parameters | `C/comparison/r1_a1.py`, `B/matched_coverage/operating_points.json`, `B/matched_coverage/l1_em_F1.json`, `B/matched_coverage/l1_em_F2.json` |
| Section 4.4 | run control, 864 raw files and 731 frozen analysis outputs bound by SHA-256, lexical leakage screen and its adjudication | `B/run_record/`, `B/engine_records/`, `B/exporter_records/`, `B/validation/OUTPUT_HASHES.json`, `B/validation/INDEPENDENT_VALIDATION.json`, `B/validation/INDEPENDENT_VALIDATION_PUBLIC_LEAKAGE_ADJUDICATION.json`, `B/validation/INDEPENDENT_VALIDATION_POST_ADJUDICATION_20260828.json`, `D/preregistration/full_r3_relaunch1_deviation_record.md` |
| Section 4.5 | protocol of the matched-coverage comparison, development and confirmatory seeds | `D/protocols/matched_coverage_protocol.md` |
| Table 4, Figure 2, Sections 5.1 and 5.2 | declared and guarded outcomes per arm with resolvable and accepted denominators; 497 contract abstentions | `B/aggregate/endpoint_summary.json` (SHA-256 `E1115DF5A7CFCFB813568FA3FA3458963656C3A269C1A795D87B2893F62E7860`), `C/figures/plot_observability_contract_outcomes.py` |
| Section 5.2, Section S8 | feed draws and contract abstentions; export-boundary strata | `B/aggregate/feed_process_crosstab.json`, `B/aggregate/dose_endpoint_summary.json` |
| Section 5.1, Sections S10 and S11, Tables S10 and S11 | twin-witness arm: 72 of 72 pairs per reuse gap and exporter; decision and witness comparisons; deviations D1 and D2 | `B/twin_witness/`, `B/second_evaluations/twin_witness_evaluation_D1.md`, `B/second_evaluations/twin_witness_evaluation_v1.md`, `D/evaluation_inputs/`, `D/twin_corpus/`, `D/protocols/revision_arms_protocol.md`, `D/protocols/revision_arms_deviation_D1.md`, `D/protocols/revision_arms_deviation_D2.md` |
| Section 5.3, Table 5, Section S3, Tables S1 to S7, Figure S1 | matched-coverage comparison: validity, counterexamples, positive controls, secondary tests, stop status, learning curve, risk-coverage curves | `B/matched_coverage/a1_results.json`, `B/matched_coverage/a1_reporting_corrections.json`, `B/matched_coverage/dev_positive_control.json`, `B/matched_coverage/independent/` |
| Section 5.4, Table 6, Sections S1 and S2 | record-surface divergence in 432 pairs, no outcome divergence, conditional and seed-cluster bounds, bootstrap | `B/aggregate/surface_level_summary.json`, `B/aggregate/seed_cluster_bootstrap_intervals.json`, `B/validation/SEED_CLUSTER_BOOTSTRAP_VALIDATION.json` |
| Section 5.4, Section S8 | F2 transport bookkeeping, row-order screen, threshold balance | `B/aggregate/f2_transport_conservation.json`, `B/aggregate/row_order_permutation.json`, `B/aggregate/threshold_straddle.json`, `B/validation/VALIDATION.json` |
| Section 6.5, Section S12 | re-export without timeout arguments: 288 of 288 units identical, replay control of 23,040 rows; split sessions counted twice | `B/default_profile/`, `B/second_evaluations/default_profile_evaluation.md`, `B/second_evaluations/split_session_evaluation.md`, `D/config/exporter_documented_defaults.json` |
| Section 6.5, Table 7 | silent symptoms of the tested mechanisms (left and middle columns) | `B/aggregate/endpoint_summary.json`, `B/aggregate/surface_level_summary.json`; the right column lists information that was not tested |
| Section 6.6, Section S14 | enterprise reuse measurement not run | `D/protocols/revision_arms_protocol.md` (section 4) |
| Data S1, Section S5 | seed-level stability of exact outcome rates | `B/seed_stability/Data_S1_seed_stability.csv` (SHA-256 `6560CA7A11021EB6EC6FF8996C137C1137CB7063F164D0404F11A889829C6FA7`), `B/seed_stability/a3_summary.json` |

Some counts of the manuscript are not held in a shipped aggregate file: the
candidate-set sizes of Table S9, the 13,824 pair-rule groups and 27,648
comparisons of Section 5.4, and the pipeline-local label differences of
Section S8. They are re-derived from the decision rows, which the analysis
script writes again byte for byte from a regenerated corpus and the shipped raw
outputs (README.md, "Run").
`MULTIPLE_ABSTAIN` is zero in all 192 cells of
`B/aggregate/endpoint_summary.json`.

## Claim-to-file map: firewall audit and AIT benchmark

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
| Operational rows, threat events, identifier membership and exact linkage sets (manuscript Section 5.5, Figure 3) | `results/reviewer_major_round2_results.json`, `results/corrected_linkage_results.json`, `code/make_corrected_figures.py` |
| Current-host feature-boundary and dominant-event-exclusion refits | `results/reviewer_major_round2_metrics.csv` |
| Group-size, zero-ID, weighting, linear, block-count, and fixed-score permutation checks | `results/reviewer_sensitivity_results.json` |
| Exact fixed-budget score-tie checks | `results/topk_tie_audit.json` |
| Training-only one-hot representation result and unknown-category counts | `results/onehot_xgboost_sensitivity_results.json` |
| One-hot XGBoost aggregate metric row | `results/onehot_xgboost_sensitivity_metrics.csv` |
| AIT scenario-level reference feasibility (manuscript Section 5.5) | `results/ait_controlled_benchmark/reference_feasibility.csv` |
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
| File hashes of every file except the list itself; path, size and hash of every file except the two inventories | `SHA256SUMS`; `results/PUBLIC_MANIFEST.json` |

## Release boundary

The firewall-audit package is aggregate-only. Session identifiers and identifier
hashes are explicitly excluded even when salted. Publication permission covers
anonymized, aggregate application, category, and policy-pocket labels; it does
not authorize row-level mappings or identifier-level derivatives.

The AIT archive is publicly licensed, but the curated package still excludes
its raw and expanded row-level records. The AIT results remain a separate
controlled evidence stream and are not pooled with private-firewall metrics.

The observability-contract benchmark is constructed and contains no operational
data; its captures, public tables, raw engine and exporter outputs and
evaluator-only truth files are released, except the files that
`data/observability_contract_benchmark/README.md` lists as not shipped. That
README gives the status of each and states whether archived copies are offered.

Run label in Table S11. Table S11 of the Supporting Information names the version-1 second evaluation of the twin-witness arm by its working run label and its run-manifest SHA-256, which begins with F964D17F1383. In this repository the same run carries the label `fw3-r1-pkgb-l5-e1eval-agentb-20261119`, with the same run-manifest SHA-256 (`results/observability_contract_benchmark/recount/reporting_step.json`); its summary is `results/observability_contract_benchmark/second_evaluations/twin_witness_evaluation_v1.md`.

## Model lines of the revision arms and the recount

Section S12 of the Supporting Information states which evaluations computed the
counts of the twin-witness and default-profile arms and which of them share an
origin. The frozen run records name the tool and the model of each run. This
release withholds those names, so the table gives the model line of each run
under a neutral label. Lines 1 and 3 are two model lines of one model family,
and line 2 belongs to another model family.

| Run label | Role | Model line | Shared origin with the twin-witness run |
|---|---|---|---|
| `twin_witness_arm` | twin-witness run (E1) | run conducted by a line-1 session; the twin generator module and its test written in line 1; `step0_pkgb.py` carries the marks of lines 1 and 3; every other module, among them the controller and the comparison, decision and run-library modules, written in line 3 | (this run) |
| `default_profile_arm` | default-profile run (E2) | run conducted by a line-1 session; its controller written in line 3 | `step0_pkgb.py` and the comparison, decision, run-library and preflight modules are byte-identical to those of the twin-witness run |
| `twin_witness_evaluation_v1` | second evaluation of E1 under packet version 1, not admitted (Table S11) | line 2, fresh context, own code | none |
| `twin_witness_evaluation_d1` | second evaluation of E1 under deviation D1, admitted (Table S11) | line 2, fresh context, own code | none |
| `default_profile_evaluation` | second evaluation of E2 | line 2, fresh context, own code | none |
| `split_session_evaluation` | second count of the split sessions (Section S12) | line 2, fresh context, own code | none |
| `recount_attempt1` | first recount attempt, stopped before completion and not used | line 2, by its run folder name and its row in the experiment registry | none |
| `recount` | recount of the audit measurements (Section S13) | line 2, fresh context, own code | none |
| `third_count` | third count of R-1c and R-1d (Section S13) | line 1, fresh context, own code | the line of the session that conducted the twin-witness run and of its twin generator module; not the line of its controller and comparison code |
| `recount_adjudication` | comparison of the evaluations and adjudication record, from the lead's own scripts (Section S13) | line 1 | the line of the session that conducted the twin-witness run |
| `audit_code_correction` | corrected copy of the audit's own code (Section S13) | line 3, the line of the internal method audit | the line of the controller and comparison code of the twin-witness run |

Each line rests on two records that agree: the name of the frozen run folder,
which carries the tool, and the tool and model that the run's own records, its
launch record or, for `recount_attempt1`, the experiment registry name. The
registry row of `recount_attempt1` was written when the run was planned, before
it failed. Its termination record states that the attempt was stopped from
outside before it completed, that neither a terminal status nor a run manifest
was written and that its files are kept as recovery evidence only. No completed
terminal record of this attempt exists. The run's own records are the status
files of the two arms and the attribution lines of the frozen code, whose frozen
SHA-256 values `SANITIZATION_MANIFEST.json` gives under `original_sha256`. For the recount stage
they are the commissioning record of the third count, written before the third
count ran, the procedure and reporting records of the adjudication and the run
manifest of the audit-code correction. The launch records are those of the five
completed evaluation rounds. These records name the tools and models, so they are
not shipped; the table below identifies them.

| Record (not shipped) | SHA-256, first 12 hexadecimal digits |
|---|---|
| status file of the twin-witness run | `A16D922D9F72` |
| status file of the default-profile run | `7CD5CBEF05A7` |
| commissioning record of the third count | `27C041758F55` |
| procedure record and reporting record of the adjudication | `ABC76CB1C912`, `47B2A3730F68` |
| run manifest of the audit-code correction | `BC7EAB10EEB9` |
| launch records of the evaluation rounds: E1 under version 1, E1 under D1, E2, split sessions, recount | `645D5E4CB414`, `2FDB0488D3C0`, `F56CB4EBBFA8`, `CCA82B76758D`, `6B19FB93DB59` |
| experiment registry as it stood before the failure of `recount_attempt1` was entered, and the termination record of that attempt | `8AD9BE9FA8CD`, `0A02D59E228E` |
