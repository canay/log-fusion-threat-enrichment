# Silent Mixed-Record Linkage in Network Security Telemetry: Packet-Truth Evaluation of Flow and Alert Correlation Under Observability Contracts

Public audit repository for the manuscript **"Silent Mixed-Record Linkage in
Network Security Telemetry: Packet-Truth Evaluation of Flow and Alert
Correlation Under Observability Contracts."** It carries three evidence streams
that the manuscript keeps separate:

- the constructed observability-contract benchmark, which is the primary
  evidence: generated study inputs, frozen configurations, public aggregate
  outputs, validators and figure source;
- aggregate outputs of the enterprise firewall audit, without raw or row-level
  telemetry;
- a controlled stress test on public AIT testbed data.

[TRACEABILITY.md](TRACEABILITY.md) maps each table, figure and section of the
manuscript and its Supporting Information to the files that hold it.
`SHA256SUMS` lists the SHA-256 of every file except itself, in the format that
`sha256sum -c` reads. [results/PUBLIC_MANIFEST.json](results/PUBLIC_MANIFEST.json)
lists the path, size in bytes and SHA-256 of every file except itself and
`SHA256SUMS`.

## Observability-contract benchmark

The benchmark places packet truth before export and linkage. A deterministic
generator writes one pool for each of 12 seeds (20260901 to 20260912) and 12
mechanism arms. Each pool holds 24 threat and 24 benign sessions, a threat and a
traffic packet capture, a declared observability contract, and the private
session membership of every packet. Two fixed Suricata versions (T1, 7.0.17; T2, 8.0.6) and two
exporter stages (F1, `nfpcapd`; F2, `softflowd` 1.1.1; both decoded with the
`nfdump` 1.7.3 suite) turn the 288 captures into public threat and traffic
tables. Four truth-blind rules (tuple unique, nearest time, declared contract,
guarded contract) link these tables, and the evaluator opens the private truth
only after every decision has been written.

### What the construction fixes and what was measured

The construction fixes the session template (an ordinary TCP session has 8
packets, 5 forward and 3 reverse, and lasts 0.22 s), the mechanism magnitudes of
each arm, the seeds, the declared contracts, the tool versions and the exporter
settings. The study measured the six-way outcome of every generator-side pair
under every rule, engine and pipeline (55,296 decisions) and the abstentions of
the guarded rule. It also measured five comparator linkers at matched coverage,
the F1 and F2 record surfaces, a twin-witness arm and a re-export without
timeout arguments. It did
not measure how often these mechanisms occur in operational traffic, expiry in
live capture, or other exporters, collectors and engine families. The arm-level
rates depend on the constructed allocation and do not transfer to other
settings.

### Main results and where they are

| Result (manuscript location) | Value | File under `results/observability_contract_benchmark/` |
|---|---|---|
| Pairs and toolchain invocations (Section 3.1) | 3,456 pairs; 576 invocations, 144 each for T1, T2, F1, F2 | `aggregate/endpoint_summary.json`, `run_record/RUN_PROVENANCE.json` |
| Declared and guarded outcomes per arm (Table 4, Figure 2) | per arm and rule, identical in the four engine/pipeline cells | `aggregate/endpoint_summary.json` |
| Contract abstentions of the guarded rule (Section 5.2) | 497 | `aggregate/endpoint_summary.json` |
| Capture-based membership re-derivation (Section 3.2) | 22,896 of 23,040 records equal; 144 strictly contained | `membership_rederivation/label.json` |
| Matched-coverage comparison (Table 5) | first hypothesis not supported; second hypothesis protocol only | `matched_coverage/a1_results.json` |
| F1 and F2 record-surface divergence (Table 6) | 432 of 3,456 pairs, all in the two sessionization arms; no outcome divergence | `aggregate/surface_level_summary.json` |
| Twin-witness arm (Section 5.1) | 72 of 72 pairs identical per reuse gap and exporter | `twin_witness/record_comparison.json` |
| Re-export without timeout arguments (Section 6.5) | 288 of 288 units identical, 144 captures | `default_profile/default_comparison_provisional.json` |
| Seed-level stability (Data S1) | 1,920 rows, 1,541 constant over seeds | `seed_stability/Data_S1_seed_stability.csv` |

[results/observability_contract_benchmark/RESULT_SUMMARY.md](results/observability_contract_benchmark/RESULT_SUMMARY.md)
gives these results with their boundaries. The two independent second
evaluations, the recount and the third count are under `second_evaluations/`
and `recount/`.

### Requirements

- Python 3.12. The generator, the rules and the evaluator use the standard
  library only. The comparison scripts use NumPy and scikit-learn, and the
  figure source uses Matplotlib; the versions are pinned in
  [code/observability_contract_benchmark/requirements.txt](code/observability_contract_benchmark/requirements.txt).
- Docker, only for the engine and exporter step. That step also needs the
  original input archive of the run, which this repository does not carry (see
  Run). The Suricata images are pinned by digest in
  `data/observability_contract_benchmark/config/official_engine_images_r22.json`,
  and the exporter images are built from the Dockerfiles in
  `code/observability_contract_benchmark/toolchain/`.

### Install

```text
python -m pip install -r code/observability_contract_benchmark/requirements.txt
```

### Run

Three steps run from the files of this repository. Each was run on 2026-11-28
on Windows 11 with Python 3.12.12.

Regenerate the corpus and its private truth in an empty folder:

```text
python code/observability_contract_benchmark/generator/generate_full_r3.py generate --config data/observability_contract_benchmark/config/full_r3_execution_relaunch2.json --root regenerated_corpus
```

The command reports 144 pools, 288 captures and 3,456 threat sessions. The run
took about 4 s and wrote all 437 files that
`data/observability_contract_benchmark/corpus/GENERATOR_HASHES.json` records byte
for byte, including the private packet ledger that this repository does not
carry. The generator writes its JSON files as text, and the frozen JSON files
have CRLF line endings; this byte-for-byte match was measured on Windows only.

Rerun the four rules, the evaluator and the endpoint aggregation from the
shipped raw outputs:

```text
python code/observability_contract_benchmark/analysis/analyze_full_r3.py --config data/observability_contract_benchmark/config/full_r3_execution_relaunch2.json --corpus-root regenerated_corpus --raw-root raw --output-root analysis
```

The folder `raw/` joins `results/observability_contract_benchmark/engine_records/`
and `results/observability_contract_benchmark/exporter_records/`, which share the
layout `<seed>/<arm>/<engine or pipeline>/<file>`. The rerun took about 42 s and
reproduced byte for byte all 731 outputs that
`results/observability_contract_benchmark/validation/OUTPUT_HASHES.json`
records. They include the 55,296 decision rows, the evaluator's event and
traffic truth, the 720 public input tables and the seven aggregate files that the
script writes.

Draw Figure 2 again from the frozen aggregate:

```text
python code/observability_contract_benchmark/figures/plot_observability_contract_outcomes.py
```

The script writes `figures/fig_guard_safety_coverage.pdf` and `.png` and prints
the SHA-256 of its source,
`E1115DF5A7CFCFB813568FA3FA3458963656C3A269C1A795D87B2893F62E7860`. Figure 3 is
drawn by `code/make_corrected_figures.py` (below). Both figures drawn on
2026-11-28 matched the manuscript figures in page size and word list, with no
differing pixel at 150 dpi.

Engines and exporters ran through the frozen harness
`code/observability_contract_benchmark/toolchain/run_full_r3_relaunch2_phased.sh`.
That step needs the original input archive of the confirmatory run, which this
repository does not carry, and the frozen bytes of the harness. Before
invocation 1 the harness compares its own SHA-256 and that of every packaged
input with `data/observability_contract_benchmark/config/PACKAGE_MANIFEST.json`,
and the public copy of the harness and two packaged configuration files differ
from those values. The engine and exporter step was not rerun for this release
and cannot be repeated with the shipped files alone; its outputs are the shipped
raw outputs, each equal to its entry in
`results/observability_contract_benchmark/run_record/RAW_HASHES.sha256`.
[code/observability_contract_benchmark/README.md](code/observability_contract_benchmark/README.md)
lists every step with its status, the inputs that the revision-arm and
evaluation scripts check by SHA-256, and the folder layout that they expect.

### Expected output

A regenerated corpus matches the frozen generator record, a rerun of the analysis
from the shipped raw outputs reproduces the 731 frozen analysis outputs, the
regenerated Figures 2 and 3 match the manuscript figures, and the package
validator below passes. The engine and exporter step, the revision arms and the
second evaluations are supported for record inspection.

## Enterprise firewall audit

The controlled mechanisms were motivated by an audit of one enterprise
firewall, which the manuscript reports in Section 5.5 and Figure 3. This part of
the repository represents the corrected same-session study. It does not retain
the predecessor cross-window numeric-identifier task as current evidence. See
[CORRECTION_NOTICE.md](CORRECTION_NOTICE.md) for the distinction.

### Study boundary

The audit asks whether attributes recorded for a completed firewall traffic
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

### Canonical aggregate results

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

## AIT controlled-benchmark results

A separate controlled benchmark uses eight externally sourced AIT testbed
scenarios to perturb resolved flow-alert references. It tests identifier reuse,
missing identifiers, leading and trailing export retention, timestamp jitter,
and candidate multiplicity. Because tuple and timing fields are used to resolve
the reference pairs, this benchmark is mechanism evidence rather than
independent operational validation; its results are never pooled with the
private-firewall study.

| Quantity | Value |
|---|---:|
| Eligible Suricata alerts / testbed scenarios | 306,635 / 8 |
| Unique exact reference pairs | 133,248 (43.45%) |
| Ambiguous / zero-candidate alerts | 41,274 / 132,113 |
| 25% reuse, identifier-only precision / F1 | 0.6951 / 0.8201 |
| 25% reuse, identifier-only false-link rate | 0.3049 |
| 25% reuse, audited precision / recall / F1 | 1.0000 / 1.0000 / 1.0000 |
| 25% missingness, audited recall / F1 | 0.7502 / 0.8572 |
| 50% missingness, audited recall / F1 | 0.5005 / 0.6672 |
| 25% leading retention, audited recall / F1 | 0.2583 / 0.4106 |
| 25% trailing retention, audited recall / F1 | 0.2520 / 0.4026 |
| Metric rows independently recomputed | 8,136, zero discrepancies |
| Deterministic artifacts reproduced byte-for-byte | 9 / 9 |

## Repository contents

```text
code/
  observability_contract_benchmark/
    README.md, requirements.txt
    generator/  analysis/  validation/  toolchain/  figures/
    comparison/  revision_arms/  revision_evaluation/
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
  update_public_manifest.py
  ait_controlled_benchmark/
    README.md
    src/
    tests/
data/
  observability_contract_benchmark/
    README.md
    corpus/  private_truth/  twin_corpus/  config/  preregistration/  protocols/
    evaluation_inputs/
  processed/
    README.md
  ait_controlled_benchmark/
    README.md
results/
  observability_contract_benchmark/
    RESULT_SUMMARY.md
    public_inputs/  engine_records/  exporter_records/  aggregate/  validation/  run_record/
    matched_coverage/  membership_rederivation/  seed_stability/
    twin_witness/  default_profile/  second_evaluations/  recount/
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
  ait_controlled_benchmark/
  PUBLIC_MANIFEST.json
CORRECTION_NOTICE.md
TRACEABILITY.md
SANITIZATION_MANIFEST.json
SHA256SUMS
requirements.txt
requirements-model.lock.txt
```

The archived firewall-audit script is the byte-exact historical producing
source with SHA-256
`94742674c8e5a5757a65879b5a540bd5885520aa395d21e36386d12a5cb3a20e`.
The root-level strict pipeline is the forward rerun path with fixed two-thread
execution. The current-host aggregate record preserves the locked AP,
exposure-only AP, rolling-origin AP, target, and split values without exposing
row-level telemetry or recomputing results.

## Reproduce the firewall audit on authorized local data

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

Regenerate the empirical figures, among them Figure 3 of the manuscript
(`fig_operational_linkage_sets`), from the published aggregate JSON:

```powershell
python code/make_corrected_figures.py `
  --results results/corrected_linkage_results.json `
  --round2-results results/reviewer_major_round2_results.json `
  --output-dir figures
```

The archived reviewer-sensitivity precision-recall curve is not distributed.
Its optional figure is generated only when an authorized aggregate curve is
passed with `--sensitivity-pr`.

Reproduce the AIT controlled benchmark in a separate scratch directory using
the official downloads, checksums, layout, and commands documented in
[`code/ait_controlled_benchmark/README.md`](code/ait_controlled_benchmark/README.md).
The raw archives are not required to inspect the curated aggregate results and
are deliberately excluded from this repository.

## Validate the package

```powershell
python code/validate_public_package.py .
sha256sum -c SHA256SUMS
```

`code/update_public_manifest.py` regenerates both inventories over the stored
bytes. `SHA256SUMS` holds one line `<sha256>  <path>` per file and leaves out
only itself; `results/PUBLIC_MANIFEST.json` holds the path, size in bytes and
SHA-256 of each file and leaves out only itself and `SHA256SUMS`.
`.gitattributes` declares `* -text`, so git checks out every file byte for byte
on every platform. The validator also checks that the shipped raw engine and
exporter outputs and the 864 entries of
`results/observability_contract_benchmark/run_record/RAW_HASHES.sha256` match
one to one. It counts the valid lines and the distinct targets of the list
separately, rejects a target that the list names twice, and requires every
shipped file to equal its entry and every entry to name a shipped file.

## Data and privacy boundary

Raw firewall telemetry is not distributed. The necessary institutional
permissions were obtained for the master's thesis from which the study was
developed. The public package excludes raw or processed row-level records, IP
addresses, hostnames, usernames, session identifiers, session hashes, group
hashes, absolute timestamps, row-level labels, predictions, category values,
category-order fingerprints, and sensitive deployment details. For the
constructed benchmark, the release supports the regeneration and rerun steps
described under "Run"; for the operational audit, it supports no same-data
replication.

The constructed benchmark contains no operational data. Its addresses are
generated in the 10.0.0.0/8 range and in the documentation ranges
198.51.100.0/24 and 203.0.113.0/24, and its packet times are counted from a
fixed base epoch and fall between 31 December 2020 and 14 May 2021 (UTC). Files
that only the evaluator reads are kept apart under
`data/observability_contract_benchmark/private_truth/` and
`data/observability_contract_benchmark/twin_corpus/private_truth/`. The run
outputs that this release leaves out, among them every file larger than the 5 MiB
per-file limit of this repository, and the input archive of the runs are not
shipped.
[data/observability_contract_benchmark/README.md](data/observability_contract_benchmark/README.md)
lists the status of each with its size and SHA-256 and states whether archived
copies are offered.

The public AIT source archives are also not mirrored because they total about
370 MB. Their official Zenodo record links, publisher MD5 values, and locally
verified SHA-256 values are listed in
[`data/ait_controlled_benchmark/README.md`](data/ait_controlled_benchmark/README.md).
Only aggregate benchmark outputs and validation reports are committed.

Input SHA-256 values are retained so an authorized same-data reproduction can
confirm file identity without publishing the files themselves. The retained
event and entity evidence consists only of privacy-screened counts,
concentration measures, overlap fractions, and metrics.

## Public copies of the benchmark records

Some frozen records of the benchmark carried identifiers of the environment in
which they were made, notes about how they were written and reviewed, or plans
of the manuscript text. They are published as public copies, which differ from
the frozen records as follows.

- Run identifiers that named a tool or a workstation are replaced by labels taken
  from the manuscript (for example `confirmatory_run`,
  `matched_coverage_comparison`, `twin_witness_arm`, `default_profile_arm` and
  `recount`). Local paths are replaced by placeholders such as `<project>`, and
  host names by `run-host` and `workstation-1` to `workstation-3`. In
  `run_record/RAW_HASHES.sha256` the file names are written relative to the
  folder that holds the run folders.
- Paths into the private folders of the project are written with neutral roots:
  `<runs>` for the folder that holds the run folders, `<audit-records>` for the
  protocol, step and audit records of the revision arms and `<project-records>`
  for the working and locked copies of the protocols. The folders inside them
  carry neutral names. The tools, rule documents and records of the authors'
  research workflow are named by their role, in code by placeholders such as
  `<protocol-lock-tool>`. An instruction to run such a tool or to write such a
  record is restated with these roles.
  [code/observability_contract_benchmark/README.md](code/observability_contract_benchmark/README.md)
  maps each root and placeholder to this repository.
- Lines and record entries that named the software, model or session that
  wrote, edited, ran or reviewed a record are emptied in text and code and
  removed from JSON records. Where the kept text of a protocol named a reviewer
  or evaluator, the name is replaced by the role (for example "changed-scope
  review" or "independent pre-run review").
- Passages that recorded the drafting, review, lock and verification history of
  the two locked protocols are omitted, and a bracketed note in each file marks
  the omitted lines. One historical entry of the revision protocol recorded
  deployment details of the operational site; its text is withheld.
- In the protocols and the two deviation records, quotations and reports of
  the comments made in the article's review are removed. So are replies to the
  review and plans that place manuscript or Supporting Information text in named
  sections, tables, paragraphs or sentences or that prescribe changes to
  existing passages of the manuscript, its abstract or its contribution list.
  Records of who decided, approved or checked which version are removed as
  well, together with the narratives of internal reviews and consultations and
  the references to review findings and to open questions of the protocol
  draft. Four scripts of the revision arms carried such references in comments
  and messages, and these are removed too. So are the identifier of a decision
  record, two consultation entries and, for each determination, a pointer into
  the plan of the manuscript text in the reporting record of the recount. In the
  four evaluation packets, the instructions that named private project folders
  are replaced by the same restriction without the folder names. Hypotheses,
  blinding rules, inputs, thresholds and decision rules stay. So do the
  reporting rules fixed before the results, among them the sentences that each
  outcome allows and the disclosures that each deviation requires, the
  deviations with their reasons, and the SHA-256 bindings of the frozen records.

Removed lines are left empty or hold a one-line note, so the kept text keeps the
line numbers of the frozen record; two protocol copies end early, at their note.
[SANITIZATION_MANIFEST.json](SANITIZATION_MANIFEST.json) lists the 89 public
copies with the SHA-256 of each frozen original, which the locked records and
scripts quote, the SHA-256 of the public copy and the number of changes of each
kind. Apart from them, it lists the source of Figure 2, adapted to read and write
paths inside this repository. The README files, `RESULT_SUMMARY.md` and
`requirements.txt` of the benchmark folders were written for this release, as
were this README and `TRACEABILITY.md`. The other 2,120 files of the benchmark
folders are byte copies of the frozen records, each verified against its source.

## Citation and license

Citation metadata are in [CITATION.cff](CITATION.cff). Code and curated aggregate
artifacts are provided under the [MIT License](LICENSE).
