# Observability-contract benchmark: code

The scripts in this folder are the frozen scripts of the benchmark runs. Of its 72 scripts, 31 are byte copies, 40 are public copies and one, the Figure 2 script, is adapted. The
public copies listed in `SANITIZATION_MANIFEST.json` carry run labels, path placeholders and host labels inside
strings and comments. Paths into the private folders of the project and the names of the authors' workflow tools
are written with the neutral roots and placeholders of the last table of this README. Their header attribution
lines are emptied, and the attribution entries of the metadata that
they write are removed, and four scripts of `revision_arms/` no longer point to open questions of the protocol draft
in their comments and messages. Apart from strings and comments, the code of each public copy equals the frozen
code; the manifest's invariants state how this was measured. The figure source is the one adapted file: it reads and writes
paths inside this repository, and the manifest lists it apart from the public copies.

| Folder | Content | Manuscript |
|---|---|---|
| `generator/` | `generate_full_r3.py`: corpus, contracts and private truth from the seeds and the configuration | Sections 3.1 to 3.3 |
| `toolchain/` | exporter Dockerfiles, the Suricata rule file and the frozen harness that ran the 576 invocations | Sections 3.2, 4.4 |
| `analysis/` | `analyze_full_r3.py` (rules, evaluator, endpoints, surface report); `bootstrap_full_r3_seed_clusters.py` | Sections 3.4, 3.5, 4.3, S1 |
| `validation/` | independent validator, bootstrap validator, surface-contract test, independent record-surface check, leakage-screen adjudication | Sections 4.4, 6.6, S1, S8 |
| `comparison/` | matched-coverage comparison (A1), capture-based membership re-derivation (A2), seed-level report (A3), independent evaluation of the comparison | Sections 3.6, 4.5, 5.3, S3 to S7 |
| `revision_arms/` | twin-witness arm (generator module, controller) and default-profile arm, with their tests | Sections 5.1, 6.5, S10 to S12 |
| `revision_evaluation/` | second evaluations of the two arms, the split-session count, the recount, the third count and the corrected audit check | Sections S10 to S13 |
| `figures/` | source of Figure 2 | Figure 2 |

## Steps that run from this repository

The three steps below were run from the files of this repository on 2026-11-28, on Windows 11 with Python 3.12.12.

Regenerate the corpus and its private truth in an empty folder (standard library only):

```text
python code/observability_contract_benchmark/generator/generate_full_r3.py generate --config data/observability_contract_benchmark/config/full_r3_execution_relaunch2.json --root regenerated_corpus
```

This run took about 4 s and wrote all 437 files that `data/observability_contract_benchmark/corpus/GENERATOR_HASHES.json`
records byte for byte, including the private packet ledger and session manifest, which this repository does not carry.

Rerun the four rules, the evaluator and the endpoint aggregation from the shipped raw outputs:

```text
python code/observability_contract_benchmark/analysis/analyze_full_r3.py --config data/observability_contract_benchmark/config/full_r3_execution_relaunch2.json --corpus-root regenerated_corpus --raw-root raw --output-root analysis
```

The folder `raw/` is assembled from two shipped folders. From
`results/observability_contract_benchmark/engine_records/` it takes `<seed>/<arm>/suricata_7/eve.json` and
`<seed>/<arm>/suricata_8/eve.json`; from `results/observability_contract_benchmark/exporter_records/` it takes
`<seed>/<arm>/f1/nfdump_private.psv` and the files of `<seed>/<arm>/f2/` (`nfdump_private.psv`, `softflowd.log` and
`nfcapd.log`). The rerun took about 42 s and reproduced byte for byte all 731 outputs that
`results/observability_contract_benchmark/validation/OUTPUT_HASHES.json` records. They include the 55,296 decision
rows, the evaluator's event and traffic truth, the 720 public input tables and the seven aggregate files that the
script writes. The `OUTPUT_HASHES.json` and `VALIDATION.json` that it wrote are byte-identical to the shipped records.

Draw Figure 2 from the frozen aggregate (Matplotlib):

```text
python code/observability_contract_benchmark/figures/plot_observability_contract_outcomes.py
```

Figure 3 is drawn by `code/make_corrected_figures.py` (root README). On 2026-11-28 both figures were drawn again
and matched the manuscript figures in page size and word list, with no differing pixel at 150 dpi.

## Steps supported for record inspection

The engines and exporters ran through the frozen harness `toolchain/run_full_r3_relaunch2_phased.sh` on a Linux
host with Docker. That step needs two things that this repository does not provide: the original input archive of
the confirmatory run, which the harness unpacks and checks against its SHA-256 file, and the frozen bytes of the
harness and its configuration. Before invocation 1 the harness compares its own SHA-256 and that of every packaged
input with `data/observability_contract_benchmark/config/PACKAGE_MANIFEST.json`. The public copy of the harness
carries path placeholders, and two packaged configuration files are public copies, so that check stops a run of
the public files. The engine and exporter step was not rerun for this release. Its records are the run record
(`results/observability_contract_benchmark/run_record/`), the 864 raw outputs (`engine_records/` and
`exporter_records/`, each equal to its entry in `run_record/RAW_HASHES.sha256`), the quoted command lines
(`data/observability_contract_benchmark/config/frozen_harness_commands.json`), the job plan and the records of
the engine images (`config/job_plan.tsv`, `config/engine_environment/`, `config/official_engine_images_r22.json`);
the images themselves are not in this repository.

Because the twin-witness and default-profile arms (`revision_arms/`) ran the same harness again on the run host,
the same two conditions apply to them. Their step 0 and controllers also check the frozen inputs listed below by
SHA-256 and measure the Docker images and tool versions of the host. They also call tools of the authors' research
workflow (the protocol-lock check, the lineage and durability preflights, the freeze check and the run-manifest
writer), which this repository does not carry; `preflight_pkgb.py` imports one of them as a module. Their records are
`results/observability_contract_benchmark/twin_witness/`, `default_profile/`,
`data/observability_contract_benchmark/twin_corpus/` and `data/observability_contract_benchmark/config/`.

Each second evaluation, the split-session count, the recount, the third count and the corrected audit check
(`revision_evaluation/`) reads its inputs by path in the layout of its run, written with the neutral roots of the
last table of this README. Each stops on any input whose
SHA-256 differs from the value written in the script. Their records are
`results/observability_contract_benchmark/second_evaluations/`, `results/observability_contract_benchmark/recount/`
and the definitions-only packets, binding records and hash lists in `data/observability_contract_benchmark/evaluation_inputs/`.

Other scripts were not rerun for this release. The independent validator also reads environment records of
the run, for example its time probe, which are not shipped; its result is
`results/observability_contract_benchmark/validation/INDEPENDENT_VALIDATION.json`. The records of the bootstrap,
the comparison, the re-derivation and the seed-level report are in `results/observability_contract_benchmark/`
(`aggregate/`, `validation/`, `matched_coverage/`, `membership_rederivation/`, `seed_stability/`).

## Inputs that the arm and evaluation scripts check by SHA-256

A public copy keeps the SHA-256 of its frozen original in `SANITIZATION_MANIFEST.json` (`original_sha256`), and
that value is the one the scripts check. The public copy differs from it only by the changes that the manifest
counts. The bytes of a public copy in this repository are checked against the `public_sha256` of its entry in the
same manifest; a byte copy is checked against the prefix in the table directly.

| Input, as the scripts name it | SHA-256 checked (prefix) | In this repository |
|---|---|---|
| recount packet `recount_packet.md` | `70E4270EEE02` | public copy, `data/observability_contract_benchmark/evaluation_inputs/recount_packet.md` |
| packet of the twin-witness evaluation under deviation D1 `e1_eval_packet_d1.md` | `01C648AEB744` | public copy, `evaluation_inputs/e1_eval_packet_d1.md` (the version-10 packet is `evaluation_inputs/e1_eval_packet.md`) |
| packet of the default-profile evaluation `e2_eval_packet.md` | `9ED8B8B1674B` | public copy, `evaluation_inputs/e2_eval_packet.md` |
| binding record of the first twin-witness evaluation `e1_eval_binding.json` (version-10 packet) | `8CD8EFBE0025` | not shipped (archived); deviation D1 names it |
| binding record of the twin-witness evaluation under deviation D1 `e1_eval_binding.json` | `7E7E1BCA6D3A` | public copy, `evaluation_inputs/e1_eval_binding.json` |
| binding record of the default-profile evaluation `e2_eval_binding.json` | `90105FA85464` | public copy, `evaluation_inputs/e2_eval_binding.json` |
| hash list `psv.sha256` | `F48A885D93E1` | public copy, `evaluation_inputs/` |
| hash list `public_tables.sha256` | `486FD8CE3D31` | public copy, `evaluation_inputs/` |
| hash list `eve_members.sha256` | `F61CFB8D3C93` | public copy with neutral roots, `evaluation_inputs/` |
| hash list `sources.sha256` | `E0796D4292F7` | public copy with neutral roots, `evaluation_inputs/`; the four source archives it lists are the public releases of `nfdump` 1.7.3, `softflowd` at commit 222999df and Suricata 7.0.17 and 8.0.6 |
| input manifest of captures and exporter outputs `input_manifest_pcap_psv.json` | `33071ACC94DD` | byte copy, `evaluation_inputs/` |
| traffic capture list (`TRAFFIC_LIST_SHA256` in `revision_arms/step0_pkgb.py`) | `7E2DC68FBF42` | not a file: the script builds the list (144 lines) from the input manifest above; the value was recomputed from the byte copy on 2026-11-28 |
| reuse-gap capture list (`REUSE_GAP_LIST_SHA256` in `revision_arms/step0_pkgb.py`) | `97511E48FFF2` | not a file: the script builds the list (24 lines) from the input manifest above; the value was recomputed from the byte copy on 2026-11-28 |
| raw-file list of the confirmatory run `RAW_HASHES.sha256` | `3FAC2D0F7BFC` | public copy with relative file names, `results/observability_contract_benchmark/run_record/` |
| run manifest of the confirmatory run `RUN_MANIFEST.json` | `F1ADDC5D1383` | public copy, `results/observability_contract_benchmark/run_record/RUN_MANIFEST.json` |
| `RUN_PROVENANCE.json` | `54FB22BEC38E` | byte copy, `results/observability_contract_benchmark/run_record/RUN_PROVENANCE.json` |
| `PACKAGE_MANIFEST.json` | `10461C80E266` | public copy, `data/observability_contract_benchmark/config/PACKAGE_MANIFEST.json` |
| locked protocol of the twin-witness and default-profile arms | `7ECD70A06952` | public copy, `data/observability_contract_benchmark/protocols/revision_arms_protocol.md` |
| frozen harness `run_full_r3_relaunch2_phased.sh` | `424249D841D8` | public copy, `toolchain/run_full_r3_relaunch2_phased.sh` |
| execution configuration `full_r3_execution_relaunch2.json` | `912AD18273F0` | public copy, `data/observability_contract_benchmark/config/full_r3_execution_relaunch2.json` |
| generator `generate_full_r3.py` | `BE5E61F3962F` | byte copy, `generator/generate_full_r3.py` |
| analyzer of the four rules `analyze_full_r3.py` | `F8B80421E22D` | byte copy, `analysis/analyze_full_r3.py` |
| independent validator `validate_full_r3_independent.py` | `8AF462295A3E` | byte copy, `validation/validate_full_r3_independent.py` |
| detection rules `fw3_r23.rules` | `CCFD2F8A1309` | byte copy, `toolchain/fw3_r23.rules` |
| exporter Dockerfile `nfdump.Dockerfile` | `D452A1F3A6DA` | byte copy, `toolchain/nfdump.Dockerfile` |
| exporter Dockerfile `softflowd-nfdump.Dockerfile` | `EB75BEE54D81` | byte copy, `toolchain/softflowd-nfdump.Dockerfile` |
| engine image record `official_engine_images_r22.json` | `CDD828B695F2` | byte copy, `data/observability_contract_benchmark/config/official_engine_images_r22.json` |
| job list `jobs.json` | `50828A5864CB` | byte copy, `data/observability_contract_benchmark/corpus/jobs.json` |
| packet checks `packet_checks.json` | `69B975CD263D` | byte copy, `data/observability_contract_benchmark/corpus/packet_checks.json` |
| Suricata 7.0.17 and 8.0.6 images (T1, T2) | image IDs quoted in the protocol (0.2) and in the engine image record | not in this repository; the frozen harness (`toolchain/run_full_r3_relaunch2_phased.sh`) pulls each image by its version tag from the public registry and then checks the local image ID against the expected ID; inspection records `config/engine_environment/T1_image_inspect.json` (`FFEC5E3C0C61`) and `T2_image_inspect.json` (`47AE485F4BA4`) |
| exporter images (F1, F2) | image IDs fixed in the frozen harness, equal to the `Id` field of the inspection records | not in this repository; the frozen harness builds each image from its Dockerfile above and then checks the local image ID against the fixed expected ID; inspection records `config/engine_environment/F1_image_inspect.json` (`05A27E398C32`) and `F2_image_inspect.json` (`4772D6178BF7`) |
| private packet ledger | `B8C209CA63E7` | not shipped; the generator writes it again byte for byte (first step above) |
| session manifest | `87DDF2A5A79A` | not shipped; the generator writes it again byte for byte (first step above) |
| decision rows of the analysis | `5CBDBB6B3CED` | not shipped (70 MB); the analysis rerun writes them again byte for byte (second step above) |
| evaluated decisions of the comparison `decisions_evaluated.csv` | `0A8DBCF294F9` | not shipped (13 MB); see `data/observability_contract_benchmark/README.md` |
| run manifest of the comparison run | `9064EF96FD70` | not shipped (an internal record of the run's preparation) |
| input manifest of the comparison run | `169082F545AE` | not shipped (an internal record of the run's preparation) |
| input archive of the runs | `213FED3C944D` | not shipped (287,557,414 bytes); see `data/observability_contract_benchmark/README.md` |

## Layout expected by the frozen run scripts

The comparison, arm and evaluation scripts address their inputs through the folder layout of their run.
To inspect one of them against the records, read its paths through this table:

| Run layout | Repository path |
|---|---|
| comparison run `in/corpus/inputs/` | `data/observability_contract_benchmark/corpus/` with the contracts of `results/.../public_inputs/` written to `contracts/<seed>/<arm>.json` |
| comparison run `in/corpus/private/` | the private files of a regenerated corpus |
| comparison run `in/r3analysis/public_inputs/`, `aggregate/` and validation records | `results/observability_contract_benchmark/public_inputs/`, `aggregate/`, `validation/` |
| comparison run `in/r3analysis/private/` | the private files of an analysis rerun |
| comparison run `in/r3run/` | `results/observability_contract_benchmark/run_record/`, with `engine_records/` and `exporter_records/` together as `raw/` |
| comparison run `in/r3pkg/` and `in/src/` | `data/observability_contract_benchmark/config/`, `preregistration/` and this folder |
| comparison run `out/a1/`, `out/a2/`, `out/a3/` | `results/observability_contract_benchmark/matched_coverage/`, `membership_rederivation/`, `seed_stability/` |
| twin-witness run `inputs/`, `private/` | `data/observability_contract_benchmark/twin_corpus/` |
| twin-witness run `out/reuse_gap/` | `results/observability_contract_benchmark/twin_witness/` |
| default-profile run `out/` | `results/observability_contract_benchmark/default_profile/` (per arm under `by_arm/`) |
| default-profile run `step0/`, `inputs/r3env/` | `data/observability_contract_benchmark/config/` and `toolchain/` |
| recount inputs (`recount_inputs/`) and evaluation inputs (`eval_inputs/`) of the protocol | `data/observability_contract_benchmark/evaluation_inputs/`; the raw Suricata outputs of `recount_inputs/eve/` are `results/observability_contract_benchmark/engine_records/`. One exception: the `e1_eval_binding.json` that the version-10 packet of the twin-witness evaluation names is the first binding record (`8CD8EFBE0025`), which is not shipped; the file of that name in `evaluation_inputs/` is the record written under deviation D1 (`7E7E1BCA6D3A`), whose `packet_sha256` names the clarified packet (`01C648AEB744`); the table of inputs above gives the SHA-256 of each frozen version, and a downloaded public copy is checked against the `public_sha256` of its entry in `SANITIZATION_MANIFEST.json` |

Run folder names in the scripts and records are the neutral labels of README.md ("Public copies of the benchmark
records"). The tests of `revision_arms/` were written for this layout and read fixtures from it.

The public copies write the folders of the project in which the runs were made, and the tools of the authors'
workflow, with the neutral roots and placeholders below:

| Root or placeholder | What it stands for | In this repository |
|---|---|---|
| `<runs>/<label>/` | the folder that holds the run folders; `<label>` is the run label | the run folders, read through the table above |
| `<audit-records>/package_b_protocol/recount_inputs/`, `.../eval_inputs/` | recount and evaluation inputs of the revision-arm protocol | `data/observability_contract_benchmark/evaluation_inputs/`; the Suricata outputs of `recount_inputs/eve/` are `results/observability_contract_benchmark/engine_records/`; the first twin-witness binding record (`8CD8EFBE0025`) is not shipped, and the `e1_eval_binding.json` of `evaluation_inputs/` is the record written under deviation D1 (`7E7E1BCA6D3A`; see the layout table above); the table of inputs above gives the SHA-256 of each frozen version, and a downloaded public copy is checked against the `public_sha256` of its entry in `SANITIZATION_MANIFEST.json` |
| `<audit-records>/package_b_protocol/protocol_drafts/`, `.../protocol_drafts_v<n>/` | drafting records and packet specifications of that protocol | not shipped, apart from `input_manifest_pcap_psv.json` (byte copy in `evaluation_inputs/`) |
| `<audit-records>/package_b_run/L4/` to `L7/`, `W1/` | records of the steps of the twin-witness and default-profile arms: bindings, comparisons, reporting values and evidence | not shipped; the reporting step is `results/observability_contract_benchmark/recount/reporting_step.json` |
| `<audit-records>/method_audit/` | records of the method audit of 2026-11-13 | not shipped; its duration-filter script is `revision_evaluation/audit_code_correction/audit_checks.original.py` |
| `<audit-records>/d2_search/` | search record of deviation D2 | not shipped |
| `<project-records>/02_design/` and `.../locked_versions/` | working and locked copies of the protocols and deviation records | public copies in `data/observability_contract_benchmark/protocols/` |
| `<earlier-manuscript>/`, `<revised-manuscript>/` | two manuscript source folders | not shipped |
| `<input-archive>` | input archive of the runs | not shipped; see `data/observability_contract_benchmark/README.md` |
| `<authors-workflow>/pipeline/tools`, `<protocol-lock-tool>`, `<lineage-preflight-tool>`, `<run-manifest-writer>`, `<freeze-tool>`, `<durability-plan-gate>`, `<run-durability-rules>`, `<experiment-registry>` | tools, rule documents and experiment registry of the authors' research workflow | not shipped |
