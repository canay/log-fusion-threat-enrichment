# Observability-contract benchmark: inputs, configurations and protocols

This folder holds the generated study inputs, the frozen configurations, the protocols and the evaluation inputs
of the constructed benchmark. The aggregate outputs and the raw engine and exporter outputs are in
`results/observability_contract_benchmark/`, and the code is in `code/observability_contract_benchmark/`.

## Contents

| Folder | Content |
|---|---|
| `corpus/pcap/<seed>/<arm>/` | threat and traffic packet captures of the 144 pools (288 files) |
| `corpus/jobs.json` | pool list: seed, arm, pool identifier, capture and contract paths, exporter settings per arm |
| `corpus/GENERATOR_HASHES.json` | SHA-256 of the 437 files that the generator writes besides this record, including the private files that are not shipped; the record leaves itself out, so a regenerated corpus holds 438 files |
| `corpus/packet_checks.json` | packet count and SHA-256 of every capture after parsing |
| `private_truth/realized_factors.json` | evaluator-only mechanism factors of every threat session |
| `twin_corpus/` | inputs of the twin-witness arm: twin traffic captures, unchanged threat captures, contracts, job list, generator record and evaluator-only ledger of the 12 reuse-gap pools |
| `config/` | frozen configuration of the confirmatory run, engine image records, harness command lines, job plan and frozen package manifest |
| `preregistration/` | analysis plan, numeric comparison register, resource derivation and the records of the two relaunches |
| `protocols/` | locked protocol of the matched-coverage comparison and of the twin-witness and default-profile arms, with deviations D1 and D2 |
| `evaluation_inputs/` | definitions-only packets of the recount and of the second evaluations, their binding records and the hash lists that they check |

The contract of each pool is shipped once, as
`results/observability_contract_benchmark/public_inputs/<pool>/contract.json`;
the generator writes the same bytes to `inputs/contracts/<seed>/<arm>.json`
(144 of 144 byte-identical). Some frozen preregistration texts are written
partly in Turkish and are published as frozen.

## Regenerating the corpus

```text
python code/observability_contract_benchmark/generator/generate_full_r3.py generate --config data/observability_contract_benchmark/config/full_r3_execution_relaunch2.json --root regenerated_corpus
```

The generator is deterministic: every random stream is keyed by seed and arm. On
2026-11-28 it ran in about 4 s on Windows 11 with Python 3.12.12 and reproduced
all 438 files of the frozen corpus byte for byte, and all 437 entries of
`corpus/GENERATOR_HASHES.json`. The generator writes its JSON files as text, and
the frozen JSON files have CRLF line endings; this byte-for-byte match was
measured on Windows only.

## Raw engine and exporter outputs

The 864 raw outputs of the confirmatory run are shipped. The 288 Suricata outputs (`eve.json`) are in
`results/observability_contract_benchmark/engine_records/`, and the 288 decoded exporter outputs
(`nfdump_private.psv`) are in `results/observability_contract_benchmark/exporter_records/` together with the 144
`softflowd.log` and 144 `nfcapd.log` files of pipeline F2. Each file equals its entry in
`results/observability_contract_benchmark/run_record/RAW_HASHES.sha256`, and the repository validator checks this.
The host that ran the confirmatory run no longer holds these files: in a read-only check on 2026-11-28, 863 of the
864 listed files were absent there, and the one present matched its digest. The authors' input archive of the runs
holds the run folder, and all 864 files in it matched their digests on the same date. The 288 F2 logs were copied
from that archive, the 288 decoded exporter outputs from the inputs of the matched-coverage comparison, and the 288
Suricata outputs from the inputs of the recount.

## Files that are not shipped

The repository keeps every file at or below 5 MiB, the limit of its own validator, which also stays well below the
50 MB warning and 100 MB limit of GitHub, and the files that this release adds total less than 50 MB. On 2026-11-28
the authors decided, as recorded in their decision log, to release the constructed benchmark with the revision of
the article. Under that decision and these size limits, the files below were deliberately left out on the same
date. Each one is either written again byte for byte from the shipped files or kept as an archived copy by the
authors.
Requests for an archived copy go to the corresponding author of the article. An item whose status reads
"archived copy" is identified here by its size and SHA-256.
SHA-256 values were measured on 2026-11-28; a tree digest is the SHA-256 of the sorted `sha256sum` listing of the
folder.

| Item | Bytes | SHA-256 | Frozen | Status on 2026-11-28 |
|---|---:|---|---|---|
| corpus private packet ledger | 51,923,051 | `b8c209ca63e7a64de22f856adbd18728067f761f7ed872cd24c3361f097b91c5` | 2026-08-28 | written again byte for byte by the generator; recorded in `corpus/GENERATOR_HASHES.json` |
| corpus private session manifest | 7,213,362 | `87ddf2a5a79a5c701207d3ac7a771d8b8a0ebdd6764c12ec88cb76e2213876b8` | 2026-08-28 | written again byte for byte by the generator; recorded in `corpus/GENERATOR_HASHES.json` |
| analysis decision rows (55,296 rows) | 70,361,221 | `5cbdbb6b3ced448f7805985a2ee08be105a212469eb0eb4446a75e2a16344507` | 2026-08-28 | written again byte for byte by `analyze_full_r3.py` from the shipped raw outputs and a regenerated corpus; recorded in `results/observability_contract_benchmark/validation/OUTPUT_HASHES.json` |
| analysis event truth | 11,108,311 | `42f73d628a54c6bb7c95e8099651bb1c346752ad573dd113cec71af33c7956ff` | 2026-08-28 | written again byte for byte by the same rerun; recorded in `results/observability_contract_benchmark/validation/OUTPUT_HASHES.json` |
| analysis traffic truth | 13,489,500 | `89f160a9288d2f8626bb56ebdeae190cb4becaf45b8c0d547da75c6665ae3c12` | 2026-08-28 | written again byte for byte by the same rerun; recorded in `results/observability_contract_benchmark/validation/OUTPUT_HASHES.json` |
| input package of the confirmatory run, which the frozen harness unpacks | 9,169,057 | `8681813c4f6a9b071319d7a9ad3c68003b18cbc9f88201c2d383fc76c2515b01` | 2026-08-28 | archived copy inside the authors' input archive of the runs; its SHA-256 record in the same archive agrees |
| input archive of the runs: run folders of the benchmark and of its earlier attempts | 287,557,414 | `213fed3c944dbeac70de63f79f56eb2d28c4ba01de85956b907142c59dadc7fc` | 2026-08-28 (runs); archive written 2026-10-06 | archived copy in the authors' backup storage; it holds byte-identical copies of the 864 shipped raw outputs, and the section "Raw engine and exporter outputs" states where the shipped copies were taken from |
| comparison: evaluated decisions | 13,180,377 | `0a8dbcf294f9fc154d2acec64ae43b63a69afc072a24d77410096f9a525d2a10` | 2026-11-01 | archived copy; written by `comparison/r1_eval.py`; read by the recount |
| comparison: L5 model record, F1 | 4,151,684 | `4f26b9cd3ad7f1a00420a85af4b795d8744d260a85982efd445d5bc23da4ba4a` | 2026-11-01 | archived copy; written by `comparison/r1_a1.py`; not needed for a reported number |
| comparison: L5 model record, F2 | 4,145,709 | `e75cf18927d963867d0bef087b10f25a8cc01d53d92910539f85b7030492e5cc` | 2026-11-01 | archived copy; written by `comparison/r1_a1.py`; not needed for a reported number |
| comparison: per-pool cells | 18,764,703 (144 files) | `b09a2c9a81fb4f43d2cdee1ab5a8dd1f73eed7920aeb3a4574dea16a4d681b09` (tree) | 2026-11-01 | archived copy; written by `comparison/r1_a1.py` |
| comparison: sampler records | 1,224,246 (144 files) | `68163f90d104727614fe0388b34635a9a3b0d352fdcd28de407d408ad508d28a` (tree) | 2026-11-01 | archived copy; written by `comparison/r1_a1.py` |
| comparison: decisions per comparator | 7,945,220 (16 files) | `0e4d5a431023ac93e082ec8781af09ad5013347adab30a85edc8b1c2c16ecce6` (tree) | 2026-11-01 | archived copy; written by `comparison/r1_a1.py`; hashed before the truth was opened, in `results/observability_contract_benchmark/matched_coverage/decision_hashes.json` |
| re-derivation: derived packets | 14,445,547 | `b0100d1825813be325d24ff90777193a40cb9ca80ccfc15de7ac569f82b5dd93` | 2026-11-01 | archived copy; written by `comparison/r1_a2.py`; recorded in `results/observability_contract_benchmark/membership_rederivation/freeze.json` |
| re-derivation: derived records | 12,294,592 | `0d77d13bc37d97d5662d0500bf118d52e2613c0709af4f834f1bb65d78a4276c` | 2026-11-01 | archived copy; written by `comparison/r1_a2.py`; recorded in `results/observability_contract_benchmark/membership_rederivation/freeze.json` |
| twin-witness arm: exact labels of the frozen variant | 2,061,437 | `81973c30560cdaf290573fa13852b239402179e2fbe0f139b0d8789cf7477506` | 2026-11-18 | archived copy; counts in `results/observability_contract_benchmark/twin_witness/exact_label_crosstab.json` |
| twin-witness arm: exact labels of the twin variant | 1,608,914 | `4a3620ef27a49db554f45068468183129e12623927f575644ee3897febcfabe7` | 2026-11-18 | archived copy; counts in `results/observability_contract_benchmark/twin_witness/exact_label_crosstab.json` |
| twin-witness arm: raw engine, exporter and container records | 2,494,446 (588 files) | `56ec727f659b53fac7535436b98a32667efa90ac50bb9e4e2dcde026f15609f5` (tree) | 2026-11-18 | archived copy; the 24 decoded exporter outputs are shipped in `results/observability_contract_benchmark/twin_witness/exporter_records/` |
| default-profile arm: raw outputs without timeout arguments | 9,672,731 (5,043 files) | `18a8305fd4424744d5c49a42f6c051b337a71f4591e7cf73efce3f2768130fde` (tree) | 2026-11-18 | archived copy; per-unit output SHA-256 in `results/observability_contract_benchmark/default_profile/by_arm/` |
| default-profile arm: raw outputs of the replay control | 9,690,740 (5,044 files) | `6329ebf6e64f890d3743eb7ea62380db3fd7c76c90afcea5975de1b1c59226ba` (tree) | 2026-11-18 | archived copy; per-unit output SHA-256 in `results/observability_contract_benchmark/default_profile/by_arm/` |
| second evaluation of the twin-witness arm under D1, full record | 21,615,200 | `7644261f494cc6a52c710185822421f39d5961f9e31b120bcffbc84246e471a2` | 2026-11-19 | archived copy; summary in `results/observability_contract_benchmark/second_evaluations/twin_witness_evaluation_D1.md` |
| first second evaluation of the twin-witness arm, full record | 25,682,424 | `58ced3749d9787ed251e5e66f3d5690c6bae3a1c5e49149786c927053c8442a9` | 2026-11-19 | archived copy; summary in `results/observability_contract_benchmark/second_evaluations/twin_witness_evaluation_v1.md` |
| second evaluation of the default-profile arm, full record | 11,246,716 | `de0e2d2bdf977a9a14e1e0ba5fc403ee8002538fefd99174144576b5e93aef4b` | 2026-11-19 | archived copy; summary in `results/observability_contract_benchmark/second_evaluations/default_profile_evaluation.md` |
| recount items | 128,897,567 | `58430796f9282af3edf686e05ca9e6d9c6f07e884f2f3694fd6d00a2e405043a` | 2026-11-19 | archived copy; summary in `results/observability_contract_benchmark/recount/recount_summary.md` |
| recount capture derivation | 69,112,620 | `1364b42c3405c61667f03987bfc72312b641f98204baa1a9c9892b1096c1faac` | 2026-11-19 | archived copy; summary in `results/observability_contract_benchmark/recount/recount_summary.md` |
| split-session count items | 4,913,349 | `92a756d93615616bbeb611b2561b4f6879a89c5fa05df1e862ab23758b4e8d85` | 2026-11-19 | archived copy; summary in `results/observability_contract_benchmark/second_evaluations/split_session_evaluation.md` |
| split-session capture derivation | 39,863,277 | `45b03f94f711ccf8d3c78a2d449d432b106e7077b6598785dc99045a02546e46` | 2026-11-19 | archived copy; summary in `results/observability_contract_benchmark/second_evaluations/split_session_evaluation.md` |

## Public copies

Some frozen files carried run identifiers that named a tool or a workstation, local paths, paths into the private
folders of the project, names of the tools and records of the authors' research workflow or host names. Others
carried records of who wrote, edited, reviewed or approved them, plans of the manuscript text or text about the
review of the article. These files are published as public copies. `SANITIZATION_MANIFEST.json` at the repository root lists each with
the SHA-256 of the frozen original and of the copy and the count of each change, and the root README describes the
changes. In the protocols, the deviation records and the preregistration, lines that held the drafting, review,
approval or lock history, replies to the review or plans of the manuscript text are left empty, shortened or
replaced by a one-line note. Two protocol copies end early, and bracketed notes mark the omitted blocks. In the
evaluation packets, the binding records and the hash lists, paths into the private folders of the project are
written with neutral roots (for example `<audit-records>/package_b_protocol/recount_inputs/`), which
`code/observability_contract_benchmark/README.md` maps to this repository. The instructions of the evaluation
packets that named private project folders are replaced by the same restriction without the folder names. The
locked SHA-256 values quoted inside the protocols (for example `FB4B7DFB...` for the matched-coverage protocol and
`7ECD70A0...` for the revision protocol) refer to the frozen originals.
