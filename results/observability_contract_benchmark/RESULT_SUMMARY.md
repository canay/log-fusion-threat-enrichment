# Observability-contract benchmark: result summary

Every number below is read from the file named with it; `TRACEABILITY.md` maps the
files to the manuscript and its Supporting Information. The mechanisms are
constructed, the arm-level rates depend on the constructed allocation, and no
statement about prevalence in operational traffic follows from them.

## Completion and outcomes (Table 4, Figure 2)

All 576 invocations completed, 144 for each of T1, T2, F1 and F2, and all 3,456
generator-side pairs entered the analysis (`run_record/RUN_PROVENANCE.json`,
`aggregate/endpoint_summary.json`). `MULTIPLE_ABSTAIN` occurred in none of the
192 arm-rule-engine-pipeline cells, and every outcome count is identical in the
four engine/pipeline cells of its arm and rule. Declared-contract linkage was
correct in all 288 pairs of each of the four safe controls and mixed in all 288
pairs of reuse gap and clock-understated collision. It was wrong in all 288 pairs
of combined stress and NAT false-fresh collision and in all 18 acceptances of
export-window omission. In export-boundary displacement 74 of 89 acceptances
were mixed, and in NAT known-stale 142 of 288 were wrong.

## Guarded rule (Section 5.2)

The guarded rule emitted 497 `CONTRACT_ABSTAIN` outcomes. Unsafe acceptance among
accepted pairs moved from 0.493 to 0.475 in NAT known-stale and from 0.831 to
0.853 in export-boundary displacement, and it stayed at 1.0 in the five arms in
which every declared acceptance is unsafe. The feed process drew 494 of the
3,456 pair positions as known-incomplete, 213 content-correct and 281
content-unknown (`aggregate/feed_process_crosstab.json`); the reconciliation of
these draws with the abstentions is reported in Section S8 of the Supporting
Information.

## Matched-coverage comparison (Table 5, Sections S3 to S7)

On the six confirmatory seeds the first hypothesis was not supported: 22 of the
120 named cells were valid, and 14 of them are counterexamples. All 14 are
reductions by abstention of L4 in NAT false-fresh collision and combined stress
and of L5 in NAT false-fresh collision and the two F2 cells of combined stress.
The second hypothesis is "protocol only" because the record-internal check D could not run
on the public tables, and L3 was unavailable (`matched_coverage/a1_results.json`,
`matched_coverage/RESULTS_SUMMARY.md`). The Holm adjustment over the fixed family
of four comparators replaces the frozen adjustment as a reporting correction
(`matched_coverage/a1_reporting_corrections.json`).

## Implementation agreement and record surfaces (Section 5.4, Table 6)

No pair changed its six-way outcome between the tested engines and pipelines.
F1 and F2 records of the same generator-side pair diverged in 432 of 3,456 pairs,
72 at each of six surface levels of the two sessionization arms. The conditional
pair-level bounds fall below 0.05, but the conservative seed-cluster bound is
0.2209, so equivalence below that margin is not established
(`aggregate/surface_level_summary.json`).

## Capture-based membership re-derivation (Section 3.2, Table S8)

The re-derivation from the captured packets alone agreed with the ledger-derived
membership for 22,896 of 23,040 records; for the other 144, all in combined
stress, the capture-derived set is strictly contained. It recovered all 1,440
mixed records, counted 53,064 traffic-capture packets per pipeline, and is
labeled partial because only one packet per session carries the nonce
(`membership_rederivation/label.json`). The independent recount reached the same
totals (`recount/recount_summary.md`).

## Twin-witness arm (Section 5.1, Sections S10 and S11)

In offline replay, both exporters wrote identical decoded records for a
two-session sequence on one five-tuple and for one TCP connection with the same
packet times and lengths. This held in 72 of 72 pairs at each reuse gap (0.5,
0.9, 1.1 and 1.5 s), 576 of 576 pairs in all
(`twin_witness/record_comparison.json`). The rule
decisions were equal in 4,608 of 4,608 units and the post hoc witness decisions
in 2,304 of 2,304 (`twin_witness/RESULTS_SUMMARY.md`). The second evaluation under
deviation D1 agrees (`second_evaluations/twin_witness_evaluation_D1.md`); the
earlier second evaluation admitted no exporter output under the first wording
of its input check and is not admitted
(`second_evaluations/twin_witness_evaluation_v1.md`).

## Re-export without timeout arguments (Section 6.5, Section S12)

Re-exporting the 144 traffic captures with each exporter's built-in timeout
behavior gave the frozen rows in 288 of 288 units. In 234 units the row order is
also the same, and the other 54 (combined stress under F2 and both sessionization
arms) differ only in row order. The replay control reproduced 288 of 288 units,
23,040 rows (`default_profile/`), and the second evaluation agrees
(`second_evaluations/default_profile_evaluation.md`). No session's forward
packets were assigned to two or more records in any of the 13,824 session and
pipeline units (`second_evaluations/split_session_evaluation.md`).

## Seed-level stability (Data S1, Section S5)

`seed_stability/Data_S1_seed_stability.csv` has 1,920 rows, 960 for the original
design over 12 seeds and 960 for the comparators over the six confirmatory seeds;
1,541 rows are constant over their seeds. Its SHA-256 is
`6560CA7A11021EB6EC6FF8996C137C1137CB7063F164D0404F11A889829C6FA7`.

## Boundaries

The evidence covers two fixed Suricata versions of one threat-engine family and
two exporter stages of one collection and decoding family, offline replay from
capture files, and the mechanisms and magnitudes of the twelve arms. The packet
count and duration checks are post hoc witnesses, not methods. Expiry in live
capture, other exporters, collectors and engine families, and the frequency of
these mechanisms at operational sites were not measured.
