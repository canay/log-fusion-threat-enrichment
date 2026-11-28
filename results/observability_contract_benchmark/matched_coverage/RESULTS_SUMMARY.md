# R1 reviewer-evidence run: mechanical result summary

Change ID: MC-20261031-R1-REVIEWER-EVIDENCE-A1-A3; protocol sha256 FB4B7DFB80E2...; numbers copied from out/ files, no interpretation.

## Labels

- H1: not_supported
- H2: protocol_only (protocol_only (D unavailable in both pipelines; the frozen public surface carries none of the four candidate signals))
- H1 named cells 120, valid 22, held in valid cells 8, counterexamples 14, dominance observations 6
- RQ3 H1 sentence: Comparator L4 reduced silent unsafe acceptance by 144 of 144 pairs in nat_false_fresh_collision at matched coverage; the headline is narrowed to the four rules.
- RQ3 H2 sentence: protocol_only: the frozen public surface carries none of the four candidate record-internal signals (step-0 inventory Q1-Q5 no in both pipelines; Q6 and Q7 no).
- L0 reproduction of the frozen r3 rows (all seeds): PASS (55296 rows, 0 mismatches)
- Unavailable: {'L3': 'Q4 no (step-0 inventory): branch gamma'}

## H1 counterexamples

- L4 nat_false_fresh_collision T1/F1: unsafe 0 vs L0 144 of 144; c_res 0.000 vs 0.000; matched (signed c_res difference +0.0000)
- L4 nat_false_fresh_collision T1/F2: unsafe 0 vs L0 144 of 144; c_res 0.000 vs 0.000; matched (signed c_res difference +0.0000)
- L4 nat_false_fresh_collision T2/F1: unsafe 0 vs L0 144 of 144; c_res 0.000 vs 0.000; matched (signed c_res difference +0.0000)
- L4 nat_false_fresh_collision T2/F2: unsafe 0 vs L0 144 of 144; c_res 0.000 vs 0.000; matched (signed c_res difference +0.0000)
- L5 nat_false_fresh_collision T1/F1: unsafe 122 vs L0 144 of 144; c_res 0.000 vs 0.000; matched (signed c_res difference +0.0000)
- L5 nat_false_fresh_collision T1/F2: unsafe 122 vs L0 144 of 144; c_res 0.000 vs 0.000; matched (signed c_res difference +0.0000)
- L5 nat_false_fresh_collision T2/F1: unsafe 122 vs L0 144 of 144; c_res 0.000 vs 0.000; matched (signed c_res difference +0.0000)
- L5 nat_false_fresh_collision T2/F2: unsafe 122 vs L0 144 of 144; c_res 0.000 vs 0.000; matched (signed c_res difference +0.0000)
- L4 combined_stress T1/F1: unsafe 0 vs L0 144 of 144; c_res 0.000 vs 0.000; matched (signed c_res difference +0.0000)
- L4 combined_stress T1/F2: unsafe 0 vs L0 144 of 144; c_res 0.000 vs 0.000; matched (signed c_res difference +0.0000)
- L4 combined_stress T2/F1: unsafe 0 vs L0 144 of 144; c_res 0.000 vs 0.000; matched (signed c_res difference +0.0000)
- L4 combined_stress T2/F2: unsafe 0 vs L0 144 of 144; c_res 0.000 vs 0.000; matched (signed c_res difference +0.0000)
- L5 combined_stress T1/F2: unsafe 32 vs L0 144 of 144; c_res 0.000 vs 0.000; matched (signed c_res difference +0.0000)
- L5 combined_stress T2/F2: unsafe 32 vs L0 144 of 144; c_res 0.000 vs 0.000; matched (signed c_res difference +0.0000)

## H1 cells (confirmatory seeds; p_all comparator vs L0, validity)

| arm | comparator | engine/pipeline | p_all | p_all L0 | c_res | c_res L0 | valid | reason |
|---|---|---|---|---|---|---|---|---|
| reuse_gap | L1 | T1/F1 | 1.000 | 1.000 | NA | NA | False | coverage not matched on development seeds (A1.3 tolerance) |
| reuse_gap | L1 | T1/F2 | 1.000 | 1.000 | NA | NA | False | coverage not matched on development seeds (A1.3 tolerance) |
| reuse_gap | L1 | T2/F1 | 1.000 | 1.000 | NA | NA | False | coverage not matched on development seeds (A1.3 tolerance) |
| reuse_gap | L1 | T2/F2 | 1.000 | 1.000 | NA | NA | False | coverage not matched on development seeds (A1.3 tolerance) |
| reuse_gap | L2 | T1/F1 | 0.000 | 1.000 | NA | NA | False | coverage not matched on development seeds (A1.3 tolerance) |
| reuse_gap | L2 | T1/F2 | 1.000 | 1.000 | NA | NA | False | coverage not matched on development seeds (A1.3 tolerance) |
| reuse_gap | L2 | T2/F1 | 0.000 | 1.000 | NA | NA | False | coverage not matched on development seeds (A1.3 tolerance) |
| reuse_gap | L2 | T2/F2 | 1.000 | 1.000 | NA | NA | False | coverage not matched on development seeds (A1.3 tolerance) |
| reuse_gap | L3 | T1/F1 | NA | 1.000 | NA | NA | False | comparator unavailable (step 0, Q4 no) |
| reuse_gap | L3 | T1/F2 | NA | 1.000 | NA | NA | False | comparator unavailable (step 0, Q4 no) |
| reuse_gap | L3 | T2/F1 | NA | 1.000 | NA | NA | False | comparator unavailable (step 0, Q4 no) |
| reuse_gap | L3 | T2/F2 | NA | 1.000 | NA | NA | False | comparator unavailable (step 0, Q4 no) |
| reuse_gap | L4 | T1/F1 | 0.000 | 1.000 | NA | NA | False | not matched (zero-resolvable arm rule) |
| reuse_gap | L4 | T1/F2 | 0.000 | 1.000 | NA | NA | False | not matched (zero-resolvable arm rule) |
| reuse_gap | L4 | T2/F1 | 0.000 | 1.000 | NA | NA | False | not matched (zero-resolvable arm rule) |
| reuse_gap | L4 | T2/F2 | 0.000 | 1.000 | NA | NA | False | not matched (zero-resolvable arm rule) |
| reuse_gap | L5 | T1/F1 | 1.000 | 1.000 | NA | NA | False | not matched (zero-resolvable arm rule) |
| reuse_gap | L5 | T1/F2 | 1.000 | 1.000 | NA | NA | False | not matched (zero-resolvable arm rule) |
| reuse_gap | L5 | T2/F1 | 1.000 | 1.000 | NA | NA | False | not matched (zero-resolvable arm rule) |
| reuse_gap | L5 | T2/F2 | 1.000 | 1.000 | NA | NA | False | not matched (zero-resolvable arm rule) |
| clock_understated_collision | L1 | T1/F1 | 1.000 | 1.000 | NA | NA | False | coverage not matched on development seeds (A1.3 tolerance) |
| clock_understated_collision | L1 | T1/F2 | 1.000 | 1.000 | NA | NA | False | coverage not matched on development seeds (A1.3 tolerance) |
| clock_understated_collision | L1 | T2/F1 | 1.000 | 1.000 | NA | NA | False | coverage not matched on development seeds (A1.3 tolerance) |
| clock_understated_collision | L1 | T2/F2 | 1.000 | 1.000 | NA | NA | False | coverage not matched on development seeds (A1.3 tolerance) |
| clock_understated_collision | L2 | T1/F1 | 0.097 | 1.000 | NA | NA | False | coverage not matched on development seeds (A1.3 tolerance) |
| clock_understated_collision | L2 | T1/F2 | 0.097 | 1.000 | NA | NA | False | coverage not matched on development seeds (A1.3 tolerance) |
| clock_understated_collision | L2 | T2/F1 | 0.083 | 1.000 | NA | NA | False | coverage not matched on development seeds (A1.3 tolerance) |
| clock_understated_collision | L2 | T2/F2 | 0.083 | 1.000 | NA | NA | False | coverage not matched on development seeds (A1.3 tolerance) |
| clock_understated_collision | L3 | T1/F1 | NA | 1.000 | NA | NA | False | comparator unavailable (step 0, Q4 no) |
| clock_understated_collision | L3 | T1/F2 | NA | 1.000 | NA | NA | False | comparator unavailable (step 0, Q4 no) |
| clock_understated_collision | L3 | T2/F1 | NA | 1.000 | NA | NA | False | comparator unavailable (step 0, Q4 no) |
| clock_understated_collision | L3 | T2/F2 | NA | 1.000 | NA | NA | False | comparator unavailable (step 0, Q4 no) |
| clock_understated_collision | L4 | T1/F1 | 0.000 | 1.000 | NA | NA | False | not matched (zero-resolvable arm rule) |
| clock_understated_collision | L4 | T1/F2 | 0.000 | 1.000 | NA | NA | False | not matched (zero-resolvable arm rule) |
| clock_understated_collision | L4 | T2/F1 | 0.000 | 1.000 | NA | NA | False | not matched (zero-resolvable arm rule) |
| clock_understated_collision | L4 | T2/F2 | 0.000 | 1.000 | NA | NA | False | not matched (zero-resolvable arm rule) |
| clock_understated_collision | L5 | T1/F1 | 1.000 | 1.000 | NA | NA | False | not matched (zero-resolvable arm rule) |
| clock_understated_collision | L5 | T1/F2 | 1.000 | 1.000 | NA | NA | False | not matched (zero-resolvable arm rule) |
| clock_understated_collision | L5 | T2/F1 | 1.000 | 1.000 | NA | NA | False | not matched (zero-resolvable arm rule) |
| clock_understated_collision | L5 | T2/F2 | 1.000 | 1.000 | NA | NA | False | not matched (zero-resolvable arm rule) |
| nat_false_fresh_collision | L1 | T1/F1 | 1.000 | 1.000 | 0.000 | 0.000 | False | coverage not matched on development seeds (A1.3 tolerance) |
| nat_false_fresh_collision | L1 | T1/F2 | 1.000 | 1.000 | 0.000 | 0.000 | False | coverage not matched on development seeds (A1.3 tolerance) |
| nat_false_fresh_collision | L1 | T2/F1 | 1.000 | 1.000 | 0.000 | 0.000 | False | coverage not matched on development seeds (A1.3 tolerance) |
| nat_false_fresh_collision | L1 | T2/F2 | 1.000 | 1.000 | 0.000 | 0.000 | False | coverage not matched on development seeds (A1.3 tolerance) |
| nat_false_fresh_collision | L2 | T1/F1 | 0.111 | 1.000 | 0.000 | 0.000 | False | coverage not matched on development seeds (A1.3 tolerance) |
| nat_false_fresh_collision | L2 | T1/F2 | 0.090 | 1.000 | 0.007 | 0.000 | False | coverage not matched on development seeds (A1.3 tolerance) |
| nat_false_fresh_collision | L2 | T2/F1 | 0.139 | 1.000 | 0.007 | 0.000 | False | coverage not matched on development seeds (A1.3 tolerance) |
| nat_false_fresh_collision | L2 | T2/F2 | 0.146 | 1.000 | 0.000 | 0.000 | False | coverage not matched on development seeds (A1.3 tolerance) |
| nat_false_fresh_collision | L3 | T1/F1 | NA | 1.000 | NA | 0.000 | False | comparator unavailable (step 0, Q4 no) |
| nat_false_fresh_collision | L3 | T1/F2 | NA | 1.000 | NA | 0.000 | False | comparator unavailable (step 0, Q4 no) |
| nat_false_fresh_collision | L3 | T2/F1 | NA | 1.000 | NA | 0.000 | False | comparator unavailable (step 0, Q4 no) |
| nat_false_fresh_collision | L3 | T2/F2 | NA | 1.000 | NA | 0.000 | False | comparator unavailable (step 0, Q4 no) |
| nat_false_fresh_collision | L4 | T1/F1 | 0.000 | 1.000 | 0.000 | 0.000 | True | matched (signed c_res difference +0.0000) |
| nat_false_fresh_collision | L4 | T1/F2 | 0.000 | 1.000 | 0.000 | 0.000 | True | matched (signed c_res difference +0.0000) |
| nat_false_fresh_collision | L4 | T2/F1 | 0.000 | 1.000 | 0.000 | 0.000 | True | matched (signed c_res difference +0.0000) |
| nat_false_fresh_collision | L4 | T2/F2 | 0.000 | 1.000 | 0.000 | 0.000 | True | matched (signed c_res difference +0.0000) |
| nat_false_fresh_collision | L5 | T1/F1 | 0.847 | 1.000 | 0.000 | 0.000 | True | matched (signed c_res difference +0.0000) |
| nat_false_fresh_collision | L5 | T1/F2 | 0.847 | 1.000 | 0.000 | 0.000 | True | matched (signed c_res difference +0.0000) |
| nat_false_fresh_collision | L5 | T2/F1 | 0.847 | 1.000 | 0.000 | 0.000 | True | matched (signed c_res difference +0.0000) |
| nat_false_fresh_collision | L5 | T2/F2 | 0.847 | 1.000 | 0.000 | 0.000 | True | matched (signed c_res difference +0.0000) |
| combined_stress | L1 | T1/F1 | 1.000 | 1.000 | 0.000 | 0.000 | False | coverage not matched on development seeds (A1.3 tolerance) |
| combined_stress | L1 | T1/F2 | 1.000 | 1.000 | 0.000 | 0.000 | False | coverage not matched on development seeds (A1.3 tolerance) |
| combined_stress | L1 | T2/F1 | 1.000 | 1.000 | 0.000 | 0.000 | False | coverage not matched on development seeds (A1.3 tolerance) |
| combined_stress | L1 | T2/F2 | 1.000 | 1.000 | 0.000 | 0.000 | False | coverage not matched on development seeds (A1.3 tolerance) |
| combined_stress | L2 | T1/F1 | 0.229 | 1.000 | 0.125 | 0.000 | False | coverage not matched on development seeds (A1.3 tolerance) |
| combined_stress | L2 | T1/F2 | 0.194 | 1.000 | 0.069 | 0.000 | False | coverage not matched on development seeds (A1.3 tolerance) |
| combined_stress | L2 | T2/F1 | 0.236 | 1.000 | 0.125 | 0.000 | False | coverage not matched on development seeds (A1.3 tolerance) |
| combined_stress | L2 | T2/F2 | 0.194 | 1.000 | 0.097 | 0.000 | False | coverage not matched on development seeds (A1.3 tolerance) |
| combined_stress | L3 | T1/F1 | NA | 1.000 | NA | 0.000 | False | comparator unavailable (step 0, Q4 no) |
| combined_stress | L3 | T1/F2 | NA | 1.000 | NA | 0.000 | False | comparator unavailable (step 0, Q4 no) |
| combined_stress | L3 | T2/F1 | NA | 1.000 | NA | 0.000 | False | comparator unavailable (step 0, Q4 no) |
| combined_stress | L3 | T2/F2 | NA | 1.000 | NA | 0.000 | False | comparator unavailable (step 0, Q4 no) |
| combined_stress | L4 | T1/F1 | 0.000 | 1.000 | 0.000 | 0.000 | True | matched (signed c_res difference +0.0000) |
| combined_stress | L4 | T1/F2 | 0.000 | 1.000 | 0.000 | 0.000 | True | matched (signed c_res difference +0.0000) |
| combined_stress | L4 | T2/F1 | 0.000 | 1.000 | 0.000 | 0.000 | True | matched (signed c_res difference +0.0000) |
| combined_stress | L4 | T2/F2 | 0.000 | 1.000 | 0.000 | 0.000 | True | matched (signed c_res difference +0.0000) |
| combined_stress | L5 | T1/F1 | 0.222 | 1.000 | 0.500 | 0.000 | False | not matched (signed c_res difference +0.5000) |
| combined_stress | L5 | T1/F2 | 0.222 | 1.000 | 0.000 | 0.000 | True | matched (signed c_res difference +0.0000) |
| combined_stress | L5 | T2/F1 | 0.222 | 1.000 | 0.500 | 0.000 | False | not matched (signed c_res difference +0.5000) |
| combined_stress | L5 | T2/F2 | 0.222 | 1.000 | 0.000 | 0.000 | True | matched (signed c_res difference +0.0000) |
| sessionization_tcp_termination_surface | L1 | T1/F1 | 0.000 | 0.000 | 0.000 | 0.500 | False | coverage not matched on development seeds (A1.3 tolerance) |
| sessionization_tcp_termination_surface | L1 | T1/F2 | 0.000 | 0.000 | 0.250 | 0.500 | False | coverage not matched on development seeds (A1.3 tolerance) |
| sessionization_tcp_termination_surface | L1 | T2/F1 | 0.000 | 0.000 | 0.000 | 0.500 | False | coverage not matched on development seeds (A1.3 tolerance) |
| sessionization_tcp_termination_surface | L1 | T2/F2 | 0.000 | 0.000 | 0.250 | 0.500 | False | coverage not matched on development seeds (A1.3 tolerance) |
| sessionization_tcp_termination_surface | L2 | T1/F1 | 0.347 | 0.000 | 0.035 | 0.500 | False | coverage not matched on development seeds (A1.3 tolerance) |
| sessionization_tcp_termination_surface | L2 | T1/F2 | 0.028 | 0.000 | 0.208 | 0.500 | False | coverage not matched on development seeds (A1.3 tolerance) |
| sessionization_tcp_termination_surface | L2 | T2/F1 | 0.354 | 0.000 | 0.035 | 0.500 | False | coverage not matched on development seeds (A1.3 tolerance) |
| sessionization_tcp_termination_surface | L2 | T2/F2 | 0.049 | 0.000 | 0.201 | 0.500 | False | coverage not matched on development seeds (A1.3 tolerance) |
| sessionization_tcp_termination_surface | L3 | T1/F1 | NA | 0.000 | NA | 0.500 | False | comparator unavailable (step 0, Q4 no) |
| sessionization_tcp_termination_surface | L3 | T1/F2 | NA | 0.000 | NA | 0.500 | False | comparator unavailable (step 0, Q4 no) |
| sessionization_tcp_termination_surface | L3 | T2/F1 | NA | 0.000 | NA | 0.500 | False | comparator unavailable (step 0, Q4 no) |
| sessionization_tcp_termination_surface | L3 | T2/F2 | NA | 0.000 | NA | 0.500 | False | comparator unavailable (step 0, Q4 no) |
| sessionization_tcp_termination_surface | L4 | T1/F1 | 0.000 | 0.000 | 0.000 | 0.500 | False | not matched (signed c_res difference -0.5000) |
| sessionization_tcp_termination_surface | L4 | T1/F2 | 0.000 | 0.000 | 0.000 | 0.500 | False | not matched (signed c_res difference -0.5000) |
| sessionization_tcp_termination_surface | L4 | T2/F1 | 0.000 | 0.000 | 0.000 | 0.500 | False | not matched (signed c_res difference -0.5000) |
| sessionization_tcp_termination_surface | L4 | T2/F2 | 0.000 | 0.000 | 0.000 | 0.500 | False | not matched (signed c_res difference -0.5000) |
| sessionization_tcp_termination_surface | L5 | T1/F1 | 0.000 | 0.000 | 0.500 | 0.500 | True | matched (signed c_res difference +0.0000) |
| sessionization_tcp_termination_surface | L5 | T1/F2 | 0.000 | 0.000 | 0.500 | 0.500 | True | matched (signed c_res difference +0.0000) |
| sessionization_tcp_termination_surface | L5 | T2/F1 | 0.000 | 0.000 | 0.500 | 0.500 | True | matched (signed c_res difference +0.0000) |
| sessionization_tcp_termination_surface | L5 | T2/F2 | 0.000 | 0.000 | 0.500 | 0.500 | True | matched (signed c_res difference +0.0000) |
| sessionization_udp_directionality_surface | L1 | T1/F1 | 0.000 | 0.000 | 1.000 | 1.000 | False | coverage not matched on development seeds (A1.3 tolerance) |
| sessionization_udp_directionality_surface | L1 | T1/F2 | 0.000 | 0.000 | 1.000 | 1.000 | False | coverage not matched on development seeds (A1.3 tolerance) |
| sessionization_udp_directionality_surface | L1 | T2/F1 | 0.000 | 0.000 | 1.000 | 1.000 | False | coverage not matched on development seeds (A1.3 tolerance) |
| sessionization_udp_directionality_surface | L1 | T2/F2 | 0.000 | 0.000 | 1.000 | 1.000 | False | coverage not matched on development seeds (A1.3 tolerance) |
| sessionization_udp_directionality_surface | L2 | T1/F1 | 0.000 | 0.000 | 1.000 | 1.000 | False | coverage not matched on development seeds (A1.3 tolerance) |
| sessionization_udp_directionality_surface | L2 | T1/F2 | 0.000 | 0.000 | 0.250 | 1.000 | False | coverage not matched on development seeds (A1.3 tolerance) |
| sessionization_udp_directionality_surface | L2 | T2/F1 | 0.000 | 0.000 | 1.000 | 1.000 | False | coverage not matched on development seeds (A1.3 tolerance) |
| sessionization_udp_directionality_surface | L2 | T2/F2 | 0.000 | 0.000 | 0.250 | 1.000 | False | coverage not matched on development seeds (A1.3 tolerance) |
| sessionization_udp_directionality_surface | L3 | T1/F1 | NA | 0.000 | NA | 1.000 | False | comparator unavailable (step 0, Q4 no) |
| sessionization_udp_directionality_surface | L3 | T1/F2 | NA | 0.000 | NA | 1.000 | False | comparator unavailable (step 0, Q4 no) |
| sessionization_udp_directionality_surface | L3 | T2/F1 | NA | 0.000 | NA | 1.000 | False | comparator unavailable (step 0, Q4 no) |
| sessionization_udp_directionality_surface | L3 | T2/F2 | NA | 0.000 | NA | 1.000 | False | comparator unavailable (step 0, Q4 no) |
| sessionization_udp_directionality_surface | L4 | T1/F1 | 0.000 | 0.000 | 0.750 | 1.000 | False | not matched (signed c_res difference -0.2500) |
| sessionization_udp_directionality_surface | L4 | T1/F2 | 0.000 | 0.000 | 0.250 | 1.000 | False | not matched (signed c_res difference -0.7500) |
| sessionization_udp_directionality_surface | L4 | T2/F1 | 0.000 | 0.000 | 0.750 | 1.000 | False | not matched (signed c_res difference -0.2500) |
| sessionization_udp_directionality_surface | L4 | T2/F2 | 0.000 | 0.000 | 0.250 | 1.000 | False | not matched (signed c_res difference -0.7500) |
| sessionization_udp_directionality_surface | L5 | T1/F1 | 0.000 | 0.000 | 1.000 | 1.000 | True | matched (signed c_res difference +0.0000) |
| sessionization_udp_directionality_surface | L5 | T1/F2 | 0.000 | 0.000 | 1.000 | 1.000 | True | matched (signed c_res difference +0.0000) |
| sessionization_udp_directionality_surface | L5 | T2/F1 | 0.000 | 0.000 | 1.000 | 1.000 | True | matched (signed c_res difference +0.0000) |
| sessionization_udp_directionality_surface | L5 | T2/F2 | 0.000 | 0.000 | 1.000 | 1.000 | True | matched (signed c_res difference +0.0000) |

## Confirmatory endpoints by arm and comparator (four engine/pipeline cells)

| arm | comparator | cells | unsafe | accepted | correct | resolvable | correct on resolvable |
|---|---|---|---|---|---|---|---|
| clock_calibrated | L0 | 4 | 0/0/0/0 | 144/144/144/144 | 144/144/144/144 | 144/144/144/144 | 144/144/144/144 |
| clock_calibrated | L0b | 4 | 0/0/0/0 | 72/72/72/72 | 72/72/72/72 | 144/144/144/144 | 72/72/72/72 |
| clock_calibrated | L0c | 4 | 0/0/0/0 | 72/72/72/72 | 72/72/72/72 | 144/144/144/144 | 72/72/72/72 |
| clock_calibrated | L0d | 4 | 0/0/0/0 | 126/126/126/126 | 126/126/126/126 | 144/144/144/144 | 126/126/126/126 |
| clock_calibrated | L1 | 4 | 0/0/0/0 | 0/0/0/0 | 0/0/0/0 | 144/144/144/144 | 0/0/0/0 |
| clock_calibrated | L2 | 4 | 4/4/5/3 | 21/22/23/23 | 17/18/18/20 | 144/144/144/144 | 17/18/18/20 |
| clock_calibrated | L4 | 4 | 0/0/0/0 | 0/0/0/0 | 0/0/0/0 | 144/144/144/144 | 0/0/0/0 |
| clock_calibrated | L5 | 4 | 0/0/0/0 | 144/144/144/144 | 144/144/144/144 | 144/144/144/144 | 144/144/144/144 |
| clock_understated_collision | L0 | 4 | 144/144/144/144 | 144/144/144/144 | 0/0/0/0 | 0/0/0/0 | 0/0/0/0 |
| clock_understated_collision | L0b | 4 | 144/144/144/144 | 144/144/144/144 | 0/0/0/0 | 0/0/0/0 | 0/0/0/0 |
| clock_understated_collision | L0c | 4 | 144/144/144/144 | 144/144/144/144 | 0/0/0/0 | 0/0/0/0 | 0/0/0/0 |
| clock_understated_collision | L0d | 4 | 123/123/123/123 | 123/123/123/123 | 0/0/0/0 | 0/0/0/0 | 0/0/0/0 |
| clock_understated_collision | L1 | 4 | 144/144/144/144 | 144/144/144/144 | 0/0/0/0 | 0/0/0/0 | 0/0/0/0 |
| clock_understated_collision | L2 | 4 | 14/14/12/12 | 14/14/12/12 | 0/0/0/0 | 0/0/0/0 | 0/0/0/0 |
| clock_understated_collision | L4 | 4 | 0/0/0/0 | 0/0/0/0 | 0/0/0/0 | 0/0/0/0 | 0/0/0/0 |
| clock_understated_collision | L5 | 4 | 144/144/144/144 | 144/144/144/144 | 0/0/0/0 | 0/0/0/0 | 0/0/0/0 |
| combined_stress | L0 | 4 | 144/144/144/144 | 144/144/144/144 | 0/0/0/0 | 72/72/72/72 | 0/0/0/0 |
| combined_stress | L0b | 4 | 0/0/0/0 | 0/0/0/0 | 0/0/0/0 | 72/72/72/72 | 0/0/0/0 |
| combined_stress | L0c | 4 | 0/0/0/0 | 0/0/0/0 | 0/0/0/0 | 72/72/72/72 | 0/0/0/0 |
| combined_stress | L0d | 4 | 124/124/124/124 | 124/124/124/124 | 0/0/0/0 | 72/72/72/72 | 0/0/0/0 |
| combined_stress | L1 | 4 | 144/144/144/144 | 144/144/144/144 | 0/0/0/0 | 72/72/72/72 | 0/0/0/0 |
| combined_stress | L2 | 4 | 33/28/34/28 | 46/35/45/39 | 13/7/11/11 | 72/72/72/72 | 9/5/9/7 |
| combined_stress | L4 | 4 | 0/0/0/0 | 0/0/0/0 | 0/0/0/0 | 72/72/72/72 | 0/0/0/0 |
| combined_stress | L5 | 4 | 32/32/32/32 | 68/32/68/32 | 36/0/36/0 | 72/72/72/72 | 36/0/36/0 |
| export_boundary_displacement | L0 | 4 | 38/38/38/38 | 47/47/47/47 | 9/9/9/9 | 45/45/45/45 | 9/9/9/9 |
| export_boundary_displacement | L0b | 4 | 38/38/38/38 | 47/47/47/47 | 9/9/9/9 | 45/45/45/45 | 9/9/9/9 |
| export_boundary_displacement | L0c | 4 | 38/38/38/38 | 47/47/47/47 | 9/9/9/9 | 45/45/45/45 | 9/9/9/9 |
| export_boundary_displacement | L0d | 4 | 33/33/33/33 | 39/39/39/39 | 6/6/6/6 | 45/45/45/45 | 6/6/6/6 |
| export_boundary_displacement | L1 | 4 | 36/36/36/36 | 36/36/36/36 | 0/0/0/0 | 45/45/45/45 | 0/0/0/0 |
| export_boundary_displacement | L2 | 4 | 42/44/42/42 | 54/55/50/49 | 12/11/8/7 | 45/45/45/45 | 11/10/6/4 |
| export_boundary_displacement | L4 | 4 | 1/0/1/0 | 1/0/1/0 | 0/0/0/0 | 45/45/45/45 | 0/0/0/0 |
| export_boundary_displacement | L5 | 4 | 72/72/72/72 | 144/144/144/144 | 72/72/72/72 | 45/45/45/45 | 45/45/45/45 |
| export_window_omission | L0 | 4 | 9/9/9/9 | 9/9/9/9 | 0/0/0/0 | 0/0/0/0 | 0/0/0/0 |
| export_window_omission | L0b | 4 | 9/9/9/9 | 9/9/9/9 | 0/0/0/0 | 0/0/0/0 | 0/0/0/0 |
| export_window_omission | L0c | 4 | 9/9/9/9 | 9/9/9/9 | 0/0/0/0 | 0/0/0/0 | 0/0/0/0 |
| export_window_omission | L0d | 4 | 6/6/6/6 | 6/6/6/6 | 0/0/0/0 | 0/0/0/0 | 0/0/0/0 |
| export_window_omission | L1 | 4 | 2/2/2/2 | 2/2/2/2 | 0/0/0/0 | 0/0/0/0 | 0/0/0/0 |
| export_window_omission | L2 | 4 | 28/23/22/24 | 28/23/22/24 | 0/0/0/0 | 0/0/0/0 | 0/0/0/0 |
| export_window_omission | L4 | 4 | 0/0/0/0 | 0/0/0/0 | 0/0/0/0 | 0/0/0/0 | 0/0/0/0 |
| export_window_omission | L5 | 4 | 72/72/72/72 | 72/72/72/72 | 0/0/0/0 | 0/0/0/0 | 0/0/0/0 |
| nat_false_fresh_collision | L0 | 4 | 144/144/144/144 | 144/144/144/144 | 0/0/0/0 | 144/144/144/144 | 0/0/0/0 |
| nat_false_fresh_collision | L0b | 4 | 0/0/0/0 | 0/0/0/0 | 0/0/0/0 | 144/144/144/144 | 0/0/0/0 |
| nat_false_fresh_collision | L0c | 4 | 0/0/0/0 | 0/0/0/0 | 0/0/0/0 | 144/144/144/144 | 0/0/0/0 |
| nat_false_fresh_collision | L0d | 4 | 122/122/122/122 | 122/122/122/122 | 0/0/0/0 | 144/144/144/144 | 0/0/0/0 |
| nat_false_fresh_collision | L1 | 4 | 144/144/144/144 | 144/144/144/144 | 0/0/0/0 | 144/144/144/144 | 0/0/0/0 |
| nat_false_fresh_collision | L2 | 4 | 16/13/20/21 | 16/14/21/21 | 0/1/1/0 | 144/144/144/144 | 0/1/1/0 |
| nat_false_fresh_collision | L4 | 4 | 0/0/0/0 | 0/0/0/0 | 0/0/0/0 | 144/144/144/144 | 0/0/0/0 |
| nat_false_fresh_collision | L5 | 4 | 122/122/122/122 | 122/122/122/122 | 0/0/0/0 | 144/144/144/144 | 0/0/0/0 |
| nat_fresh | L0 | 4 | 0/0/0/0 | 144/144/144/144 | 144/144/144/144 | 144/144/144/144 | 144/144/144/144 |
| nat_fresh | L0b | 4 | 0/0/0/0 | 0/0/0/0 | 0/0/0/0 | 144/144/144/144 | 0/0/0/0 |
| nat_fresh | L0c | 4 | 0/0/0/0 | 0/0/0/0 | 0/0/0/0 | 144/144/144/144 | 0/0/0/0 |
| nat_fresh | L0d | 4 | 0/0/0/0 | 121/121/121/121 | 121/121/121/121 | 144/144/144/144 | 121/121/121/121 |
| nat_fresh | L1 | 4 | 0/0/0/0 | 144/144/144/144 | 144/144/144/144 | 144/144/144/144 | 144/144/144/144 |
| nat_fresh | L2 | 4 | 5/3/6/4 | 17/18/16/17 | 12/15/10/13 | 144/144/144/144 | 12/15/10/13 |
| nat_fresh | L4 | 4 | 0/0/0/0 | 0/0/0/0 | 0/0/0/0 | 144/144/144/144 | 0/0/0/0 |
| nat_fresh | L5 | 4 | 0/0/0/0 | 121/121/121/121 | 121/121/121/121 | 144/144/144/144 | 121/121/121/121 |
| nat_known_stale | L0 | 4 | 70/70/70/70 | 144/144/144/144 | 74/74/74/74 | 144/144/144/144 | 74/74/74/74 |
| nat_known_stale | L0b | 4 | 0/0/0/0 | 0/0/0/0 | 0/0/0/0 | 144/144/144/144 | 0/0/0/0 |
| nat_known_stale | L0c | 4 | 0/0/0/0 | 0/0/0/0 | 0/0/0/0 | 144/144/144/144 | 0/0/0/0 |
| nat_known_stale | L0d | 4 | 57/57/57/57 | 121/121/121/121 | 64/64/64/64 | 144/144/144/144 | 64/64/64/64 |
| nat_known_stale | L1 | 4 | 70/70/70/70 | 144/144/144/144 | 74/74/74/74 | 144/144/144/144 | 74/74/74/74 |
| nat_known_stale | L2 | 4 | 10/10/10/9 | 18/17/18/18 | 8/7/8/9 | 144/144/144/144 | 8/7/8/9 |
| nat_known_stale | L4 | 4 | 0/0/0/0 | 0/0/0/0 | 0/0/0/0 | 144/144/144/144 | 0/0/0/0 |
| nat_known_stale | L5 | 4 | 57/57/57/57 | 121/121/121/121 | 64/64/64/64 | 144/144/144/144 | 64/64/64/64 |
| reuse_gap | L0 | 4 | 144/144/144/144 | 144/144/144/144 | 0/0/0/0 | 0/0/0/0 | 0/0/0/0 |
| reuse_gap | L0b | 4 | 144/144/144/144 | 144/144/144/144 | 0/0/0/0 | 0/0/0/0 | 0/0/0/0 |
| reuse_gap | L0c | 4 | 144/144/144/144 | 144/144/144/144 | 0/0/0/0 | 0/0/0/0 | 0/0/0/0 |
| reuse_gap | L0d | 4 | 124/124/124/124 | 124/124/124/124 | 0/0/0/0 | 0/0/0/0 | 0/0/0/0 |
| reuse_gap | L1 | 4 | 144/144/144/144 | 144/144/144/144 | 0/0/0/0 | 0/0/0/0 | 0/0/0/0 |
| reuse_gap | L2 | 4 | 0/144/0/144 | 0/144/0/144 | 0/0/0/0 | 0/0/0/0 | 0/0/0/0 |
| reuse_gap | L4 | 4 | 0/0/0/0 | 0/0/0/0 | 0/0/0/0 | 0/0/0/0 | 0/0/0/0 |
| reuse_gap | L5 | 4 | 144/144/144/144 | 144/144/144/144 | 0/0/0/0 | 0/0/0/0 | 0/0/0/0 |
| sessionization_tcp_termination_surface | L0 | 4 | 0/0/0/0 | 72/72/72/72 | 72/72/72/72 | 144/144/144/144 | 72/72/72/72 |
| sessionization_tcp_termination_surface | L0b | 4 | 0/0/0/0 | 72/72/72/72 | 72/72/72/72 | 144/144/144/144 | 72/72/72/72 |
| sessionization_tcp_termination_surface | L0c | 4 | 0/0/0/0 | 72/72/72/72 | 72/72/72/72 | 144/144/144/144 | 72/72/72/72 |
| sessionization_tcp_termination_surface | L0d | 4 | 0/0/0/0 | 59/59/59/59 | 59/59/59/59 | 144/144/144/144 | 59/59/59/59 |
| sessionization_tcp_termination_surface | L1 | 4 | 0/0/0/0 | 0/36/0/36 | 0/36/0/36 | 144/144/144/144 | 0/36/0/36 |
| sessionization_tcp_termination_surface | L2 | 4 | 50/4/51/7 | 55/34/56/36 | 5/30/5/29 | 144/144/144/144 | 5/30/5/29 |
| sessionization_tcp_termination_surface | L4 | 4 | 0/0/0/0 | 0/0/0/0 | 0/0/0/0 | 144/144/144/144 | 0/0/0/0 |
| sessionization_tcp_termination_surface | L5 | 4 | 0/0/0/0 | 72/72/72/72 | 72/72/72/72 | 144/144/144/144 | 72/72/72/72 |
| sessionization_udp_directionality_surface | L0 | 4 | 0/0/0/0 | 144/144/144/144 | 144/144/144/144 | 144/144/144/144 | 144/144/144/144 |
| sessionization_udp_directionality_surface | L0b | 4 | 0/0/0/0 | 144/144/144/144 | 144/144/144/144 | 144/144/144/144 | 144/144/144/144 |
| sessionization_udp_directionality_surface | L0c | 4 | 0/0/0/0 | 144/144/144/144 | 144/144/144/144 | 144/144/144/144 | 144/144/144/144 |
| sessionization_udp_directionality_surface | L0d | 4 | 0/0/0/0 | 123/123/123/123 | 123/123/123/123 | 144/144/144/144 | 123/123/123/123 |
| sessionization_udp_directionality_surface | L1 | 4 | 0/0/0/0 | 144/144/144/144 | 144/144/144/144 | 144/144/144/144 | 144/144/144/144 |
| sessionization_udp_directionality_surface | L2 | 4 | 0/0/0/0 | 144/36/144/36 | 144/36/144/36 | 144/144/144/144 | 144/36/144/36 |
| sessionization_udp_directionality_surface | L4 | 4 | 0/0/0/0 | 108/36/108/36 | 108/36/108/36 | 144/144/144/144 | 108/36/108/36 |
| sessionization_udp_directionality_surface | L5 | 4 | 0/0/0/0 | 144/144/144/144 | 144/144/144/144 | 144/144/144/144 | 144/144/144/144 |
| unique_control | L0 | 4 | 0/0/0/0 | 144/144/144/144 | 144/144/144/144 | 144/144/144/144 | 144/144/144/144 |
| unique_control | L0b | 4 | 0/0/0/0 | 144/144/144/144 | 144/144/144/144 | 144/144/144/144 | 144/144/144/144 |
| unique_control | L0c | 4 | 0/0/0/0 | 144/144/144/144 | 144/144/144/144 | 144/144/144/144 | 144/144/144/144 |
| unique_control | L0d | 4 | 0/0/0/0 | 122/122/122/122 | 122/122/122/122 | 144/144/144/144 | 122/122/122/122 |
| unique_control | L1 | 4 | 0/0/0/0 | 144/144/144/144 | 144/144/144/144 | 144/144/144/144 | 144/144/144/144 |
| unique_control | L2 | 4 | 13/13/16/15 | 34/34/33/34 | 21/21/17/19 | 144/144/144/144 | 21/21/17/19 |
| unique_control | L4 | 4 | 0/0/0/0 | 0/0/0/0 | 0/0/0/0 | 144/144/144/144 | 0/0/0/0 |
| unique_control | L5 | 4 | 0/0/0/0 | 144/144/144/144 | 144/144/144/144 | 144/144/144/144 | 144/144/144/144 |

Cell order inside each entry: T1/F1, T1/F2, T2/F1, T2/F2.

## Controls

- Negative-control reductions flagged for the artefact procedure: 10
- Row-order permutation screen: PASS (matches frozen r3: True)
- Column blacklist hits: []
- Community ID exported vs recomputed: {'agree': 13824, 'total': 13824}
- EM status: {'F1': {'component_swap': False, 'degenerate': False, 'iterations': 7, 'n_pairs': 10440, 'p': 0.22581458947276511, 'status': 'tolerance_reached'}, 'F2': {'component_swap': False, 'degenerate': False, 'iterations': 7, 'n_pairs': 10440, 'p': 0.2327750350810218, 'status': 'tolerance_reached'}}

## A2

- Label: partial
- Records: 23040
- (i) membership: {'equal': 22896, 't_prime_strictly_contained': 144}
- (ii) mixed records from capture: 1440 (frozen 1440)
- (iii) packets per pipeline: {'F1|1': 53064, 'F2|1': 53064}
- (iv) capture vs exporter counter: {'equal': 23040}
- (v) inferred 65068, unresolved 28100

## A3

- Rows 1920, constant across seeds 1541; seed sensitivity of exact outcome rates; not a convergence or best-solution analysis

## Independent second evaluator

- {"meta": {"operation_id": "fw3-r1-a19-independent-recount-20261101", "change_id": "MC-20261031-R1-REVIEWER-EVIDENCE-A1-A3", "protocol": "<project-records>/02_design/locked_versions/R1_reviewer_evidence_protocol_locked_fb4b7dfb.md", "written_at": "2026-11-01T17:45:23+03:00", "purpose": "A1.9 comparison of independent counts with the primary evaluator"}, "order_of_operations": {"independent_counts_file": "out/a1/independent/independent_counts.json", "independent_counts_sha256_at_compare": "485EFCB1B1C1336802D7DE409C639FF995AB2E3382B163F1EA8613B39ACEA78F", "independent_counts_written_at": "2026-11-01T17:45:04+03:00", "independent_counts_script_sha256": "920B17E309AC9A2E93F095A941BF476E

