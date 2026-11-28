# Z results

Z counts sessions whose forward traffic packets establish membership in at least two records of their forward key in one pool/pipeline.

| Arm | Pipeline | Z | Session population | Status |
|---|---|---:|---:|---|
| clock_calibrated | F1 | 0 | 576 | evaluable |
| clock_calibrated | F2 | 0 | 576 | evaluable |
| clock_understated_collision | F1 | 0 | 576 | evaluable |
| clock_understated_collision | F2 | 0 | 576 | evaluable |
| combined_stress | F1 | 0 | 576 | evaluable |
| combined_stress | F2 | 0 | 576 | evaluable |
| export_boundary_displacement | F1 | 0 | 576 | evaluable |
| export_boundary_displacement | F2 | 0 | 576 | evaluable |
| export_window_omission | F1 | 0 | 576 | evaluable |
| export_window_omission | F2 | 0 | 576 | evaluable |
| nat_false_fresh_collision | F1 | 0 | 576 | evaluable |
| nat_false_fresh_collision | F2 | 0 | 576 | evaluable |
| nat_fresh | F1 | 0 | 576 | evaluable |
| nat_fresh | F2 | 0 | 576 | evaluable |
| nat_known_stale | F1 | 0 | 576 | evaluable |
| nat_known_stale | F2 | 0 | 576 | evaluable |
| reuse_gap | F1 | 0 | 576 | evaluable |
| reuse_gap | F2 | 0 | 576 | evaluable |
| sessionization_tcp_termination_surface | F1 | 0 | 576 | evaluable |
| sessionization_tcp_termination_surface | F2 | 0 | 576 | evaluable |
| sessionization_udp_directionality_surface | F1 | 0 | 576 | evaluable |
| sessionization_udp_directionality_surface | F2 | 0 | 576 | evaluable |
| unique_control | F1 | 0 | 576 | evaluable |
| unique_control | F2 | 0 | 576 | evaluable |

Complete qualifying-session lists, record identifiers, forward packet witnesses, full session populations, input hashes and validation identities are in `Z_items.json`.

Capture-derived packet/record relations and nonce sets were written and hashed in the run manifest before private truth was opened. They remain unchanged. Z uses ledger session identities with exact capture timestamps.

Validation identities: 2012 passed; 0 failed; 0 unevaluable.
Input integrity failures: 0. Exporter format issues: 0.
Unevaluable or undefined Z cells: none.
Failed flag for Z: false.
