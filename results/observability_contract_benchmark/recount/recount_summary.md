Independent recount; exact values, complete exceptions and source citations are in R_items.json.

All 1169 input hashes verified; no missing or differing input. Capture-only A2 outputs were frozen before private truth was opened.

| Arm | F1 mixed / pure / non-member | F2 mixed / pure / non-member |
|---|---|---|
| clock_calibrated | 0 / 576 / 576 | 0 / 576 / 576 |
| clock_understated_collision | 288 / 0 / 288 | 288 / 0 / 288 |
| combined_stress | 0 / 504 / 504 | 0 / 504 / 504 |
| export_boundary_displacement | 144 / 288 / 432 | 144 / 288 / 432 |
| export_window_omission | 0 / 288 / 288 | 0 / 288 / 288 |
| nat_false_fresh_collision | 0 / 576 / 576 | 0 / 576 / 576 |
| nat_fresh | 0 / 576 / 576 | 0 / 576 / 576 |
| nat_known_stale | 0 / 576 / 576 | 0 / 576 / 576 |
| reuse_gap | 288 / 0 / 288 | 288 / 0 / 288 |
| sessionization_tcp_termination_surface | 0 / 576 / 576 | 0 / 576 / 576 |
| sessionization_udp_directionality_surface | 0 / 576 / 432 | 0 / 576 / 432 |
| unique_control | 0 / 576 / 576 | 0 / 576 / 576 |

A2 category totals: equal=22896, strict_subset=144, strict_superset=0, partial_intersection=0, disjoint=0.

Pooled resolvable correct coverage (exact):
- F1: before 1462/2250; after 1444/2250.
- F2: before 1462/2250; after 1300/2250.

Filtered validity: matched=36, not matched=12.

Q3 ambiguous packets: 0; unreconciled records: 0.

Identity checks: passed=219801.

Undefined values are empty mixed/pure-record duration extrema (Q1c), empty resolvable cell coverages (Q1d), and empty last-direction class maxima (Q2b). The full status_index lists their scopes and JSON paths. No unevaluable quantity is present.

Q5 cites verified archive members and exact source lines. nfpcapd periodically scans capture-time expiry; softflowd -r uses forced expiry and an EOF flush; Suricata alert timestamps belong to the packet being inspected, including synthetic cleanup packets.
