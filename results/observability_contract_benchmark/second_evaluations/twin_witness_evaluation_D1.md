# Independent E1 evaluation

Computed only from the packet inputs. Emitted text is preserved; new time arithmetic uses exact fractions. No truth labels were assigned or compared.

Terminal status: COMPLETED.

## F
Comparator fixtures: all passed.

## E1-R
| Pipeline | Gap (s, exact) | Eligible | Identical | Multiplicity only | Field value |
|---|---:|---:|---:|---:|---:|
| F1 | 1/2 | 72 | 72 | 0 | 0 |
| F1 | 9/10 | 72 | 72 | 0 | 0 |
| F1 | 11/10 | 72 | 72 | 0 | 0 |
| F1 | 3/2 | 72 | 72 | 0 | 0 |
| F2 | 1/2 | 72 | 72 | 0 | 0 |
| F2 | 9/10 | 72 | 72 | 0 | 0 |
| F2 | 11/10 | 72 | 72 | 0 | 0 |
| F2 | 3/2 | 72 | 72 | 0 | 0 |
Structural pair/pipeline defects: 0.
Ledger session identifiers join to manifest tuples; equality of pre/post keys is required. Maximum gap deviations and all pair populations are in JSON.

## E1-D
| Rule | Eligible | Equal | Unequal | Defective |
|---|---:|---:|---:|---:|
| tuple_unique | 1152 | 1152 | 0 | 0 |
| nearest_time | 1152 | 1152 | 0 | 0 |
| declared_contract | 1152 | 1152 | 0 | 0 |
| guarded_contract | 1152 | 1152 | 0 | 0 |

## E1-W
| Rule | Eligible | Equal | Unequal | Defective |
|---|---:|---:|---:|---:|
| duration_filter | 1152 | 1152 | 0 | 0 |
| count_check | 1152 | 1152 | 0 | 0 |
Both witnesses are post hoc: duration ≥320 ms and input packets ≥10 reject, including equality. Abstentions remain in denominators.

Identity checks: all passed.
Input integrity defects: 0.
Detailed populations, unequal units, record identities, format issues, input hashes and structural defects are retained in E1_EVAL.json.
