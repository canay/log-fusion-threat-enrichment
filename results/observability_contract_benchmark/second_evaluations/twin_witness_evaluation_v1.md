# E1 independent evaluation

Frozen inputs were evaluated using newly written code.

Comparator fixtures: 6/6 passed; executed before real comparisons.

E1-R: 576 formed; 0 pass P4; 576 structurally defective.

E1-D: 4608 formed; 160 pass P4; 4448 structurally defective.

E1-W: 2304 formed; 0 pass P4; 2304 structurally defective.

Integrity limitation: required hash entry absent. The decision-hash file contains no exporter hash entries. P2 explicitly requires that cross-check, so affected exporter bytes are not used. Selected-record acceptances depending on them, and their witnesses, are defective.

Pair keys were obtained by joining ledger session identifiers to identical pre/post manifest tuples. Ledger packet times define gap levels exactly.

All count partitions and totals are reported in E1_EVAL.json, with per-unit reasons and the inputs’ SHA-256 values.

Validation identities: all passed.
