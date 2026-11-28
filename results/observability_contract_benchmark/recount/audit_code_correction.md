# Correction of Check 1 in `audit_checks.py` (owner's log)

2026-11-19, protocol 5.5 step 3. No value of any other evaluation was received or used.

**File.** `<audit-records>/method_audit/tools/audit_checks.py`, SHA-256 `E93EFC4B0E06714EAE89FF6A18010DE58A6C0607683639942850BF35E8BCCAE2`. It was copied unchanged to `src/audit_checks.original.py` and `src/audit_checks.py`; both copies had that SHA-256 before any edit. Only `src/audit_checks.py` was then changed. The audit file itself was not modified.

**Defect, line and failing value.** Lines 59-60, `dur = r["end_epoch"] - r["start_epoch"]` and `if dur < THR - 1e-9:`, with `THR = 0.32` (line 42) and `traffic_truth.json` loaded as binary floats (line 16). Failing value: `+dur` columns `acc 24, unsafe 24, corr_res 0` in each of the four `clock_understated_collision` cells (T1/F1, T1/F2, T2/F1, T2/F2). The unchanged copy, run on the same root, reproduces it (`all4` means the four cells have identical counts):

```
clock_understated_collision                all4  144   0 |  144    144        0 |   24     24        0
```

**Corrected value** (`out/audit_checks.stdout.txt`):

```
clock_understated_collision                all4  144   0 |  144    144        0 |    0      0        0
```

## 1. Unified diff of the two copies

`diff -u src/audit_checks.original.py src/audit_checks.py`

```diff
--- src/audit_checks.original.py
+++ src/audit_checks.py
@@ -4,16 +4,21 @@
          (post hoc, exploratory; NOT manuscript evidence).
 Check 2: alert lateness (_alert_after_marker_s) by TCP termination level and engine.
 """
+import decimal
 import json
 import statistics
 import sys
 from collections import Counter, defaultdict
 from pathlib import Path
 
+# Correction 2026-11-19 (Check 1): the selected record's duration is computed exactly from the decimal
+# text of its start and end; a Decimal operation that would have to round raises instead of rounding.
+decimal.getcontext().traps[decimal.Inexact] = True
+
 root = Path(sys.argv[1])
 priv = root / "in/r3analysis/private"
 with (priv / "traffic_truth.json").open("r", encoding="utf-8-sig") as fh:
-    traffic = json.load(fh)
+    traffic = json.load(fh, parse_float=decimal.Decimal)  # start_epoch/end_epoch as exact decimals, not floats
 with (priv / "event_truth.json").open("r", encoding="utf-8-sig") as fh:
     events = json.load(fh)
 with (priv / "decision_rows.json").open("r", encoding="utf-8-sig") as fh:
@@ -39,7 +44,7 @@
 print("positive control: Table 3 counts reproduced (reuse_gap 288 mixed; NAT known-stale 146/142; displacement 74 mixed)")
 
 # ---- Check 1: duration filter on the declared contract ----
-THR = 0.32
+THR = decimal.Decimal("0.32")  # exact threshold (the float 0.32 is slightly above 0.32); prints as 0.32
 print(f"\n=== Check 1: declared contract + 'reject if selected record duration >= {THR} s' (confirmatory seeds) ===")
 cells = defaultdict(lambda: Counter())
 for d in decisions:
@@ -56,8 +61,8 @@
         c["unsafe0"] += out in UNSAFE
         c["corr_res0"] += (out == "UNIQUE_CORRECT" and bool(d["resolvable"]))
         r = rec[(d["pool_id"], d["traffic_pipeline"], d["selected_traffic_id"])]
-        dur = r["end_epoch"] - r["start_epoch"]
-        if dur < THR - 1e-9:
+        dur = r["end_epoch"] - r["start_epoch"]  # exact Decimal difference of the stored decimal texts
+        if dur < THR:  # kept only when strictly shorter than THR; a duration of exactly THR is rejected
             c["acc1"] += 1
             c["unsafe1"] += out in UNSAFE
             c["corr_res1"] += (out == "UNIQUE_CORRECT" and bool(d["resolvable"]))
```

## 2. The rule as implemented

An acceptance is kept by the duration filter only if the duration of its selected record, `end_epoch` minus `start_epoch`, both read from the number text of `traffic_truth.json` as `decimal.Decimal` (`json.load(..., parse_float=decimal.Decimal)`) and subtracted exactly (the decimal `Inexact` signal is trapped, so a difference that would have to be rounded raises instead of being used), is strictly less than `decimal.Decimal("0.32")`, so that an acceptance whose selected record lasts 0.32 s or more, exactly 0.32 s included, is rejected, with no binary float and no tolerance in the test.

## 3. Acceptances whose selected record lasts exactly 0.32 s

Population as in Check 1: `rule == "declared_contract"`, confirmatory seeds, outcome `UNIQUE_CORRECT`, `UNIQUE_MIXED` or `UNIQUE_WRONG`. Durations are exact decimal differences. Source: `out/correction_diagnostics.stdout.txt`, section A.

| `clock_understated_collision` cell | acceptances (all unsafe) | selected record lasts exactly 0.32 s | of these, kept by the original test | of these, kept by the corrected test |
|---|---|---|---|---|
| T1/F1 | 144 | **36** | 24 | 0 |
| T1/F2 | 144 | **36** | 24 | 0 |
| T2/F1 | 144 | **36** | 24 | 0 |
| T2/F2 | 144 | **36** | 24 | 0 |

- All 36 per cell are unsafe acceptances. The other 108 acceptances per cell select records that last longer than 0.32 s and are rejected by both tests; none selects a record shorter than 0.32 s. The records selected in this arm last exactly 0.32, 0.42, 0.52 or 0.82 s (144 acceptances each, summed over the four cells).
- No cell of any other arm has an acceptance whose selected record lasts exactly 0.32 s.
- Why the original test split the 36: both epochs are near 1.6e9, where neighbouring binary floats are 2^-22 s (about 2.4e-7 s) apart, so the float difference of a record that lasts exactly 0.32 s comes out as 0.31999993324279785 (24 per cell; below `0.32 - 1e-9`, kept) or as 0.32000017166137695 (12 per cell; rejected). The 1e-9 tolerance is about 240 times smaller than that spacing.

## 4. Selected records whose start or end text carries more than three decimals

**0.** Counted on the `start_epoch` and `end_epoch` number texts as stored in `traffic_truth.json`:

- 0 of the 2848 distinct records selected by the 5696 acceptances that Check 1 examines (all arms, all four cells); counted per acceptance, 0 of 5696.
- 0 of all 23040 records in the file.
- The number texts carry 1, 2 or 3 decimals (a trailing zero is not written) and none uses an exponent; `_start_raw` and `_end_raw` carry exactly 3 decimals in every record, and none carries more. The two representations are equal as exact decimals in all 23040 records (character-identical in 20517).

Every start, end and duration is therefore a whole number of milliseconds, and "lasts exactly 0.32 s" is an exact comparison.

## 5. Check 0's positive control

**It still passes.** The three assertions hold and the line `positive control: Table 3 counts reproduced (reuse_gap 288 mixed; NAT known-stale 146/142; displacement 74 mixed)` is printed; exit code 0, standard error empty. Check 0 reads only `decision_rows.json`, which is loaded as before.

## Changes outside lines 59-60, and why

Line numbers of the audit file, with the corrected copy's in brackets.

1. Line 16 [21]: `json.load(fh, parse_float=decimal.Decimal)`, for `traffic_truth.json` only. The file holds 46080 numbers with a fractional part, and they are exactly the `start_epoch` and `end_epoch` of its 23040 records; the script uses them only in the subtraction. `event_truth.json` and `decision_rows.json` are loaded as before.
2. Line 42 [47]: `THR = decimal.Decimal("0.32")`. Forced by exact loading: the binary float 0.32 is 0.320000000000000006661338147750939242541790008544921875, so an exact duration of 0.32 would compare as shorter than it and be kept. The heading still prints `0.32`.
3. Lines 59-60 [64-65]: the subtraction is the same expression, now on exact decimals; `- 1e-9` is removed.
4. Added `import decimal` [7] and `decimal.getcontext().traps[decimal.Inexact] = True` [16, with a two-line comment]. This makes exactness a property of the code, not of the data: a difference that could not be represented exactly would stop the script. With these inputs it never fires (operands of at most 13 significant digits, context precision 28).

Nothing else was changed: populations, cells, outcomes, resolvability, the printed format, Check 0 and Check 2 are as in the audit file.

## Effect on the output

`diff -u out/audit_checks.original.stdout.txt out/audit_checks.stdout.txt` (unchanged copy against corrected copy, same root, same interpreter):

```diff
--- out/audit_checks.original.stdout.txt
+++ out/audit_checks.stdout.txt
@@ -3,7 +3,7 @@
 === Check 1: declared contract + 'reject if selected record duration >= 0.32 s' (confirmatory seeds) ===
 arm                                        cell   n  res | L0: acc unsafe corr_res | +dur: acc unsafe corr_res
 clock_calibrated                           all4  144 144 |  144      0      144 |  144      0      144
-clock_understated_collision                all4  144   0 |  144    144        0 |   24     24        0
+clock_understated_collision                all4  144   0 |  144    144        0 |    0      0        0
 combined_stress                            all4  144  72 |  144    144        0 |    0      0        0
 export_boundary_displacement               all4  144  45 |   47     38        9 |    0      0        0
 export_window_omission                     all4  144   0 |    9      9        0 |    9      9        0
```

That is the only difference in the 57 output lines. The heading, every other Check 1 row, the two pooled lines, Check 0 and Check 2 are byte-identical. The pooled lines count correct acceptances on resolvable pairs, and the acceptances that the correction rejects are all unsafe:

```
pooled T1/F1: resolvable 1125; correct coverage L0 731/1125=0.6498; +dur 722/1125=0.6418; difference 0.0080
pooled T1/F2: resolvable 1125; correct coverage L0 731/1125=0.6498; +dur 650/1125=0.5778; difference 0.0720
```

The two tests disagree on 96 acceptances in total, 24 in each of the four `clock_understated_collision` cells, all unsafe, all with an exact duration of 0.32 s, all in the direction "original kept, corrected rejects". No acceptance moves the other way and no other arm is affected (`out/correction_diagnostics.stdout.txt`, section C).

## Files in this folder

- `src/audit_checks.original.py`: the audit file, unchanged.
- `src/audit_checks.py`: the corrected copy.
- `src/correction_diagnostics.py`: produces the counts in sections 3 and 4 and the comparison of the two tests; not part of the audit code.
- `out/audit_checks.stdout.txt`, `out/audit_checks.stderr.txt`: complete output of the corrected copy (standard error is empty).
- `out/audit_checks.original.stdout.txt`: complete standard output of the unchanged copy (its standard error was empty, exit code 0).
- `out/correction_diagnostics.stdout.txt`: output of the diagnostics (its standard error was empty, exit code 0).
- `out/CORRECTION.md`: this file.
- `RUN_MANIFEST.json`: SHA-256 of the files above, of the audit file and of the three inputs.

Commands, run from this folder with Python 3.12.7 on Windows, `ROOT` being `<project>\<runs>\matched_coverage_comparison`. The standard error of the second and third commands went to files under `tmp/`, which were empty and were deleted with the other temporary files:

```
python src/audit_checks.py "ROOT" > out/audit_checks.stdout.txt 2> out/audit_checks.stderr.txt
python src/audit_checks.original.py "ROOT" > out/audit_checks.original.stdout.txt
python src/correction_diagnostics.py "ROOT" > out/correction_diagnostics.stdout.txt
```

The output files have the CRLF line ends that Python writes on Windows.
