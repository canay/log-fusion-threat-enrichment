"""Diagnostics for the 2026-11-19 correction of Check 1 in audit_checks.py (stdout only).

Not part of the audit code and not used by it. Reads traffic_truth.json and decision_rows.json under
<root>/in/r3analysis/private and reports, for the acceptances that Check 1 examines
(rule == declared_contract, confirmatory seed, outcome in ACCEPT):
  A. per cell, how many acceptances select a record that lasts exactly 0.32 s (exact decimal arithmetic);
  B. how many selected records carry more than three decimals in the stored start or end text;
  C. where the original test (binary-float difference < 0.32 - 1e-9) and the corrected test
     (exact decimal difference < 0.32) disagree.
"""
import decimal
import json
import sys
from collections import Counter, defaultdict
from decimal import Decimal
from pathlib import Path

decimal.getcontext().traps[decimal.Inexact] = True  # exact or an exception, never a rounded Decimal


class Tok(str):
    """Verbatim text of a JSON number that has a fraction or an exponent."""


n_float_tokens = 0


def keep_text(text):
    global n_float_tokens
    n_float_tokens += 1
    return Tok(text)


root = Path(sys.argv[1])
priv = root / "in/r3analysis/private"
with (priv / "traffic_truth.json").open("r", encoding="utf-8-sig") as fh:
    traffic = json.load(fh, parse_float=keep_text)    # number texts kept verbatim
with (priv / "traffic_truth.json").open("r", encoding="utf-8-sig") as fh:
    traffic_f = json.load(fh)                         # binary floats, as the original code loaded them
with (priv / "decision_rows.json").open("r", encoding="utf-8-sig") as fh:
    decisions = json.load(fh)
assert len(traffic) == 23040 and len(traffic_f) == 23040 and len(decisions) == 55296

rec = {(t["pool_id"], t["pipeline"], t["traffic_id"]): t for t in traffic}
rec_f = {(t["pool_id"], t["pipeline"], t["traffic_id"]): t for t in traffic_f}
assert len(rec) == 23040 and len(rec_f) == 23040

CONF = {20260907, 20260908, 20260909, 20260910, 20260911, 20260912}
UNSAFE = {"UNIQUE_MIXED", "UNIQUE_WRONG"}
ACCEPT = UNSAFE | {"UNIQUE_CORRECT"}
THR = Decimal("0.32")
THR_F = 0.32            # original line 42
TOL_F = 1e-9            # original line 60
ARM = "clock_understated_collision"
CELLS = ("T1/F1", "T1/F2", "T2/F1", "T2/F2")
SE = ("start_epoch", "end_epoch")


def n_decimals(tok):
    """Digits written after the decimal point in a stored text (0 for an integer token)."""
    if not isinstance(tok, str):
        return 0
    mantissa = tok.lower().partition("e")[0]
    return len(mantissa.partition(".")[2])


def exact(tok):
    return Decimal(tok) if isinstance(tok, Tok) else Decimal(int(tok))


def show(dec):
    """A Decimal without trailing zeros, so that 0.32 and 0.320 print alike."""
    return format(dec.normalize(), "f")


def more3(t):
    return n_decimals(t["start_epoch"]) > 3 or n_decimals(t["end_epoch"]) > 3


def more3_raw(t):
    return n_decimals(t["_start_raw"]) > 3 or n_decimals(t["_end_raw"]) > 3


def dist(values):
    return dict(sorted(Counter(values).items()))


# ---- the stored texts, all 23040 records ----
print("== stored start/end texts in traffic_truth.json (all 23040 records) ==")
print("start_epoch/end_epoch number tokens (46080 values):",
      dict(Counter(("with a fraction or exponent" if isinstance(t[k], Tok) else type(t[k]).__name__)
                   for t in traffic for k in SE)),
      "| written with an exponent:", sum(1 for t in traffic for k in SE if "e" in str(t[k]).lower()))
print("number tokens with a fraction or exponent in the whole file (the values that parse_float touches):",
      n_float_tokens, "| of which start_epoch or end_epoch at the top level of a record:",
      sum(1 for t in traffic for k in SE if isinstance(t[k], Tok)))
print("decimals in start_epoch text:", dist(n_decimals(t["start_epoch"]) for t in traffic))
print("decimals in end_epoch text:  ", dist(n_decimals(t["end_epoch"]) for t in traffic))
print("decimals in _start_raw text: ", dist(n_decimals(t["_start_raw"]) for t in traffic))
print("decimals in _end_raw text:   ", dist(n_decimals(t["_end_raw"]) for t in traffic))
print("records with more than three decimals in start_epoch or end_epoch text:", sum(more3(t) for t in traffic))
print("records with more than three decimals in _start_raw or _end_raw text:", sum(more3_raw(t) for t in traffic))
print("records whose start_epoch and end_epoch texts are character-identical to _start_raw and _end_raw:",
      sum(1 for t in traffic if str(t["start_epoch"]) == t["_start_raw"] and str(t["end_epoch"]) == t["_end_raw"]))
print("records whose start_epoch and end_epoch equal _start_raw and _end_raw as exact decimals:",
      sum(1 for t in traffic if exact(t["start_epoch"]) == Decimal(t["_start_raw"])
          and exact(t["end_epoch"]) == Decimal(t["_end_raw"])))
# the float that the original code used is float(text) of the same token
assert all(float(t[k]) == rec_f[key][k] for key, t in rec.items() for k in SE)

# ---- the acceptances that Check 1 examines ----
cells = defaultdict(Counter)
selected = set()                   # distinct selected records
dur_by_arm = defaultdict(Counter)  # arm -> exact duration -> acceptances
flips = Counter()                  # (arm, cell, direction, exact duration, float difference, outcome class) -> acceptances
eq_float = Counter()               # (float difference, original verdict) of selections lasting exactly 0.32 s
n_acc = 0
for d in decisions:
    if d["rule"] != "declared_contract" or d["seed"] not in CONF:
        continue
    out = d["outcome"]
    if out not in ACCEPT:
        continue
    n_acc += 1
    arm, cell = d["arm"], f'{d["threat_engine"]}/{d["traffic_pipeline"]}'
    rkey = (d["pool_id"], d["traffic_pipeline"], d["selected_traffic_id"])
    r, rf = rec[rkey], rec_f[rkey]
    dur = exact(r["end_epoch"]) - exact(r["start_epoch"])           # exact
    dur_f = rf["end_epoch"] - rf["start_epoch"]                     # original line 59
    keep_orig = dur_f < THR_F - TOL_F                               # original line 60
    keep_corr = dur < THR                                           # corrected test
    selected.add(rkey)
    c = cells[(arm, cell)]
    unsafe = out in UNSAFE
    c["acc"] += 1
    c["unsafe"] += unsafe
    rel = "eq" if dur == THR else ("lt" if dur < THR else "gt")
    c[rel] += 1
    c[rel + "_unsafe"] += unsafe
    c["more3"] += more3(r)
    c["more3_raw"] += more3_raw(r)
    c["keep_orig"] += keep_orig
    c["keep_orig_unsafe"] += keep_orig and unsafe
    c["keep_corr"] += keep_corr
    c["keep_corr_unsafe"] += keep_corr and unsafe
    dur_by_arm[arm][dur] += 1
    if rel == "eq":
        c["eq_keep_orig"] += keep_orig
        eq_float[(repr(dur_f), "kept by the original test" if keep_orig else "rejected by the original test")] += 1
    if keep_orig != keep_corr:
        direction = "original kept, corrected rejects" if keep_orig else "original rejected, corrected keeps"
        c["flip"] += 1
        flips[(arm, cell, direction, show(dur), repr(dur_f), "unsafe" if unsafe else "correct")] += 1

arms = sorted({a for a, _ in cells})

print(f"\n== A. acceptances whose selected record lasts exactly {THR} s (exact decimal difference) ==")
print(f"{'arm':42s} cell   acc unsafe | ==0.32 (unsafe) (original kept) | <0.32 (unsafe) | >0.32 (unsafe)")
for arm in arms:
    for cell in CELLS:
        c = cells[(arm, cell)]
        if arm == ARM or c["eq"]:
            print(f"{arm:42s} {cell:5s} {c['acc']:4d} {c['unsafe']:6d} | {c['eq']:6d} {c['eq_unsafe']:8d} "
                  f"{c['eq_keep_orig']:15d} | {c['lt']:5d} {c['lt_unsafe']:8d} | {c['gt']:5d} {c['gt_unsafe']:8d}")
print(f"(rows: the four {ARM} cells, and any other cell with at least one such acceptance)")
print(f"exact durations of the selected records, {ARM}, acceptances summed over the four cells:",
      {show(k): v for k, v in sorted(dur_by_arm[ARM].items())})
print("binary-float difference (original line 59) of the selections lasting exactly 0.32 s, all arms:")
for (val, verdict), n in sorted(eq_float.items()):
    print(f"   {val:22s} {verdict:30s} acceptances={n}")
print(f"original right-hand side THR - 1e-9 as a float: {THR_F - TOL_F!r}; the float 0.32 exactly: {Decimal(THR_F)}")

print("\n== B. selected records with more than three decimals in the start or end text ==")
print(f"acceptances examined by Check 1 (all arms, all cells): {n_acc}; with a selected record of more than three "
      f"decimals in start_epoch or end_epoch text: {sum(c['more3'] for c in cells.values())}; "
      f"in _start_raw or _end_raw text: {sum(c['more3_raw'] for c in cells.values())}")
print(f"distinct selected records behind them: {len(selected)}; with more than three decimals in start_epoch or "
      f"end_epoch text: {sum(more3(rec[k]) for k in selected)}; in _start_raw or _end_raw text: "
      f"{sum(more3_raw(rec[k]) for k in selected)}")
print("decimals (start_epoch text, end_epoch text) of the distinct selected records:",
      dist((n_decimals(rec[k]["start_epoch"]), n_decimals(rec[k]["end_epoch"])) for k in selected))
print("decimals (_start_raw text, _end_raw text) of the distinct selected records:",
      dist((n_decimals(rec[k]["_start_raw"]), n_decimals(rec[k]["_end_raw"])) for k in selected))

print("\n== C. original test (float difference < 0.32 - 1e-9) against corrected test (exact difference < 0.32) ==")
print(f"{'arm':42s} cell   acc | kept orig (unsafe) | kept corr (unsafe) | verdict differs")
for arm in arms:
    for cell in CELLS:
        c = cells[(arm, cell)]
        print(f"{arm:42s} {cell:5s} {c['acc']:4d} | {c['keep_orig']:9d} {c['keep_orig_unsafe']:8d} | "
              f"{c['keep_corr']:9d} {c['keep_corr_unsafe']:8d} | {c['flip']:6d}")
print("acceptances on which the two tests differ (arm, cell, direction, exact duration, float difference, outcome class):")
for key, n in sorted(flips.items()):
    print("  ", key, n)
by_direction = Counter()
for key, n in flips.items():
    by_direction[key[2]] += n
print("total differing acceptances:", sum(flips.values()), "| by direction:", dict(by_direction),
      "| exact durations involved:", sorted({k[3] for k in flips}))
