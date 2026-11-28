"""Read-only audit measurements on the frozen full_r3 tables (stdout only).

Check 1: what a one-line duration filter on top of the declared contract would do
         (post hoc, exploratory; NOT manuscript evidence).
Check 2: alert lateness (_alert_after_marker_s) by TCP termination level and engine.
"""
import decimal
import json
import statistics
import sys
from collections import Counter, defaultdict
from pathlib import Path

# Correction 2026-11-19 (Check 1): the selected record's duration is computed exactly from the decimal
# text of its start and end; a Decimal operation that would have to round raises instead of rounding.
decimal.getcontext().traps[decimal.Inexact] = True

root = Path(sys.argv[1])
priv = root / "in/r3analysis/private"
with (priv / "traffic_truth.json").open("r", encoding="utf-8-sig") as fh:
    traffic = json.load(fh, parse_float=decimal.Decimal)  # start_epoch/end_epoch as exact decimals, not floats
with (priv / "event_truth.json").open("r", encoding="utf-8-sig") as fh:
    events = json.load(fh)
with (priv / "decision_rows.json").open("r", encoding="utf-8-sig") as fh:
    decisions = json.load(fh)

assert len(traffic) == 23040 and len(events) == 6912 and len(decisions) == 55296

rec = {(t["pool_id"], t["pipeline"], t["traffic_id"]): t for t in traffic}
assert len(rec) == 23040

CONF = {20260907, 20260908, 20260909, 20260910, 20260911, 20260912}
UNSAFE = {"UNIQUE_MIXED", "UNIQUE_WRONG"}
ACCEPT = UNSAFE | {"UNIQUE_CORRECT"}

# ---- Check 0: reproduce Table 3 (declared contract, all seeds, T1/F1) as a positive control ----
ctrl = Counter()
for d in decisions:
    if d["rule"] == "declared_contract" and d["threat_engine"] == "T1" and d["traffic_pipeline"] == "F1":
        ctrl[(d["arm"], d["outcome"])] += 1
assert ctrl[("reuse_gap", "UNIQUE_MIXED")] == 288, ctrl
assert ctrl[("nat_known_stale", "UNIQUE_CORRECT")] == 146 and ctrl[("nat_known_stale", "UNIQUE_WRONG")] == 142, ctrl
assert ctrl[("export_boundary_displacement", "UNIQUE_MIXED")] == 74, ctrl
print("positive control: Table 3 counts reproduced (reuse_gap 288 mixed; NAT known-stale 146/142; displacement 74 mixed)")

# ---- Check 1: duration filter on the declared contract ----
THR = decimal.Decimal("0.32")  # exact threshold (the float 0.32 is slightly above 0.32); prints as 0.32
print(f"\n=== Check 1: declared contract + 'reject if selected record duration >= {THR} s' (confirmatory seeds) ===")
cells = defaultdict(lambda: Counter())
for d in decisions:
    if d["rule"] != "declared_contract" or d["seed"] not in CONF:
        continue
    key = (d["arm"], d["threat_engine"], d["traffic_pipeline"])
    c = cells[key]
    c["n"] += 1
    if d["resolvable"]:
        c["res"] += 1
    out = d["outcome"]
    if out in ACCEPT:
        c["acc0"] += 1
        c["unsafe0"] += out in UNSAFE
        c["corr_res0"] += (out == "UNIQUE_CORRECT" and bool(d["resolvable"]))
        r = rec[(d["pool_id"], d["traffic_pipeline"], d["selected_traffic_id"])]
        dur = r["end_epoch"] - r["start_epoch"]  # exact Decimal difference of the stored decimal texts
        if dur < THR:  # kept only when strictly shorter than THR; a duration of exactly THR is rejected
            c["acc1"] += 1
            c["unsafe1"] += out in UNSAFE
            c["corr_res1"] += (out == "UNIQUE_CORRECT" and bool(d["resolvable"]))

arms = sorted({k[0] for k in cells})
print(f"{'arm':42s} cell   n  res | L0: acc unsafe corr_res | +dur: acc unsafe corr_res")
for arm in arms:
    rows = []
    for eng in ("T1", "T2"):
        for pipe in ("F1", "F2"):
            c = cells[(arm, eng, pipe)]
            rows.append((eng, pipe, c))
    same = len({tuple(sorted(c.items())) for _, _, c in rows}) == 1
    show = rows[:1] if same else rows
    for eng, pipe, c in show:
        tag = "all4" if same else f"{eng}/{pipe}"
        print(f"{arm:42s} {tag:5s} {c['n']:3d} {c['res']:3d} | {c['acc0']:4d} {c['unsafe0']:6d} {c['corr_res0']:8d} | "
              f"{c['acc1']:4d} {c['unsafe1']:6d} {c['corr_res1']:8d}")

# pooled coverage on resolvable pairs (the protocol's zero-resolvable-arm rule uses pooled confirmatory coverage)
for pipe in ("F1", "F2"):
    res = sum(c["res"] for (a, e, p), c in cells.items() if p == pipe and e == "T1")
    c0 = sum(c["corr_res0"] for (a, e, p), c in cells.items() if p == pipe and e == "T1")
    c1 = sum(c["corr_res1"] for (a, e, p), c in cells.items() if p == pipe and e == "T1")
    print(f"pooled T1/{pipe}: resolvable {res}; correct coverage L0 {c0}/{res}={c0/res:.4f}; +dur {c1}/{res}={c1/res:.4f}; "
          f"difference {abs(c1 - c0)/res:.4f}")

# ---- Check 2: alert lateness ----
print("\n=== Check 2: alert time minus marker-packet time (s) ===")
late = defaultdict(list)
for ev in events:
    s = ev["_session"]
    key = (s["arm"], s.get("tcp_termination_mode") or s.get("surface_level") or "-", ev["engine"])
    late[key].append(ev["_alert_after_marker_s"])
for key in sorted(late):
    vals = sorted(late[key])
    if key[0] in ("sessionization_tcp_termination_surface", "unique_control", "reuse_gap", "sessionization_udp_directionality_surface"):
        print(f"{key[0]:42s} {key[1]:20s} {key[2]} n={len(vals)} min={vals[0]:.3f} p50={statistics.median(vals):.3f} max={vals[-1]:.3f}")

# How does lateness relate to the capture? For late alerts, compare with the time to the next session start in the pool
# and with the time to the end of the pool's last session (both from private session base times).
by_pool = defaultdict(list)
for ev in events:
    if ev["engine"] == "T1":
        by_pool[ev["pool_id"]].append(ev)
gap_next = []
for pool, evs in by_pool.items():
    arm = evs[0]["_session"]["arm"]
    if arm != "sessionization_tcp_termination_surface":
        continue
    evs = sorted(evs, key=lambda e: e["_session"]["base_time"])
    last_base = evs[-1]["_session"]["base_time"]
    for i, ev in enumerate(evs):
        s = ev["_session"]
        if s["tcp_termination_mode"] in ("eof_without_fin", "rst_reverse_tail"):
            marker = s["base_time"] + s["marker_offset_s"]
            alert = marker + ev["_alert_after_marker_s"]
            nxt = evs[i + 1]["_session"]["base_time"] if i + 1 < len(evs) else None
            gap_next.append((s["tcp_termination_mode"], round(ev["_alert_after_marker_s"], 2),
                             round((nxt - marker), 2) if nxt else None, round(last_base - marker, 2)))
print("sample (mode, alert_after_marker, next_threat_session_start_after_marker, last_threat_session_start_after_marker):")
for row in gap_next[:12]:
    print("  ", row)
print("distinct lateness values (rounded to 1 s), top 12:", Counter(round(r[1]) for r in gap_next).most_common(12))
