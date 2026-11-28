"""Mechanical Markdown summary of the A1/A2/A3 outputs (no interpretation; numbers copied from the result files)."""
from __future__ import annotations

import json
import sys
from collections import defaultdict
from pathlib import Path

RUN = Path(sys.argv[1]).resolve()
OUT = RUN / "out"


def load(p: Path):
    return json.loads(p.read_text(encoding="utf-8-sig")) if p.is_file() else None


def fmt(x, nd=3):
    return "NA" if x is None else (f"{x:.{nd}f}" if isinstance(x, float) else str(x))


def main() -> int:
    a1 = load(OUT / "a1" / "results" / "a1_results.json")
    a2 = load(OUT / "a2" / "label.json")
    a3 = load(OUT / "a3" / "a3_summary.json")
    ind = load(OUT / "a1" / "independent" / "comparison.json")
    lines = ["# R1 reviewer-evidence run: mechanical result summary", "",
             "Change ID: MC-20261031-R1-REVIEWER-EVIDENCE-A1-A3; protocol sha256 FB4B7DFB80E2...; numbers copied from out/ files, no interpretation.", ""]
    if a1:
        L = a1["labels"]
        lines += ["## Labels", "", f"- H1: {L['H1']}", f"- H2: {L['H2']} ({L['H2_reason']})",
                  f"- H1 named cells {a1['h1']['named_cells']}, valid {a1['h1']['valid_cells']}, held in valid cells {a1['h1']['held_in_valid_cells']}, counterexamples {len(a1['h1']['counterexamples'])}, dominance observations {len(a1['h1']['dominance_observations'])}",
                  f"- RQ3 H1 sentence: {a1['rq3_sentences']['H1']}", f"- RQ3 H2 sentence: {a1['rq3_sentences']['H2']}",
                  f"- L0 reproduction of the frozen r3 rows (all seeds): {a1['l0_reproduction_all_seeds']['status']} ({a1['l0_reproduction_all_seeds']['rows_compared']} rows, {a1['l0_reproduction_all_seeds']['mismatches']} mismatches)",
                  f"- Unavailable: {a1['unavailable']}", ""]
        lines += ["## H1 counterexamples", ""]
        for c in a1["h1"]["counterexamples"]:
            lines.append(f"- {c['comparator']} {c['arm']} {c['engine']}/{c['pipeline']}: unsafe {c['unsafe']} vs L0 {c['unsafe_L0']} of {c['n']}; c_res {fmt(c['c_res'])} vs {fmt(c['c_res_L0'])}; {c['validity_reason']}")
        if not a1["h1"]["counterexamples"]:
            lines.append("- none")
        lines += ["", "## H1 cells (confirmatory seeds; p_all comparator vs L0, validity)", "", "| arm | comparator | engine/pipeline | p_all | p_all L0 | c_res | c_res L0 | valid | reason |", "|---|---|---|---|---|---|---|---|---|"]
        for c in a1["h1"]["cells"]:
            lines.append(f"| {c['arm']} | {c['comparator']} | {c['engine']}/{c['pipeline']} | {fmt(c['p_all'])} | {fmt(c['p_all_L0'])} | {fmt(c['c_res'])} | {fmt(c['c_res_L0'])} | {c['valid']} | {c['validity_reason']} |")
        lines += ["", "## Confirmatory endpoints by arm and comparator (four engine/pipeline cells)", "", "| arm | comparator | cells | unsafe | accepted | correct | resolvable | correct on resolvable |", "|---|---|---|---|---|---|---|---|"]
        agg = defaultdict(list)
        for row in a1["summary_conf"]:
            arm, comp, eng, pl = row["key"]
            agg[(arm, comp)].append(row)
        for (arm, comp), rows in sorted(agg.items()):
            vals = {k: "/".join(str(r[k]) for r in sorted(rows, key=lambda r: (r["key"][2], r["key"][3]))) for k in ("unsafe", "accepted", "correct", "resolvable", "correct_resolvable")}
            lines.append(f"| {arm} | {comp} | {len(rows)} | {vals['unsafe']} | {vals['accepted']} | {vals['correct']} | {vals['resolvable']} | {vals['correct_resolvable']} |")
        lines += ["", "Cell order inside each entry: T1/F1, T1/F2, T2/F1, T2/F2.", "",
                  "## Controls", "", f"- Negative-control reductions flagged for the artefact procedure: {len(a1['controls']['negative_control_reductions'])}",
                  f"- Row-order permutation screen: {a1['controls']['row_order_screen']['status']} (matches frozen r3: {a1['controls']['row_order_screen'].get('matches_frozen_r3')})",
                  f"- Column blacklist hits: {a1['controls']['column_blacklist_hits']}",
                  f"- Community ID exported vs recomputed: {a1['community_id_exported_vs_recomputed']}", f"- EM status: {a1['em_status']}", ""]
    if a2:
        lines += ["## A2", "", f"- Label: {a2['label']}", f"- Records: {a2.get('records')}", f"- (i) membership: {a2.get('i_membership')}",
                  f"- (ii) mixed records from capture: {a2.get('ii_mixed_records_t_prime')} (frozen {a2.get('ii_mixed_records_frozen')})",
                  f"- (iii) packets per pipeline: {a2.get('iii_packets_per_pipeline')}", f"- (iv) capture vs exporter counter: {a2.get('iv_capture_vs_exporter_counter')}",
                  f"- (v) inferred {a2.get('v_record_inferred_total')}, unresolved {a2.get('v_record_unresolved_total')}", ""]
    if a3:
        lines += ["## A3", "", f"- Rows {a3['rows']}, constant across seeds {a3['constant_rows']}; {a3['scope']}", ""]
    if ind:
        lines += ["## Independent second evaluator", "", f"- {json.dumps({k: v for k, v in ind.items() if not isinstance(v, list)})[:800]}", ""]
    (OUT / "RESULTS_SUMMARY.md").write_text("\n".join(lines) + "\n", encoding="utf-8", newline="\n")
    print("written", OUT / "RESULTS_SUMMARY.md")
    return 0


if __name__ == "__main__":
    sys.exit(main())
