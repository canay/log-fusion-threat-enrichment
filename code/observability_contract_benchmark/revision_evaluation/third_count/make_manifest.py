#!/usr/bin/env python3
"""Write RUN_MANIFEST.json at the top of the output folder (last step; freezes the outputs).

* deletes tmp/ inside the output folder if it exists (none was created by this run);
* re-runs src/crosscheck_independent.py and records its printed result;
* records the SHA-256 of every code file (src/) and every output file (out/), the packet
  SHA-256 and the checked inputs (copied from out/recount/R_items.json).

Run:  python -B -I <this file>
"""
from __future__ import annotations

import hashlib
import json
import platform
import shutil
import subprocess
import sys
from datetime import datetime, timezone
from pathlib import Path

ROOT = Path(r"<project>")
OUT_REL = "<runs>/third_count"
OUT = ROOT / OUT_REL
PACKET_SHA256 = "70E4270EEE020F5DCEDE05C0AB6D98F7AB7BA2E4533C0DB2763E6773E1EAA84A"

tmp = OUT / "tmp"
tmp_note = "tmp/ was never created by this run; absent when the manifest was written"
if tmp.exists():
    if tmp.resolve().parent != OUT.resolve():
        raise SystemExit("refusing to delete a tmp folder outside the output folder")
    shutil.rmtree(tmp)
    tmp_note = "tmp/ existed and was deleted before the manifest was written"
if tmp.exists():
    raise SystemExit("tmp/ still present")

crosscheck = subprocess.run([sys.executable, "-B", "-I", str(OUT / "src/crosscheck_independent.py")],
                            capture_output=True, text=True, check=True)


def digest(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest().upper()


def files_under(folder: str) -> list[dict]:
    base = OUT / folder
    return [{"path": f"{OUT_REL}/{p.relative_to(OUT).as_posix()}", "sha256": digest(p)}
            for p in sorted(base.rglob("*")) if p.is_file()]


result = json.loads((OUT / "out/recount/R_items.json").read_text(encoding="utf-8"))
if result["packet_sha256"] != PACKET_SHA256:
    raise SystemExit("packet SHA-256 differs between the result and the manifest")
inputs = [{"path": f["path"], "sha256": f["actual_sha256"], "check": f["status"], "checked_against": f["expected_from"]}
          for f in result["input_integrity"]["files"]]

manifest = {
    "packet_sha256": PACKET_SHA256,
    "run": {
        "output_folder": OUT_REL,
        "written_utc": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "python": sys.version.split()[0],
        "platform": platform.platform(),
        "network": "not used",
        "other_agents": "none started",
    },
    "quantities": ["Q1c", "Q1d"],
    "code": files_under("src"),
    "outputs": files_under("out"),
    "commands_in_order": [
        "python -B -I src/recount_q1c_q1d.py   (checks inputs, computes Q1c and Q1d, writes out/recount/R_items.json)",
        "python -B -I src/make_summary.py      (writes out/recount/RESULTS_SUMMARY.md from the JSON)",
        "python -B -I src/crosscheck_independent.py   (independent recount of the same counts; writes nothing)",
        "python -B -I src/make_manifest.py     (this manifest; re-runs the cross-check)",
    ],
    "independent_crosscheck_stdout": crosscheck.stdout.strip().splitlines(),
    "input_check_summary": result["input_integrity"]["summary"],
    "inputs_missing_or_differing": len(result["input_integrity"]["files_missing_or_differing"]),
    "inputs": inputs,
    "p2_inputs_not_used_by_the_code": result["input_integrity"]["p2_inputs_not_used_by_the_code"],
    "p2_inputs_not_opened": result["input_integrity"]["p2_inputs_not_opened"],
    "exploration_note": result["input_integrity"]["exploration_note"],
    "temporary_files": tmp_note,
    "write_locations": "only inside the output folder (src/, out/recount/, RUN_MANIFEST.json)",
}
(OUT / "RUN_MANIFEST.json").write_text(json.dumps(manifest, indent=1) + "\n", encoding="utf-8", newline="\n")
print("written:", OUT / "RUN_MANIFEST.json")
for item in manifest["code"] + manifest["outputs"]:
    print(item["sha256"], item["path"])
print("\n".join(manifest["independent_crosscheck_stdout"]))
