"""Step-0 extraction of the frozen r3 harness and the r3 environment records (MC-20261115-R1-PACKAGE-B, protocol v10:
0.2 last item with executor note EV-4, 6.2, 6.3).




Why: on 2026-11-17 the r3 environment path of 6.2 was measured absent on the run host (<audit-records>/
package_b_run/W1/w1c/vps_probe_1*.out.txt, vps_probe_2*.out.txt), and the frozen harness is not in
the 2026-11-01 extraction. Protocol 0.2 names the input archive as the holder of the r3 harness and allows members to
be extracted only under an explicit allow-list (EV-4). This script extracts exactly the members listed in ALLOW_FILES,
nothing else, verifies each (CRC by zipfile, size, SHA-256 of the written bytes), asserts the harness hash of 0.2 and
writes a receipt. It runs where the archive is mounted (a Windows host); the run host receives the files through the
Syncthing mirror of the run folder, and step0_pkgb.py is then given
  --harness-root <run folder>/inputs/r3env --r3-env-records <run folder>/inputs/r3env/attempt22/env

Exit codes: 0 extracted and verified; 20 an input differs (archive size or SHA-256, a missing member, the harness
hash); 1 tool fault. A destination that already holds files is refused (7.3: nothing is overwritten).

Usage:
  python <run folder>/src/step0_extract_r3env.py --archive <<input-archive>> --tool <tool> --model <model>
  development (not binding; writes outside the run folder):
  python <run folder>/src/step0_extract_r3env.py --archive <<input-archive>> --tool <tool> --model <model> --dev --output-dir <dir>
"""

from __future__ import annotations

import argparse
import datetime as dt
import hashlib
import json
import socket
import sys
import zipfile
from pathlib import Path

CHANGE_ID = "MC-20261115-R1-PACKAGE-B"
OPERATION_ID = "fw3-r1-package-b-run-20261117"
ARCHIVE_BYTES = 287_557_414  # protocol 0.2 (quoted there from ledger line 1361)
ARCHIVE_SHA256 = "213FED3C944DBEAC70DE63F79F56EB2D28C4BA01DE85956B907142C59DADC7FC"  # 2026-11-01 extraction receipt
HARNESS_SHA256 = "424249D841D8A290DD54AD915B3229FBBB0BA7CE11B08B12198AA6D6F4938257"  # PACKAGE_MANIFEST external_harness_sha256
BENCH = "observability_contract_benchmark/"
ATTEMPT = "confirmatory_run/full_run/attempt22_full_r3_single_revision_relaunch2/"
HARNESS_MEMBER = BENCH + "remote/run_full_r3_relaunch2_phased.sh"
ENV_FILES = (
    "F1_build.log", "F1_image_inspect.json", "F1_version.txt",
    "F2_build.log", "F2_image_inspect.json", "F2_nfdump_version.txt", "F2_softflowd_help.txt",
    "T1_image_inspect.json", "T1_pull.log", "T1_version.txt",
    "T2_image_inspect.json", "T2_pull.log", "T2_version.txt",
)
# member -> local name under the destination; the whole allow-list, member by member (no prefix, no pattern)
ALLOW_FILES: dict[str, str] = {
    HARNESS_MEMBER: "harness/run_full_r3_relaunch2_phased.sh",
    BENCH + "remote/launch_full_r3_relaunch2.sh": "harness/launch_full_r3_relaunch2.sh",
    ATTEMPT + "job_plan.tsv": "attempt22/job_plan.tsv",
    **{ATTEMPT + "env/" + name: "attempt22/env/" + name for name in ENV_FILES},
}


def sha_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest().upper()


def stamp() -> str:
    return dt.datetime.now().astimezone().isoformat(timespec="seconds")


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Allow-list extraction of the frozen r3 harness and r3 environment records.")
    parser.add_argument("--archive", required=True)
    parser.add_argument("--tool", required=True)
    parser.add_argument("--model", required=True)
    parser.add_argument("--run-folder")
    parser.add_argument("--output-dir")
    parser.add_argument("--dev", action="store_true", help="development extraction: not binding, writes outside the run folder")
    args = parser.parse_args(argv)
    run_folder = Path(args.run_folder).resolve() if args.run_folder else Path(__file__).resolve().parents[1]
    binding_dest = run_folder / "inputs" / "r3env"
    dest = Path(args.output_dir).resolve() if args.output_dir else binding_dest
    if args.dev and (dest == binding_dest or run_folder in dest.parents):
        raise SystemExit("a development extraction writes outside the run folder (--output-dir)")
    if not args.dev and dest != binding_dest:
        raise SystemExit("a binding extraction writes to <run folder>/inputs/r3env")
    if dest.exists() and any(dest.iterdir()):
        raise SystemExit(f"{dest} is not empty: an extraction is never overwritten (7.3)")
    receipt_path = dest / "R3ENV_EXTRACTION_RECEIPT.json"
    archive = Path(args.archive)
    started = stamp()
    failures: list[str] = []
    archive_bytes = archive.stat().st_size
    archive_sha = sha_file(archive)
    if archive_bytes != ARCHIVE_BYTES:
        failures.append(f"archive bytes {archive_bytes} != {ARCHIVE_BYTES}")
    if archive_sha != ARCHIVE_SHA256:
        failures.append(f"archive sha256 {archive_sha[:12]} != {ARCHIVE_SHA256[:12]}")
    rows: list[dict] = []
    with zipfile.ZipFile(archive) as z:
        entries_total = len(z.infolist())
        by_name = {info.filename.replace("\\", "/"): info for info in z.infolist() if not info.filename.endswith("/")}
        missing = [name for name in ALLOW_FILES if name not in by_name]
        if missing:
            failures.append(f"{len(missing)} allow-listed member(s) absent: {missing[:3]}")
        payload: dict[str, bytes] = {}
        if not failures:
            for name in ALLOW_FILES:
                data = z.read(by_name[name])  # CRC-32 checked by zipfile
                assert len(data) == by_name[name].file_size, ("size mismatch", name)
                payload[name] = data
            harness_sha = hashlib.sha256(payload[HARNESS_MEMBER]).hexdigest().upper()
            if harness_sha != HARNESS_SHA256:
                failures.append(f"harness sha256 {harness_sha[:12]} != {HARNESS_SHA256[:12]} (0.2, S2)")
    if failures:
        print(json.dumps({"exit_code": 20, "failures": failures}, indent=1))
        return 20
    dest.mkdir(parents=True, exist_ok=True)
    total = 0
    for name, local in ALLOW_FILES.items():
        parts = local.split("/")
        assert ".." not in parts and not local.startswith("/"), ("unsafe local name", local)
        out = dest.joinpath(*parts)
        out.parent.mkdir(parents=True, exist_ok=True)
        tmp = out.with_name(out.name + ".part")
        tmp.write_bytes(payload[name])
        tmp.replace(out)
        digest = hashlib.sha256(payload[name]).hexdigest().upper()
        assert sha_file(out) == digest, ("read-back mismatch", name)
        rows.append({"member": name, "local": local, "bytes": len(payload[name]), "sha256": digest})
        total += len(payload[name])
    assert len(rows) == len(ALLOW_FILES) == 3 + len(ENV_FILES), "extracted member count differs from the allow-list"
    written = sorted(str(p.relative_to(dest)).replace("\\", "/") for p in dest.rglob("*") if p.is_file())
    assert written == sorted(r["local"] for r in rows), "the destination holds a file outside the allow-list"
    receipt = {
        "schema_version": 1,
        "kind": "step0_r3env_extraction_receipt",
        "change_id": CHANGE_ID,
        "operation_id": OPERATION_ID,
        "protocol_item": "0.2 (archive holds the r3 harness; members extracted only under an explicit allow-list, EV-4); 6.2; 6.3",
        "development_extraction": bool(args.dev),
        "archive_path": str(archive),
        "archive_bytes": archive_bytes,
        "archive_sha256": archive_sha,
        "archive_entries_total": entries_total,
        "allow_list_files": list(ALLOW_FILES),
        "allow_list_prefixes": [],
        "extracted_member_count": len(rows),
        "extracted_bytes": total,
        "members": rows,
        "harness_local": ALLOW_FILES[HARNESS_MEMBER],
        "harness_sha256": HARNESS_SHA256,
        "destination": str(dest),
        "script_sha256": sha_file(Path(__file__)),
        "started_at": started,
        "finished_at": stamp(),
        "host": socket.gethostname(),
        "tool": args.tool,
        "model": args.model,
    }
    tmp = receipt_path.with_name(receipt_path.name + ".part")
    tmp.write_text(json.dumps(receipt, indent=1, ensure_ascii=False) + "\n", encoding="utf-8", newline="\n")
    tmp.replace(receipt_path)
    print(json.dumps({"exit_code": 0, "extracted_member_count": len(rows), "extracted_bytes": total, "archive_sha256": archive_sha,
                      "receipt": str(receipt_path), "receipt_sha256": sha_file(receipt_path)}, indent=1))
    return 0


if __name__ == "__main__":
    try:
        raise SystemExit(main())
    except AssertionError as exc:
        print(json.dumps({"exit_code": 1, "tool_fault": repr(exc)}))
        raise SystemExit(1)
