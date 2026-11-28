"""Step 0 extraction for MC-20261031-R1-REVIEWER-EVIDENCE-A1-A3 (protocol 0.2, executor note EV-4).

Extracts only allow-listed archive members into the run folder, verifies every
member (CRC by zipfile, size, SHA-256 of the written bytes), and writes the
input manifest and an extraction receipt. Nothing outside the allow-list is
read into the run folder.
"""
import datetime
import hashlib
import json
import pathlib
import sys
import zipfile

ZIP = pathlib.Path(sys.argv[1])
RUN = pathlib.Path(sys.argv[2])
OP_ID = sys.argv[3]

ALLOW = [
    "observability_contract_benchmark/analysis/full_r3_attempt22_relaunch2/",
    "observability_contract_benchmark/src/",
    "observability_contract_benchmark/design/",
    "observability_contract_benchmark/configs/",
    "confirmatory_run/input_revision10_full_r3_relaunch2/",
]
ALLOW_FILES = [
    "confirmatory_run/full_run/attempt22_full_r3_single_revision_relaunch2/RUN_MANIFEST.json",
    "confirmatory_run/full_run/attempt22_full_r3_single_revision_relaunch2/PACKAGE_MANIFEST.json",
    "confirmatory_run/full_run/attempt22_full_r3_single_revision_relaunch2/RAW_HASHES.sha256",
    "confirmatory_run/full_run/attempt22_full_r3_single_revision_relaunch2/terminal_status.json",
    "confirmatory_run/full_run/attempt22_full_r3_single_revision_relaunch2/RUN_PROVENANCE.json",
    "EXPERIMENT_FREEZE_CONTRACT.json",
    "<experiment-registry>.csv",
    "README.md",
]
DEST = RUN / "in"
# Short local names keep every Windows path below 250 characters (MAX_PATH;
# the r3 release export once failed on path length). Order matters: the most
# specific prefix first. The mapping is written into the receipt.
MAP = [
    ("confirmatory_run/input_revision10_full_r3_relaunch2/local_full_r3/corpus_revision1/", "corpus/"),
    ("confirmatory_run/input_revision10_full_r3_relaunch2/", "r3pkg/"),
    ("confirmatory_run/full_run/attempt22_full_r3_single_revision_relaunch2/", "r3run/"),
    ("observability_contract_benchmark/analysis/full_r3_attempt22_relaunch2/", "r3analysis/"),
    ("observability_contract_benchmark/src/", "src/"),
    ("observability_contract_benchmark/design/", "design/"),
    ("observability_contract_benchmark/configs/", "configs/"),
    ("", "root/"),
]
MAX_LOCAL_PATH = 250


def local_name(name):
    for src, dst in MAP:
        if name.startswith(src):
            return dst + name[len(src):]
    raise AssertionError(name)


def sha_file(p, bufsize=1 << 20):
    h = hashlib.sha256()
    with open(p, "rb") as f:
        while True:
            b = f.read(bufsize)
            if not b:
                break
            h.update(b)
    return h.hexdigest().upper()


def main():
    started = datetime.datetime.now().astimezone().isoformat(timespec="seconds")
    zip_sha = sha_file(ZIP)
    zip_bytes = ZIP.stat().st_size
    z = zipfile.ZipFile(ZIP)
    members = []
    for info in z.infolist():
        name = info.filename.replace("\\", "/")
        if name.endswith("/"):
            continue
        if any(name.startswith(a) for a in ALLOW) or name in ALLOW_FILES:
            members.append(info)
    assert members, "allow-list matched no member"
    for f in ALLOW_FILES:
        assert any(m.filename.replace("\\", "/") == f for m in members), f"missing allow-listed file {f}"
    longest = max(len(str(DEST.joinpath(*local_name(m.filename.replace("\\", "/")).split("/")))) for m in members)
    assert longest < MAX_LOCAL_PATH, f"longest local path {longest} >= {MAX_LOCAL_PATH}"
    DEST.mkdir(parents=True, exist_ok=False)
    rows = []
    total = 0
    for info in members:
        name = info.filename.replace("\\", "/")
        parts = name.split("/")
        assert ".." not in parts and not name.startswith("/"), f"unsafe member path {name}"
        out = DEST.joinpath(*local_name(name).split("/"))
        out.parent.mkdir(parents=True, exist_ok=True)
        data = z.read(info)  # CRC-32 checked by zipfile
        assert len(data) == info.file_size, f"size mismatch {name}"
        tmp = out.with_name(out.name + ".part")
        with open(tmp, "wb") as f:
            f.write(data)
        tmp.replace(out)
        digest = hashlib.sha256(data).hexdigest().upper()
        assert sha_file(out) == digest, f"read-back mismatch {name}"
        rows.append((name, info.file_size, digest))
        total += info.file_size
    rows.sort()
    manifest_lines = [f"{d}  in/{local_name(n)}" for n, _, d in rows]
    (RUN / "inputs").mkdir(parents=True, exist_ok=True)
    manifest_path = RUN / "inputs" / "INPUT_MANIFEST.sha256"
    manifest_path.write_text("\n".join(manifest_lines) + "\n", encoding="utf-8", newline="\n")
    manifest_sha = sha_file(manifest_path)
    by_prefix = {}
    for n, s, _ in rows:
        key = next((a for a in ALLOW if n.startswith(a)), "allow_files")
        c = by_prefix.setdefault(key, [0, 0])
        c[0] += 1
        c[1] += s
    receipt = {
        "schema_version": 1,
        "kind": "step0_extraction_receipt",
        "change_id": "MC-20261031-R1-REVIEWER-EVIDENCE-A1-A3",
        "operation_id": OP_ID,
        "protocol_item": "0.2 (archive) with executor note EV-4 (allow-list; no other member unpacked on any host)",
        "archive_path": str(ZIP),
        "archive_bytes": zip_bytes,
        "archive_sha256": zip_sha,
        "archive_entries_total": len(z.infolist()),
        "allow_list_prefixes": ALLOW,
        "allow_list_files": ALLOW_FILES,
        "local_name_map": [{"archive_prefix": s, "local_prefix": "in/" + d} for s, d in MAP],
        "longest_local_path_chars": longest,
        "extracted_member_count": len(rows),
        "extracted_bytes": total,
        "by_prefix": {k: {"files": v[0], "bytes": v[1]} for k, v in sorted(by_prefix.items())},
        "input_manifest": "inputs/INPUT_MANIFEST.sha256",
        "input_manifest_sha256": manifest_sha,
        "started_at": started,
        "finished_at": datetime.datetime.now().astimezone().isoformat(timespec="seconds"),
        "host": "workstation-2",


    }
    (RUN / "inputs" / "EXTRACTION_RECEIPT.json").write_text(json.dumps(receipt, indent=2) + "\n", encoding="utf-8", newline="\n")
    print(json.dumps({k: receipt[k] for k in ("archive_sha256", "archive_entries_total", "extracted_member_count", "extracted_bytes", "input_manifest_sha256", "by_prefix")}, indent=2))


if __name__ == "__main__":
    main()
