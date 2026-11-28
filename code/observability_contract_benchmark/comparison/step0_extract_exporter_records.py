"""Step 0, second extraction: the exporters' own record files (nfdump PSV) of the attempt22 run.

A2.3 (iv) compares capture-derived forward packet counts with the exporter's
packet counter. The public traffic tables carry no counter (step-0 inventory
Q1 = no); the counter exists in each exporter stage's own record output
`raw/<seed>/<arm>/{f1,f2}/nfdump_private.psv`, from which the public tables
were projected (analyze_full_r3.parse_psv). These 288 files are extracted under
the same allow-list rule as the first extraction (executor note EV-4: members of
the attempt22 run only). They are never read by a linker or by D.
"""
import datetime
import hashlib
import json
import pathlib
import re
import sys
import zipfile

ZIP = pathlib.Path(sys.argv[1])
RUN = pathlib.Path(sys.argv[2]).resolve()
OP_ID = sys.argv[3]
PREFIX = "confirmatory_run/full_run/attempt22_full_r3_single_revision_relaunch2/raw/"
PATTERN = re.compile(r"^" + re.escape(PREFIX) + r"(\d{8})/([a-z_]+)/(f1|f2)/nfdump_private\.psv$")
DEST = RUN / "in" / "r3run" / "raw"


def main():
    z = zipfile.ZipFile(ZIP)
    members = [i for i in z.infolist() if PATTERN.match(i.filename.replace("\\", "/"))]
    assert len(members) == 288, len(members)
    rows = []
    for info in members:
        name = info.filename.replace("\\", "/")
        rel = name[len(PREFIX):]
        out = DEST.joinpath(*rel.split("/"))
        assert not out.exists(), out
        out.parent.mkdir(parents=True, exist_ok=True)
        data = z.read(info)
        assert len(data) == info.file_size
        tmp = out.with_name(out.name + ".part")
        tmp.write_bytes(data)
        tmp.replace(out)
        d = hashlib.sha256(data).hexdigest().upper()
        assert hashlib.sha256(out.read_bytes()).hexdigest().upper() == d
        rows.append((f"in/r3run/raw/{rel}", d, info.file_size))
    rows.sort()
    manifest = RUN / "inputs" / "INPUT_MANIFEST_EXPORTER_RECORDS.sha256"
    manifest.write_text("".join(f"{d}  {n}\n" for n, d, _ in rows), encoding="utf-8", newline="\n")
    receipt = {
        "schema_version": 1,
        "kind": "step0_extraction_receipt",
        "change_id": "MC-20261031-R1-REVIEWER-EVIDENCE-A1-A3",
        "operation_id": OP_ID,
        "purpose": "A2.3 (iv) exporter packet counter source; never read by a linker or D",
        "archive_path": str(ZIP),
        "member_pattern": PATTERN.pattern,
        "extracted_member_count": len(rows),
        "extracted_bytes": sum(s for _, _, s in rows),
        "input_manifest": "inputs/INPUT_MANIFEST_EXPORTER_RECORDS.sha256",
        "input_manifest_sha256": hashlib.sha256(manifest.read_bytes()).hexdigest().upper(),
        "finished_at": datetime.datetime.now().astimezone().isoformat(timespec="seconds"),
    }
    (RUN / "inputs" / "EXTRACTION_RECEIPT_EXPORTER_RECORDS.json").write_text(json.dumps(receipt, indent=2) + "\n", encoding="utf-8", newline="\n")
    print(json.dumps({k: receipt[k] for k in ("extracted_member_count", "extracted_bytes", "input_manifest_sha256")}, indent=2))


if __name__ == "__main__":
    main()
