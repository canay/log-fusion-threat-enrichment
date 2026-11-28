"""Read only specifically named, hash-verified public inputs for implementation."""
from pathlib import Path
import hashlib
import json
import re
import sys

ROOT = Path(__file__).resolve().parents[3]
RUN = "<runs>/matched_coverage_comparison/"
FILES = {
    RUN + "in/r3pkg/src/generate_full_r3.py": "BE5E61F3962F2166041CCCAE094662E796D678ADA6AC522873250F962C1C81A8",
    RUN + "in/r3pkg/configs/full_r3_execution_relaunch2.json": "912AD18273F011B342176415CB4AF5C501B385EF9F2C332F4E149B1563845BB0",
    RUN + "in/corpus/inputs/jobs.json": "50828A5864CBA83E755ED77BC156A67238E1EB51849A90BB35EBD7B442A6A91D",
    RUN + "in/corpus/inputs/packet_checks.json": "69B975CD263D3490EC5566D255753A018C93679AB84C327D21EB21F85C2EE0D5",
    "<audit-records>/package_b_protocol/recount_inputs/psv.sha256": "F48A885D93E1D4DC335A71C0D49DE43D8B8792BE4968215A6D525CAC3BE12241",
}

for relative, expected in FILES.items():
    data = (ROOT / relative).read_bytes()
    actual = hashlib.sha256(data).hexdigest().upper()
    assert actual == expected, (relative, actual, expected)
    print("VERIFIED", relative, "bytes", len(data))
    decoded = data.decode("utf-8-sig")
    if relative.endswith(".py"):
        lines = decoded.splitlines()
        selected = set()
        for index, line in enumerate(lines):
            if re.search(r"nonce|payload|pcap|packet_checks|traffic_packets|packet_ledger|session_manifest|jobs\.append|pool_id", line):
                selected.update(range(max(0, index - 4), min(len(lines), index + 9)))
        for index in sorted(selected):
            print(f"{index + 1}: {lines[index]}")
    elif relative.endswith(".json"):
        obj = json.loads(decoded)
        print("TYPE", type(obj).__name__)
        if isinstance(obj, list):
            print("LENGTH", len(obj), "FIRST", json.dumps(obj[:2], indent=2))
            if relative.endswith("jobs.json"):
                print("ARMS", sorted({row["arm"] for row in obj}))
        else:
            print("KEYS", list(obj))
            for key, value in obj.items():
                print(key, json.dumps(value if not isinstance(value, list) else value[:1], indent=2)[:10000])
    else:
        print("LINES", len(decoded.splitlines()), "FIRST", decoded.splitlines()[:2])

if "--detail" in sys.argv:
    relative = RUN + "in/r3pkg/src/generate_full_r3.py"
    lines = (ROOT / relative).read_text(encoding="utf-8-sig").splitlines()
    for a, b in [(1, 81), (136, 271), (274, 291)]:
        for index in range(a - 1, b):
            print(f"{index + 1}: {lines[index]}")
    relative = "<audit-records>/package_b_protocol/recount_inputs/psv.sha256"
    entries = [line.split(None, 1) for line in (ROOT / relative).read_text().splitlines()]
    for pipeline in ("f1", "f2"):
        expected, path = next((h, p) for h, p in entries if f"/{pipeline}/" in p and "/reuse_gap/" in p)
        data = (ROOT / path).read_bytes()
        assert hashlib.sha256(data).hexdigest().lower() == expected.lower()
        print("PSV VERIFIED", path, "FIRST", data.decode().splitlines()[:4])
