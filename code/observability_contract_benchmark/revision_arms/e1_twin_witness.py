"""E1 twin-witness generator extension (MC-20261115-R1-PACKAGE-B, locked protocol v10, sections 2.2-2.4).




What this module does (protocol 2.4, fixed before the run):
- It loads the frozen r3 generator `in/r3pkg/src/generate_full_r3.py` of the 2026-11-01 run folder with importlib
  after asserting its SHA-256, and reuses its functions unchanged: build_sessions, packet_template, frame (with its
  checksum), write_pcap, parse_pcap, contract_for_pool, sha256_bytes, digest (stable_int stays reachable through
  build_sessions). No frozen function is edited, wrapped or monkey-patched.
- New functions: twin_packet_template (2.2), build_twin_pool, generate_e1, self_test_e1.
- Configuration: the frozen full_r3_execution_relaunch2.json, SHA-256 asserted; no new parameter.
- No randomness of its own: this module imports no random-number source (asserted by T-E1-8). The only draws are the
  frozen generator's own seeded draws inside build_sessions, which reproduce the frozen corpus (T-E1-1).
- It writes only under the root it is given and never under a frozen folder.

Usage (development runs inside the pre-run fix window of protocol 7.4; the binding run is the run host's):
  python e1_twin_witness.py self-test --config <frozen run>/in/r3pkg/configs/full_r3_execution_relaunch2.json [--report <json>]
  python e1_twin_witness.py generate --config <same> --root <E1 run folder>
"""

from __future__ import annotations

import argparse
import hashlib
import importlib.util
import json
import shutil
import struct
import sys
import tempfile
from dataclasses import asdict
from pathlib import Path
from typing import Any

GENERATOR_SHA256 = "BE5E61F3962F2166041CCCAE094662E796D678ADA6AC522873250F962C1C81A8"
CONFIG_SHA256 = "912AD18273F011B342176415CB4AF5C501B385EF9F2C332F4E149B1563845BB0"
GENERATOR_REL = "in/r3pkg/src/generate_full_r3.py"
CONFIG_REL = "in/r3pkg/configs/full_r3_execution_relaunch2.json"
CORPUS_REL = "in/corpus/inputs"
ARM = "reuse_gap"
PAYLOAD_LEN = 69
TWIN_MARKER = b"FW3TWIN02"
THREAT_MARKER = b"FW3THREAT"
PAD = b"|PAD=0000000000000000"
LEGACY_ROLES = ["syn", "syn_ack", "ack", "marker_data", "marker_ack", "fin", "fin_ack", "last_ack"]
LEGACY_DIRECTIONS = ["forward", "reverse", "forward", "forward", "reverse", "forward", "reverse", "forward"]
TWIN_ROLES = [
    "syn", "syn_ack", "ack", "marker_data", "marker_ack",
    "twin_ack_1", "twin_ack_2", "twin_ack_3", "twin_ack_4", "twin_ack_5", "twin_ack_6",
    "twin_data_2", "twin_data_ack_2", "fin", "fin_ack", "last_ack",
]
FROZEN_MODULE_NAME = "fw3_frozen_generate_full_r3"

_GEN: Any = None


def sha256_file(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest().upper()


def frozen_run_from_config(config_path: Path) -> Path:
    """The 2026-11-01 run folder that holds the frozen configuration (<run>/in/r3pkg/configs/<file>)."""
    config_path = Path(config_path).resolve()
    frozen_run = config_path.parents[3]
    if (frozen_run / CONFIG_REL).resolve() != config_path:
        raise AssertionError(("configuration is not at <frozen run>/" + CONFIG_REL, str(config_path)))
    return frozen_run


def load_generator(frozen_run: Path) -> Any:
    """Import the frozen generator by path after asserting its SHA-256 (protocol 2.4)."""
    global _GEN
    path = Path(frozen_run) / GENERATOR_REL
    actual = sha256_file(path)
    if actual != GENERATOR_SHA256:
        raise AssertionError(("frozen generator SHA-256 mismatch", str(path), actual))
    if _GEN is not None and getattr(_GEN, "__file__", None) == str(path):
        return _GEN
    spec = importlib.util.spec_from_file_location(FROZEN_MODULE_NAME, path)
    if spec is None or spec.loader is None:
        raise AssertionError(("cannot import the frozen generator", str(path)))
    module = importlib.util.module_from_spec(spec)
    # dataclasses resolve string annotations through sys.modules[cls.__module__]; register before executing.
    sys.modules[FROZEN_MODULE_NAME] = module
    spec.loader.exec_module(module)
    _GEN = module
    return module


def load_config(config_path: Path) -> dict[str, Any]:
    config_path = Path(config_path)
    actual = sha256_file(config_path)
    if actual != CONFIG_SHA256:
        raise AssertionError(("frozen configuration SHA-256 mismatch", str(config_path), actual))
    config = json.loads(config_path.read_text(encoding="utf-8"))
    if ARM not in config["arms"]:
        raise AssertionError(("arm missing from configuration", ARM))
    return config


def _payload(marker: bytes, nonce: str) -> bytes:
    body = marker + b"|NONCE=" + nonce.encode("ascii") + PAD
    if len(body) != PAYLOAD_LEN:
        raise AssertionError(("payload length", len(body)))
    return body


def _ip_id(raw: bytes) -> int:
    """IP identification of a frozen frame (Ethernet 14 bytes, IPv4 header offset 4)."""
    return struct.unpack("!H", raw[18:20])[0]


def twin_packet_template(threat: Any, benign: Any) -> list[dict[str, Any]]:
    """One 16-packet TCP connection replacing the reused pair (threat A, benign B) of protocol 2.2.

    Capture timestamps, directions, Ethernet and IP headers, addresses, ports, IP lengths and IP identifications are
    taken packet by packet from the frozen rows of A followed by B; only the TCP flags of positions 5, 6, 8 and 9,
    the sequence and acknowledgement numbers of positions 6-15, the checksums that follow and the payload of
    position 11 differ. Frames are built by the frozen frame() function.
    """
    gen = _GEN
    if gen is None:
        raise AssertionError("load_generator() must run first")
    if not threat.threat or benign.threat:
        raise AssertionError(("pair roles", threat.session_id, benign.session_id))
    if threat.arm != ARM or benign.arm != ARM or threat.seed != benign.seed:
        raise AssertionError(("pair pool", threat.arm, benign.arm, threat.seed, benign.seed))
    if threat.pre != benign.pre or threat.post != benign.post or threat.post != threat.pre:
        raise AssertionError(("pair tuple", threat.session_id, benign.session_id))
    if threat.post.proto != "TCP" or threat.scenario_family != "legacy" or benign.scenario_family != "legacy":
        raise AssertionError(("pair template family", threat.scenario_family, benign.scenario_family))
    if threat.reuse_gap_s is None or threat.reuse_gap_s != benign.reuse_gap_s:
        raise AssertionError(("pair gap", threat.reuse_gap_s, benign.reuse_gap_s))
    if abs((benign.base_time - threat.base_time) - float(threat.reuse_gap_s)) > 1e-6:
        raise AssertionError(("pair start offset", threat.session_id, benign.base_time - threat.base_time))
    rows_a = gen.packet_template(threat, threat.post, threat_surface=False)
    rows_b = gen.packet_template(benign, benign.post, threat_surface=False)
    for rows in (rows_a, rows_b):
        if [row["role"] for row in rows] != LEGACY_ROLES or [row["direction"] for row in rows] != LEGACY_DIRECTIONS:
            raise AssertionError(("frozen template shape", [row["role"] for row in rows]))
    mixed = rows_a + rows_b
    t = threat.local_index
    c_a = 100000 + 10000 * t
    s_a = 900000 + 10000 * t
    c2 = c_a + 1 + PAYLOAD_LEN
    c3 = c2 + PAYLOAD_LEN
    payload_a = _payload(THREAT_MARKER, threat.nonce)
    payload_twin = _payload(TWIN_MARKER, threat.nonce)
    # position: (seq, ack, flags, payload); directions come from the frozen rows (asserted equal to the template).
    numbers = [
        (c_a, 0, 0x02, b""),
        (s_a, c_a + 1, 0x12, b""),
        (c_a + 1, s_a + 1, 0x10, b""),
        (c_a + 1, s_a + 1, 0x18, payload_a),
        (s_a + 1, c2, 0x10, b""),
        (c2, s_a + 1, 0x10, b""),
        (s_a + 1, c2, 0x10, b""),
        (c2, s_a + 1, 0x10, b""),
        (c2, s_a + 1, 0x10, b""),
        (s_a + 1, c2, 0x10, b""),
        (c2, s_a + 1, 0x10, b""),
        (c2, s_a + 1, 0x18, payload_twin),
        (s_a + 1, c3, 0x10, b""),
        (c3, s_a + 1, 0x11, b""),
        (s_a + 1, c3 + 1, 0x11, b""),
        (c3 + 1, s_a + 2, 0x10, b""),
    ]
    rows: list[dict[str, Any]] = []
    for position, (source, (seq, ack, flags, body)) in enumerate(zip(mixed, numbers)):
        reverse = source["direction"] == "reverse"
        raw = gen.frame(
            threat.post,
            reverse=reverse,
            seq=seq,
            ack=ack,
            flags=flags,
            payload=body,
            packet_id=_ip_id(source["frame"]),
        )
        if len(raw) != len(source["frame"]):
            raise AssertionError(("twin frame length", threat.session_id, position, len(raw), len(source["frame"])))
        rows.append(
            {
                "timestamp": source["timestamp"],
                "frame": raw,
                "nonce": threat.nonce,
                "session_id": threat.session_id,
                "direction": source["direction"],
                "role": TWIN_ROLES[position],
                "frame_len": len(raw),
                "ip_len": len(raw) - 14,
                "frame_sha256": gen.sha256_bytes(raw),
                "variant": "twin",
                "twin_position": position,
            }
        )
    return rows


def build_twin_pool(config: dict[str, Any], seed: int) -> dict[str, Any]:
    """Pairs, mixed reference rows (frozen A then B), twin rows and pre-write twin ledger rows of one reuse-gap pool."""
    gen = _GEN
    if gen is None:
        raise AssertionError("load_generator() must run first")
    sessions = gen.build_sessions(config, int(seed), ARM)
    n_threat = int(config["threat_sessions_per_pool"])
    if len(sessions) != n_threat + int(config["benign_sessions_per_pool"]) or n_threat != int(config["benign_sessions_per_pool"]):
        raise AssertionError(("pool size", seed, len(sessions)))
    pairs: list[dict[str, Any]] = []
    mixed_rows: list[dict[str, Any]] = []
    twin_rows: list[dict[str, Any]] = []
    for t in range(n_threat):
        threat, benign = sessions[t], sessions[n_threat + t]
        if threat.local_index != t or benign.local_index != n_threat + t:
            raise AssertionError(("pair indices", seed, t))
        mixed_rows.extend(gen.packet_template(threat, threat.post, threat_surface=False))
        mixed_rows.extend(gen.packet_template(benign, benign.post, threat_surface=False))
        twin_rows.extend(twin_packet_template(threat, benign))
        pairs.append(
            {
                "seed": int(seed),
                "arm": ARM,
                "variant": "twin",
                "twin_session_id": threat.session_id,
                "nonce": threat.nonce,
                "threat_local_index": threat.local_index,
                "gap_level_index": threat.dose_index,
                "reuse_gap_s": threat.reuse_gap_s,
                "flow": asdict(threat.post),
                "threat_base_time": threat.base_time,
                "replaced_benign_session_id": benign.session_id,
                "replaced_benign_local_index": benign.local_index,
                "replaced_benign_base_time": benign.base_time,
                "twin_packets": 16,
                "twin_forward_packets": 10,
                "twin_reverse_packets": 6,
            }
        )
    ledger_rows = [
        {key: value for key, value in row.items() if key != "frame"} | {"seed": int(seed), "arm": ARM, "surface": "traffic"}
        for row in sorted(twin_rows, key=lambda row: (row["timestamp"], row["session_id"], row["role"]))
    ]
    return {
        "seed": int(seed),
        "arm": ARM,
        "sessions": sessions,
        "pairs": pairs,
        "mixed_reference_rows": mixed_rows,
        "twin_rows": twin_rows,
        "twin_ledger_rows": ledger_rows,
    }


def _write_json(path: Path, value: Any) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(value, indent=2, sort_keys=True) + "\n", encoding="utf-8", newline="\n")


def generate_e1(config_path: Path, root: Path) -> dict[str, Any]:
    """Write the 12 twin pools under root (protocol 2.4): twin traffic captures, frozen threat captures and contracts
    (byte copies), inputs/jobs_e1.json, private/twin_packet_ledger.json, private/twin_session_manifest.json and
    inputs/E1_GENERATOR_HASHES.json."""
    config_path = Path(config_path)
    root = Path(root)
    frozen_run = frozen_run_from_config(config_path)
    gen = load_generator(frozen_run)
    config = load_config(config_path)
    corpus = frozen_run / CORPUS_REL
    frozen_jobs = [job for job in json.loads((corpus / "jobs.json").read_text(encoding="utf-8")) if job["arm"] == ARM]
    frozen_checks = {
        (int(row["seed"]), row["surface"]): row
        for row in json.loads((corpus / "packet_checks.json").read_text(encoding="utf-8"))
        if row["arm"] == ARM
    }
    seeds = [int(seed) for seed in config["seeds"]]
    if sorted(int(job["seed"]) for job in frozen_jobs) != sorted(seeds) or len(frozen_jobs) != len(seeds):
        raise AssertionError(("frozen reuse-gap jobs", len(frozen_jobs)))
    jobs_by_seed = {int(job["seed"]): job for job in frozen_jobs}
    written: list[Path] = []
    ledger: list[dict[str, Any]] = []
    manifest: list[dict[str, Any]] = []
    jobs: list[dict[str, Any]] = []
    for seed in seeds:
        pool = build_twin_pool(config, seed)
        traffic_rel = f"inputs/pcap/{seed}/{ARM}/traffic.pcap"
        threat_rel = f"inputs/pcap/{seed}/{ARM}/threat.pcap"
        contract_rel = f"inputs/contracts/{seed}/{ARM}.json"
        job = jobs_by_seed[seed]
        if (job["traffic_pcap"], job["threat_pcap"], job["contract"]) != (traffic_rel, threat_rel, contract_rel):
            raise AssertionError(("frozen job paths", seed, job))
        traffic_path = root / traffic_rel
        surface_ledger = gen.write_pcap(traffic_path, pool["twin_rows"])
        written.append(traffic_path)
        if len(surface_ledger) != len(pool["twin_ledger_rows"]):
            raise AssertionError(("ledger length", seed))
        for row, expected in zip(surface_ledger, pool["twin_ledger_rows"]):
            full = row | {"seed": seed, "arm": ARM, "surface": "traffic"}
            if {key: value for key, value in full.items() if key not in {"packet_index", "pcap_file_offset"}} != expected:
                raise AssertionError(("ledger order", seed, row.get("packet_index")))
            ledger.append(full)
        parsed = gen.parse_pcap(traffic_path)
        if len(parsed) != 16 * len(pool["pairs"]):
            raise AssertionError(("twin packet count", seed, len(parsed)))
        for rel in (threat_rel, contract_rel):
            source, target = corpus / rel.removeprefix("inputs/"), root / rel
            target.parent.mkdir(parents=True, exist_ok=True)
            shutil.copyfile(source, target)
            if gen.digest(source) != gen.digest(target):
                raise AssertionError(("frozen copy", rel))
            written.append(target)
        if gen.digest(root / threat_rel) != frozen_checks[(seed, "threat")]["pcap_sha256"]:
            raise AssertionError(("frozen threat capture differs from packet_checks.json", seed))
        contract = gen.contract_for_pool(config, seed, ARM, pool["sessions"])
        if json.dumps(contract, indent=2, sort_keys=True) + "\n" != (root / contract_rel).read_text(encoding="utf-8"):
            raise AssertionError(("contract_for_pool does not reproduce the frozen contract", seed))
        manifest.extend(pool["pairs"])
        jobs.append(dict(job))
    jobs_path = root / "inputs" / "jobs_e1.json"
    ledger_path = root / "private" / "twin_packet_ledger.json"
    manifest_path = root / "private" / "twin_session_manifest.json"
    _write_json(jobs_path, jobs)
    _write_json(ledger_path, ledger)
    _write_json(manifest_path, manifest)
    written.extend([jobs_path, ledger_path, manifest_path])
    hashes = {
        "e1_module_sha256": sha256_file(Path(__file__)),
        "frozen_generator_sha256": GENERATOR_SHA256,
        "frozen_config_sha256": CONFIG_SHA256,
        "files": {path.relative_to(root).as_posix(): gen.digest(path) for path in sorted(written)},
    }
    _write_json(root / "inputs" / "E1_GENERATOR_HASHES.json", hashes)
    return {
        "status": "E1_TWIN_INPUTS_GENERATED_NOT_EVIDENCE",
        "pools": len(jobs),
        "twins": len(manifest),
        "twin_packets": len(ledger),
        "files": len(written) + 1,
    }


def _load_tests() -> Any:
    path = Path(__file__).resolve().with_name("test_e1_twin_witness.py")
    spec = importlib.util.spec_from_file_location("fw3_e1_twin_witness_tests", path)
    if spec is None or spec.loader is None:
        raise AssertionError(("cannot import the tests", str(path)))
    module = importlib.util.module_from_spec(spec)
    sys.modules["fw3_e1_twin_witness_tests"] = module
    spec.loader.exec_module(module)
    return module


def self_test_e1(config_path: Path) -> dict[str, Any]:
    """Generate in two temporary roots and run T-E1-1 to T-E1-8 (T-E1-1 to T-E1-7 on each root, T-E1-8 across)."""
    tests = _load_tests()
    this_module = sys.modules[__name__]
    with tempfile.TemporaryDirectory(prefix="fw3-e1-selftest-a-") as a_dir, tempfile.TemporaryDirectory(prefix="fw3-e1-selftest-b-") as b_dir:
        first = generate_e1(Path(config_path), Path(a_dir))
        second = generate_e1(Path(config_path), Path(b_dir))
        if first != second:
            raise AssertionError(("generation summaries differ", first, second))
        return tests.run_tests(this_module, Path(config_path), Path(a_dir), Path(b_dir)) | {"generation": first}


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    sub = parser.add_subparsers(dest="command", required=True)
    test_parser = sub.add_parser("self-test")
    test_parser.add_argument("--config", type=Path, required=True)
    test_parser.add_argument("--report", type=Path)
    generate_parser = sub.add_parser("generate")
    generate_parser.add_argument("--config", type=Path, required=True)
    generate_parser.add_argument("--root", type=Path, required=True)
    args = parser.parse_args(argv)
    if args.command == "self-test":
        result = self_test_e1(args.config)
        if args.report:
            _write_json(args.report, result)
        print(json.dumps({key: value for key, value in result.items() if key != "details"}, indent=2, sort_keys=True))
        return 0 if result.get("overall") == "PASS" else 1
    print(json.dumps(generate_e1(args.config, args.root), indent=2, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
