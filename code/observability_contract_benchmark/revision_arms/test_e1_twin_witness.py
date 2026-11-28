"""Tests T-E1-1 to T-E1-8 of the E1 twin-witness module (locked protocol v10, 2.4): generator validation, 0.3 (i).




The tests read the generator's own outputs (the twin ledger and the frozen captures included) before any exporter or
engine has run on a twin capture; they produce no decision. The pcap reader, the header decoder and the checksum
routine below are written independently of the frozen generator (only T-E1-1 calls frozen functions, because it
is the positive control of the import). Every check that can return a negative verdict is first shown to fail on a
constructed defect (controls), so that a PASS is not the silence of a check that cannot fail.

Run: python test_e1_twin_witness.py --config <frozen run>/in/r3pkg/configs/full_r3_execution_relaunch2.json [--report <json>]
(it generates into two temporary roots through e1_twin_witness.self_test_e1).
"""

from __future__ import annotations

import argparse
import ast
import hashlib
import importlib.util
import json
import struct
import sys
import tempfile
from pathlib import Path
from typing import Any

SERVER_PORT = 443
SYN, FIN, ACK = 0x02, 0x01, 0x10
TWIN_FLAG_CHANGES = {5: (0x11, 0x10), 6: (0x11, 0x10), 8: (0x02, 0x10), 9: (0x12, 0x10)}
FIELDS = [
    "eth_dst", "eth_src", "eth_type",
    "ip_ver_ihl", "ip_tos", "ip_total_len", "ip_id", "ip_flags_frag", "ip_ttl", "ip_proto", "ip_csum", "ip_src", "ip_dst",
    "tcp_sport", "tcp_dport", "tcp_seq", "tcp_ack", "tcp_off", "tcp_flags", "tcp_window", "tcp_csum", "tcp_urg",
    "payload",
]
FORBIDDEN_IMPORTS = {"random", "secrets", "uuid", "numpy"}
MAX_LISTED = 10


def sha_hex(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest().upper()


def file_sha(path: Path) -> str:
    return sha_hex(Path(path).read_bytes())


# ---------------------------------------------------------------- independent readers


def read_pcap(path: Path) -> dict[str, Any]:
    raw = Path(path).read_bytes()
    if len(raw) < 24:
        raise AssertionError(("short pcap", str(path)))
    magic, major, minor, _zone, _sigfigs, _snaplen, linktype = struct.unpack_from("<IHHiIII", raw, 0)
    if magic != 0xA1B2C3D4 or (major, minor) != (2, 4) or linktype != 1:
        raise AssertionError(("pcap global header", str(path), hex(magic), major, minor, linktype))
    records: list[dict[str, Any]] = []
    offset = 24
    while offset < len(raw):
        if offset + 16 > len(raw):
            raise AssertionError(("truncated record header", str(path), offset))
        sec, usec, incl, orig = struct.unpack_from("<IIII", raw, offset)
        frame = raw[offset + 16 : offset + 16 + incl]
        if len(frame) != incl or incl != orig:
            raise AssertionError(("record length", str(path), offset))
        records.append({"sec": sec, "usec": usec, "incl": incl, "orig": orig, "frame": frame, "offset": offset})
        offset += 16 + incl
    return {"global_header": raw[:24], "records": records}


def dotted(raw: bytes) -> str:
    return ".".join(str(byte) for byte in raw)


def decode(frame: bytes) -> dict[str, Any]:
    if len(frame) < 54:
        raise AssertionError(("short frame", len(frame)))
    eth_type = struct.unpack("!H", frame[12:14])[0]
    ver_ihl, tos, total_len, ip_id, flags_frag, ttl, proto, ip_csum = struct.unpack("!BBHHHBBH", frame[14:26])
    sport, dport, seq, ack, off, flags, window, tcp_csum, urg = struct.unpack("!HHLLBBHHH", frame[34:54])
    if eth_type != 0x0800 or ver_ihl != 0x45 or proto != 6 or off != 0x50:
        raise AssertionError(("unexpected header layout", eth_type, ver_ihl, proto, off))
    payload = frame[54:]
    if total_len != 40 + len(payload):
        raise AssertionError(("IP total length", total_len, len(payload)))
    return {
        "eth_dst": frame[0:6].hex(), "eth_src": frame[6:12].hex(), "eth_type": eth_type,
        "ip_ver_ihl": ver_ihl, "ip_tos": tos, "ip_total_len": total_len, "ip_id": ip_id, "ip_flags_frag": flags_frag,
        "ip_ttl": ttl, "ip_proto": proto, "ip_csum": ip_csum, "ip_src": dotted(frame[26:30]), "ip_dst": dotted(frame[30:34]),
        "tcp_sport": sport, "tcp_dport": dport, "tcp_seq": seq, "tcp_ack": ack, "tcp_off": off, "tcp_flags": flags,
        "tcp_window": window, "tcp_csum": tcp_csum, "tcp_urg": urg, "payload": payload,
    }


def direction(dec: dict[str, Any]) -> str:
    if dec["tcp_dport"] == SERVER_PORT and dec["tcp_sport"] != SERVER_PORT:
        return "forward"
    if dec["tcp_sport"] == SERVER_PORT and dec["tcp_dport"] != SERVER_PORT:
        return "reverse"
    raise AssertionError(("cannot orient packet", dec["tcp_sport"], dec["tcp_dport"]))


def client_key(dec: dict[str, Any]) -> tuple[str, int]:
    return (dec["ip_src"], dec["tcp_sport"]) if direction(dec) == "forward" else (dec["ip_dst"], dec["tcp_dport"])


def ones_sum16(data: bytes) -> int:
    """One's-complement 16-bit sum folded at every step (independent of the frozen checksum())."""
    if len(data) % 2:
        data = data + b"\x00"
    total = 0
    for index in range(0, len(data), 2):
        total += (data[index] << 8) | data[index + 1]
        total = (total & 0xFFFF) + (total >> 16)
    return total


def ip_checksum_ok(frame: bytes) -> bool:
    return ones_sum16(frame[14:34]) == 0xFFFF


def tcp_checksum_ok(frame: bytes) -> bool:
    segment = frame[34:]
    pseudo = frame[26:30] + frame[30:34] + bytes([0, 6]) + len(segment).to_bytes(2, "big")
    return ones_sum16(pseudo + segment) == 0xFFFF


def capture_view(path: Path) -> dict[str, Any]:
    cap = read_pcap(path)
    packets = []
    for index, rec in enumerate(cap["records"]):
        dec = decode(rec["frame"])
        packets.append({"index": index, "rec": rec, "dec": dec, "dir": direction(dec), "key": client_key(dec)})
    groups: dict[tuple[str, int], list[dict[str, Any]]] = {}
    for packet in packets:
        groups.setdefault(packet["key"], []).append(packet)
    for key, members in groups.items():
        for position, packet in enumerate(members):
            packet["pos"] = position
    return {"global_header": cap["global_header"], "packets": packets, "groups": groups}


def geometry(packet: dict[str, Any]) -> tuple[Any, ...]:
    rec, dec = packet["rec"], packet["dec"]
    return (
        rec["sec"], rec["usec"], packet["dir"], rec["incl"], dec["ip_total_len"],
        dec["ip_src"], dec["ip_dst"], dec["tcp_sport"], dec["tcp_dport"], dec["ip_proto"], dec["ip_id"],
    )


# ---------------------------------------------------------------- difference model of protocol 2.2


def allowed_fields(position: int, differing_core: bool) -> set[str]:
    allowed: set[str] = set()
    if position in TWIN_FLAG_CHANGES:
        allowed.add("tcp_flags")
    if 6 <= position <= 15:
        allowed |= {"tcp_seq", "tcp_ack"}
    if position == 11:
        allowed.add("payload")
    if differing_core:
        allowed.add("tcp_csum")  # the IP header is unchanged, so its checksum may not differ
    return allowed


def allowed_bytes(position: int, differing_core: bool, frame_len: int) -> set[int]:
    allowed: set[int] = set()
    if position in TWIN_FLAG_CHANGES:
        allowed.add(47)
    if 6 <= position <= 15:
        allowed |= set(range(38, 46))
    if position == 11:
        allowed |= set(range(54, frame_len))
    if differing_core:
        allowed |= {50, 51}
    return allowed


def compare_packets(frozen: dict[str, Any], twin: dict[str, Any], position: int) -> list[str]:
    """Problems of one aligned packet pair under the difference model; empty when it conforms."""
    problems: list[str] = []
    fr, tr = frozen["rec"], twin["rec"]
    for key in ("sec", "usec", "incl", "orig"):
        if fr[key] != tr[key]:
            problems.append(f"pcap {key}")
    fd, td = frozen["dec"], twin["dec"]
    differing = {name for name in FIELDS if fd[name] != td[name]}
    core = bool(differing & {"tcp_flags", "tcp_seq", "tcp_ack", "payload"})
    for name in sorted(differing - allowed_fields(position, core)):
        problems.append(f"field {name}")
    if position in TWIN_FLAG_CHANGES:
        expected = TWIN_FLAG_CHANGES[position]
        if (fd["tcp_flags"], td["tcp_flags"]) != expected:
            problems.append(f"flag change {hex(fd['tcp_flags'])}->{hex(td['tcp_flags'])} expected {hex(expected[0])}->{hex(expected[1])}")
    if len(fr["frame"]) != len(tr["frame"]):
        problems.append("frame length")
    else:
        diff_bytes = {i for i, (x, y) in enumerate(zip(fr["frame"], tr["frame"])) if x != y}
        stray = diff_bytes - allowed_bytes(position, core, len(fr["frame"]))
        if stray:
            problems.append(f"bytes {sorted(stray)[:8]}")
    return problems


# ---------------------------------------------------------------- the eight tests


def t_e1_1(gen: Any, config: dict[str, Any], corpus: Path, checks: dict, workdir: Path) -> dict[str, Any]:
    """Reproduction: frozen build_sessions + packet_template + write_pcap reproduce the 12 frozen reuse-gap traffic captures."""
    failures, rows = [], []
    for seed in [int(s) for s in config["seeds"]]:
        sessions = gen.build_sessions(config, seed, "reuse_gap")
        packets: list[dict[str, Any]] = []
        for session in sessions:
            packets.extend(gen.packet_template(session, session.post, threat_surface=False))
        out = workdir / f"t1_{seed}_traffic.pcap"
        gen.write_pcap(out, packets)
        rebuilt = file_sha(out)
        recorded = checks[(seed, "traffic")]["pcap_sha256"]
        on_disk = file_sha(corpus / f"pcap/{seed}/reuse_gap/traffic.pcap")
        rows.append({"seed": seed, "rebuilt": rebuilt[:12], "recorded": recorded[:12], "on_disk": on_disk[:12]})
        if not (rebuilt == recorded == on_disk):
            failures.append(seed)
    return {"status": "PASS" if not failures else "FAIL", "pools": len(rows), "failures": failures[:MAX_LISTED], "rows": rows}


def t_e1_2(frozen: dict[str, Any], twin: dict[str, Any]) -> dict[str, Any]:
    """Geometry: per twin, 16-packet geometry equals the pair's; per pool, the 384-packet geometry list is equal."""
    problems: list[str] = []
    if set(frozen["groups"]) != set(twin["groups"]):
        problems.append("flow keys differ")
    twins_ok = 0
    for key, members in twin["groups"].items():
        pair = frozen["groups"].get(key, [])
        if len(members) != 16 or len(pair) != 16:
            problems.append(f"{key}: sizes {len(members)}/{len(pair)}")
            continue
        if [geometry(p) for p in members] == [geometry(p) for p in pair]:
            twins_ok += 1
        else:
            problems.append(f"{key}: geometry")
    pool_equal = [geometry(p) for p in frozen["packets"]] == [geometry(p) for p in twin["packets"]]
    if not pool_equal:
        problems.append("pool geometry list")
    if len(twin["packets"]) != 384 or len(twin["groups"]) != 24:
        problems.append(f"counts {len(twin['packets'])}/{len(twin['groups'])}")
    return {"status": "PASS" if not problems else "FAIL", "twins_equal": twins_ok, "pool_list_equal": pool_equal, "problems": problems[:MAX_LISTED]}


def t_e1_3(frozen: dict[str, Any], twin: dict[str, Any]) -> dict[str, Any]:
    """Confined difference: only the fields of 2.2 differ, at the listed positions, and every listed flag change is found."""
    problems: list[str] = []
    if frozen["global_header"] != twin["global_header"]:
        problems.append("global header")
    flag_changes_found = 0
    differing_packets = 0
    for fp, tp in zip(frozen["packets"], twin["packets"]):
        if fp["key"] != tp["key"] or fp["pos"] != tp["pos"]:
            problems.append(f"alignment at {fp['index']}")
            continue
        found = compare_packets(fp, tp, tp["pos"])
        if found:
            problems.append(f"{tp['key']} pos {tp['pos']}: {found}")
        if tp["pos"] in TWIN_FLAG_CHANGES and (fp["dec"]["tcp_flags"], tp["dec"]["tcp_flags"]) == TWIN_FLAG_CHANGES[tp["pos"]]:
            flag_changes_found += 1
        differing_packets += fp["rec"]["frame"] != tp["rec"]["frame"]
    expected_flags = 4 * len(twin["groups"])
    if flag_changes_found != expected_flags:
        problems.append(f"flag changes {flag_changes_found}/{expected_flags}")
    return {
        "status": "PASS" if not problems else "FAIL",
        "flag_changes_found": flag_changes_found,
        "differing_packets": differing_packets,
        "problems": problems[:MAX_LISTED],
    }


def stream_problems(members: list[dict[str, Any]]) -> list[str]:
    problems: list[str] = []
    flags = [p["dec"]["tcp_flags"] for p in members]
    if [i for i, f in enumerate(flags) if f & SYN] != [0, 1] or flags[0] != 0x02 or flags[1] != 0x12:
        problems.append("SYN placement")
    if [i for i, f in enumerate(flags) if f & FIN] != [13, 14]:
        problems.append("FIN placement")
    next_seq: dict[str, int] = {}
    for p in members:
        dec, side = p["dec"], p["dir"]
        peer = "reverse" if side == "forward" else "forward"
        if dec["tcp_flags"] & SYN:
            if side in next_seq:
                problems.append(f"pos {p['pos']}: second SYN")
            next_seq[side] = dec["tcp_seq"]
        if dec["tcp_seq"] != next_seq.get(side):
            problems.append(f"pos {p['pos']}: seq")
        if dec["tcp_flags"] & ACK:
            if dec["tcp_ack"] != next_seq.get(peer):
                problems.append(f"pos {p['pos']}: ack")
        elif dec["tcp_ack"] != 0:
            problems.append(f"pos {p['pos']}: ack without ACK flag")
        next_seq[side] = dec["tcp_seq"] + len(dec["payload"]) + (1 if dec["tcp_flags"] & SYN else 0) + (1 if dec["tcp_flags"] & FIN else 0)
        if not ip_checksum_ok(p["rec"]["frame"]):
            problems.append(f"pos {p['pos']}: IP checksum")
        if not tcp_checksum_ok(p["rec"]["frame"]):
            problems.append(f"pos {p['pos']}: TCP checksum")
    return problems


def t_e1_4(twin: dict[str, Any]) -> dict[str, Any]:
    """Single stream per twin: one SYN and one SYN-ACK, FIN only at 13-14, consistent seq/ack, checksums verify."""
    problems: list[str] = []
    ok = 0
    for key, members in twin["groups"].items():
        found = stream_problems(members)
        if found:
            problems.append(f"{key}: {found[:3]}")
        else:
            ok += 1
    return {"status": "PASS" if not problems and ok == len(twin["groups"]) else "FAIL", "twins_ok": ok, "problems": problems[:MAX_LISTED]}


def counters(members: list[dict[str, Any]]) -> dict[str, tuple[int, int, int]]:
    out: dict[str, tuple[int, int, int]] = {}
    for side in ("forward", "reverse"):
        part = [p for p in members if p["dir"] == side]
        mask = 0
        for p in part:
            mask |= p["dec"]["tcp_flags"]
        out[side] = (mask, len(part), sum(p["dec"]["ip_total_len"] for p in part))
    return out


def t_e1_5(frozen: dict[str, Any], twin: dict[str, Any]) -> dict[str, Any]:
    """Flag and counter equivalence per twin and direction (expected forward 0x1B and 10, reverse 0x13 and 6)."""
    problems: list[str] = []
    ok = 0
    for key, members in twin["groups"].items():
        mine, theirs = counters(members), counters(frozen["groups"].get(key, []))
        expected_shape = mine["forward"][:2] == (0x1B, 10) and mine["reverse"][:2] == (0x13, 6)
        if mine == theirs and expected_shape:
            ok += 1
        else:
            problems.append(f"{key}: twin {mine} pair {theirs}")
    return {"status": "PASS" if not problems else "FAIL", "twins_ok": ok, "problems": problems[:MAX_LISTED]}


def t_e1_6(root: Path, corpus: Path, checks: dict, seeds: list[int]) -> dict[str, Any]:
    """Frozen companions: the twin pool's threat capture and contract are byte-identical to the frozen files."""
    failures = []
    for seed in seeds:
        threat_ok = file_sha(root / f"inputs/pcap/{seed}/reuse_gap/threat.pcap") == file_sha(corpus / f"pcap/{seed}/reuse_gap/threat.pcap") == checks[(seed, "threat")]["pcap_sha256"]
        contract_ok = file_sha(root / f"inputs/contracts/{seed}/reuse_gap.json") == file_sha(corpus / f"contracts/{seed}/reuse_gap.json")
        if not (threat_ok and contract_ok):
            failures.append({"seed": seed, "threat": threat_ok, "contract": contract_ok})
    return {"status": "PASS" if not failures else "FAIL", "pools": len(seeds), "failures": failures[:MAX_LISTED]}


def t_e1_7(gen: Any, config: dict[str, Any], root: Path, twin: dict[str, Any], seed: int, ledger: list[dict[str, Any]]) -> dict[str, Any]:
    """Truth: the twin ledger assigns all 384 packets to the 24 threat sessions; each threat nonce sits in exactly two
    payloads (positions 3 and 11); no benign nonce appears."""
    problems: list[str] = []
    sessions = gen.build_sessions(config, seed, "reuse_gap")
    threat = {s.session_id: s for s in sessions if s.threat}
    benign = [s for s in sessions if not s.threat]
    rows = sorted((row for row in ledger if int(row["seed"]) == seed), key=lambda row: row["packet_index"])
    if len(rows) != 384:
        problems.append(f"ledger rows {len(rows)}")
    per_session: dict[str, int] = {}
    for row, packet in zip(rows, twin["packets"]):
        sid = row["session_id"]
        per_session[sid] = per_session.get(sid, 0) + 1
        if sid not in threat or row["nonce"] != threat[sid].nonce:
            problems.append(f"row {row['packet_index']}: session {sid}")
        if row["surface"] != "traffic" or row["variant"] != "twin" or row["arm"] != "reuse_gap":
            problems.append(f"row {row['packet_index']}: labels")
        if row["frame_sha256"] != sha_hex(packet["rec"]["frame"]):
            problems.append(f"row {row['packet_index']}: frame hash")
    if set(per_session) != set(threat) or set(per_session.values()) != {16}:
        problems.append("sessions not 24 x 16")
    for sid, session in threat.items():
        needle = session.nonce.encode("ascii")
        hits = [p for p in twin["packets"] if needle in p["dec"]["payload"]]
        if len(hits) != 2 or sorted(p["pos"] for p in hits) != [3, 11] or len({p["key"] for p in hits}) != 1:
            problems.append(f"{sid}: nonce hits {[p['pos'] for p in hits]}")
    for session in benign:
        needle = session.nonce.encode("ascii")
        if any(needle in p["rec"]["frame"] for p in twin["packets"]):
            problems.append(f"benign nonce {session.session_id} present")
    return {"status": "PASS" if not problems else "FAIL", "ledger_rows": len(rows), "problems": problems[:MAX_LISTED]}


def no_randomness_problems(module_path: Path) -> list[str]:
    tree = ast.parse(Path(module_path).read_text(encoding="utf-8"))
    problems = []
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for alias in node.names:
                if alias.name.split(".")[0] in FORBIDDEN_IMPORTS:
                    problems.append(f"import {alias.name}")
        elif isinstance(node, ast.ImportFrom):
            if (node.module or "").split(".")[0] in FORBIDDEN_IMPORTS:
                problems.append(f"from {node.module} import")
        elif isinstance(node, ast.Attribute) and node.attr in {"urandom", "SystemRandom", "token_bytes", "getrandbits"}:
            problems.append(f"attribute {node.attr}")
        elif isinstance(node, ast.Name) and node.id in {"random", "secrets"}:
            problems.append(f"name {node.id}")
    return problems


def t_e1_8(root_a: Path, root_b: Path, module_path: Path) -> dict[str, Any]:
    """Determinism: two generations in separate roots are byte-identical; the E1 module draws no random number."""
    problems: list[str] = []
    hash_a = (root_a / "inputs/E1_GENERATOR_HASHES.json").read_bytes()
    hash_b = (root_b / "inputs/E1_GENERATOR_HASHES.json").read_bytes()
    if hash_a != hash_b:
        problems.append("hash files differ")
    listed = json.loads(hash_a.decode("utf-8"))["files"]
    for rel, digest in listed.items():
        a, b = (root_a / rel).read_bytes(), (root_b / rel).read_bytes()
        if a != b or sha_hex(a) != digest:
            problems.append(f"file {rel}")
    on_disk = {
        side: sorted(p.relative_to(r).as_posix() for p in r.rglob("*") if p.is_file())
        for side, r in (("a", root_a), ("b", root_b))
    }
    if on_disk["a"] != on_disk["b"]:
        problems.append("file sets differ")
    expected_files = set(listed) | {"inputs/E1_GENERATOR_HASHES.json"}
    if set(on_disk["a"]) != expected_files:
        problems.append(f"unlisted files {sorted(set(on_disk['a']) - expected_files)[:5]}")
    randomness = no_randomness_problems(module_path)
    problems.extend(randomness)
    return {"status": "PASS" if not problems else "FAIL", "files_compared": len(listed), "randomness_findings": randomness, "problems": problems[:MAX_LISTED]}


# ---------------------------------------------------------------- controls (each check can fail)


def controls(frozen_pool: dict[str, Any], twin_pool: dict[str, Any], module_path: Path, workdir: Path) -> dict[str, Any]:
    out: dict[str, Any] = {}
    frozen_frames = [p["rec"]["frame"] for p in frozen_pool["packets"]]
    out["checksum_positive"] = all(ip_checksum_ok(f) and tcp_checksum_ok(f) for f in frozen_frames)
    sample = bytearray(frozen_frames[3])
    sample[-1] ^= 0x01
    tcp_negative = not tcp_checksum_ok(bytes(sample))
    sample = bytearray(frozen_frames[3])
    sample[22] ^= 0x01  # TTL byte of the IP header
    ip_negative = not ip_checksum_ok(bytes(sample))
    out["checksum_negative"] = tcp_negative and ip_negative
    # the difference model flags a stray byte (TCP window) and a missing flag change
    twin_packet = dict(twin_pool["packets"][0])
    stray = bytearray(twin_packet["rec"]["frame"])
    stray[48] ^= 0x01
    mutated = {"rec": dict(twin_packet["rec"], frame=bytes(stray)), "dec": decode(bytes(stray))}
    out["difference_model_flags_stray_byte"] = bool(compare_packets(frozen_pool["packets"][0], mutated, frozen_pool["packets"][0]["pos"]))
    self_compare = t_e1_3(frozen_pool, frozen_pool)
    out["flag_check_fails_without_twin"] = self_compare["status"] == "FAIL" and self_compare["flag_changes_found"] == 0
    # the stream check fails on the frozen two-session sequence (two SYNs, extra FINs)
    first_key = next(iter(frozen_pool["groups"]))
    out["stream_check_fails_on_pair"] = bool(stream_problems(frozen_pool["groups"][first_key]))
    # the randomness scan finds an import in a constructed file
    probe = workdir / "randomness_probe.py"
    probe.write_text("import random\nx = random.random()\n", encoding="utf-8")
    out["randomness_scan_detects_import"] = bool(no_randomness_problems(probe))
    out["status"] = "PASS" if all(value is True for key, value in out.items() if key != "status") else "FAIL"
    return out


# ---------------------------------------------------------------- driver


def run_tests(e1: Any, config_path: Path, root_a: Path, root_b: Path) -> dict[str, Any]:
    frozen_run = e1.frozen_run_from_config(config_path)
    gen = e1.load_generator(frozen_run)
    config = e1.load_config(config_path)
    corpus = frozen_run / e1.CORPUS_REL
    checks = {
        (int(row["seed"]), row["surface"]): row
        for row in json.loads((corpus / "packet_checks.json").read_text(encoding="utf-8"))
        if row["arm"] == "reuse_gap"
    }
    seeds = [int(seed) for seed in config["seeds"]]
    module_path = Path(e1.__file__)
    results: dict[str, Any] = {}
    with tempfile.TemporaryDirectory(prefix="fw3-e1-tests-") as work:
        workdir = Path(work)
        for label, root in (("root_a", root_a), ("root_b", root_b)):
            ledger = json.loads((root / "private/twin_packet_ledger.json").read_text(encoding="utf-8"))
            per: dict[str, Any] = {"T-E1-1": t_e1_1(gen, config, corpus, checks, workdir), "T-E1-6": t_e1_6(root, corpus, checks, seeds)}
            pools: dict[str, dict[str, Any]] = {name: {} for name in ("T-E1-2", "T-E1-3", "T-E1-4", "T-E1-5", "T-E1-7")}
            control_result = None
            for seed in seeds:
                frozen = capture_view(corpus / f"pcap/{seed}/reuse_gap/traffic.pcap")
                twin = capture_view(root / f"inputs/pcap/{seed}/reuse_gap/traffic.pcap")
                if control_result is None:
                    control_result = controls(frozen, twin, module_path, workdir)
                pools["T-E1-2"][str(seed)] = t_e1_2(frozen, twin)
                pools["T-E1-3"][str(seed)] = t_e1_3(frozen, twin)
                pools["T-E1-4"][str(seed)] = t_e1_4(twin)
                pools["T-E1-5"][str(seed)] = t_e1_5(frozen, twin)
                pools["T-E1-7"][str(seed)] = t_e1_7(gen, config, root, twin, seed, ledger)
            for name, by_seed in pools.items():
                failed = [seed for seed, item in by_seed.items() if item["status"] != "PASS"]
                per[name] = {"status": "PASS" if not failed else "FAIL", "pools": len(by_seed), "failed_pools": failed, "by_seed": by_seed}
            per["controls"] = control_result
            results[label] = per
    t8 = t_e1_8(root_a, root_b, module_path)
    names = ["T-E1-1", "T-E1-2", "T-E1-3", "T-E1-4", "T-E1-5", "T-E1-6", "T-E1-7"]
    summary = {name: {label: results[label][name]["status"] for label in ("root_a", "root_b")} for name in names}
    summary["T-E1-8"] = t8["status"]
    summary["controls"] = {label: results[label]["controls"]["status"] for label in ("root_a", "root_b")}
    overall = (
        all(results[label][name]["status"] == "PASS" for label in ("root_a", "root_b") for name in names)
        and t8["status"] == "PASS"
        and all(results[label]["controls"]["status"] == "PASS" for label in ("root_a", "root_b"))
    )
    return {
        "overall": "PASS" if overall else "FAIL",
        "summary": summary,
        "e1_module_sha256": file_sha(module_path),
        "test_module_sha256": file_sha(Path(__file__)),
        "python": sys.version.split()[0],
        "details": {"root_a": results["root_a"], "root_b": results["root_b"], "T-E1-8": t8},
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="T-E1-1 to T-E1-8 through e1_twin_witness.self_test_e1")
    parser.add_argument("--config", type=Path, required=True)
    parser.add_argument("--report", type=Path)
    args = parser.parse_args(argv)
    path = Path(__file__).resolve().with_name("e1_twin_witness.py")
    spec = importlib.util.spec_from_file_location("fw3_e1_twin_witness", path)
    if spec is None or spec.loader is None:
        raise AssertionError(("cannot import", str(path)))
    module = importlib.util.module_from_spec(spec)
    sys.modules["fw3_e1_twin_witness"] = module
    spec.loader.exec_module(module)
    result = module.self_test_e1(args.config)
    if args.report:
        args.report.parent.mkdir(parents=True, exist_ok=True)
        args.report.write_text(json.dumps(result, indent=2, sort_keys=True) + "\n", encoding="utf-8", newline="\n")
    print(json.dumps({key: value for key, value in result.items() if key != "details"}, indent=2, sort_keys=True))
    return 0 if result["overall"] == "PASS" else 1


if __name__ == "__main__":
    raise SystemExit(main())
