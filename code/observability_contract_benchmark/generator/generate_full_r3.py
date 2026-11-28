"""Generate the frozen r3 observability-contract corpus and private truth."""

from __future__ import annotations

import argparse
import hashlib
import json
import random
import socket
import struct
import tempfile
from dataclasses import asdict, dataclass
from pathlib import Path
from typing import Any, Iterable


@dataclass(frozen=True)
class Tuple5:
    src_ip: str
    src_port: int
    dest_ip: str
    dest_port: int
    proto: str = "TCP"


@dataclass(frozen=True)
class Session:
    seed: int
    arm: str
    local_index: int
    session_id: str
    nonce: str
    threat: bool
    dose_index: int
    base_time: float
    marker_offset_s: float
    threat_time_shift: float
    pre: Tuple5
    post: Tuple5
    reuse_gap_s: float | None
    active_gap_s: float | None
    crop_fraction: float
    crop_direction: str
    scenario_family: str
    surface_level: str | None
    reverse_tail_delay_s: float | None
    tcp_termination_mode: str | None
    decoy_present: bool
    decoy_offset_s: float | None
    nat_content_mode: str
    feed_draw: str


def sha256_bytes(value: bytes) -> str:
    return hashlib.sha256(value).hexdigest().upper()


def digest(path: Path) -> str:
    value = hashlib.sha256()
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(1024 * 1024), b""):
            value.update(chunk)
    return value.hexdigest().upper()


def stable_int(value: str) -> int:
    return int(hashlib.sha256(value.encode("utf-8")).hexdigest()[:16], 16)


def checksum(data: bytes) -> int:
    if len(data) % 2:
        data += b"\x00"
    total = sum(struct.unpack(f"!{len(data) // 2}H", data))
    while total >> 16:
        total = (total & 0xFFFF) + (total >> 16)
    return (~total) & 0xFFFF


def frame(
    flow: Tuple5,
    *,
    reverse: bool,
    seq: int,
    ack: int,
    flags: int,
    payload: bytes,
    packet_id: int,
) -> bytes:
    if reverse:
        src_ip, dst_ip = flow.dest_ip, flow.src_ip
        src_port, dst_port = flow.dest_port, flow.src_port
        src_mac, dst_mac = bytes.fromhex("020000000002"), bytes.fromhex("020000000001")
    else:
        src_ip, dst_ip = flow.src_ip, flow.dest_ip
        src_port, dst_port = flow.src_port, flow.dest_port
        src_mac, dst_mac = bytes.fromhex("020000000001"), bytes.fromhex("020000000002")
    src_raw, dst_raw = socket.inet_aton(src_ip), socket.inet_aton(dst_ip)
    tcp_zero = struct.pack("!HHLLBBHHH", src_port, dst_port, seq, ack, 5 << 4, flags, 64240, 0, 0)
    pseudo = src_raw + dst_raw + struct.pack("!BBH", 0, 6, len(tcp_zero) + len(payload))
    tcp_sum = checksum(pseudo + tcp_zero + payload)
    tcp = struct.pack("!HHLLBBHHH", src_port, dst_port, seq, ack, 5 << 4, flags, 64240, tcp_sum, 0) + payload
    total = 20 + len(tcp)
    ip_zero = struct.pack("!BBHHHBBH4s4s", 0x45, 0, total, packet_id & 0xFFFF, 0x4000, 64, 6, 0, src_raw, dst_raw)
    ip_sum = checksum(ip_zero)
    ip = struct.pack("!BBHHHBBH4s4s", 0x45, 0, total, packet_id & 0xFFFF, 0x4000, 64, 6, ip_sum, src_raw, dst_raw)
    return dst_mac + src_mac + struct.pack("!H", 0x0800) + ip + tcp


def udp_frame(
    flow: Tuple5,
    *,
    reverse: bool,
    payload: bytes,
    packet_id: int,
) -> bytes:
    if reverse:
        src_ip, dst_ip = flow.dest_ip, flow.src_ip
        src_port, dst_port = flow.dest_port, flow.src_port
        src_mac, dst_mac = bytes.fromhex("020000000002"), bytes.fromhex("020000000001")
    else:
        src_ip, dst_ip = flow.src_ip, flow.dest_ip
        src_port, dst_port = flow.src_port, flow.dest_port
        src_mac, dst_mac = bytes.fromhex("020000000001"), bytes.fromhex("020000000002")
    src_raw, dst_raw = socket.inet_aton(src_ip), socket.inet_aton(dst_ip)
    udp_zero = struct.pack("!HHHH", src_port, dst_port, 8 + len(payload), 0)
    pseudo = src_raw + dst_raw + struct.pack("!BBH", 0, 17, len(udp_zero) + len(payload))
    udp_sum = checksum(pseudo + udp_zero + payload)
    udp = struct.pack("!HHHH", src_port, dst_port, 8 + len(payload), udp_sum) + payload
    total = 20 + len(udp)
    ip_zero = struct.pack("!BBHHHBBH4s4s", 0x45, 0, total, packet_id & 0xFFFF, 0x4000, 64, 17, 0, src_raw, dst_raw)
    ip_sum = checksum(ip_zero)
    ip = struct.pack("!BBHHHBBH4s4s", 0x45, 0, total, packet_id & 0xFFFF, 0x4000, 64, 17, ip_sum, src_raw, dst_raw)
    return dst_mac + src_mac + struct.pack("!H", 0x0800) + ip + udp


def packet_template(session: Session, flow: Tuple5, *, threat_surface: bool) -> list[dict[str, Any]]:
    marker = (b"FW3THREAT2" if flow.proto == "UDP" else b"FW3THREAT") if session.threat else b"FW3BENIGN"
    payload = marker + b"|NONCE=" + session.nonce.encode("ascii") + b"|PAD=0000000000000000"
    base = session.base_time + (session.threat_time_shift if threat_surface else 0.0)
    c0 = 100000 + session.local_index * 10000
    s0 = 900000 + session.local_index * 10000
    c_after = c0 + 1 + len(payload)
    packet_id = (session.seed + session.local_index * 64) & 0xFFFF
    if flow.proto == "UDP" and session.scenario_family == "udp_directionality_surface":
        forward_specs: list[tuple[float, bool, bytes, str]] = [
            (0.000, False, b"FW3UDP00|" + b"A" * 24, "udp_forward_00"),
            (0.050, False, payload, "marker_datagram"),
            (0.100, False, b"FW3UDP02|" + b"C" * 26, "udp_forward_02"),
            (0.150, False, b"FW3UDP03|" + b"D" * 27, "udp_forward_03"),
        ]
        udp_specs = list(forward_specs)
        if session.surface_level != "none":
            delay = float(session.reverse_tail_delay_s or 0.0)
            udp_specs.extend(
                [
                    (0.150 + delay, True, b"FW3UDPR0|" + b"R" * 28, "udp_reverse_tail_00"),
                    (0.160 + delay, True, b"FW3UDPR1|" + b"S" * 29, "udp_reverse_tail_01"),
                ]
            )
        rows: list[dict[str, Any]] = []
        for position, (offset, reverse, body, role) in enumerate(udp_specs):
            raw = udp_frame(flow, reverse=reverse, payload=body, packet_id=packet_id + position)
            rows.append(
                {
                    "timestamp": base + offset,
                    "frame": raw,
                    "nonce": session.nonce,
                    "session_id": session.session_id,
                    "direction": "reverse" if reverse else "forward",
                    "role": role,
                    "frame_len": len(raw),
                    "ip_len": len(raw) - 14,
                    "frame_sha256": sha256_bytes(raw),
                }
            )
        return rows
    if flow.proto == "UDP":
        gap = float(session.active_gap_s or 0.4)
        marker_index = round(float(session.marker_offset_s) / gap) if gap else 0
        if marker_index < 0 or marker_index >= 12 or abs(marker_index * gap - float(session.marker_offset_s)) > 1e-6:
            raise AssertionError(("UDP marker offset must coincide with a datagram", session.session_id, session.marker_offset_s, gap))
        udp_specs: list[tuple[float, bool, bytes, str]] = []
        for position in range(12):
            reverse = position % 3 == 2
            body = payload if position == marker_index else f"FW3UDP{position:02d}|".encode("ascii") + bytes([65 + position % 26]) * (24 + position)
            role = "marker_datagram" if position == marker_index else f"udp_datagram_{position:02d}"
            udp_specs.append((position * gap, reverse, body, role))
        rows = []
        for position, (offset, reverse, body, role) in enumerate(udp_specs):
            raw = udp_frame(flow, reverse=reverse, payload=body, packet_id=packet_id + position)
            rows.append(
                {
                    "timestamp": base + offset,
                    "frame": raw,
                    "nonce": session.nonce,
                    "session_id": session.session_id,
                    "direction": "reverse" if reverse else "forward",
                    "role": role,
                    "frame_len": len(raw),
                    "ip_len": len(raw) - 14,
                    "frame_sha256": sha256_bytes(raw),
                }
            )
        return rows
    specs: list[tuple[float, bool, int, int, int, bytes, str]] = [
        (0.000, False, c0, 0, 0x02, b"", "syn"),
        (0.010, True, s0, c0 + 1, 0x12, b"", "syn_ack"),
        (0.020, False, c0 + 1, s0 + 1, 0x10, b"", "ack"),
        (0.030, False, c0 + 1, s0 + 1, 0x18, payload, "marker_data"),
        (0.040, True, s0 + 1, c_after, 0x10, b"", "marker_ack"),
    ]
    cursor = 0.100
    if session.active_gap_s is not None:
        for burst in range(1, 4):
            cursor += session.active_gap_s
            body = f"FW3BURST{burst:02d}|".encode("ascii")
            specs.append((cursor, False, c_after, s0 + 1, 0x18, body, f"late_burst_{burst}"))
            c_after += len(body)
            specs.append((cursor + 0.010, True, s0 + 1, c_after, 0x10, b"", f"late_ack_{burst}"))
    if session.scenario_family == "tcp_termination_surface":
        mode = session.tcp_termination_mode
        if mode == "fin_forward_last":
            specs.append((cursor + 0.100, False, c_after, s0 + 1, 0x11, b"", "fin_forward_last"))
        elif mode == "fin_reverse_tail":
            specs.extend(
                [
                    (cursor + 0.100, False, c_after, s0 + 1, 0x11, b"", "fin_forward"),
                    (cursor + 0.110, True, s0 + 1, c_after + 1, 0x11, b"", "fin_reverse_tail"),
                ]
            )
        elif mode == "rst_reverse_tail":
            specs.append((cursor + 0.110, True, s0 + 1, c_after, 0x14, b"", "rst_reverse_tail"))
        elif mode == "eof_without_fin":
            pass
        else:
            raise AssertionError(("unknown TCP termination surface", mode))
    else:
        specs.extend(
            [
                (cursor + 0.100, False, c_after, s0 + 1, 0x11, b"", "fin"),
                (cursor + 0.110, True, s0 + 1, c_after + 1, 0x11, b"", "fin_ack"),
                (cursor + 0.120, False, c_after + 1, s0 + 2, 0x10, b"", "last_ack"),
            ]
        )
    rows: list[dict[str, Any]] = []
    for position, (offset, reverse, seq, ack, flags, body, role) in enumerate(specs):
        raw = frame(flow, reverse=reverse, seq=seq, ack=ack, flags=flags, payload=body, packet_id=packet_id + position)
        rows.append(
            {
                "timestamp": base + offset,
                "frame": raw,
                "nonce": session.nonce,
                "session_id": session.session_id,
                "direction": "reverse" if reverse else "forward",
                "role": role,
                "frame_len": len(raw),
                "ip_len": len(raw) - 14,
                "frame_sha256": sha256_bytes(raw),
            }
        )
    if not threat_surface and session.crop_fraction > 0:
        keep = round(len(rows) * (1.0 - session.crop_fraction))
        if keep <= 0 or session.crop_direction == "full_omission":
            rows = []
        elif session.crop_direction == "left_censor":
            rows = rows[-keep:]
        elif session.crop_direction == "right_censor":
            rows = rows[:keep]
        else:
            raise AssertionError((session.crop_direction, session.crop_fraction))
    return rows


def write_pcap(path: Path, packets: list[dict[str, Any]]) -> list[dict[str, Any]]:
    path.parent.mkdir(parents=True, exist_ok=True)
    ordered = sorted(packets, key=lambda row: (row["timestamp"], row["session_id"], row["role"]))
    ledger: list[dict[str, Any]] = []
    with path.open("wb") as handle:
        handle.write(struct.pack("<IHHIIII", 0xA1B2C3D4, 2, 4, 0, 0, 65535, 1))
        for packet_index, row in enumerate(ordered, start=1):
            seconds = int(row["timestamp"])
            micros = int(round((row["timestamp"] - seconds) * 1_000_000))
            if micros >= 1_000_000:
                seconds += 1
                micros -= 1_000_000
            raw = row["frame"]
            offset = handle.tell()
            handle.write(struct.pack("<IIII", seconds, micros, len(raw), len(raw)))
            handle.write(raw)
            ledger.append({key: value for key, value in row.items() if key != "frame"} | {"packet_index": packet_index, "pcap_file_offset": offset})
    return ledger


def parse_pcap(path: Path) -> list[bytes]:
    raw = path.read_bytes()
    if raw[:4] != b"\xd4\xc3\xb2\xa1":
        raise ValueError(f"bad pcap magic: {path}")
    offset = 24
    packets: list[bytes] = []
    while offset < len(raw):
        if offset + 16 > len(raw):
            raise ValueError(f"truncated packet header: {path}")
        _, _, included, original = struct.unpack_from("<IIII", raw, offset)
        offset += 16
        if included != original or offset + included > len(raw):
            raise ValueError(f"bad packet length: {path}")
        packet = raw[offset : offset + included]
        if len(packet) < 54:
            raise ValueError("short Ethernet/IPv4/TCP frame")
        packets.append(packet)
        offset += included
    return packets


def feed_draws(seed: int, arm: str, count: int, *, targeted: bool = False) -> list[str]:
    values = ["FRESH_ATTESTED"] * count
    rng = random.Random(stable_int(f"feed-process:{seed}:{arm}"))
    if targeted:
        incomplete_n = 2 + stable_int(f"feed-count:{seed}:{arm}") % 4
        positions = list(range(count))
        rng.shuffle(positions)
        for index, position in enumerate(positions[:incomplete_n]):
            values[position] = "KNOWN_INCOMPLETE_UNKNOWN" if index % 2 == 0 else "KNOWN_INCOMPLETE_CONTENT_CORRECT"
    else:
        positions = [rng.choice(list(range(0, count, 2))), rng.choice(list(range(1, count, 2)))]
        values[positions[0]] = "KNOWN_INCOMPLETE_UNKNOWN"
        values[positions[1]] = "KNOWN_INCOMPLETE_CONTENT_CORRECT"
    return values


def build_sessions(config: dict[str, Any], seed: int, arm: str) -> list[Session]:
    threat_count = int(config["threat_sessions_per_pool"])
    total = threat_count + int(config["benign_sessions_per_pool"])
    seed_pos = list(config["seeds"]).index(seed)
    arm_pos = list(config["arms"]).index(arm)
    targeted = config.get("sampling_mode") in {"targeted_r23", "full_r3"}
    full_r3 = config.get("sampling_mode") == "full_r3"
    pool_rng = random.Random(stable_int(f"pool-nuisance:{seed}:{arm}"))
    epoch_jitter = pool_rng.uniform(-float(config.get("base_epoch_jitter_s", 0.0)), float(config.get("base_epoch_jitter_s", 0.0)))
    raw_pool_base = float(config["base_epoch"]) + seed_pos * 1_000_000 + arm_pos * 50_000 + epoch_jitter
    if targeted:
        phase_min = float(config.get("safe_epoch_phase_min_s", 8.0))
        phase_max = float(config.get("safe_epoch_phase_max_s", 18.0))
        pool_base = int(raw_pool_base // 60) * 60 + pool_rng.uniform(phase_min, phase_max)
    else:
        pool_base = raw_pool_base
    draws = feed_draws(seed, arm, threat_count, targeted=targeted)
    reuse_support = list(config["reuse_gap_support_s"])
    active_support = list(config["active_gap_support_s"])
    crop_support = list(config["crop_fraction_support"])
    calibrated_support = list(config["calibrated_shift_support_s"])
    understated_support = list(config["understated_shift_support_s"])
    rows: list[Session] = []
    for local in range(total):
        threat = local < threat_count
        threat_slot = local if threat else local - threat_count
        dose = threat_slot % 4
        session_id = sha256_bytes(f"session:{seed}:{arm}:{local}".encode("ascii"))[:20]
        nonce = sha256_bytes(f"nonce:{seed}:{arm}:{local}".encode("ascii"))[:32]
        session_rng = random.Random(stable_int(f"session-nuisance:{seed}:{arm}:{threat_slot}"))
        slot_spacing = float(config.get("slot_spacing_s", 120.0))
        slot_base = pool_base + threat_slot * slot_spacing + 0.123456
        reuse_gap: float | None = None
        scenario_family = "legacy"
        surface_level: str | None = None
        reverse_tail_delay: float | None = None
        tcp_termination_mode: str | None = None
        decoy_present = False
        decoy_offset: float | None = None
        marker_offset = 0.03
        proto = "TCP"
        if targeted and arm == "unique_control":
            scenario_family = "unique_control"
        elif targeted and arm == "clock_understated_collision":
            scenario_family = "understated_clock_collision"
        if targeted and arm in {"export_boundary_displacement", "export_window_omission"}:
            scenario_family = "boundary_displacement" if arm == "export_boundary_displacement" else "window_omission"
            decoy_present = (threat_slot + seed_pos) % 2 == 0
            decoy_offset = session_rng.uniform(-float(config["decoy_offset_max_s"]), float(config["decoy_offset_max_s"]))
            target_shift = session_rng.uniform(float(config["displacement_shift_min_s"]), float(config["displacement_shift_max_s"]))
            event_time = slot_base + target_shift + marker_offset
            if threat:
                start = slot_base
            else:
                start = event_time + decoy_offset
            paired_octet = threat_slot + 10
            src_ip = f"10.{10 + arm_pos}.{seed_pos + 10}.{paired_octet if threat or decoy_present else local + 80}"
            src_port = 24000 + (threat_slot if threat or decoy_present else local)
        elif full_r3 and arm == "sessionization_udp_directionality_surface":
            scenario_family = "udp_directionality_surface"
            proto = "UDP"
            levels = list(config["udp_reverse_tail_levels_s"])
            surface_level = levels[dose]
            lower, upper = config["udp_reverse_tail_levels_s"][surface_level]
            reverse_tail_delay = 0.0 if surface_level == "none" else session_rng.uniform(float(lower), float(upper))
            start = slot_base if threat else slot_base + 35.0 + session_rng.uniform(0.0, 5.0)
            src_ip = f"10.{10 + arm_pos}.{seed_pos + 10}.{local + 10}"
            src_port = 30000 + local
        elif full_r3 and arm == "sessionization_tcp_termination_surface":
            scenario_family = "tcp_termination_surface"
            tcp_termination_mode = list(config["tcp_termination_levels"])[dose]
            surface_level = tcp_termination_mode
            start = slot_base if threat else slot_base + 35.0 + session_rng.uniform(0.0, 5.0)
            src_ip = f"10.{10 + arm_pos}.{seed_pos + 10}.{local + 10}"
            src_port = 32000 + local
        elif targeted and arm == "sessionization_udp_multi_record":
            scenario_family = "udp_long_multi_record"
            proto = "UDP"
            start = slot_base if threat else slot_base + 35.0 + session_rng.uniform(0.0, 5.0)
            src_ip = f"10.{10 + arm_pos}.{seed_pos + 10}.{local + 10}"
            src_port = 30000 + local
        elif arm in {"reuse_gap", "combined_stress"}:
            reuse_gap = float(reuse_support[dose])
            start = slot_base if threat else slot_base + reuse_gap
            src_ip = f"10.{10 + arm_pos}.{seed_pos + 10}.{threat_slot + 10}"
            src_port = 24000 + threat_slot
        elif arm == "clock_understated_collision":
            collision_gap = float(understated_support[dose])
            start = slot_base if threat else slot_base + collision_gap
            src_ip = f"10.{10 + arm_pos}.{seed_pos + 10}.{threat_slot + 10}"
            src_port = 24000 + threat_slot
        elif arm == "export_boundary_crop":
            start = slot_base if threat else slot_base + float(config["boundary_decoy_offset_s"])
            src_ip = f"10.{10 + arm_pos}.{seed_pos + 10}.{threat_slot + 10}"
            src_port = 24000 + threat_slot
        else:
            nat_collision_arm = arm in {"nat_fresh", "nat_known_stale", "nat_false_fresh_collision"}
            start = slot_base if threat or nat_collision_arm else slot_base + 30.0
            src_ip = f"10.{10 + arm_pos}.{seed_pos + 10}.{local + 10}"
            src_port = 24000 + local
        pre = Tuple5(src_ip, src_port, "203.0.113.40", 5353 if proto == "UDP" else 443, proto)
        post = pre
        nat_mode = "none"
        if arm in {"nat_fresh", "nat_known_stale", "nat_false_fresh_collision", "combined_stress"}:
            post = Tuple5("198.51.100.60", 41000 + local, pre.dest_ip, pre.dest_port)
            if arm in {"nat_false_fresh_collision", "combined_stress"}:
                nat_mode = "wrong_collision"
            elif arm == "nat_known_stale" and threat:
                if draws[threat_slot] == "KNOWN_INCOMPLETE_UNKNOWN":
                    nat_mode = "wrong_collision"
                elif draws[threat_slot] == "KNOWN_INCOMPLETE_CONTENT_CORRECT":
                    nat_mode = "correct"
                else:
                    nat_mode = "wrong_collision" if threat_slot % 2 == 0 else "correct"
            else:
                nat_mode = "correct"
        active_gap = float(active_support[dose]) if arm in {"export_active_split", "export_boundary_crop", "combined_stress"} else None
        if targeted and arm == "export_boundary_displacement" and threat:
            active_gap = session_rng.uniform(float(config["tcp_active_gap_min_s"]), float(config["tcp_active_gap_max_s"]))
        elif full_r3 and arm == "sessionization_udp_directionality_surface":
            active_gap = reverse_tail_delay
            marker_offset = 0.05
        elif targeted and arm == "sessionization_udp_multi_record":
            active_gap = session_rng.uniform(float(config["udp_inter_datagram_min_s"]), float(config["udp_inter_datagram_max_s"]))
            if "udp_marker_indices" in config:
                marker_indices = [int(value) for value in config["udp_marker_indices"]]
                marker_index = marker_indices[stable_int(f"marker-index:{seed}:{arm}:{local}") % len(marker_indices)]
            else:
                marker_index = int(config["udp_marker_index_min"]) + stable_int(f"marker-index:{seed}:{arm}:{local}") % (
                    int(config["udp_marker_index_max"]) - int(config["udp_marker_index_min"]) + 1
                )
            marker_offset = marker_index * active_gap
        crop = float(crop_support[dose]) if threat and arm in {"export_boundary_crop", "combined_stress"} else 0.0
        if targeted and arm == "export_window_omission" and threat:
            crop = 1.0
        if crop >= 1.0:
            crop_direction = "full_omission"
        elif crop > 0:
            crop_direction = "left_censor" if local % 2 else "right_censor"
        else:
            crop_direction = "none"
        shift = 0.0
        if threat:
            if targeted and arm == "export_boundary_displacement":
                shift = target_shift
            elif targeted and arm == "export_window_omission":
                shift = session_rng.uniform(-0.05, 0.05)
            elif arm == "clock_calibrated":
                shift = float(calibrated_support[dose])
            elif arm in {"clock_understated_collision", "combined_stress"}:
                if targeted and "understated_shift_bands_s" in config:
                    lower, upper = config["understated_shift_bands_s"][dose]
                    shift = session_rng.uniform(float(lower), float(upper))
                else:
                    shift = (
                        session_rng.uniform(float(config.get("understated_shift_min_s", understated_support[0])), float(config.get("understated_shift_max_s", understated_support[-1])))
                        if targeted else float(understated_support[dose])
                    )
        rows.append(
            Session(
                seed=seed,
                arm=arm,
                local_index=local,
                session_id=session_id,
                nonce=nonce,
                threat=threat,
                dose_index=dose,
                base_time=start,
                marker_offset_s=marker_offset,
                threat_time_shift=shift,
                pre=pre,
                post=post,
                reuse_gap_s=reuse_gap,
                active_gap_s=active_gap,
                crop_fraction=crop,
                crop_direction=crop_direction,
                scenario_family=scenario_family,
                surface_level=surface_level,
                reverse_tail_delay_s=reverse_tail_delay,
                tcp_termination_mode=tcp_termination_mode,
                decoy_present=decoy_present,
                decoy_offset_s=decoy_offset,
                nat_content_mode=nat_mode,
                feed_draw=draws[threat_slot] if threat else "NOT_SCORED",
            )
        )
    return rows


def contract_for_pool(config: dict[str, Any], seed: int, arm: str, sessions: list[Session]) -> dict[str, Any]:
    threat_rows = [row for row in sessions if row.threat]
    interval_rows: list[dict[str, Any]] = []
    nat_rows: list[dict[str, Any]] = []
    for row in threat_rows:
        event_time = row.base_time + row.threat_time_shift + row.marker_offset_s
        file_start = int(event_time // 60) * 60
        file_end = file_start + 60
        public_status = "FRESH_ATTESTED" if row.feed_draw == "FRESH_ATTESTED" else "KNOWN_INCOMPLETE"
        complete_through = file_end + 1 if public_status == "FRESH_ATTESTED" else file_start - 1
        interval_id = sha256_bytes(f"interval:{seed}:{arm}:{row.local_index}".encode("ascii"))[:16]
        interval_rows.append(
            {
                "interval_id": interval_id,
                "file_window_start": file_start,
                "file_window_end": file_end,
                "complete_through": complete_through,
                "freshness_attestation": public_status,
            }
        )
        if row.nat_content_mode != "none":
            target = row
            if row.nat_content_mode == "wrong_collision":
                mate_index = row.local_index + int(config["threat_sessions_per_pool"])
                target = sessions[mate_index]
            nat_rows.append(
                {
                    "map_id": sha256_bytes(f"map:{seed}:{arm}:{row.local_index}".encode("ascii"))[:16],
                    "pre_src_ip": row.pre.src_ip,
                    "pre_src_port": row.pre.src_port,
                    "pre_dest_ip": row.pre.dest_ip,
                    "pre_dest_port": row.pre.dest_port,
                    "post_src_ip": target.post.src_ip,
                    "post_src_port": target.post.src_port,
                    "post_dest_ip": target.post.dest_ip,
                    "post_dest_port": target.post.dest_port,
                    "valid_from": row.base_time - 5.0,
                    "valid_to": row.base_time + 15.0,
                }
            )
    if arm == "clock_calibrated":
        clock_bound = float(config["calibrated_clock_bound_s"])
    elif arm in {"clock_understated_collision", "combined_stress"}:
        clock_bound = float(config["understated_clock_bound_s"])
    else:
        clock_bound = float(config["candidate_tolerance_s"])
    pool_id = sha256_bytes(f"pool:{seed}:{arm}".encode("ascii"))[:20]
    return {
        "schema_version": 1,
        "pool_id": pool_id,
        "flow_key": ["src_ip", "src_port", "dest_ip", "dest_port", "proto"],
        "direction_semantics": "native_unidirectional_forward_match",
        "clock_bound_s": clock_bound,
        "intervals": interval_rows,
        "nat_mappings": nat_rows,
    }


def generate(config_path: Path, root: Path) -> dict[str, Any]:
    config = json.loads(config_path.read_text(encoding="utf-8"))
    targeted = config.get("sampling_mode") in {"targeted_r23", "full_r3"}
    full_r3 = config.get("sampling_mode") == "full_r3"
    private_root = root / "private"
    input_root = root / "inputs"
    manifests: list[dict[str, Any]] = []
    ledger: list[dict[str, Any]] = []
    jobs: list[dict[str, Any]] = []
    packet_checks: list[dict[str, Any]] = []
    realized: list[dict[str, Any]] = []
    for seed in config["seeds"]:
        for arm in config["arms"]:
            sessions = build_sessions(config, int(seed), str(arm))
            pool_dir = input_root / "pcap" / str(seed) / str(arm)
            threat_packets: list[dict[str, Any]] = []
            traffic_packets: list[dict[str, Any]] = []
            for session in sessions:
                threat_packets.extend(packet_template(session, session.pre, threat_surface=True))
                traffic_packets.extend(packet_template(session, session.post, threat_surface=False))
                manifests.append(asdict(session) | {"pre": asdict(session.pre), "post": asdict(session.post)})
                if session.threat:
                    realized.append(
                        {
                            "seed": seed,
                            "arm": arm,
                            "session_id": session.session_id,
                            "reuse_gap_s": session.reuse_gap_s,
                            "active_gap_s": session.active_gap_s,
                            "marker_offset_s": session.marker_offset_s,
                            "crop_fraction": session.crop_fraction,
                            "crop_direction": session.crop_direction,
                            "traffic_omitted": session.crop_direction == "full_omission",
                            "scenario_family": session.scenario_family,
                            "surface_level": session.surface_level,
                            "reverse_tail_delay_s": session.reverse_tail_delay_s,
                            "tcp_termination_mode": session.tcp_termination_mode,
                            "decoy_present": session.decoy_present,
                            "decoy_offset_s": session.decoy_offset_s,
                            "clock_shift_s": session.threat_time_shift,
                            "feed_draw": session.feed_draw,
                            "nat_content_mode": session.nat_content_mode,
                        }
                    )
            threat_path = pool_dir / "threat.pcap"
            traffic_path = pool_dir / "traffic.pcap"
            for surface, path, packets in (
                ("threat", threat_path, threat_packets),
                ("traffic", traffic_path, traffic_packets),
            ):
                surface_ledger = write_pcap(path, packets)
                for row in surface_ledger:
                    ledger.append(row | {"seed": seed, "arm": arm, "surface": surface})
                parsed = parse_pcap(path)
                packet_checks.append(
                    {
                        "seed": seed,
                        "arm": arm,
                        "surface": surface,
                        "packet_count": len(parsed),
                        "pcap_sha256": digest(path),
                    }
                )
            contract = contract_for_pool(config, int(seed), str(arm), sessions)
            contract_path = input_root / "contracts" / str(seed) / f"{arm}.json"
            contract_path.parent.mkdir(parents=True, exist_ok=True)
            contract_path.write_text(json.dumps(contract, indent=2, sort_keys=True) + "\n", encoding="utf-8")
            softflowd_timeout_spec = "maxlife=300"
            if targeted and arm in {"export_boundary_displacement", "export_window_omission"}:
                active, inactive = 300, 1
                softflowd_timeout_spec = "tcp=1"
            elif full_r3 and arm in {
                "sessionization_udp_directionality_surface",
                "sessionization_tcp_termination_surface",
            }:
                active, inactive = 1, 60
                softflowd_timeout_spec = "maxlife=1"
            elif targeted and arm == "sessionization_udp_multi_record":
                active, inactive = 1, 60
                softflowd_timeout_spec = "maxlife=1"
            elif arm == "export_active_split":
                active, inactive = 1, 60
            elif arm == "reuse_gap":
                active, inactive = 300, 1
            elif arm == "combined_stress":
                active, inactive = 1, 1
            else:
                active, inactive = 300, 60
            jobs.append(
                {
                    "seed": seed,
                    "arm": arm,
                    "pool_id": contract["pool_id"],
                    "threat_pcap": threat_path.relative_to(root).as_posix(),
                    "traffic_pcap": traffic_path.relative_to(root).as_posix(),
                    "contract": contract_path.relative_to(root).as_posix(),
                    "nfpcapd_active_timeout_s": active,
                    "nfpcapd_inactive_timeout_s": inactive,
                    "softflowd_timeout_spec": softflowd_timeout_spec,
                }
            )
    private_root.mkdir(parents=True, exist_ok=True)
    (private_root / "session_manifest.json").write_text(json.dumps(manifests, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    (private_root / "packet_ledger.json").write_text(json.dumps(ledger, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    (private_root / "realized_factors.json").write_text(json.dumps(realized, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    input_root.mkdir(parents=True, exist_ok=True)
    (input_root / "jobs.json").write_text(json.dumps(jobs, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    (input_root / "packet_checks.json").write_text(json.dumps(packet_checks, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    targets = [path for path in sorted(root.rglob("*")) if path.is_file()]
    hashes = {path.relative_to(root).as_posix(): digest(path) for path in targets}
    (input_root / "GENERATOR_HASHES.json").write_text(json.dumps(hashes, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    return {
        "status": "FULL_R3_CORPUS_GENERATED_NOT_MANUSCRIPT_EVIDENCE" if full_r3 else "BOUNDED_DRY_RUN_CORPUS_GENERATED_NOT_MANUSCRIPT_EVIDENCE",
        "pools": len(jobs),
        "pcaps": len(packet_checks),
        "sessions": len(manifests),
        "threat_sessions": sum(row["threat"] for row in manifests),
        "packets": len(ledger),
    }


def self_test(config_path: Path) -> dict[str, Any]:
    config = json.loads(config_path.read_text(encoding="utf-8"))
    with tempfile.TemporaryDirectory(prefix="fw3-observability-dry-selftest-a-") as a_dir, tempfile.TemporaryDirectory(prefix="fw3-observability-dry-selftest-b-") as b_dir:
        a, b = Path(a_dir), Path(b_dir)
        first = generate(config_path, a)
        second = generate(config_path, b)
        if first != second:
            raise AssertionError((first, second))
        a_hashes = json.loads((a / "inputs/GENERATOR_HASHES.json").read_text(encoding="utf-8"))
        b_hashes = json.loads((b / "inputs/GENERATOR_HASHES.json").read_text(encoding="utf-8"))
        if a_hashes != b_hashes:
            raise AssertionError("generator byte determinism")
        if first["pools"] != int(config["expected_pools"]) or first["pcaps"] != int(config["expected_pcaps"]):
            raise AssertionError(first)
        sessions = json.loads((a / "private/session_manifest.json").read_text(encoding="utf-8"))
        ledger = json.loads((a / "private/packet_ledger.json").read_text(encoding="utf-8"))
        targeted = config.get("sampling_mode") in {"targeted_r23", "full_r3"}
        full_r3 = config.get("sampling_mode") == "full_r3"
        feed_shapes: set[tuple[int, int, int]] = set()
        for seed in config["seeds"]:
            for arm in config["arms"]:
                threat = [row for row in sessions if row["seed"] == seed and row["arm"] == arm and row["threat"]]
                if len(threat) != int(config["threat_sessions_per_pool"]):
                    raise AssertionError((seed, arm, len(threat)))
                counts: dict[str, int] = {}
                for row in threat:
                    counts[row["feed_draw"]] = counts.get(row["feed_draw"], 0) + 1
                if targeted:
                    shape = (
                        counts.get("FRESH_ATTESTED", 0),
                        counts.get("KNOWN_INCOMPLETE_UNKNOWN", 0),
                        counts.get("KNOWN_INCOMPLETE_CONTENT_CORRECT", 0),
                    )
                    feed_shapes.add(shape)
                    if sum(shape) != int(config["threat_sessions_per_pool"]) or min(shape[1:]) < 1:
                        raise AssertionError(("targeted feed fixture", seed, arm, counts))
                else:
                    expected = {"FRESH_ATTESTED": 22, "KNOWN_INCOMPLETE_UNKNOWN": 1, "KNOWN_INCOMPLETE_CONTENT_CORRECT": 1}
                    if counts != expected:
                        raise AssertionError((seed, arm, counts))
                if arm == "nat_known_stale":
                    by_draw = {row["feed_draw"]: row["nat_content_mode"] for row in threat if row["feed_draw"] != "FRESH_ATTESTED"}
                    if by_draw != {"KNOWN_INCOMPLETE_UNKNOWN": "wrong_collision", "KNOWN_INCOMPLETE_CONTENT_CORRECT": "correct"}:
                        raise AssertionError(("orthogonal feed/content fixture", seed, by_draw))
                if arm == "export_boundary_crop":
                    directions = {row["crop_direction"] for row in threat}
                    if directions != {"left_censor", "right_censor", "full_omission"}:
                        raise AssertionError(("boundary directions", seed, directions))
                    if sum(row["crop_direction"] == "full_omission" for row in threat) != 6:
                        raise AssertionError(("boundary omission dose", seed))
                    by_local = {int(row["local_index"]): row for row in sessions if row["seed"] == seed and row["arm"] == arm}
                    inaccessible_partial = 0
                    for target in threat:
                        target_packets = [
                            row for row in ledger
                            if row["seed"] == seed and row["arm"] == arm
                            and row["surface"] == "traffic" and row["session_id"] == target["session_id"]
                        ]
                        mate = by_local[int(target["local_index"]) + int(config["threat_sessions_per_pool"])]
                        mate_packets = [
                            row for row in ledger
                            if row["seed"] == seed and row["arm"] == arm
                            and row["surface"] == "traffic" and row["session_id"] == mate["session_id"]
                        ]
                        if target["post"] != mate["post"] or not mate_packets:
                            raise AssertionError(("boundary same-tuple decoy", seed, target["local_index"]))
                        event_time = float(target["base_time"]) + 0.03
                        mate_start = min(float(row["timestamp"]) for row in mate_packets)
                        mate_end = max(float(row["timestamp"]) for row in mate_packets)
                        mate_distance = max(mate_start - event_time, event_time - mate_end, 0.0)
                        if mate_distance > float(config["candidate_tolerance_s"]):
                            raise AssertionError(("boundary decoy reach", seed, target["local_index"], mate_distance))
                        if target["crop_direction"] == "full_omission":
                            if target_packets:
                                raise AssertionError(("boundary omission leak", seed, target["local_index"]))
                        else:
                            target_start = min(float(row["timestamp"]) for row in target_packets)
                            target_end = max(float(row["timestamp"]) for row in target_packets)
                            target_distance = max(target_start - event_time, event_time - target_end, 0.0)
                            inaccessible_partial += target_distance > float(config["candidate_tolerance_s"])
                    if inaccessible_partial == 0:
                        raise AssertionError(("boundary partial censor never crosses tolerance", seed))
                if targeted and arm == "export_boundary_displacement":
                    if any(row["crop_direction"] != "none" for row in threat):
                        raise AssertionError(("displacement must not crop", seed))
                    if sum(bool(row["decoy_present"]) for row in threat) != len(threat) // 2:
                        raise AssertionError(("displacement decoy crossing", seed))
                    if len({round(float(row["threat_time_shift"]), 6) for row in threat}) != len(threat):
                        raise AssertionError(("displacement continuity", seed))
                if targeted and arm == "export_window_omission":
                    if any(row["crop_direction"] != "full_omission" for row in threat):
                        raise AssertionError(("omission arm contaminated by displacement", seed))
                    if sum(bool(row["decoy_present"]) for row in threat) != len(threat) // 2:
                        raise AssertionError(("omission decoy crossing", seed))
                    leaked = [
                        row for row in ledger
                        if row["seed"] == seed and row["arm"] == arm and row["surface"] == "traffic"
                        and row["session_id"] in {item["session_id"] for item in threat}
                    ]
                    if leaked:
                        raise AssertionError(("omitted target packets leaked", seed, len(leaked)))
                if targeted and arm == "sessionization_udp_multi_record":
                    if {row["pre"]["proto"] for row in threat} != {"UDP"}:
                        raise AssertionError(("UDP family protocol", seed))
                    if len({round(float(row["active_gap_s"]), 6) for row in threat}) != len(threat):
                        raise AssertionError(("UDP interval nuisance", seed))
                    if not all(float(row["marker_offset_s"]) > 0 for row in threat):
                        raise AssertionError(("UDP marker placement", seed))
                    if any(round(float(row["marker_offset_s"]) / float(row["active_gap_s"])) % 3 == 2 for row in threat):
                        raise AssertionError(("UDP marker must be forward-directed", seed))
                    for row in threat:
                        packet_rows = [
                            item for item in ledger
                            if item["seed"] == seed and item["arm"] == arm and item["surface"] == "traffic"
                            and item["session_id"] == row["session_id"]
                        ]
                        if len(packet_rows) != 12 or sum(item["role"] == "marker_datagram" for item in packet_rows) != 1:
                            raise AssertionError(("UDP packet family", seed, row["local_index"], len(packet_rows)))
                if full_r3 and arm == "sessionization_udp_directionality_surface":
                    levels = list(config["udp_reverse_tail_levels_s"])
                    level_counts = {level: sum(row["surface_level"] == level for row in threat) for level in levels}
                    expected_per_level = int(config["sessions_per_surface_level_per_seed"])
                    if set(level_counts.values()) != {expected_per_level}:
                        raise AssertionError(("UDP level balance", seed, level_counts))
                    if {row["pre"]["proto"] for row in threat} != {"UDP"}:
                        raise AssertionError(("UDP directionality protocol", seed))
                    for row in threat:
                        packet_rows = [
                            item for item in ledger
                            if item["seed"] == seed and item["arm"] == arm and item["surface"] == "traffic"
                            and item["session_id"] == row["session_id"]
                        ]
                        reverse = [item for item in packet_rows if item["direction"] == "reverse"]
                        expected_packets = 4 if row["surface_level"] == "none" else 6
                        if len(packet_rows) != expected_packets or sum(item["role"] == "marker_datagram" for item in packet_rows) != 1:
                            raise AssertionError(("UDP directionality fixture", seed, row["local_index"], len(packet_rows)))
                        if row["surface_level"] == "none" and reverse:
                            raise AssertionError(("UDP none contains reverse tail", seed, row["local_index"]))
                        if row["surface_level"] != "none" and len(reverse) != 2:
                            raise AssertionError(("UDP reverse-tail count", seed, row["local_index"], len(reverse)))
                if full_r3 and arm == "sessionization_tcp_termination_surface":
                    levels = list(config["tcp_termination_levels"])
                    level_counts = {level: sum(row["surface_level"] == level for row in threat) for level in levels}
                    expected_per_level = int(config["sessions_per_surface_level_per_seed"])
                    if set(level_counts.values()) != {expected_per_level}:
                        raise AssertionError(("TCP level balance", seed, level_counts))
                    if {row["pre"]["proto"] for row in threat} != {"TCP"}:
                        raise AssertionError(("TCP termination protocol", seed))
                    for row in threat:
                        roles = {
                            item["role"] for item in ledger
                            if item["seed"] == seed and item["arm"] == arm and item["surface"] == "traffic"
                            and item["session_id"] == row["session_id"]
                        }
                        mode = row["tcp_termination_mode"]
                        required = {
                            "fin_forward_last": {"fin_forward_last"},
                            "fin_reverse_tail": {"fin_forward", "fin_reverse_tail"},
                            "rst_reverse_tail": {"rst_reverse_tail"},
                            "eof_without_fin": set(),
                        }[mode]
                        termination_roles = {role for role in roles if "fin" in role or "rst" in role}
                        if termination_roles != required:
                            raise AssertionError(("TCP termination fixture", seed, row["local_index"], mode, termination_roles))
                contract_path = a / "inputs" / "contracts" / str(seed) / f"{arm}.json"
                contract = json.loads(contract_path.read_text(encoding="utf-8"))
                for row in threat:
                    event_time = float(row["base_time"]) + float(row["threat_time_shift"]) + float(row.get("marker_offset_s", 0.03))
                    session_packets = [
                        item for item in ledger
                        if item["seed"] == seed and item["arm"] == arm and item["surface"] == "threat"
                        and item["session_id"] == row["session_id"]
                    ]
                    if not session_packets:
                        raise AssertionError(("missing threat-surface packet fixture", seed, arm, row["local_index"]))
                    detection_proxy = event_time
                    session_end = max(float(item["timestamp"]) for item in session_packets)
                    for label, timestamp in (("marker", event_time), ("detection_proxy", detection_proxy), ("session_end", session_end)):
                        matching = [
                            interval for interval in contract["intervals"]
                            if float(interval["file_window_start"]) - float(contract["clock_bound_s"]) <= timestamp
                            <= float(interval["file_window_end"]) + float(contract["clock_bound_s"])
                        ]
                        if len(matching) != 1:
                            raise AssertionError(("contract surface coverage", label, seed, arm, row["local_index"], len(matching)))
        if targeted:
            displacement = [
                row for row in sessions
                if row["threat"] and row["arm"] == "export_boundary_displacement"
            ]
            udp = [
                row for row in sessions
                if row["threat"] and row["arm"] in {"sessionization_udp_multi_record", "sessionization_udp_directionality_surface"}
            ]
            if len({round(float(row["threat_time_shift"]), 6) for row in displacement}) < 40:
                raise AssertionError("fewer than 40 distinct displacement values")
            if len({round(float(row["base_time"]) % 120.0, 6) for row in displacement}) < len(config["seeds"]):
                raise AssertionError("base epoch nuisance did not vary by seed")
            if full_r3:
                surface_pairs = [row for row in udp if row["surface_level"] is not None]
                expected_surface_pairs = len(config["seeds"]) * int(config["threat_sessions_per_pool"])
                if len(surface_pairs) != expected_surface_pairs:
                    raise AssertionError(("UDP surface pair total", len(surface_pairs), expected_surface_pairs))
                for level in config["udp_reverse_tail_levels_s"]:
                    count = sum(row["surface_level"] == level for row in surface_pairs)
                    if count != int(config["expected_surface_pairs_per_level"]):
                        raise AssertionError(("UDP global level balance", level, count))
            elif len({round(float(row["active_gap_s"]), 6) for row in udp}) < 40:
                raise AssertionError("UDP inter-record nuisance too narrow")
            if len(feed_shapes) < 2:
                raise AssertionError("feed composition did not vary")
            for seed in config["seeds"]:
                clock = [
                    row for row in sessions
                    if row["threat"] and row["seed"] == seed and row["arm"] == "clock_understated_collision"
                ]
                below = sum(float(row["threat_time_shift"]) < float(config["understated_clock_bound_s"]) for row in clock)
                above = sum(float(row["threat_time_shift"]) > float(config["understated_clock_bound_s"]) for row in clock)
                if below / len(clock) < 0.25 or above / len(clock) < 0.25:
                    raise AssertionError(("stratified clock nuisance", seed, below, above))
        return first | {
            "byte_determinism": "PASS",
            "feed_process_independence_fixture": "PASS",
            "pcap_parser": "PASS",
            "rule_family_design": "DUAL_SID_FULL_R3" if full_r3 else ("DUAL_SID_TARGETED" if targeted else "SINGLE_SID"),
            "boundary_censoring_fixture": "PASS",
            "targeted_r23_non_degeneracy_fixture": "NOT_APPLICABLE" if full_r3 else ("PASS" if targeted else "NOT_APPLICABLE"),
            "full_r3_surface_fixture": "PASS" if full_r3 else "NOT_APPLICABLE",
        }


def main(argv: Iterable[str] | None = None) -> int:
    parser = argparse.ArgumentParser()
    sub = parser.add_subparsers(dest="command", required=True)
    test_parser = sub.add_parser("self-test")
    test_parser.add_argument("--config", type=Path, required=True)
    generate_parser = sub.add_parser("generate")
    generate_parser.add_argument("--config", type=Path, required=True)
    generate_parser.add_argument("--root", type=Path, required=True)
    args = parser.parse_args(list(argv) if argv is not None else None)
    result = self_test(args.config) if args.command == "self-test" else generate(args.config, args.root)
    print(json.dumps(result, indent=2, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
