"""DEVELOPMENT ONLY: a stand-in for the `docker` command so that the controllers can be exercised on a host without
containers. It runs NO exporter and NO engine. A binding run never uses it: the controllers accept another docker
command only together with --dev, and a development run writes outside the run folders.




What it imitates, from the argv the controller built:
  run --cidfile F --name N ... -v HOST:CONTAINER[:ro] ... --entrypoint sh IMAGE -lc SCRIPT [-- args]
      exporter script (F1/F2): copies the FROZEN psv of the same seed, arm and pipeline to the output path that the
        script names (resolved through the bind mounts), so a replayed unit equals the frozen output;
      Suricata (T1/T2): writes an eve.json synthesized from the frozen PUBLIC threat table of the pool, in the alert
        order that the frozen analyzer's identifier permutation implies.
  inspect NAME / rm -f NAME: trivial answers.
Scenarios (environment variable FAKE_DOCKER_SCENARIO, a JSON object; keys are `<profile>/<seed>/<arm>/<engine>` with
profile `frozen` or `default`, or `*` for every unit): values `fail` (exit 3, no output), `timeout` (exit 124),
`alter_end` (the first row's end text increased by one unit of its last digit), `drop_row`, `duplicate_row`,
`blank_line`, `sleep:<seconds>`.
Required environment: FAKE_DOCKER_FROZEN_RUN (the 2026-11-01 run folder).
"""

from __future__ import annotations

import csv
import importlib.util
import json
import os
import re
import sys
import time
from decimal import Decimal
from pathlib import Path


def fail(message: str, code: int = 9) -> None:
    sys.stderr.write("dev_fake_docker: " + message + "\n")
    raise SystemExit(code)


def host_path(container_path: str, mounts: list[tuple[str, str]]) -> Path:
    best = None
    for host, container in mounts:
        if container_path == container or container_path.startswith(container.rstrip("/") + "/"):
            if best is None or len(container) > len(best[1]):
                best = (host, container)
    if best is None:
        fail(f"no bind mount covers {container_path}")
    return Path(best[0] + container_path[len(best[1]):])


def scenario_for(profile: str, seed: str, arm: str, engine: str) -> str:
    table = json.loads(os.environ.get("FAKE_DOCKER_SCENARIO") or "{}")
    return table.get(f"{profile}/{seed}/{arm}/{engine}", table.get("*", ""))


def mutate(data: bytes, how: str) -> bytes:
    lines = data.decode("latin-1").split("\n")
    body = lines[:-1] if lines and lines[-1] == "" else lines
    if how == "alter_end":
        parts = body[0].split("|")
        text = parts[1].strip()
        digits = len(text.split(".", 1)[1])
        parts[1] = str(Decimal(text) + Decimal(1).scaleb(-digits))
        body[0] = "|".join(parts)
    elif how == "drop_row":
        body = body[1:]
    elif how == "duplicate_row":
        body = [body[0]] + body
    elif how == "blank_line":
        body = body + [""]
    return ("\n".join(body) + "\n").encode("latin-1")


def do_run(argv: list[str]) -> int:
    mounts: list[tuple[str, str]] = []
    cidfile = name = script = None
    extra: list[str] = []
    index = 0
    while index < len(argv):
        token = argv[index]
        if token == "-v":
            host, rest = argv[index + 1].split(":/work", 1)
            container = "/work" + rest
            mounts.append((host, container[:-3] if container.endswith(":ro") else container))
            index += 2
        elif token == "--cidfile":
            cidfile = argv[index + 1]
            index += 2
        elif token == "--name":
            name = argv[index + 1]
            index += 2
        elif token == "-lc":
            script = argv[index + 1]
            extra = argv[index + 2:]
            break
        else:
            index += 1
    if not (cidfile and name and script is not None):
        fail("unexpected argv shape")
    Path(cidfile).write_text("fake-" + name + "\n", encoding="ascii")
    frozen_run = Path(os.environ.get("FAKE_DOCKER_FROZEN_RUN") or fail("FAKE_DOCKER_FROZEN_RUN is not set"))
    if "suricata" in script:
        pcap = extra[extra.index("-r") + 1]
        logdir = extra[extra.index("-l") + 1]
        found = re.search(r"/inputs/pcap/(\d+)/([a-z_]+)/threat\.pcap$", pcap)
        seed, arm = found.group(1), found.group(2)
        engine = "T1" if logdir.endswith("suricata_7.partial") else "T2"
        how = scenario_for("frozen", seed, arm, engine)
        if not host_path(pcap, mounts).is_file() or not host_path(extra[extra.index("-S") + 1], mounts).is_file():
            fail("the capture or the rules file is not visible through the mounts", 4)
        if how == "fail":
            return 3
        jobs = json.loads((frozen_run / "in/corpus/inputs/jobs.json").read_text(encoding="utf-8"))
        pool_id = next(str(j["pool_id"]) for j in jobs if str(j["seed"]) == seed and j["arm"] == arm)
        table = frozen_run / "in/r3analysis/public_inputs" / pool_id / f"threat_{engine}.csv"
        with table.open(encoding="utf-8", newline="") as handle:
            rows = {row["event_id"]: row for row in csv.DictReader(handle)}
        spec = importlib.util.spec_from_file_location("frozen_analyzer", frozen_run / "in/r3pkg/src/analyze_full_r3.py")
        analyzer = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(analyzer)
        order = analyzer.low_correlation_permutation(len(rows), f"event-order:{pool_id}:{engine}")
        lines = []
        for position in range(len(rows)):
            row = rows[f"E{order[position] + 1:04d}"]
            lines.append(json.dumps({
                "event_type": "alert", "flow_id": int(row["flow_id"]) + (1 if how == "new_flow_id" else 0),
                "community_id": row["community_id"], "src_ip": row["src_ip"], "src_port": int(row["src_port"]),
                "dest_ip": row["dest_ip"], "dest_port": int(row["dest_port"]), "proto": row["proto"],
                "timestamp": row["timestamp_epoch"], "alert": {"signature_id": int(row["signature_id"])}}))
        (host_path(logdir, mounts) / "eve.json").write_text("\n".join(lines) + "\n", encoding="utf-8", newline="\n")
        return 0
    pipeline = "F1" if "nfpcapd" in script else "F2"
    pcap = re.search(r"-r '([^']+)'", script).group(1)
    found = re.search(r"/inputs/pcap/(\d+)/([a-z_]+)/traffic\.pcap$", pcap)
    seed, arm = found.group(1), found.group(2)
    profile = "frozen" if (" -e '" in script if pipeline == "F1" else re.search(r"-A milli -t '", script)) else "default"
    how = scenario_for(profile, seed, arm, pipeline)
    if not host_path(pcap, mounts).is_file():
        fail("the capture is not visible through the mounts", 4)
    if how.startswith("sleep:"):
        time.sleep(float(how.split(":", 1)[1]))
    if how == "fail":
        return 3
    if how == "timeout":
        return 124
    data = (frozen_run / "in/r3run/raw" / seed / arm / pipeline.lower() / "nfdump_private.psv").read_bytes()
    if how in ("alter_end", "drop_row", "duplicate_row", "blank_line"):
        data = mutate(data, how)
    outputs = re.findall(r">'([^']+)'", script)
    for target in outputs:
        path = host_path(target, mounts)
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(data if target.endswith("nfdump_private.psv") else b"dev_fake_docker: no exporter ran\n")
    if not any(target.endswith("nfdump_private.psv") for target in outputs):
        fail("the script names no psv output")
    return 0


def main(argv: list[str]) -> int:
    if not argv:
        fail("no subcommand")
    if argv[0] == "run":
        return do_run(argv[1:])
    if argv[0] == "inspect":
        sys.stdout.write(json.dumps([{"Id": "fake", "Name": argv[-1], "State": {"Pid": 0}}]) + "\n")
        return 0
    if argv[0] == "rm":
        return 0
    fail(f"unsupported subcommand {argv[0]}")
    return 9


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
