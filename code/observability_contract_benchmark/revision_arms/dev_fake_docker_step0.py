"""DEVELOPMENT ONLY: a stand-in for the `docker` command so that step0_pkgb.py can be exercised on a host without
containers. It starts NO container and runs NO tool: it answers step 0's read-only docker calls from the frozen r3
environment records. A binding step 0 never uses it (step0_pkgb.py accepts another docker command only with --dev).




Answers (FAKE_DOCKER_R3ENV names the folder of the r3 records: <r3env>/attempt22/env):
  version; images --no-trunc --format {{json .}}; image inspect [--format {{.Id}}] REF; history ... ID;
  run --rm --network none --entrypoint BINARY IMAGE_ID ARGS  for  suricata -V, nfdump -V, softflowd -h, nfpcapd -h,
  dpkg-query, rpm.
What is REAL r3 text: the four image inspect records and IDs, the Suricata and nfdump version texts, the softflowd usage
text, the two tags of the r3 F1 and F2 images. What is ASSUMED, because the r3 records do not hold it: the nfdump package
version text, the package lists, the nfpcapd usage text, the docker version.
Scenario (FAKE_DOCKER_STEP0, a JSON object): "rebuilt": ["F1", "F2"] gives those images new IDs and one tag (a rebuild);
"absent": ["T1", ...] removes images; "softflowd_version": "1.1.2" and "nfdump_version": "1.7.4" change the version texts.
"""

from __future__ import annotations

import json
import os
import sys
from pathlib import Path

TAGS = {"T1": ["jasonish/suricata:7.0.17"], "T2": ["jasonish/suricata:8.0.6"],
        "F1": ["fw3/nfdump-full-r3-stable-probe:ubuntu24.04", "fw3/nfdump-r22:ubuntu24.04"],
        "F2": ["fw3/softflowd-nfdump-full-r3-stable-probe:commit-222999d", "fw3/softflowd-nfdump-r23:commit-222999d"]}
ASSUMED_NFDUMP_PACKAGE = "1.7.3-1build2"  # assumed text: the r3 records hold no package version


def fail(message: str, code: int = 9) -> None:
    sys.stderr.write("dev_fake_docker_step0: " + message + "\n")
    raise SystemExit(code)


def load() -> tuple[Path, dict, dict]:
    env_dir = Path(os.environ.get("FAKE_DOCKER_R3ENV") or fail("FAKE_DOCKER_R3ENV is not set"))
    scenario = json.loads(os.environ.get("FAKE_DOCKER_STEP0") or "{}")
    table = {}
    for engine, tags in TAGS.items():
        if engine in scenario.get("absent", []):
            continue
        record = json.loads((env_dir / f"{engine}_image_inspect.json").read_text(encoding="utf-8"))
        image_id = record[0]["Id"]
        if record[0].get("RepoTags") != tags:
            fail(f"the r3 record of {engine} carries other tags than this stand-in assumes: {record[0].get('RepoTags')}")
        if engine in scenario.get("rebuilt", []):
            image_id = "sha256:" + engine.lower() * 32  # a new, valid-looking ID
            tags = tags[-1:]
            record = [dict(record[0], Id=image_id, RepoTags=tags)]
        table[engine] = {"tags": tags, "id": image_id, "record": record}
    return env_dir, scenario, table


def out(text: str) -> int:
    sys.stdout.write(text if text.endswith("\n") else text + "\n")
    return 0


def main(argv: list[str]) -> int:
    env_dir, scenario, table = load()
    by_id = {entry["id"]: engine for engine, entry in table.items()}
    by_ref = {tag: engine for engine, entry in table.items() for tag in entry["tags"]} | by_id
    if argv[:1] == ["version"]:
        return out(json.dumps({"Client": {"Version": "dev-stand-in"}, "Server": {"Version": "dev-stand-in"}}))
    if argv[:1] == ["images"]:
        lines = [json.dumps({"Repository": tag.rsplit(":", 1)[0], "Tag": tag.rsplit(":", 1)[1], "ID": entry["id"]})
                 for entry in table.values() for tag in entry["tags"]]
        return out("\n".join(lines))
    if argv[:2] == ["image", "inspect"]:
        ref = argv[-1]
        if ref not in by_ref:
            sys.stderr.write(f"Error response from daemon: No such image: {ref}\n")
            return 1
        entry = table[by_ref[ref]]
        return out(entry["id"] if "--format" in argv else json.dumps(entry["record"], indent=4))
    if argv[:1] == ["history"]:
        return out(json.dumps({"ID": argv[-1], "CreatedBy": "dev stand-in: no layer history"}))
    if argv[:1] == ["run"]:
        rest = argv[1:]
        if rest[:4] != ["--rm", "--network", "none", "--entrypoint"] or len(rest) < 6:
            fail("unexpected run shape: " + " ".join(rest[:6]))
        binary, image_id, args = rest[4], rest[5], rest[6:]
        engine = by_id.get(image_id) or fail(f"unknown image id {image_id}")
        if binary == "suricata" and args == ["-V"] and engine in ("T1", "T2"):
            return out((env_dir / f"{engine}_version.txt").read_text(encoding="utf-8"))
        if binary == "nfdump" and args == ["-V"] and engine in ("F1", "F2"):
            text = (env_dir / ("F1_version.txt" if engine == "F1" else "F2_nfdump_version.txt")).read_text(encoding="utf-8")
            return out(text.replace("1.7.3", scenario.get("nfdump_version", "1.7.3")))
        if binary == "softflowd" and args == ["-h"] and engine == "F2":
            text = (env_dir / "F2_softflowd_help.txt").read_text(encoding="utf-8")
            return out(text.replace("version 1.1.1.", "version " + scenario.get("softflowd_version", "1.1.1") + "."))
        if binary == "nfpcapd" and args == ["-h"] and engine == "F1":
            return out("dev stand-in: the r3 environment records hold no nfpcapd usage text")
        if binary == "dpkg-query" and engine in ("F1", "F2"):
            version = ASSUMED_NFDUMP_PACKAGE.replace("1.7.3", scenario.get("nfdump_version", "1.7.3"))
            if args == ["-W", "-f=${Version}", "nfdump"]:
                sys.stdout.write(version)
                return 0
            if args == ["-W"]:
                return out(f"nfdump\t{version}\nlibc6\tassumed-stand-in\n")
        if binary == "rpm" and args == ["-qa"] and engine in ("T1", "T2"):
            return out(f"suricata-{TAGS[engine][0].rsplit(':', 1)[1]}-assumed-stand-in\nglibc-assumed-stand-in\n")
        sys.stderr.write(f"exec: \"{binary}\": executable file not found in $PATH\n")
        return 127
    fail(f"unsupported subcommand {argv[:2]}")
    return 9


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
