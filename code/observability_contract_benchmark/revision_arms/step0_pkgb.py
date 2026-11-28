"""Step 0 of the package B run stage (MC-20261115-R1-PACKAGE-B, locked protocol v10: 6.2, 6.3, 6.5, 6.10, 3.2 (a)-(f),
and the lock and lineage preflights of 6.9).




Changed 2026-11-17 20:06 +03:00 (second lead session,
development against the extracted r3 records): (1) the r3 inspect records carry the image ID under `Id`, not `Image`, so
the earlier reader found no record for any engine; (2) an exporter image that the lead DECLARES rebuilt (--rebuilt-images,
protocol 6.3) is recorded as rebuilt and no longer stops on its ID alone, its tool versions still must equal the frozen
ones; without the declaration an ID difference stops as before; (3) the harness and the r3 records default to the
allow-list extraction <run folder>/inputs/r3env, because the path of 6.2 is absent on the run host (a retired run root).
Changed 2026-11-17 20:32 +03:00 (same tool, model and operation; first development run of the docker-dependent checks,
with the stand-in of dev_fake_docker_step0.py that answers from the frozen r3 environment records): (4) the softflowd
version pattern took the sentence period of the frozen usage text ("This is softflowd version 1.1.1. Valid ...") into
the version, so a correct image would have stopped with exit code 30; (5) two tags of one F2 image are one candidate
(the r3 record carries two tags); (6) step 0 writes the env/ folder of 6.7 (image IDs, inspect records, version texts,
package lists); (7) a docker command other than `docker` is accepted only with --dev.

Runs on the run host (6.2: run-host, run-host) from any directory; every path is derived from this file
or given as an argument. It RECORDS every measurement with its exact command, return code and output, and STOPS
(non-zero exit) only on conditions it can decide without judgment. No exporter or engine runs on any capture here:
the containers it starts print a version, a usage text or a package list and exit; no image is built, pulled or changed.

Exit codes (the first failing check in this order decides; every check still runs and is recorded):
  10 S1  <protocol-lock-tool> verify did not return 0
  20 S2  an input hash differs from 0.2 / 6.5 (or the locked input manifest itself differs)
  30 S3  lineage not SAME_ENV, or a tool version / image ID differs from 6.3, or an F image cannot be identified
  40     less than 10,737,418,240 bytes free (6.10)
  50     the frozen r3 harness (sha256 424249D8...) was not found under the harness root (6.2)
  60     no r3 environment record was given or found, so the image IDs cannot be compared with r3 (6.2)
   1     tool fault (an internal assertion failed; the record says where)
Effective defaults (3.2 (d)-(f)) are recorded for E2 and never stop the run: no comparison rule, reading or threshold
depends on them (3.2, last sentence).

Usage (run host, any directory):
  python3 <run folder>/src/step0_pkgb.py --arm e1|e2 [--r3-env-records DIR] [--harness-root DIR] [--source-dir DIR]
  development run (not binding; writes outside the run folder):
  python <run folder>/src/step0_pkgb.py --arm e1 --dev --output-dir <scratch dir>
"""

from __future__ import annotations

import argparse
import datetime as dt
import getpass
import hashlib
import json
import os
import platform
import re
import shlex
import shutil
import socket
import subprocess
import sys
import traceback
from pathlib import Path
from typing import Any

CHANGE_ID = "MC-20261115-R1-PACKAGE-B"
PROTOCOL_REL = "<project-records>/02_design/R1_package_b_protocol.md"
PROTOCOL_SHA256 = "7ECD70A06952E00E938B05F3652FC47FE06CB588BDDF93064946009C6225EC91"
FROZEN_RUN_REL = "<runs>/matched_coverage_comparison"
INPUT_MANIFEST_REL = "<audit-records>/package_b_protocol/protocol_drafts/out/input_manifest_pcap_psv.json"
INPUT_MANIFEST_SHA256 = "33071ACC94DD1F066A85203F423723AAEBA09E2F7115477A3D0C16E7300AB12E"
TRAFFIC_LIST_SHA256 = "7E2DC68FBF42D5C6DC85B1E223FD1015A0479A72795DF1A711790DFFDDD30E8A"
REUSE_GAP_LIST_SHA256 = "97511E48FFF2F1E20210C7815678202845CC0ABD2D6C3F829AA530557D82AACF"
HARNESS_SHA256 = "424249D841D8A290DD54AD915B3229FBBB0BA7CE11B08B12198AA6D6F4938257"
HARNESS_ROOT_DEFAULT = "<run-host-workdir>/2026-08-26_observability_contract_benchmark"
MIN_FREE_BYTES = 10_737_418_240
TARGET_HOST = "run-host"
# Protocol 0.2: frozen files (paths relative to the 2026-11-01 run folder) and their SHA-256.
FROZEN_FILES = {
    "RUN_MANIFEST.json": "9064EF96FD708D01D4EDCE7B8F26685F294C964BC38B75DE36AEBA77B44389C6",
    "in/r3pkg/src/generate_full_r3.py": "BE5E61F3962F2166041CCCAE094662E796D678ADA6AC522873250F962C1C81A8",
    "in/src/generate_full_r3.py": "BE5E61F3962F2166041CCCAE094662E796D678ADA6AC522873250F962C1C81A8",
    "in/r3pkg/configs/full_r3_execution_relaunch2.json": "912AD18273F011B342176415CB4AF5C501B385EF9F2C332F4E149B1563845BB0",
    "in/corpus/inputs/jobs.json": "50828A5864CBA83E755ED77BC156A67238E1EB51849A90BB35EBD7B442A6A91D",
    "in/corpus/inputs/packet_checks.json": "69B975CD263D3490EC5566D255753A018C93679AB84C327D21EB21F85C2EE0D5",
    "in/r3run/RAW_HASHES.sha256": "3FAC2D0F7BFC90139F9A58AF679FEA8187696E3F0CF2F3E557965284C7197CE5",
    "in/r3run/RUN_MANIFEST.json": "F1ADDC5D138381C3E94E75DFE952E2CDE349C98362783DA17D9354A441E99611",
    "in/r3run/RUN_PROVENANCE.json": "54FB22BEC38ECE15EAFCAF325F991B0B049218C00636A3210800C0940195006C",
    "in/r3run/PACKAGE_MANIFEST.json": "10461C80E266EBFFF82C3AA9C8EEF3E3A3D6C5AC88637F0164147452F8342D95",
    "in/r3pkg/configs/official_engine_images_r22.json": "CDD828B695F26615AE75E0821FBCAF795CDF5B0F8A5F24AC011FE4675FD5F307",
    "in/r3pkg/docker/nfdump.Dockerfile": "D452A1F3A6DA99D4212F2BBE5103853E46904A0BAE8E6A2F17662B62957DB567",
    "in/r3pkg/docker/softflowd-nfdump.Dockerfile": "EB75BEE54D8112DFC73A15F83593C5594312B082DF7C9202B1B36CDFA070B228",
    "in/r3pkg/rules/fw3_r23.rules": "CCFD2F8A1309E9499A3B8EB6545B4AE2510A912005E976AFC27838C3F65A9B71",
    "in/r3pkg/src/analyze_full_r3.py": "F8B80421E22D2FD4AE4F31D79945E1BF9B48A7F5DE29A245D65D12F05CDE120F",
    "in/r3pkg/src/validate_full_r3_independent.py": "8AF462295A3EAE451EE2F21390CF6022E6BC8B40D6C86100ACC822C14DCAF1BC",
}
SURICATA = {
    "T1": ("jasonish/suricata:7.0.17", "sha256:aed2b2f53b52cfd04741b2a5d98a567e16173b50745f693c21bb56edec9c8f4c", "7.0.17"),
    "T2": ("jasonish/suricata:8.0.6", "sha256:ca6a3fad1e7765a8cf9f20a1f5e2cc3698dcda3ac10901a979b296e50601f99e", "8.0.6"),
}
F1_IMAGE_DEFAULT = "fw3/nfdump-r22:ubuntu24.04"  # the FROM line of softflowd-nfdump.Dockerfile names it
NFDUMP_VERSION = "1.7.3"
SOFTFLOWD_VERSION = "1.1.1"
SOFTFLOWD_COMMIT = "222999df35407b834c8549549e5878875d8ca8f4"
HARNESS_TOKENS = ("nfpcapd", "nfdump", "softflowd", "nfcapd", "suricata", "docker", "image")
STREAM_LIMIT = 20000


def now_stamp() -> str:
    t = dt.datetime.now().astimezone()
    return t.isoformat(timespec="seconds")


def sha_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest().upper()


def sha_file(path: Path) -> str:
    h = hashlib.sha256()
    with Path(path).open("rb") as handle:
        for chunk in iter(lambda: handle.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest().upper()


def run(argv: list[str], timeout: int = 120, limit: int = STREAM_LIMIT) -> dict[str, Any]:
    """Run one command; record argv, return code and both streams (truncated for the record)."""
    record: dict[str, Any] = {"argv": argv, "started": now_stamp()}
    try:
        proc = subprocess.run(argv, capture_output=True, text=True, encoding="utf-8", errors="replace", timeout=timeout)
        record.update(rc=proc.returncode, stdout=proc.stdout[:limit], stderr=proc.stderr[:STREAM_LIMIT],
                      stdout_sha256=sha_bytes(proc.stdout.encode("utf-8")), truncated=len(proc.stdout) > limit)
    except FileNotFoundError as exc:
        record.update(rc=None, error=f"not found: {exc}")
    except subprocess.TimeoutExpired:
        record.update(rc=None, error=f"timeout after {timeout} s")
    return record


class Step0:
    def __init__(self, args: argparse.Namespace) -> None:
        self.args = args
        self.run_folder = Path(args.run_folder).resolve() if args.run_folder else Path(__file__).resolve().parents[1]
        self.project = Path(args.project).resolve() if args.project else self.run_folder.parents[1]
        self.central = Path(args.central).resolve() if args.central else self.project.parents[2] / "<authors-workflow>" / "pipeline" / "tools"
        self.frozen = self.project / FROZEN_RUN_REL
        if not args.dev and args.docker != "docker":
            raise SystemExit("a binding run uses the docker command itself (--docker is for development runs)")
        self.docker_cmd = shlex.split(args.docker) if args.dev else ["docker"]
        out = Path(args.output_dir).resolve() if args.output_dir else self.run_folder / "step0"
        if args.dev and (out == self.run_folder / "step0" or self.run_folder in out.parents):
            raise SystemExit("a development run writes outside the run folder (--output-dir)")
        if not args.dev and out != self.run_folder / "step0":
            raise SystemExit("a binding run writes to <run folder>/step0")
        if not args.dev and out.exists() and any(out.iterdir()):
            raise SystemExit(f"{out} is not empty: a step-0 record is never overwritten (7.3; a new attempt uses a new folder)")
        self.env_out = out / "env" if args.dev else self.run_folder / "env"  # 6.7: env/ beside step0/ in the run folder
        if not args.dev and self.env_out.exists() and any(self.env_out.iterdir()):
            raise SystemExit(f"{self.env_out} is not empty: the env records of an earlier step 0 are never overwritten")
        out.mkdir(parents=True, exist_ok=True)
        self.out = out
        self.record: dict[str, Any] = {
            "schema": "fw3-pkgb-step0-v1",
            "arm": args.arm,
            "dev_run": bool(args.dev),
            "started": now_stamp(),
            "script_sha256": sha_file(Path(__file__)),
            "run_folder": str(self.run_folder),
            "project": str(self.project),
            "checks": {},
            "failures": [],
        }

    # ------------------------------------------------------------------ helpers
    def fail(self, code: int, check: str, reason: str) -> None:
        self.record["failures"].append({"code": code, "check": check, "reason": reason})

    def write_json(self, name: str, value: Any) -> Path:
        path = self.out / name
        path.write_text(json.dumps(value, indent=1, sort_keys=True, ensure_ascii=False) + "\n", encoding="utf-8", newline="\n")
        return path

    def docker(self, *args: str, timeout: int = 120, limit: int = STREAM_LIMIT) -> dict[str, Any]:
        return run([*self.docker_cmd, *args], timeout=timeout, limit=limit)

    # ------------------------------------------------------------------ checks
    def identity(self) -> dict[str, Any]:
        uname = platform.uname()
        info = {
            "hostname": socket.gethostname(),
            "system": uname.system,
            "release": uname.release,
            "machine": uname.machine,
            "python_version": platform.python_version(),
            "python_executable": sys.executable,
            "user": getpass.getuser(),
            "utc": dt.datetime.now(dt.timezone.utc).isoformat(timespec="seconds"),
        }
        self.record["checks"]["identity"] = info
        if not info["python_version"].startswith("3.12."):
            self.fail(30, "identity", f"python {info['python_version']} is not 3.12 (6.3)")
        return info

    def lock(self) -> None:
        rec = run([sys.executable, str(self.central / "<protocol-lock-tool>"), "verify", str(self.project),
                   "--change-id", CHANGE_ID, "--protocol", PROTOCOL_REL])
        protocol_sha = sha_file(self.project / PROTOCOL_REL)
        self.record["checks"]["lock"] = {"command": rec, "protocol_sha256": protocol_sha}
        if rec.get("rc") != 0 or protocol_sha != PROTOCOL_SHA256:
            self.fail(10, "lock", f"lock verify rc={rec.get('rc')}, protocol sha256 {protocol_sha[:12]} (S1)")

    def inputs(self) -> None:
        check: dict[str, Any] = {"frozen_files": {}, "differences": []}
        for rel, expected in FROZEN_FILES.items():
            path = self.frozen / rel
            actual = sha_file(path) if path.is_file() else "MISSING"
            check["frozen_files"][rel] = actual
            if actual != expected:
                check["differences"].append({"file": rel, "expected": expected, "actual": actual})
        manifest_path = self.project / INPUT_MANIFEST_REL
        manifest_sha = sha_file(manifest_path) if manifest_path.is_file() else "MISSING"
        check["input_manifest_sha256"] = manifest_sha
        if manifest_sha != INPUT_MANIFEST_SHA256:
            check["differences"].append({"file": INPUT_MANIFEST_REL, "expected": INPUT_MANIFEST_SHA256, "actual": manifest_sha})
        rows: list[dict[str, Any]] = []
        if manifest_sha == INPUT_MANIFEST_SHA256:
            manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
            pcaps, psvs = manifest["pcaps"], manifest["frozen_psv"]
            traffic_text = "".join(f"{r['sha256']}  {r['path']}\n" for r in pcaps if r["surface"] == "traffic")
            reuse_text = "".join(f"{r['sha256']}  {r['path']}\n" for r in pcaps if r["arm"] == "reuse_gap")
            check["traffic_list_sha256_recomputed"] = sha_bytes(traffic_text.encode("ascii"))
            check["reuse_gap_list_sha256_recomputed"] = sha_bytes(reuse_text.encode("ascii"))
            if check["traffic_list_sha256_recomputed"] != TRAFFIC_LIST_SHA256 or check["reuse_gap_list_sha256_recomputed"] != REUSE_GAP_LIST_SHA256:
                check["differences"].append({"file": "list digests", "expected": [TRAFFIC_LIST_SHA256, REUSE_GAP_LIST_SHA256],
                                             "actual": [check["traffic_list_sha256_recomputed"], check["reuse_gap_list_sha256_recomputed"]]})
            if self.args.arm == "e1":
                selected = [r for r in pcaps if r["arm"] == "reuse_gap"]
            else:
                selected = [r for r in pcaps if r["surface"] == "traffic"] + list(psvs)
            for r in selected:
                path = self.frozen / r["path"]
                actual = sha_file(path) if path.is_file() else "MISSING"
                rows.append({"path": r["path"], "expected": r["sha256"], "actual": actual})
                if actual != r["sha256"]:
                    check["differences"].append({"file": r["path"], "expected": r["sha256"], "actual": actual})
            check["arm_inputs_checked"] = len(rows)
            check["arm_inputs_expected"] = 24 if self.args.arm == "e1" else 144 + 288
            if check["arm_inputs_checked"] != check["arm_inputs_expected"]:
                check["differences"].append({"file": "arm input count", "expected": check["arm_inputs_expected"], "actual": check["arm_inputs_checked"]})
        self.write_json("input_manifest_step0.json", {"arm": self.args.arm, "frozen_files": check["frozen_files"], "inputs": rows})
        self.record["checks"]["inputs"] = {key: value for key, value in check.items() if key != "frozen_files"} | {"frozen_files_checked": len(check["frozen_files"])}
        if check["differences"]:
            self.fail(20, "inputs", f"{len(check['differences'])} input hash difference(s) (S2)")

    def lineage(self, ident: dict[str, Any]) -> None:
        rec = run([sys.executable, str(self.central / "<lineage-preflight-tool>"), "check", str(self.project),
                   "--manifest", f"{FROZEN_RUN_REL}/RUN_MANIFEST.json", "--target-os", ident["system"],
                   "--target-arch", ident["machine"], "--target-python", ident["python_version"],
                   "--target-host", ident["hostname"], "--require-same-host"])
        same = rec.get("rc") == 0 and "SAME_ENV:" in (rec.get("stdout") or "")
        self.record["checks"]["lineage"] = {"command": rec, "same_env": same}
        if not same:
            self.fail(30, "lineage", "<lineage-preflight-tool> check did not return SAME_ENV (S3)")

    def free_space(self) -> None:
        usage = shutil.disk_usage(self.run_folder)
        self.record["checks"]["free_space"] = {"free_bytes": usage.free, "required_bytes": MIN_FREE_BYTES}
        if usage.free < MIN_FREE_BYTES:
            self.fail(40, "free_space", f"{usage.free} bytes free < {MIN_FREE_BYTES} (6.10)")

    def images(self) -> dict[str, str]:
        """Docker inventory, Suricata image IDs (0.2, 6.3) and the F1/F2 image references."""
        check: dict[str, Any] = {"version": self.docker("version", "--format", "{{json .}}")}
        listing = self.docker("images", "--no-trunc", "--format", "{{json .}}")
        check["images"] = listing
        refs: dict[str, str] = {}
        if listing.get("rc") != 0:
            self.record["checks"]["images"] = check
            self.fail(30, "images", "docker is not usable here; image IDs cannot be measured (S3)")
            return refs
        present = [json.loads(line) for line in listing["stdout"].splitlines() if line.strip().startswith("{")]
        for engine, (tag, expected_id, _version) in SURICATA.items():
            inspect = self.docker("image", "inspect", "--format", "{{.Id}}", tag)
            actual = (inspect.get("stdout") or "").strip()
            check[f"{engine}_image"] = {"tag": tag, "expected_id": expected_id, "actual_id": actual, "inspect": inspect}
            if actual != expected_id:
                self.fail(30, "images", f"{engine} image {tag} id {actual or 'absent'} != {expected_id} (S3)")
            else:
                refs[engine] = expected_id
        f1 = self.docker("image", "inspect", "--format", "{{.Id}}", self.args.f1_image)
        f1_id = (f1.get("stdout") or "").strip()
        check["F1_image"] = {"ref": self.args.f1_image, "id": f1_id, "inspect": f1}
        if f1.get("rc") == 0 and f1_id:
            refs["F1"] = f1_id
        else:
            self.fail(30, "images", f"F1 image {self.args.f1_image} not present (S3)")
        if self.args.f2_image == "auto":
            candidates = [p for p in present if "softflowd" in str(p.get("Repository", ""))]
            check["F2_candidates"] = candidates
            distinct = sorted({str(p.get("ID")) for p in candidates})
            if len(distinct) == 1:  # several tags of one image are one candidate (the r3 image carried two tags)
                refs["F2"] = distinct[0]
                check["F2_image"] = {"ref": f"{candidates[0]['Repository']}:{candidates[0]['Tag']}", "id": distinct[0],
                                     "tags": [f"{p.get('Repository')}:{p.get('Tag')}" for p in candidates]}
            else:
                self.fail(30, "images", f"F2 image not identified ({len(distinct)} distinct softflowd images); pass --f2-image (S3)")
        else:
            f2 = self.docker("image", "inspect", "--format", "{{.Id}}", self.args.f2_image)
            f2_id = (f2.get("stdout") or "").strip()
            check["F2_image"] = {"ref": self.args.f2_image, "id": f2_id, "inspect": f2}
            if f2.get("rc") == 0 and f2_id:
                refs["F2"] = f2_id
            else:
                self.fail(30, "images", f"F2 image {self.args.f2_image} not present (S3)")
        for engine, image_id in refs.items():
            check[f"{engine}_history"] = self.docker("history", "--no-trunc", "--format", "{{json .}}", image_id)
        self.record["checks"]["images"] = check
        return refs

    def in_image(self, image_id: str, binary: str, *args: str) -> dict[str, Any]:
        return self.docker("run", "--rm", "--network", "none", "--entrypoint", binary, image_id, *args, timeout=120)

    def versions(self, refs: dict[str, str]) -> dict[str, Any]:
        """Tool versions inside the images (6.3); invocations taken from the tools' own usage texts and recorded."""
        check: dict[str, Any] = {}
        for engine in ("T1", "T2"):
            if engine in refs:
                rec = self.in_image(refs[engine], "suricata", "-V")
                found = re.search(r"version\s+(\d+\.\d+\.\d+)", (rec.get("stdout") or "") + (rec.get("stderr") or ""))
                check[engine] = {"command": rec, "version": found.group(1) if found else None}
                if not found or found.group(1) != SURICATA[engine][2]:
                    self.fail(30, "versions", f"{engine} suricata version {found.group(1) if found else 'unreadable'} != {SURICATA[engine][2]} (S3)")
        texts: dict[str, str] = {}
        if "F1" in refs:
            rec_v = self.in_image(refs["F1"], "nfdump", "-V")
            found = re.search(r"Version:\s*([\d.]+)", (rec_v.get("stdout") or "") + (rec_v.get("stderr") or ""))
            pkg = self.in_image(refs["F1"], "dpkg-query", "-W", "-f=${Version}", "nfdump")
            usage = self.in_image(refs["F1"], "nfpcapd", "-h")
            texts["nfpcapd_help"] = (usage.get("stdout") or "") + (usage.get("stderr") or "")
            check["F1"] = {"nfdump_V": rec_v, "nfdump_version": found.group(1) if found else None, "package": pkg, "nfpcapd_help": usage}
            if not found or found.group(1) != NFDUMP_VERSION or not str(pkg.get("stdout", "")).startswith(NFDUMP_VERSION):
                self.fail(30, "versions", f"F1 nfdump version {found.group(1) if found else 'unreadable'} / package {str(pkg.get('stdout', ''))[:40]} != {NFDUMP_VERSION} (S3)")
        if "F2" in refs:
            usage = self.in_image(refs["F2"], "softflowd", "-h")
            text = (usage.get("stdout") or "") + (usage.get("stderr") or "")
            texts["softflowd_help"] = text
            # digits and inner dots only: the frozen usage text ends the version with a sentence period ("1.1.1.")
            found = re.search(r"version\s+(\d+(?:\.\d+)*)", text)
            f2_nfdump = self.in_image(refs["F2"], "nfdump", "-V")
            check["F2"] = {"softflowd_help": usage, "softflowd_version": found.group(1) if found else None, "nfdump_V": f2_nfdump,
                           "softflowd_commit_quoted_from_dockerfile": SOFTFLOWD_COMMIT}
            if not found or found.group(1) != SOFTFLOWD_VERSION:
                self.fail(30, "versions", f"F2 softflowd version {found.group(1) if found else 'unreadable'} != {SOFTFLOWD_VERSION} (S3)")
        self.record["checks"]["versions"] = check
        return texts

    def harness(self) -> None:
        # Default: the allow-list extraction of step0_extract_r3env.py inside the run folder. The path of 6.2
        # (<run-host-workdir>/...) was measured absent on the run host on 2026-11-17 and is a retired run root.
        root = Path(self.args.harness_root) if self.args.harness_root else self.run_folder / "inputs" / "r3env"
        check: dict[str, Any] = {"root": str(root), "exists": root.is_dir(), "matches": []}
        if root.is_dir():
            for dirpath, _dirs, files in os.walk(root):
                for name in files:
                    path = Path(dirpath) / name
                    try:
                        if path.stat().st_size > 2_000_000:
                            continue
                        if sha_file(path) == HARNESS_SHA256:
                            check["matches"].append(str(path))
                    except OSError:
                        continue
        self.record["checks"]["harness"] = check
        if len(check["matches"]) < 1:
            self.fail(50, "harness", f"no file with sha256 {HARNESS_SHA256[:12]} under {root} (6.2)")
            return
        text = Path(check["matches"][0]).read_text(encoding="utf-8")
        lines = [{"line": i + 1, "text": line} for i, line in enumerate(text.splitlines()) if any(token in line for token in HARNESS_TOKENS)]
        self.write_json("frozen_harness_commands.json", {"harness": check["matches"][0], "sha256": HARNESS_SHA256, "lines": lines})
        check["command_lines"] = len(lines)

    def r3_records(self, refs: dict[str, str]) -> None:
        records_dir = (Path(self.args.r3_env_records) if self.args.r3_env_records
                       else self.run_folder / "inputs" / "r3env" / "attempt22" / "env")
        check: dict[str, Any] = {"records_dir": str(records_dir), "found": {}, "differences": []}
        if not records_dir.is_dir():
            self.record["checks"]["r3_records"] = check
            self.fail(60, "r3_records", "no r3 environment record directory given or present (6.2)")
            return
        for path in sorted(records_dir.rglob("*_inspect.json")):
            try:
                payload = json.loads(path.read_text(encoding="utf-8"))
            except (OSError, ValueError):
                continue
            items = payload if isinstance(payload, list) else [payload]
            for item in items:
                # The r3 records are `docker image inspect` outputs, whose image ID is under `Id` (measured on the
                # extracted records, 2026-11-17); `Image` is the key of a container-inspect record and is kept too.
                image = (item.get("Id") or item.get("Image")) if isinstance(item, dict) else None
                engine = path.name.split("_")[0].upper()
                if image and engine in ("T1", "T2", "F1", "F2"):
                    check["found"].setdefault(engine, set()).add(image)
        check["found"] = {key: sorted(value) for key, value in check["found"].items()}
        declared = [name for name in (self.args.rebuilt_images or "").split(",") if name]
        check["declared_rebuilt"], check["rebuilt"] = declared, []
        for engine in ("T1", "T2", "F1", "F2"):
            recorded = check["found"].get(engine, [])
            if not recorded:
                check["differences"].append({"engine": engine, "reason": "no r3 inspect record"})
            elif engine in refs and refs[engine] not in recorded:
                entry = {"engine": engine, "r3": recorded, "present": refs[engine]}
                if engine in declared:
                    # Protocol 6.3, last sentence: an absent r3 image may be rebuilt; its tool versions must equal
                    # the frozen ones (the `versions` check above stops otherwise) and the E2 replay control (3.4)
                    # must pass. Nothing is assumed: the rebuild is DECLARED by the lead and recorded here.
                    check["rebuilt"].append(entry | {"disposition": "declared rebuilt under protocol 6.3; versions "
                                                     "checked at step 0, the E2 replay control decides"})
                else:
                    check["differences"].append(entry)
            elif engine in declared:
                check["rebuilt"].append({"engine": engine, "note": "declared rebuilt, but its ID equals the r3 record"})
        self.record["checks"]["r3_records"] = check
        if any("present" in diff for diff in check["differences"]):
            self.fail(30, "r3_records", "an image ID differs from the r3 environment record (S3)")
        elif check["differences"]:
            self.fail(60, "r3_records", "an engine has no r3 inspect record (6.2)")

    def environment(self, ident: dict[str, Any], refs: dict[str, str]) -> None:
        """6.7: the env/ folder (image IDs, versions, package lists). Measurements only: nothing here stops the run,
        and what could not be measured is listed under `problems`, never filled in."""
        self.env_out.mkdir(parents=True, exist_ok=True)
        checks = self.record["checks"]
        images, r3, versions = checks.get("images", {}), checks.get("r3_records", {}), checks.get("versions", {})
        rebuilt = {item.get("engine") for item in r3.get("rebuilt", []) if "present" in item}
        files: dict[str, Any] = {}
        problems: list[str] = []

        def keep(name: str, text: str) -> None:
            (self.env_out / name).write_text(text, encoding="utf-8", newline="\n")

        table: dict[str, Any] = {}
        for engine in ("T1", "T2", "F1", "F2"):
            image_id = refs.get(engine)
            entry = images.get(f"{engine}_image", {})
            recorded = r3.get("found", {}).get(engine, [])
            table[engine] = {"ref": entry.get("tag") or entry.get("ref"), "id": image_id, "r3_record_ids": recorded,
                             "equal_to_r3_record": bool(image_id) and image_id in recorded,
                             "declared_rebuilt": engine in rebuilt}
            if not image_id:
                problems.append(f"{engine}: no image ID was measured")
                continue
            inspect = self.docker("image", "inspect", image_id, limit=5_000_000)
            keep(f"{engine}_image_inspect.json", inspect.get("stdout") or "")
            files[f"{engine}_image_inspect.json"] = {"argv": inspect["argv"], "rc": inspect.get("rc")}
            if inspect.get("rc") != 0 or not (inspect.get("stdout") or "").strip():
                problems.append(f"{engine}: docker image inspect gave no record (rc {inspect.get('rc')})")
            order = (("dpkg-query", "-W"), ("rpm", "-qa")) if engine in ("F1", "F2") else (("rpm", "-qa"), ("dpkg-query", "-W"))
            tried = []
            listing: dict[str, Any] = {}
            for binary, flag in order:  # the package manager of the image answers; the other one is absent there
                listing = self.docker("run", "--rm", "--network", "none", "--entrypoint", binary, image_id, flag,
                                      timeout=120, limit=5_000_000)
                tried.append({"argv": listing["argv"], "rc": listing.get("rc")})
                if listing.get("rc") == 0 and (listing.get("stdout") or "").strip():
                    break
            text = listing.get("stdout") or ""
            if listing.get("rc") == 0 and text.strip():
                keep(f"{engine}_packages.txt", "".join(sorted(line + "\n" for line in text.splitlines() if line.strip())))
                files[f"{engine}_packages.txt"] = {"tried": tried, "packages": len([l for l in text.splitlines() if l.strip()])}
            else:
                problems.append(f"{engine}: no package list could be read ({[item['rc'] for item in tried]})")
                files[f"{engine}_packages.txt"] = {"tried": tried, "packages": None}
        keep("image_ids.json", json.dumps(table, indent=1, sort_keys=True) + "\n")
        version_table: dict[str, Any] = {}
        for engine, entry in versions.items():
            version_table[engine] = {
                key: ((value.get("stdout") or "") + (value.get("stderr") or "") if isinstance(value, dict) else value)
                for key, value in entry.items()}
        keep("versions.json", json.dumps(version_table, indent=1, sort_keys=True) + "\n")
        if not version_table:
            problems.append("no tool version was measured")
        keep("host.json", json.dumps({"identity": ident, "docker_version": images.get("version", {}).get("stdout")},
                                     indent=1, sort_keys=True) + "\n")
        pip = run([sys.executable, "-m", "pip", "list", "--format=freeze"], timeout=180, limit=5_000_000)
        keep("python_packages.txt", pip.get("stdout") or "")
        files["python_packages.txt"] = {"argv": pip["argv"], "rc": pip.get("rc"),
                                        "note": "the kit imports the standard library only; recorded for completeness"}
        if pip.get("rc") != 0:
            problems.append(f"the host Python package list could not be read (rc {pip.get('rc')})")
        hashes = {path.name: sha_file(path) for path in sorted(self.env_out.iterdir())
                  if path.is_file() and path.name != "ENV_HASHES.json"}
        keep("ENV_HASHES.json", json.dumps(hashes, indent=1, sort_keys=True) + "\n")
        checks["environment"] = {"folder": str(self.env_out), "files": files, "file_count": len(hashes),
                                 "env_hashes_sha256": sha_file(self.env_out / "ENV_HASHES.json"),
                                 "problems": problems, "complete": not problems}

    def effective_defaults(self, texts: dict[str, str]) -> None:
        """3.2 (d)-(f): help-text claims, then source-code claims, else 'not stated'; never a stop."""
        out: dict[str, Any] = {"note": "documented claims, not measured effective values (3.3)", "tools": {}}
        for tool, text in texts.items():
            default_lines = [{"line": i + 1, "text": line} for i, line in enumerate(text.splitlines()) if "default" in line.lower()]
            out["tools"][tool] = {"help_sha256": sha_bytes(text.encode("utf-8")), "help_text": text, "default_lines": default_lines}
        source = Path(self.args.source_dir) if self.args.source_dir else None
        out["source_dir"] = str(source) if source else None
        if source and source.is_dir():
            hits = []
            for path in sorted(source.rglob("*")):
                if path.suffix in {".c", ".h"} and path.is_file():
                    for i, line in enumerate(path.read_text(encoding="utf-8", errors="replace").splitlines()):
                        if re.search(r"(?i)(expire|timeout|maxlife|active|inactive)", line) and re.search(r"(define|=)", line):
                            hits.append({"file": str(path.relative_to(source)), "line": i + 1, "text": line.strip(), "file_sha256": sha_file(path)})
            out["source_lines"] = hits
        else:
            out["source_lines"] = "not stated: no source directory was given at step 0"
        self.write_json("e2_effective_defaults.json", out)

    # ------------------------------------------------------------------ driver
    def execute(self) -> int:
        try:
            ident = self.identity()
            self.lock()
            self.inputs()
            self.lineage(ident)
            self.free_space()
            refs = self.images()
            texts = self.versions(refs) if refs else {}
            self.harness()
            self.r3_records(refs)
            self.environment(ident, refs)
            if self.args.arm == "e2":
                self.effective_defaults(texts)
        except Exception:  # an internal fault is recorded, never hidden
            self.record["tool_fault"] = traceback.format_exc()
            self.fail(1, "tool_fault", "internal assertion or exception")
        order = [10, 20, 30, 40, 50, 60, 1]
        codes = sorted({f["code"] for f in self.record["failures"]}, key=order.index)
        self.record["exit_code"] = codes[0] if codes else 0
        self.record["ended"] = now_stamp()
        self.write_json("STEP0_RECORD.json", self.record)
        hashes = {path.name: sha_file(path) for path in sorted(self.out.glob("*.json")) if path.name != "STEP0_HASHES.json"}
        self.write_json("STEP0_HASHES.json", hashes)
        print(json.dumps({"exit_code": self.record["exit_code"], "failures": self.record["failures"], "output": str(self.out)}, indent=1))
        return int(self.record["exit_code"])


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Step 0 of the package B run stage (protocol v10, 6.2-6.10, 3.2).")
    parser.add_argument("--arm", choices=["e1", "e2"], required=True)
    parser.add_argument("--run-folder")
    parser.add_argument("--project")
    parser.add_argument("--central")
    parser.add_argument("--output-dir")
    parser.add_argument("--dev", action="store_true", help="development run: not binding, writes outside the run folder")
    parser.add_argument("--docker", default="docker")
    parser.add_argument("--f1-image", default=F1_IMAGE_DEFAULT)
    parser.add_argument("--f2-image", default="auto")
    parser.add_argument("--harness-root", help="default: <run folder>/inputs/r3env (the allow-list extraction)")
    parser.add_argument("--r3-env-records", help="default: <run folder>/inputs/r3env/attempt22/env")
    parser.add_argument("--rebuilt-images", default="", choices=["", "F1", "F2", "F1,F2"],
                        help="exporter images that were rebuilt because the r3 image is absent (protocol 6.3); "
                             "a declared image may differ in ID from its r3 record, never in tool version")
    parser.add_argument("--source-dir")
    args = parser.parse_args(argv)
    return Step0(args).execute()


if __name__ == "__main__":
    raise SystemExit(main())
