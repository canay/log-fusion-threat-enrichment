"""Shared run plumbing of the package B controllers (MC-20261115-R1-PACKAGE-B, locked protocol v10: 3.2, 6.7, 6.8,
6.10, 7.3, 7.5): the frozen harness command lines, atomic commit, heartbeat, run manifest, terminal status, resource
ceilings and the truth gate of S9.




Design rules of this file:
- The exporter and engine command lines are NOT typed here. They are read at run time from the frozen r3 harness
  (sha256 424249D8..., asserted), by pinned line number with structural checks, and expanded the way bash expands a
  double-quoted string. A replayed unit therefore receives the frozen command text byte for byte; a default-profile
  unit receives the same text with exactly one argument removed (3.2).
- The in-container paths of the frozen command lines are kept by bind mounts, so no path argument changes; the
  frozen inputs are mounted read-only.
- Nothing is overwritten: a unit folder, a manifest, a terminal status or a decision file that exists is refused
  (7.3). A unit is committed by renaming `<name>.partial` to `<name>` (6.8), as the frozen run did.
- No outcome label of 0.5 is produced here (6.7); the controllers write counts and tables only.
"""

from __future__ import annotations

import datetime as dt
import hashlib
import json
import os
import re
import shlex
import shutil
import socket
import subprocess
import sys
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Callable, Sequence

CHANGE_ID = "MC-20261115-R1-PACKAGE-B"
OPERATION_ID = "fw3-r1-package-b-run-20261117"
PROTOCOL_REL = "<project-records>/02_design/R1_package_b_protocol.md"
PROTOCOL_LOCKED_REL = "<project-records>/02_design/locked_versions/R1_package_b_protocol_locked_7ecd70a0.md"
PROTOCOL_SHA256 = "7ECD70A06952E00E938B05F3652FC47FE06CB588BDDF93064946009C6225EC91"
FROZEN_RUN_REL = "<runs>/matched_coverage_comparison"
HARNESS_SHA256 = "424249D841D8A290DD54AD915B3229FBBB0BA7CE11B08B12198AA6D6F4938257"
MAKALE_KISA_ADI = "fw3_log_fusion_threat_enrichment"

# Protocol 6.10 (quoted there from full_r3_execution_relaunch2.json). The controllers require every value as an
# explicit command-line flag and refuse a different one, so the protocol-argument preflight (6.9) can compare the
# manifest's `hyperparameters` with its `command`.
PROTOCOL_LIMITS: dict[str, int] = {
    "container_cpus": 2,
    "container_memory_gb": 4,
    "container_pids": 512,
    "per_invocation_timeout_s": 600,
    "whole_run_ceiling_s": 10800,
    "min_free_bytes": 10737418240,
}

# In-container layout of the frozen harness (its lines 4-11 and the pinned command lines).
IN_CORPUS = "/work/input_revision10_full_r3_relaunch2/local_full_r3/corpus_revision1"
IN_RULES_DIR = "/work/input_revision10_full_r3_relaunch2/rules"
IN_RAW = "/work/full_run/attempt22_full_r3_single_revision_relaunch2/raw"
ENGINES = ("T1", "T2", "F1", "F2")
UNIT_DIR = {"T1": "t1", "T2": "t2", "F1": "f1", "F2": "f2"}  # host layout, protocol 6.7
IN_UNIT_DIR = {"T1": "suricata_7", "T2": "suricata_8", "F1": "f1", "F2": "f2"}  # frozen in-container names
REQUIRED_FILES = {"T1": ("eve.json",), "T2": ("eve.json",), "F1": ("nfdump_private.psv",),
                  "F2": ("nfdump_private.psv", "softflowd.log", "nfcapd.log")}  # the harness's own `test -s` checks
# 1-based line numbers of the frozen harness; the file is hash-pinned, so they cannot move.
HARNESS_LINES = {"T": {"docker": 543, "script": 544, "args": (545, 546, 547, 548)},
                 "F1": {"docker": 573, "script": 574}, "F2": {"docker": 598, "script": 599}}
REMOVED_SOURCE = {"F1": " -e '$active,$inactive'", "F2": " -t '$soft_timeout'"}  # the only removals of 3.2
REMOVED_PROGRAM = {"F1": ("nfpcapd", "-e"), "F2": ("softflowd", "-t")}
ROOT_SENTINEL, IMAGE_SENTINEL = "<ROOT>", "<IMAGE>"
BACKSLASH, DQUOTE, SQUOTE = chr(92), chr(34), chr(39)
_NAME = re.compile(r"[A-Za-z_][A-Za-z0-9_]*")
_SAFE_VALUE = re.compile(r"^[A-Za-z0-9_./=,:-]+$")
HEARTBEAT_INTERVAL_S = 20  # protocol 6.8 asks for a line at least every 60 s inside a unit; the frozen run used 20
EXIT_COMPLETED, EXIT_FAILED, EXIT_CONTROLLED_STOP, EXIT_REFUSED = 0, 1, 75, 2


# --------------------------------------------------------------------------------------------------------- basics
def now_iso() -> str:
    return dt.datetime.now().astimezone().isoformat(timespec="seconds")


def sha_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest().upper()


def sha_file(path: Path) -> str:
    digest = hashlib.sha256()
    with Path(path).open("rb") as handle:
        for chunk in iter(lambda: handle.read(1 << 20), b""):
            digest.update(chunk)
    return digest.hexdigest().upper()


def write_bytes_atomic(path: Path, data: bytes) -> None:
    """Temporary name in the same folder, flush, fsync, rename (6.8)."""
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    temporary = path.with_name(path.name + ".tmp")
    with temporary.open("wb") as handle:
        handle.write(data)
        handle.flush()
        os.fsync(handle.fileno())
    os.replace(temporary, path)


def json_bytes(value: Any) -> bytes:
    return (json.dumps(value, indent=1, sort_keys=True, ensure_ascii=True) + "\n").encode("ascii")


def write_json_atomic(path: Path, value: Any) -> None:
    write_bytes_atomic(path, json_bytes(value))


def write_new_json(path: Path, value: Any) -> str:
    """Write a file that must not exist yet; return its SHA-256."""
    if Path(path).exists():
        raise FileExistsError(f"{path} exists: nothing is overwritten (7.3)")
    data = json_bytes(value)
    write_bytes_atomic(path, data)
    return sha_bytes(data)


def read_json(path: Path) -> Any:
    return json.loads(Path(path).read_text(encoding="utf-8-sig"))


class ControlledStop(Exception):
    """A whole-attempt stop rule fired (S8); the attempt ends as CONTROLLED_STOP."""

    def __init__(self, stop_rule: str, stage: str, reason: str) -> None:
        super().__init__(f"{stop_rule} at {stage}: {reason}")
        self.stop_rule, self.stage, self.reason = stop_rule, stage, reason


class Refusal(Exception):
    """A precondition that is checked before the attempt begins does not hold; no attempt is started."""


# ------------------------------------------------------------------------------------- limits as explicit flags
def add_limit_arguments(parser: Any) -> None:
    for name in PROTOCOL_LIMITS:
        parser.add_argument("--" + name.replace("_", "-"), type=int, required=True,
                            help=f"protocol 6.10 value; must be {PROTOCOL_LIMITS[name]}")


def limit_values(args: Any) -> dict[str, int]:
    values = {name: int(getattr(args, name)) for name in PROTOCOL_LIMITS}
    wrong = {name: value for name, value in values.items() if value != PROTOCOL_LIMITS[name]}
    if wrong:
        raise Refusal(f"limit flag(s) differ from protocol 6.10: {wrong}; expected {PROTOCOL_LIMITS}")
    return values


def limit_flags(values: dict[str, int] | None = None) -> list[str]:
    values = values or PROTOCOL_LIMITS
    flags: list[str] = []
    for name in PROTOCOL_LIMITS:
        flags += ["--" + name.replace("_", "-"), str(values[name])]
    return flags


# ------------------------------------------------------------------------------- bash text of the frozen harness
def expand_double_quoted(source: str, variables: dict[str, str]) -> str:
    """Expand the inside of a bash double-quoted string: backslash before $ ` " or backslash yields that character,
    `$name` is replaced by its value, everything else is literal. Any other construct is refused, never guessed."""
    out: list[str] = []
    index, size = 0, len(source)
    while index < size:
        char = source[index]
        if char == BACKSLASH:
            following = source[index + 1] if index + 1 < size else ""
            if following and following in "$`" + DQUOTE + BACKSLASH:
                out.append(following)
                index += 2
            else:
                out.append(char)
                index += 1
        elif char == "$":
            found = _NAME.match(source, index + 1)
            if not found:
                raise ValueError(f"unsupported unescaped $ construct at offset {index}")
            name = found.group(0)
            if name not in variables:
                raise KeyError(f"harness variable ${name} has no value")
            out.append(variables[name])
            index = found.end()
        elif char == "`":
            raise ValueError("command substitution is not supported")
        else:
            out.append(char)
            index += 1
    return "".join(out)


def bash_words(text: str, variables: dict[str, str]) -> list[str]:
    """Split one harness line into words for the constructs the pinned lines use: unquoted words, single quotes
    (literal) and double quotes (expanded). A trailing backslash is the line continuation and yields no word."""
    words: list[str] = []
    current: list[str] = []
    started = False
    index, size = 0, len(text)
    while index < size:
        char = text[index]
        if char in " \t":
            if started:
                words.append("".join(current))
                current, started = [], False
            index += 1
        elif char == SQUOTE:
            end = text.index(SQUOTE, index + 1)
            current.append(text[index + 1:end])
            started = True
            index = end + 1
        elif char == DQUOTE:
            end = _closing_double_quote(text, index)
            current.append(expand_double_quoted(text[index + 1:end], variables))
            started = True
            index = end + 1
        elif char == BACKSLASH:
            if text[index + 1:].strip():
                raise ValueError("a backslash outside quotes is supported only as the line continuation")
            index = size
        elif char in "$`&;|<>()":
            raise ValueError(f"unsupported unquoted character {char!r}")
        else:
            current.append(char)
            started = True
            index += 1
    if started:
        words.append("".join(current))
    return words


def _closing_double_quote(text: str, opening: int) -> int:
    index = opening + 1
    while index < len(text):
        if text[index] == BACKSLASH:
            index += 2
        elif text[index] == DQUOTE:
            return index
        else:
            index += 1
    raise ValueError("unterminated double quote")


def script_commands(script: str) -> list[list[str]]:
    """Simple commands of a shell script text, by the standard library lexer (a method independent of the expander
    above); used for the argument check of 3.2."""
    lexer = shlex.shlex(script, posix=True, punctuation_chars=";&|<>")
    lexer.whitespace_split = True
    commands: list[list[str]] = []
    current: list[str] = []
    for token in lexer:
        if token in {";", "&&", "||", "&", "|"}:
            if current:
                commands.append(current)
                current = []
        else:
            current.append(token)
    if current:
        commands.append(current)
    return commands


def argument_check(script: str, engine: str) -> dict[str, Any]:
    """3.2: by string inspection of the recorded command line, does the timeout or expiry argument reach the
    exporter? F1: `-e` of nfpcapd; F2: `-t` of softflowd; alone or with its value attached."""
    program, flag = REMOVED_PROGRAM[engine]
    found = [command for command in script_commands(script) if command and command[0] == program]
    present = any(token == flag or (token.startswith(flag) and not token.startswith("--"))
                  for command in found for token in command[1:])
    return {"program": program, "flag": flag, "program_invocations": len(found), "flag_present": present,
            "argv": found[0] if len(found) == 1 else found}


@dataclass(frozen=True)
class Rendered:
    engine: str
    profile: str  # "frozen" (the arm-specific profile of the frozen run) or "default" (3.2)
    docker_head: tuple[str, ...]  # resource, network and environment arguments, as the harness wrote them
    script: str  # the text given to `sh -lc`
    args: tuple[str, ...]  # words after the script (Suricata only)
    source_sha256: str  # SHA-256 of the harness source fragment the script was expanded from
    removed_source: str | None

    @property
    def command_line(self) -> str:
        return self.script if not self.args else self.script + " " + " ".join(shlex.quote(a) for a in self.args)


class Harness:
    """The frozen r3 harness as the single source of the command lines (6.2, 3.2)."""

    def __init__(self, path: Path) -> None:
        self.path = Path(path)
        data = self.path.read_bytes()
        self.sha256 = sha_bytes(data)
        if self.sha256 != HARNESS_SHA256:
            raise Refusal(f"harness sha256 {self.sha256[:12]} != {HARNESS_SHA256[:12]} (0.2, 6.2)")
        self.lines = data.decode("utf-8").split("\n")
        self._check_shape()

    def line(self, number: int) -> str:
        return self.lines[number - 1]

    def _check_shape(self) -> None:
        expect = [
            (542, "profile_container"), (572, "profile_container"), (597, "profile_container"),
            (543, "--cpus=2 --memory=4g --pids-limit=512 --network none -e TZ=UTC -v"),
            (573, "--cpus=2 --memory=4g --pids-limit=512 --network none -v"),
            (598, "--cpus=2 --memory=4g --pids-limit=512 --network none -v"),
            (544, SQUOTE + "suricata " + DQUOTE + "$@" + DQUOTE),
            (574, DQUOTE + "nfpcapd -r " + SQUOTE + IN_CORPUS + "/$traffic_rel" + SQUOTE),
            (574, "-o 'fmt:%tsr|%ter|%sa|%da|%sp|%dp|%pr|%ipkt|%ibyt|%opkt|%obyt|%fl'"),
            (599, DQUOTE + "set -eu; nfcapd -w " + SQUOTE + IN_RAW + "/$seed/$arm/f2.partial/flows" + SQUOTE),
            (599, "softflowd -r " + SQUOTE + IN_CORPUS + "/$traffic_rel" + SQUOTE + " -n '127.0.0.1:9995'"),
            (599, "-o 'fmt:%tsr|%ter|%sa|%da|%sp|%dp|%pr|%ipkt|%ibyt|%opkt|%obyt|%fl'"),
            (545, "-r " + DQUOTE + IN_CORPUS + "/$threat_rel" + DQUOTE),
            (546, "-S " + IN_RULES_DIR + "/fw3_r23.rules"),
            (547, "-l " + DQUOTE + IN_RAW + "/$seed/$arm/$folder.partial" + DQUOTE),
            (548, "--runmode=single --set outputs.1.eve-log.community-id=true"),
        ]
        for number, fragment in expect:
            if fragment not in self.line(number):
                raise Refusal(f"harness line {number} does not carry the expected text {fragment[:40]!r}")
        for engine in ("F1", "F2"):
            if self.script_source(engine).count(REMOVED_SOURCE[engine]) != 1:
                raise Refusal(f"the removable argument of {engine} does not occur exactly once in its source")

    def script_source(self, engine: str) -> str:
        """The inside of the double-quoted `sh -lc` string of an exporter line, escapes kept."""
        stripped = self.line(HARNESS_LINES[engine]["script"]).strip()
        if not (stripped.startswith(DQUOTE) and _closing_double_quote(stripped, 0) == len(stripped) - 1):
            raise Refusal(f"harness line of {engine} is not one double-quoted string")
        return stripped[1:-1]

    def docker_head(self, engine: str) -> tuple[str, ...]:
        key = "T" if engine in ("T1", "T2") else engine
        words = bash_words(self.line(HARNESS_LINES[key]["docker"]),
                           {"root": ROOT_SENTINEL, "image_id": IMAGE_SENTINEL, "f1_id": IMAGE_SENTINEL,
                            "f2_id": IMAGE_SENTINEL})
        cut = words.index("-v")
        if words[cut:] != ["-v", ROOT_SENTINEL + ":/work", "--entrypoint", "sh", IMAGE_SENTINEL, "-lc"]:
            raise Refusal(f"docker arguments of {engine} have an unexpected tail: {words[cut:]}")
        head = tuple(words[:cut])
        need = (f"--cpus={PROTOCOL_LIMITS['container_cpus']}", f"--memory={PROTOCOL_LIMITS['container_memory_gb']}g",
                f"--pids-limit={PROTOCOL_LIMITS['container_pids']}")
        if any(token not in head for token in need) or "none" not in head:
            raise Refusal(f"docker arguments of {engine} do not carry the limits of 6.10: {head}")
        return head

    def render(self, engine: str, variables: dict[str, str], profile: str = "frozen") -> Rendered:
        for name, value in variables.items():
            if not isinstance(value, str) or not _SAFE_VALUE.match(value):
                raise Refusal(f"value of harness variable {name} is not a plain token: {value!r}")
        if profile not in ("frozen", "default") or (profile == "default" and engine not in ("F1", "F2")):
            raise Refusal(f"profile {profile!r} is not defined for {engine}")
        if engine in ("F1", "F2"):
            source = self.script_source(engine)
            removed = None
            if profile == "default":
                removed = REMOVED_SOURCE[engine]
                source = source.replace(removed, "")
            script = expand_double_quoted(source, variables)
            args: tuple[str, ...] = ()
        else:
            entry = HARNESS_LINES["T"]
            head_words = bash_words(self.line(entry["script"]), {})
            if len(head_words) != 2 or head_words[1] != "--":
                raise Refusal("the Suricata script line has an unexpected shape")
            script = head_words[0]
            tail = " ".join(self.line(number).strip().rstrip(BACKSLASH) for number in entry["args"])
            args = tuple(["--"] + bash_words(tail, variables))
            source, removed = self.line(entry["script"]) + "\n" + tail, None
        return Rendered(engine, profile, self.docker_head(engine), script, args,
                        sha_bytes(source.encode("utf-8")), removed)


def job_variables(job: dict[str, Any], engine: str) -> dict[str, str]:
    """The harness loop variables of one job (harness lines 395-400 and 533, 563, 588)."""
    return {
        "seed": str(job["seed"]), "arm": str(job["arm"]),
        "threat_rel": str(job["threat_pcap"]), "traffic_rel": str(job["traffic_pcap"]),
        "active": str(job["nfpcapd_active_timeout_s"]), "inactive": str(job["nfpcapd_inactive_timeout_s"]),
        "soft_timeout": str(job["softflowd_timeout_spec"]), "folder": IN_UNIT_DIR[engine],
    }


def job_plan_text(jobs: Sequence[dict[str, Any]]) -> str:
    """The frozen run's job_plan.tsv as the harness wrote it from jobs.json (its lines 395-400)."""
    return "".join(
        f"{row['seed']}\t{row['arm']}\t{row['pool_id']}\t{row['threat_pcap']}\t{row['traffic_pcap']}\t{row['contract']}"
        f"\t{row['nfpcapd_active_timeout_s']}\t{row['nfpcapd_inactive_timeout_s']}\t{row['softflowd_timeout_spec']}\n"
        for row in jobs)


def unit_mounts(engine: str, seed: str, arm: str, corpus_host: Path, partial_host: Path,
                rules_host: Path | None = None) -> list[str]:
    """Bind mounts that reproduce the in-container paths of the frozen command lines. Inputs are read-only, and only
    the corpus's `inputs/` folder is mounted: the container never sees a `private/` folder (0.3)."""
    mounts = ["-v", f"{(Path(corpus_host) / 'inputs').as_posix()}:{IN_CORPUS}/inputs:ro"]
    if engine in ("T1", "T2"):
        if rules_host is None:
            raise Refusal("a Suricata unit needs the frozen rules folder")
        mounts += ["-v", f"{Path(rules_host).as_posix()}:{IN_RULES_DIR}:ro"]
    mounts += ["-v", f"{Path(partial_host).as_posix()}:{IN_RAW}/{seed}/{arm}/{IN_UNIT_DIR[engine]}.partial"]
    return mounts


# --------------------------------------------------------------------------------------------------- run context
class RunContext:
    """Logs, heartbeat, ceilings and the run manifest of one attempt."""

    def __init__(self, run_folder: Path, run_id: str, attempt_id: str, limits: dict[str, int]) -> None:
        self.run_folder = Path(run_folder)
        self.run_id, self.attempt_id, self.limits = run_id, attempt_id, limits
        self.logs = self.run_folder / "logs"
        self.logs.mkdir(parents=True, exist_ok=True)
        self.manifest_path = self.run_folder / "RUN_MANIFEST.json"
        self.started_monotonic = time.monotonic()
        self.started_at = now_iso()
        self.stage = "prelaunch"
        self.host = socket.gethostname()

    # logging and liveness ---------------------------------------------------------------------------------------
    def log(self, message: str) -> None:
        with (self.logs / "controller.log").open("a", encoding="utf-8", newline="\n") as handle:
            handle.write(f"{now_iso()} [{self.attempt_id}] [{self.stage}] {message}\n")
            handle.flush()
            os.fsync(handle.fileno())

    def heartbeat(self, event: str, **fields: Any) -> None:
        line = {"at": now_iso(), "run_id": self.run_id, "attempt_id": self.attempt_id, "stage": self.stage,
                "event": event, "pid": os.getpid(), "elapsed_run_s": round(time.monotonic() - self.started_monotonic, 3),
                "heartbeat_role": "liveness_only_not_scientific_completion", **fields}
        with (self.logs / f"heartbeat_{self.stage}.jsonl").open("a", encoding="utf-8", newline="\n") as handle:
            handle.write(json.dumps(line, sort_keys=True) + "\n")
            handle.flush()
            os.fsync(handle.fileno())

    def set_stage(self, stage: str) -> None:
        self.stage = stage
        self.log(f"stage {stage} begins")
        self.heartbeat("stage_start")

    # ceilings (6.10, S8) ----------------------------------------------------------------------------------------
    def elapsed(self) -> float:
        return time.monotonic() - self.started_monotonic

    def check_ceiling(self) -> None:
        if self.elapsed() > self.limits["whole_run_ceiling_s"]:
            raise ControlledStop("S8", self.stage, f"whole-run ceiling of {self.limits['whole_run_ceiling_s']} s reached")

    def free_bytes(self) -> int:
        return shutil.disk_usage(self.run_folder).free

    # run manifest (6.7, 6.8) ------------------------------------------------------------------------------------
    def manifest(self) -> dict[str, Any]:
        return read_json(self.manifest_path)

    def update_manifest(self, mutate: Callable[[dict[str, Any]], None]) -> dict[str, Any]:
        data = self.manifest()
        if data.get("finalized"):
            raise RuntimeError("no entry is added to a run manifest after its attempt is finalized (6.8)")
        if data.get("attempt_id") != self.attempt_id:
            raise RuntimeError(f"the run manifest belongs to attempt {data.get('attempt_id')!r}, not {self.attempt_id!r}")
        mutate(data)
        write_json_atomic(self.manifest_path, data)
        return data

    def record_outputs(self, relative_paths: Sequence[str], section: str = "outputs_sha256") -> dict[str, str]:
        hashes = {rel: sha_file(self.run_folder / rel) for rel in relative_paths}

        def mutate(data: dict[str, Any]) -> None:
            table = data.setdefault(section, {})
            for rel, digest in hashes.items():
                if rel in table and table[rel] != digest:
                    raise RuntimeError(f"{rel} is already recorded with another SHA-256")
                table[rel] = digest

        self.update_manifest(mutate)
        return hashes

    # terminal status (6.8) --------------------------------------------------------------------------------------
    def finalize(self, status: str, exit_code: int, stop_rule: str | None = None, error: str | None = None,
                 extra: dict[str, Any] | None = None) -> dict[str, Any]:
        if status not in ("COMPLETED", "CONTROLLED_STOP", "FAILED"):
            raise ValueError(status)
        terminal_path = self.logs / "terminal_status.json"
        if terminal_path.exists():
            raise FileExistsError("this attempt already has a terminal status; nothing is overwritten (7.3)")
        terminal = {"run_id": self.run_id, "attempt_id": self.attempt_id, "status": status, "exit_code": exit_code,
                    "stage": self.stage, "stop_rule": stop_rule, "error": error, "pid": os.getpid(), "host": self.host,
                    "started_at": self.started_at, "at": now_iso()}
        self.log(f"attempt ends: {status} (exit {exit_code}; stop rule {stop_rule}; error {error})")
        self.heartbeat("attempt_end", status=status, exit_code=exit_code)
        write_json_atomic(terminal_path, terminal)
        if status == "COMPLETED":
            write_bytes_atomic(self.logs / "RUN_COMPLETE", b"")
        log_hashes = {f"logs/{path.name}": sha_file(path) for path in sorted(self.logs.iterdir()) if path.is_file()}

        def mutate(data: dict[str, Any]) -> None:
            data["status"] = status.lower()
            data["terminal_status"] = terminal
            data["ended_at"] = terminal["at"]
            data["compute_complete"] = status == "COMPLETED"
            data["logs_sha256"] = log_hashes
            if extra:
                data.update(extra)
            data["finalized"] = True

        self.update_manifest(mutate)
        return terminal


# ----------------------------------------------------------------------------------------------- one docker unit
@dataclass
class UnitSpec:
    variant: str  # replay, default or twin (6.7)
    seed: str
    arm: str
    engine: str
    rendered: Rendered
    image_id: str
    corpus_host: Path
    rules_host: Path | None = None


def run_unit(ctx: RunContext, spec: UnitSpec, index: int, docker_cmd: Sequence[str],
             timeout_wrapper: bool = True) -> dict[str, Any]:
    """Run one engine or exporter invocation and commit its folder atomically. Returns the invocation record.
    A failed invocation leaves `<name>.partial` in place and is reported, never retried (3.4, 7.3)."""
    pool = ctx.run_folder / "raw" / spec.variant / spec.seed / spec.arm
    final_dir, partial = pool / UNIT_DIR[spec.engine], pool / (UNIT_DIR[spec.engine] + ".partial")
    if final_dir.exists() or partial.exists():
        raise FileExistsError(f"{final_dir} or its partial exists: a unit is never run twice in one attempt (7.3)")
    env_dir = pool / "env"
    env_dir.mkdir(parents=True, exist_ok=True)
    partial.mkdir(parents=True)
    if spec.engine in ("F1", "F2"):
        (partial / "flows").mkdir()
    for folder in (partial, partial / "flows"):
        if folder.is_dir():
            try:
                os.chmod(folder, 0o777)  # the frozen run's `chmod -R 0777` on the partial folder
            except OSError:
                pass
    name = f"fw3pkgb_{ctx.attempt_id}_{spec.variant}_{index}_{spec.engine}"
    cidfile, log_path, inspect_path = env_dir / f"{name}.cid", env_dir / f"{spec.engine}.log", env_dir / f"{spec.engine}_inspect.json"
    mounts = unit_mounts(spec.engine, spec.seed, spec.arm, spec.corpus_host, partial, spec.rules_host)
    limit = ctx.limits["per_invocation_timeout_s"]
    wrapper = ["timeout", "--signal=TERM", "--kill-after=30s", f"{limit}s"] if timeout_wrapper else []
    argv = [*wrapper, *docker_cmd, "run", "--cidfile", str(cidfile), "--name", name, *spec.rendered.docker_head,
            *mounts, "--entrypoint", "sh", spec.image_id, "-lc", spec.rendered.script, *spec.rendered.args]
    unit_id = f"{spec.variant}/{spec.seed}/{spec.arm}/{spec.engine}"
    record: dict[str, Any] = {
        "invocation": index, "variant": spec.variant, "seed": spec.seed, "arm": spec.arm, "engine": spec.engine,
        "pipeline": spec.engine if spec.engine in ("F1", "F2") else None, "profile": spec.rendered.profile,
        "container_name": name, "image_id": spec.image_id, "command_line": spec.rendered.command_line,
        "removed_argument_source": spec.rendered.removed_source, "harness_source_sha256": spec.rendered.source_sha256,
        "docker_argv": argv, "started": now_iso(),
    }
    ctx.check_ceiling()
    ctx.heartbeat("unit_start", unit=unit_id, invocation=index)
    started = time.monotonic()
    stopped: ControlledStop | None = None
    with log_path.open("wb") as log_handle:
        process = subprocess.Popen(argv, stdout=log_handle, stderr=subprocess.STDOUT, stdin=subprocess.DEVNULL)
        last_beat = started
        while True:
            try:
                process.wait(timeout=0.5)
                break
            except subprocess.TimeoutExpired:
                pass
            now = time.monotonic()
            if now - last_beat >= HEARTBEAT_INTERVAL_S:
                ctx.heartbeat("unit_running", unit=unit_id, invocation=index, unit_elapsed_s=round(now - started, 3),
                              client_pid=process.pid)
                last_beat = now
            over_unit = now - started > limit + 60  # backstop behind the `timeout` wrapper
            over_run = ctx.elapsed() > ctx.limits["whole_run_ceiling_s"]
            if over_unit or over_run:
                subprocess.run([*docker_cmd, "rm", "-f", name], capture_output=True, timeout=120)
                process.kill()
                process.wait()
                if over_run:
                    stopped = ControlledStop("S8", ctx.stage, f"whole-run ceiling reached inside unit {unit_id}")
                break
    record["rc"] = process.returncode
    record["elapsed_s"] = round(time.monotonic() - started, 3)
    record["ended"] = now_iso()
    try:
        inspected = subprocess.run([*docker_cmd, "inspect", name], capture_output=True, timeout=120)
        if inspected.returncode == 0 and inspected.stdout:
            write_bytes_atomic(inspect_path, inspected.stdout)
        subprocess.run([*docker_cmd, "rm", "-f", name], capture_output=True, timeout=120)
    except (OSError, subprocess.SubprocessError) as exc:
        record["cleanup_error"] = repr(exc)
    missing = [rel for rel in REQUIRED_FILES[spec.engine]
               if not (partial / rel).is_file() or (partial / rel).stat().st_size == 0]
    if stopped is not None:
        record.update(status="interrupted", reason=stopped.reason)
    elif process.returncode in (124, 137) or record["elapsed_s"] > limit + 60:
        record.update(status="failed", reason="invocation_timeout")
    elif process.returncode != 0:
        record.update(status="failed", reason=f"exit code {process.returncode}")
    elif missing:
        record.update(status="failed", reason="missing or empty output: " + ", ".join(missing))
    else:
        os.rename(partial, final_dir)  # atomic commit (6.8)
        relative = [(final_dir / rel).relative_to(ctx.run_folder).as_posix() for rel in REQUIRED_FILES[spec.engine]]
        record.update(status="committed", reason=None, outputs=ctx.record_outputs(relative))
    ctx.heartbeat("unit_end", unit=unit_id, invocation=index, status=record["status"], rc=record["rc"])
    ctx.log(f"unit {index} {unit_id}: {record['status']} rc={record['rc']} {record['elapsed_s']} s"
            + (f" ({record['reason']})" if record["reason"] else ""))
    if stopped is not None:
        record["_stop"] = stopped  # the caller appends the record, then raises
    return record


# ------------------------------------------------------------------------------------------------- truth gate S9
class TruthReadBeforeHash(Exception):
    """A truth file was requested before the decision files were hashed into the run manifest (S9)."""


class TruthGate:
    """0.3 (ii), 6.8, S9: every read of a truth file goes through this gate. It opens only after it has itself
    verified that each decision file is recorded in the run manifest with its current SHA-256."""

    def __init__(self, ctx: RunContext) -> None:
        self.ctx = ctx
        self.is_open = False
        self.reads: list[dict[str, str]] = []
        self.violations: list[dict[str, str]] = []

    def open_after_hashes(self, decision_files: Sequence[str], hash_files: Sequence[str]) -> None:
        """`hash_files` are the decision-hash files (`out/<arm>/decision_hashes.json`, one per arm); every decision
        file must be listed in one of them and in the run manifest with its current SHA-256, and every hash file must
        itself be recorded in the run manifest."""
        manifest = self.ctx.manifest()
        recorded = manifest.get("decision_files_sha256", {})
        recorded_hash_files = manifest.get("decision_hash_files", {})
        if not decision_files or not hash_files:
            raise RuntimeError("the truth gate needs at least one decision file and one decision-hash file")
        listed: dict[str, str] = {}
        for rel in hash_files:
            if recorded_hash_files.get(rel) != sha_file(self.ctx.run_folder / rel):
                raise RuntimeError(f"decision-hash file {rel} is not recorded in the run manifest; the gate stays shut")
            listed.update(read_json(self.ctx.run_folder / rel).get("files", {}))
        for rel in decision_files:
            current = sha_file(self.ctx.run_folder / rel)
            if recorded.get(rel) != current or listed.get(rel) != current:
                raise RuntimeError(f"decision file {rel} is not recorded with its current SHA-256; the gate stays shut")
        self.is_open = True
        self.ctx.log(f"truth gate opened after {len(decision_files)} decision file(s) were hashed and recorded")

    def read_bytes(self, path: Path, purpose: str) -> bytes:
        entry = {"path": str(path), "purpose": purpose, "at": now_iso()}
        if not self.is_open:
            self.violations.append(entry)
            self.ctx.log(f"S9: truth read refused before the decision hashes: {path} ({purpose})")
            raise TruthReadBeforeHash(str(path))
        self.reads.append(entry)
        return Path(path).read_bytes()

    def read_json(self, path: Path, purpose: str) -> Any:
        return json.loads(self.read_bytes(path, purpose).decode("utf-8-sig"))


# ------------------------------------------------------------------------------------------- step-0 record reader
def load_step0_images(run_folder: Path, arm: str) -> dict[str, str]:
    """Image IDs measured by the binding step 0 (6.2, 6.3). Refuses a missing, failed or development record."""
    record_path = Path(run_folder) / "step0" / "STEP0_RECORD.json"
    if not record_path.is_file():
        raise Refusal("no binding step-0 record: run src/step0_pkgb.py first (7.1)")
    record = read_json(record_path)
    hashes = read_json(record_path.with_name("STEP0_HASHES.json"))
    if hashes.get("STEP0_RECORD.json") != sha_file(record_path):
        raise Refusal("the step-0 record differs from its recorded SHA-256")
    if record.get("exit_code") != 0 or record.get("dev_run") or record.get("arm") != arm:
        raise Refusal(f"step 0 did not pass for arm {arm}: exit_code={record.get('exit_code')}, "
                      f"dev_run={record.get('dev_run')}, arm={record.get('arm')}")
    images = record["checks"]["images"]
    found = {"T1": images["T1_image"]["actual_id"], "T2": images["T2_image"]["actual_id"],
             "F1": images["F1_image"]["id"], "F2": images["F2_image"]["id"]}
    if any(not value for value in found.values()):
        raise Refusal(f"step 0 recorded an empty image ID: {found}")
    return found


# ------------------------------------------------------------------------------- preflight record reader (6.9)
def require_preflight(out_root: Path, manifest_path: Path, attempt_id: str, binding: bool = True) -> dict[str, str]:
    """A launch that needs the 6.9 preflights starts only under a passing record of the UNCHANGED planned manifest.
    src/preflight_pkgb.py writes the record; a failed record, a record of another manifest text, a record of another
    attempt and a record of the other kind (development against binding) admit nothing.
    Added 2026-11-17 20:20 +03:00."""
    out_root = Path(out_root)
    digest = sha_file(manifest_path)
    folder = out_root / "preflight"
    seen = []
    for path in (sorted(folder.glob(f"PREFLIGHT_RECORD_{attempt_id}*.json")) if folder.is_dir() else []):
        record = read_json(path)
        state = {"record": path.name, "pass": record.get("pass"), "binding": record.get("binding"),
                 "attempt_id": record.get("attempt_id"), "manifest_equal": record.get("manifest_sha256") == digest,
                 "failures": len(record.get("failures") or [])}
        seen.append(state)
        if (record.get("pass") is True and record.get("exit_code") == 0 and not record.get("failures")
                and record.get("binding") is binding and record.get("attempt_id") == attempt_id
                and state["manifest_equal"]):
            return {"path": path.relative_to(out_root).as_posix(), "sha256": sha_file(path)}
    raise Refusal(f"no passing 6.9 preflight record of this planned manifest ({digest[:12]}) for attempt {attempt_id}: "
                  f"run src/preflight_pkgb.py after `init` and before `run`; records seen: {seen}")


# ------------------------------------------------------------------------- section-10 durability fields (6.9)
SECTION10_FIELDS = (
    "atomic_unit", "planned_unit_count", "checkpoint_path_and_schema", "atomic_write_strategy", "resume_command",
    "resume_validation_rule", "interruption_smoke_evidence", "per_unit_timeout", "whole_run_watchdog",
    "eta_basis_and_margin", "max_workers_and_thread_limits", "disk_ram_resource_preflight",
    "progress_heartbeat_path_and_stall_threshold", "heartbeat_cadence_schema_writer_and_atomicity",
    "heartbeat_advancement_smoke_evidence", "opaque_phase_supervisor_sampling_rule", "raw_output_contract",
    "aggregate_script_and_inputs", "plot_script_and_inputs", "decision_artifact_path_and_criterion_schema",
    "decision_discriminator_statistics_persisted", "notification_lifecycle", "terminal_status_paths",
    "predecessor_terminal_status_poll_rule", "container_image_layer_budget", "phased_engine_schedule_rule",
    "recovery_merge_equivalence_gate", "opaque_runtime_bound_admission", "code_snapshot_path_and_sha256",
    "local_delivery_and_verification_rule", "partial_result_promotion_policy",
)  # <run-durability-rules> section 10, in its order


def durability_block(specific: dict[str, str]) -> dict[str, str]:
    """The 31 section-10 fields of a package B run manifest. `specific` supplies the arm's own fields; a field that
    truly does not apply says `not_applicable: <reason>` (the gate's own exemption form), never an invented number."""
    limits = PROTOCOL_LIMITS
    common = {
        "atomic_write_strategy": "every JSON file, log line and manifest update is written under a temporary name in "
                                 "the same folder, flushed, fsynced and renamed; a unit folder is committed by renaming "
                                 "<name>.partial to <name> (protocol 6.8)",
        "resume_command": "none: an interrupted attempt is not resumed; it is preserved, and a relaunch starts at unit 1 "
                          "under a new attempt ID after the controller's archive-attempt step (protocol 7.3)",
        "resume_validation_rule": "a partial resume is prohibited; a relaunch is admitted only when the run folder holds "
                                  "no RUN_MANIFEST.json, raw, out or logs of an earlier attempt, and the controller "
                                  "refuses otherwise",
        "per_unit_timeout": f"{limits['per_invocation_timeout_s']} s per invocation (timeout --signal=TERM "
                            "--kill-after=30s around docker run; flag --per-invocation-timeout-s), with a controller "
                            "backstop 60 s later",
        "whole_run_watchdog": f"{limits['whole_run_ceiling_s']} s per run folder (flag --whole-run-ceiling-s), checked "
                              "before every unit and every 0.5 s inside a unit; reaching it ends the attempt as "
                              "CONTROLLED_STOP (stop rule S8)",
        "max_workers_and_thread_limits": f"one worker, sequential units; each container limited to "
                                         f"{limits['container_cpus']} CPUs, {limits['container_memory_gb']} GB memory "
                                         f"and {limits['container_pids']} pids (protocol 6.10)",
        "disk_ram_resource_preflight": f"at least {limits['min_free_bytes']} bytes free before launch (flag "
                                       "--min-free-bytes), measured by step 0 and again by the controller before the "
                                       f"attempt begins; container memory limit {limits['container_memory_gb']} GB",
        "progress_heartbeat_path_and_stall_threshold": f"logs/heartbeat_<stage>.jsonl: one line at every unit start and "
                                                       f"end and at least every {HEARTBEAT_INTERVAL_S} s inside a unit; "
                                                       "stall = no new line for 60 s while a unit is running",
        "heartbeat_cadence_schema_writer_and_atomicity": f"cadence {HEARTBEAT_INTERVAL_S} s inside a unit; JSON lines "
                                                         "with at, run_id, attempt_id, stage, event, unit, invocation, "
                                                         "unit_elapsed_s and client_pid; written by the controller "
                                                         "process; every line is appended, flushed and fsynced",
        "heartbeat_advancement_smoke_evidence": "src/test_pkgb_runlib.py test_committed_unit (advancing unit_start and "
                                                "unit_end lines) and the development run of the controller; the lead "
                                                "re-runs the test files on the run host before launch",
        "opaque_phase_supervisor_sampling_rule": "the controller supervises the process tree it starts, that is the "
                                                 "timeout wrapper and its descendant docker run client, by PID; the "
                                                 "exporter or engine runs inside the container, whose state is read "
                                                 "with docker inspect after the unit; no phase can exceed the unit limit",
        "plot_script_and_inputs": "not_applicable: the run produces tables only and no figure",
        "notification_lifecycle": "none automatic: the lead polls logs/terminal_status.json over ssh; the first "
                                  "heartbeat line marks the start and the terminal status file the end",
        "terminal_status_paths": "logs/terminal_status.json, logs/RUN_COMPLETE",
        "container_image_layer_budget": "not_applicable: the attempt pulls, builds and removes no image; the images are "
                                        "present before step 0, which records their IDs, and the free-space floor of "
                                        "6.10 is measured with them on disk",
        "phased_engine_schedule_rule": "not_applicable: no image is acquired or removed during the attempt, so there is "
                                       "no pull, run, remove schedule to phase; the free-space floor of 6.10 applies "
                                       "before launch",
        "recovery_merge_equivalence_gate": "not_applicable: no recovery merge exists in this design; a partial attempt "
                                           "is never completed by another attempt and its outputs are recovery "
                                           "evidence only (protocol 2.9, 3.4, 7.3)",
        "opaque_runtime_bound_admission": f"mode=heartbeat; threshold_seconds={HEARTBEAT_INTERVAL_S}; "
                                          "evidence=logs/heartbeat_<stage>.jsonl; overrun=heartbeat_or_fail_closed",
        "code_snapshot_path_and_sha256": "src/ inside the run folder; every file with its SHA-256 under the manifest "
                                         "key code_snapshot",
        "local_delivery_and_verification_rule": "Syncthing mirror to the Windows project; accepted only by a local "
                                                "delivery receipt that compares every file of this manifest's "
                                                "outputs_sha256 and logs_sha256 on the Windows side (protocol 6.8)",
        "partial_result_promotion_policy": "prohibited",
    }
    block = common | specific
    missing = [name for name in SECTION10_FIELDS if not str(block.get(name, "")).strip()]
    unknown = [name for name in specific if name not in SECTION10_FIELDS]
    if missing or unknown:
        raise ValueError(f"section-10 block: missing {missing}, unknown {unknown}")
    out = {name: str(block[name]) for name in SECTION10_FIELDS}
    out["host_selection_basis"] = ("not_applicable: protocol 6.2 fixes the run host to the host of the 2026-11-01 run "
                                   "(run-host)")
    return out


def code_snapshot(source: Path) -> dict[str, Any]:
    """SHA-256 of every file of a run folder's src/ (section-10 field code_snapshot_path_and_sha256)."""
    source = Path(source)
    files = {f"src/{path.relative_to(source).as_posix()}": sha_file(path)
             for path in sorted(source.rglob("*")) if path.is_file() and "__pycache__" not in path.parts}
    return {"path": "src/", "files": files}


def create_manifest(run_folder: Path, project: Path, central_tools: Path, run_id: str, run_kind: str,
                    freeze_contract: str | None) -> None:
    """Create RUN_MANIFEST.json with the central writer (6.7), which measures the platform envelope and, for a
    manuscript-facing run, the freeze binding of the named stage contract. An existing manifest is refused."""
    target = Path(run_folder) / "RUN_MANIFEST.json"
    if target.exists():
        raise Refusal(f"{target} exists: one attempt per manifest; archive the earlier attempt first (7.3)")
    argv = [sys.executable, str(Path(central_tools) / "<run-manifest-writer>"), str(target), "--run-id", run_id,
            "--makale-kisa-adi", MAKALE_KISA_ADI, "--operation-id", OPERATION_ID, "--tool", "<withheld>",
            "--run-kind", run_kind, "--project", str(project)]
    if freeze_contract:
        argv += ["--freeze-contract", freeze_contract]
    done = subprocess.run(argv, capture_output=True, text=True, encoding="utf-8", errors="replace", timeout=300)
    if done.returncode != 0 or not target.is_file():
        raise Refusal(f"<run-manifest-writer> refused (rc {done.returncode}): {(done.stderr or done.stdout)[-600:]}")
