"""E1 run controller: the twin-witness arm (MC-20261115-R1-PACKAGE-B, locked protocol v10: 2.4-2.8, 0.3, 0.7,
6.6-6.10, 7.1, 7.3-7.5).




Fixed path of one attempt (7.1), never reordered:
  generator_tests   binding run of T-E1-1 to T-E1-8 on two fresh generations (0.3 (i)); a failure is stop rule S4
  generate          the 12 twin pools into the run folder, hash-equal to the tested generation
  engines           48 invocations (2.5): T1 and T2 on the frozen threat capture, F1 and F2 on the twin capture, with
                    the frozen reuse-gap profile and the frozen command lines
  determinism_control   6.6: today's public threat tables against the frozen ones; on failure the frozen tables are
                    used for both variants and the failure is reported
  decisions         twin public traffic tables, twin decisions of the four rules and the two post hoc witness rules,
                    from PUBLIC inputs only; every decision file is written, hashed into
                    out/reuse_gap/decision_hashes.json and recorded in the run manifest; only then the truth gate opens
  record_comparison 2.6, only after a passing PROVISIONAL assessment of the E2 replay control in all 288 units,
                    recomputed here from the E2 run folder's committed outputs (3.4, S5)
  decision_comparison  2.7, the four rules and the two witness rules against the frozen decisions
  truth_labels      exact labels of the twin and of the frozen decisions, one membership implementation, two tables
  finalize          outputs, run manifest, terminal status
No outcome label of 0.5 is written here (6.7). Readings are assigned after finalization, outside this folder.
Subcommands: init, run, archive-attempt. A development run (--dev) writes outside the run folder and is not evidence.
"""

from __future__ import annotations

import argparse
import json
import os
import shlex
import shutil
import signal
import subprocess
import sys
import tempfile
from collections import Counter, defaultdict
from pathlib import Path
from typing import Any

sys.path.insert(0, str(Path(__file__).resolve().parent))

import e1_twin_witness as twin  # noqa: E402
import pkgb_compare as pc  # noqa: E402
import pkgb_decisions as pd  # noqa: E402
import pkgb_runlib as rl  # noqa: E402

RUN_ID = "twin_witness_arm"
E2_RUN_ID = "default_profile_arm"
ARM = "reuse_gap"
JOBS_SHA256 = "50828A5864CBA83E755ED77BC156A67238E1EB51849A90BB35EBD7B442A6A91D"
INPUT_MANIFEST_REL = "<audit-records>/package_b_protocol/protocol_drafts/out/input_manifest_pcap_psv.json"
INPUT_MANIFEST_SHA256 = "33071ACC94DD1F066A85203F423723AAEBA09E2F7115477A3D0C16E7300AB12E"
COMMAND_RECORD = "logs/command_record.jsonl"
OUT = f"out/{ARM}"
EXIT_S1, EXIT_S2 = 10, 20
REMOTE_ROOT = "<project>"
GENERATED = ("inputs/pcap", "inputs/contracts", "inputs/jobs_e1.json", "inputs/E1_GENERATOR_HASHES.json", "private")


class Env:
    def __init__(self, args: argparse.Namespace) -> None:
        self.args = args
        self.dev = bool(args.dev)
        self.code_dir = Path(__file__).resolve().parent
        self.run_folder = Path(args.run_folder).resolve() if args.run_folder else self.code_dir.parent
        self.project = Path(args.project).resolve() if args.project else self.run_folder.parents[1]
        self.central = (Path(args.central).resolve() if args.central
                        else self.project.parents[2] / "<authors-workflow>" / "pipeline" / "tools")
        self.frozen = self.project / rl.FROZEN_RUN_REL
        self.config_path = self.frozen / twin.CONFIG_REL
        if self.dev:
            if not args.dev_root:
                raise rl.Refusal("--dev needs --dev-root, a folder outside the project")
            self.out_root = Path(args.dev_root).resolve()
            if self.project in self.out_root.parents or self.out_root == self.project:
                raise rl.Refusal("a development run writes outside the project")
            self.e2_root = Path(args.e2_run_folder).resolve() if args.e2_run_folder else None
        else:
            if args.dev_root or args.docker or args.dev_seeds or args.no_timeout_wrapper:
                raise rl.Refusal("--dev-root, --docker, --dev-seeds and --no-timeout-wrapper need --dev")
            self.out_root = self.run_folder
            self.e2_root = (Path(args.e2_run_folder).resolve() if args.e2_run_folder
                            else self.project / "<runs>" / E2_RUN_ID)
        self.run_id = RUN_ID if not self.dev else "dev_" + RUN_ID
        default_r3env = self.run_folder / "inputs" / "r3env"
        if self.dev and not default_r3env.is_dir():
            default_r3env = self.project / "<audit-records>" / "package_b_run" / "W1" / "w1c" / "dev_r3env"
        self.r3env = Path(args.r3env).resolve() if args.r3env else default_r3env
        self.limits = rl.limit_values(args)
        self.docker_cmd = shlex.split(args.docker) if self.dev and args.docker else ["docker"]
        self.timeout_wrapper = not (self.dev and args.no_timeout_wrapper)
        self.harness = rl.Harness(self.r3env / "harness" / "run_full_r3_relaunch2_phased.sh")
        jobs_path = self.frozen / "in/corpus/inputs/jobs.json"
        if rl.sha_file(jobs_path) != JOBS_SHA256:
            raise rl.Refusal("the frozen job list differs from 0.2 (S2)")
        self.all_jobs = json.loads(jobs_path.read_text(encoding="utf-8"))
        jobs = [job for job in self.all_jobs if job["arm"] == ARM]
        if len(jobs) != 12 or len(self.all_jobs) != 144:
            raise rl.Refusal(f"{len(jobs)} reuse-gap pools of {len(self.all_jobs)} jobs; expected 12 of 144 (2.1)")
        if self.dev and args.dev_seeds:
            wanted = args.dev_seeds.split(",")
            jobs = [job for job in jobs if str(job["seed"]) in wanted]
            if len(jobs) != len(wanted):
                raise rl.Refusal("--dev-seeds names a seed without a reuse-gap pool")
        self.jobs = jobs
        self.invocations = 4 * len(jobs)

    def images(self) -> dict[str, str]:
        if self.dev:
            return {engine: "sha256:dev-" + engine.lower() for engine in rl.ENGINES}
        return rl.load_step0_images(self.run_folder, "e1")

    def launch_command(self) -> str:
        parts = ["python3", f"<runs>/{RUN_ID}/src/e1_controller.py", "run", "--attempt-id", self.args.attempt_id,
                 *rl.limit_flags(self.limits)]
        if self.dev:
            parts += ["--dev", "--dev-root", self.out_root.as_posix(), "--docker", self.args.docker or "docker"]
            if self.args.dev_seeds:
                parts += ["--dev-seeds", self.args.dev_seeds]
        # The E2 evidence folder is part of the launch text in a binding run too (changed 2026-11-17 20:42 +03:00, same
        # tool, model and operation): a `run` that names another folder than `init` did is then refused by the
        # command check, and the manifest's command says which replay outputs the record comparison read.
        if self.args.e2_run_folder:
            parts += ["--e2-run-folder", self.args.e2_run_folder]
        if self.dev and self.args.no_timeout_wrapper:
            parts.append("--no-timeout-wrapper")
        return " ".join(shlex.quote(part) for part in parts)

    def locked_manifest(self) -> dict[str, Any]:
        path = self.project / INPUT_MANIFEST_REL
        if rl.sha_file(path) != INPUT_MANIFEST_SHA256:
            raise rl.Refusal("the locked input manifest differs from 6.5 (S2)")
        return json.loads(path.read_text(encoding="utf-8"))

    def locked_inputs(self) -> dict[str, str]:
        """The frozen inputs this arm reads, with the SHA-256 of 6.5: the reuse-gap captures and the frozen psv."""
        manifest = self.locked_manifest()
        seeds = {str(job["seed"]) for job in self.jobs}
        table = {row["path"]: row["sha256"] for row in manifest["pcaps"]
                 if row["arm"] == ARM and str(row["seed"]) in seeds}
        table.update({row["path"]: row["sha256"] for row in manifest["frozen_psv"]
                      if row["arm"] == ARM and str(row["seed"]) in seeds})
        return table


def durability_fields(env: Env) -> dict[str, str]:
    return rl.durability_block({
        "atomic_unit": "one engine or exporter invocation: seed and engine (T1, T2, F1 or F2) of a twin pool (6.8)",
        "planned_unit_count": f"{env.invocations} invocations ({len(env.jobs)} twin pools x T1, T2, F1, F2), after the "
                              "binding generator tests; then decision, comparison and label stages without invocations",
        "checkpoint_path_and_schema": "raw/twin/<seed>/reuse_gap/<t1|t2|f1|f2>/ committed by rename, each output with "
                                      "its SHA-256 under outputs_sha256 of RUN_MANIFEST.json; one line per invocation "
                                      "in logs/command_record.jsonl",
        "interruption_smoke_evidence": "src/test_pkgb_runlib.py (failed unit keeps its partial folder; the whole-run "
                                       "ceiling interrupts a unit; a controlled stop writes no completion marker) and "
                                       "src/test_e1_controller.py (controlled stop and failure are recorded and "
                                       "preserved; a relaunch is refused until the attempt is archived)",
        "eta_basis_and_margin": "48 invocations; the frozen run finished 576 invocations inside the same 10,800 s "
                                "ceiling; no shorter estimate is asserted",
        "raw_output_contract": "raw/twin/<seed>/reuse_gap/<t1|t2>/eve.json and <f1|f2>/nfdump_private.psv (F2 also "
                               "softflowd.log and nfcapd.log), recorded with SHA-256 at commit",
        "aggregate_script_and_inputs": "the decision, comparison and label stages of src/e1_controller.py with "
                                       "src/pkgb_decisions.py and src/pkgb_compare.py read the committed outputs, the "
                                       "frozen inputs and, only after the decision files are hashed, the truth files",
        "decision_artifact_path_and_criterion_schema": f"{OUT}/decisions/<seed>.json (eight fields of 2.7, canonical "
                                                       f"class and selected identifier), {OUT}/witness_decisions/"
                                                       f"<seed>.json, all hashed in {OUT}/decision_hashes.json and "
                                                       "recorded in the run manifest before any truth file is read",
        "decision_discriminator_statistics_persisted": "per pair the class of 2.6 with the differing fields and "
                                                       "unpaired rows; per decision unit both classes and both "
                                                       "selected-record identities; per witness unit the duration in "
                                                       "milliseconds or the packet counter that the threshold read",
        "predecessor_terminal_status_poll_rule": "E1's record comparison follows only a passing provisional assessment "
                                                 "of the E2 replay control, recomputed from the E2 run folder's "
                                                 "committed replay outputs (3.4); E2's terminal status is not read "
                                                 "during the attempt and is checked by the lead after finalization",
    })


def cmd_init(env: Env) -> int:
    args = env.args
    if not env.dev and not args.freeze_contract:
        raise rl.Refusal("a binding manifest names its stage freeze contract (--freeze-contract, project-relative)")
    images = env.images()
    env.out_root.mkdir(parents=True, exist_ok=True)
    for name in ("raw", "out", "logs", *GENERATED):
        if (env.out_root / name).exists():
            raise rl.Refusal(f"{env.out_root / name} exists: archive the earlier attempt first (7.3)")
    rl.create_manifest(env.out_root, env.project, env.central, env.run_id, "smoke" if env.dev else "canonical",
                       None if env.dev else args.freeze_contract)
    manifest_path = env.out_root / "RUN_MANIFEST.json"
    manifest = rl.read_json(manifest_path)
    protocol_sha = rl.sha_file(env.project / rl.PROTOCOL_REL)
    if protocol_sha != rl.PROTOCOL_SHA256:
        raise rl.Refusal("the live protocol differs from the locked version 10 (S1)")
    manifest.update({
        "attempt_id": args.attempt_id, "status": "planned", "finalized": False, "arm": "E1",
        "change_id": rl.CHANGE_ID, "operation_id": rl.OPERATION_ID,
        "protocol": {"path": rl.PROTOCOL_REL, "locked_copy": rl.PROTOCOL_LOCKED_REL, "sha256": protocol_sha},
        "run_kind": ("smoke development run of the E1 controller with a stand-in docker command; not evidence" if env.dev
                     else "canonical preregistered E1 twin-witness arm on the 12 reuse-gap pools (R1 revision)"),
        "command": env.launch_command(),
        "script": "src/e1_controller.py",
        "config": f"{rl.FROZEN_RUN_REL}/{twin.CONFIG_REL}",
        "hyperparameters": dict(env.limits) | {
            "witness_duration_threshold_ms": "320, equality rejects (protocol 2.7; a constant of src/pkgb_decisions.py)",
            "witness_packet_count_threshold": "10, equality rejects (protocol 2.7; a constant of src/pkgb_decisions.py)",
            "exporter_profile": "the frozen reuse-gap profile of jobs.json: F1 -e 300,1 and F2 -t maxlife=300 (2.2)",
        },
        "dataset": "12 generated twin pools on the frozen reuse-gap pools of full_r3 (protocol 2.2, 2.5)",
        "seed": "20260901-20260912; no new PRNG seed (6.4)",
        "host_label": "vps",
        "local_run_folder": f"<runs>/{RUN_ID}/",
        "remote_run_folder": f"{REMOTE_ROOT}/<runs>/{RUN_ID}",
        "working_directory": env.project.as_posix(),
        "inputs": {
            "jobs_sha256": JOBS_SHA256,
            "locked_input_manifest": {"path": INPUT_MANIFEST_REL, "sha256": INPUT_MANIFEST_SHA256},
            "generator_sha256": twin.GENERATOR_SHA256, "config_sha256": twin.CONFIG_SHA256,
            "analyzer_sha256": pd.ANALYZER_SHA256,
            "harness": {"path": env.harness.path.as_posix(), "sha256": env.harness.sha256},
            "r3env_receipt_sha256": _sha_or_none(env.r3env / "R3ENV_EXTRACTION_RECEIPT.json"),
            "step0_record_sha256": _sha_or_none(env.run_folder / "step0" / "STEP0_RECORD.json") if not env.dev else None,
            "e2_run_folder": env.e2_root.as_posix() if env.e2_root else None,
        },
        "images": images,
        "planned_unit_count": {"generator_tests": 8, "invocations": env.invocations},
        "atomic_unit": "one engine or exporter invocation (seed, engine)",
        "durability_preflight": durability_fields(env),
        "code_snapshot": rl.code_snapshot(env.code_dir),
        "terminal_status_paths": "logs/terminal_status.json, logs/RUN_COMPLETE",
        "command_record": {"path": COMMAND_RECORD, "format": "JSON lines, one object per invocation"},
        "partial_result_promotion_policy": "prohibited",
    })
    rl.write_json_atomic(manifest_path, manifest)
    print(json.dumps({"manifest": str(manifest_path), "sha256": rl.sha_file(manifest_path), "attempt_id": args.attempt_id,
                      "invocations": env.invocations, "command": manifest["command"]}, indent=1))
    return 0


def _sha_or_none(path: Path) -> str | None:
    return rl.sha_file(path) if Path(path).is_file() else None


def eight(row: dict[str, Any]) -> dict[str, Any]:
    """A frozen decision row in the canonical eight-field form of 2.7 (its truth label is not carried)."""
    return {"seed": int(row["seed"]), "arm": row["arm"], "traffic_pipeline": row["traffic_pipeline"],
            "threat_engine": row["threat_engine"], "rule": row["rule"], "event_id": row["event_id"],
            "decision_class": pd.CANONICAL[row["outcome"]], "selected_traffic_id": row["selected_traffic_id"]}


class Attempt:
    def __init__(self, env: Env, ctx: rl.RunContext) -> None:
        self.env, self.ctx = env, ctx
        self.root = ctx.run_folder
        self.images = env.images()
        self.locked = env.locked_inputs()
        self.index = 0
        self.summary: dict[str, Any] = {}
        self.gate = rl.TruthGate(ctx)
        self.analyzer = pd.load_analyzer(env.frozen)
        self.pool_id = {str(job["seed"]): str(job["pool_id"]) for job in env.jobs}
        self.seeds = [str(job["seed"]) for job in env.jobs]
        self.twin_rows: dict[str, list[dict[str, Any]]] = {}
        self.threat_source = "today"

    def out(self, relative: str, value: Any) -> str:
        digest = rl.write_new_json(self.root / relative, value)
        self.ctx.record_outputs([relative])
        return digest

    def frozen_table(self, seed: str, pipeline: str) -> pc.Table:
        relative = f"in/r3run/raw/{seed}/{ARM}/{pipeline.lower()}/nfdump_private.psv"
        table = pc.parse_table((self.env.frozen / relative).read_bytes())
        if table.sha256 != self.locked[relative]:
            raise RuntimeError(f"frozen output {relative} differs from the locked input manifest (S2)")
        return table

    def committed(self, relative: str) -> bytes | None:
        """Bytes of a committed output, or None when it is missing or differs from its recorded SHA-256."""
        recorded = self.ctx.manifest().get("outputs_sha256", {})
        path = self.root / relative
        if relative not in recorded or not path.is_file():
            return None
        data = path.read_bytes()
        return data if rl.sha_bytes(data) == recorded[relative] else None

    # ---- 2.4: binding generator tests and generation ---------------------------------------------------------
    def generator_tests_and_generation(self) -> None:
        self.ctx.set_stage("generator_tests")
        tests = twin._load_tests()
        with tempfile.TemporaryDirectory(prefix="fw3-e1-binding-a-") as a_dir, \
                tempfile.TemporaryDirectory(prefix="fw3-e1-binding-b-") as b_dir:
            first = twin.generate_e1(self.env.config_path, Path(a_dir))
            second = twin.generate_e1(self.env.config_path, Path(b_dir))
            report = tests.run_tests(twin, self.env.config_path, Path(a_dir), Path(b_dir)) | {"generation": first}
            tested = rl.read_json(Path(a_dir) / "inputs" / "E1_GENERATOR_HASHES.json")
        report["generations_equal"] = first == second
        self.out(f"{OUT}/generator_tests_T-E1.json", report)
        self.ctx.log(f"binding T-E1 run: overall={report.get('overall')}")
        if report.get("overall") != "PASS" or first != second:
            raise rl.ControlledStop("S4", self.ctx.stage, "a generator test T-E1-1 to T-E1-8 failed in the binding run; "
                                    "no exporter or engine has read a twin capture (7.4)")
        self.ctx.set_stage("generate")
        twin.generate_e1(self.env.config_path, self.root)
        written = rl.read_json(self.root / "inputs" / "E1_GENERATOR_HASHES.json")
        if written != tested:
            raise RuntimeError("the generation in the run folder differs from the tested generation")
        for relative, digest in written["files"].items():
            if rl.sha_file(self.root / relative) != digest:
                raise RuntimeError(f"generated file {relative} differs from its recorded SHA-256")
        jobs_e1 = rl.read_json(self.root / "inputs" / "jobs_e1.json")
        if [str(job["seed"]) for job in jobs_e1] != [str(job["seed"]) for job in self.env.all_jobs if job["arm"] == ARM]:
            raise RuntimeError("inputs/jobs_e1.json does not hold the 12 frozen reuse-gap jobs")
        for job in self.env.jobs:  # T-E1-6 on the run folder itself: the threat capture is the frozen one (6.5)
            relative = job["threat_pcap"]
            if rl.sha_file(self.root / relative) != self.locked["in/corpus/" + relative]:
                raise RuntimeError(f"{relative} in the run folder is not the frozen threat capture")
        digest = rl.sha_file(self.root / "inputs" / "E1_GENERATOR_HASHES.json")
        self.ctx.update_manifest(lambda data: data["inputs"].update(
            e1_generator_hashes={"path": "inputs/E1_GENERATOR_HASHES.json", "sha256": digest, "files": len(written["files"])}))
        self.summary["generator_tests"] = {"overall": report.get("overall"), "generated_files": len(written["files"])}

    # ---- 2.5: the 48 invocations ----------------------------------------------------------------------------
    def engines(self) -> None:
        self.ctx.set_stage("engines")
        statuses: Counter = Counter()
        for engine in rl.ENGINES:
            for job in self.env.jobs:
                self.index += 1
                rendered = self.env.harness.render(engine, rl.job_variables(job, engine), "frozen")
                spec = rl.UnitSpec("twin", str(job["seed"]), ARM, engine, rendered, self.images[engine], self.root,
                                   self.env.frozen / "in/r3pkg/rules")
                record = rl.run_unit(self.ctx, spec, self.index, self.env.docker_cmd, self.env.timeout_wrapper)
                stop = record.pop("_stop", None)
                statuses[record["status"]] += 1
                with (self.root / COMMAND_RECORD).open("a", encoding="utf-8", newline="\n") as handle:
                    handle.write(json.dumps(record, sort_keys=True) + "\n")
                    handle.flush()
                    os.fsync(handle.fileno())
                if stop is not None:
                    raise stop
        self.summary["invocations"] = {"planned": self.env.invocations, **dict(statuses)}

    # ---- 6.6: determinism control of the engines -------------------------------------------------------------
    def determinism_control(self) -> None:
        self.ctx.set_stage("determinism_control")
        units, self.events_today = [], {}
        for seed in self.seeds:
            for engine in pd.ENGINES:
                relative = f"raw/twin/{seed}/{ARM}/{rl.UNIT_DIR[engine]}/eve.json"
                unit: dict[str, Any] = {"seed": seed, "engine": engine, "output": relative}
                if self.committed(relative) is None:
                    unit.update(equal=False, reason="no committed engine output")
                else:
                    table = pd.threat_table_from_eve(self.analyzer, self.root / relative, self.pool_id[seed], engine)
                    target = f"{OUT}/public_inputs/{self.pool_id[seed]}/threat_{engine}.csv"
                    pd.write_threat_csv(self.analyzer, self.root / target, table)
                    self.ctx.record_outputs([target])
                    frozen = self.env.frozen / "in/r3analysis/public_inputs" / self.pool_id[seed] / f"threat_{engine}.csv"
                    result = pd.compare_threat_tables(pd.read_csv(self.root / target), pd.read_csv(frozen))
                    unit.update(equal=result["equal"], reason=None, rows_today=result["rows_today"],
                                rows_frozen=result["rows_frozen"], differences=result["differences"], table=target)
                    self.events_today[(seed, engine)] = table
                units.append(unit)
        passed = all(unit["equal"] for unit in units)
        self.threat_source = "today" if passed else "frozen (6.6 fallback)"
        self.out(f"{OUT}/threat_determinism_control.json", {
            "control": "6.6: public threat tables from today's T1 and T2 output against the frozen public threat tables, "
                       "field by field in event-identifier order; Suricata's per-process flow_id is excluded",
            "fields_compared": list(pd.THREAT_COMPARE_FIELDS), "units": len(units),
            "units_equal": sum(unit["equal"] for unit in units), "all_units_equal": passed,
            "threat_tables_used_for_decisions": self.threat_source, "per_unit": units})
        self.summary["determinism_control"] = {"units": len(units), "units_equal": sum(u["equal"] for u in units),
                                               "threat_tables_used": self.threat_source}

    def events(self, seed: str) -> dict[str, list[dict[str, Any]]]:
        if self.threat_source == "today":
            return {engine: self.events_today[(seed, engine)] for engine in pd.ENGINES}
        public = self.env.frozen / "in/r3analysis/public_inputs" / self.pool_id[seed]
        return {engine: pd.threat_table_from_csv(public / f"threat_{engine}.csv") for engine in pd.ENGINES}

    # ---- 2.7: decisions from public inputs, hashed before truth (S9) -------------------------------------------
    def twin_resolver(self, seed: str):
        tables, rows = {}, {}
        for pipeline in pd.PIPELINES:
            csv_path = self.root / f"{OUT}/public_inputs/{self.pool_id[seed]}/traffic_{pipeline}.csv"
            data = self.committed(f"raw/twin/{seed}/{ARM}/{pipeline.lower()}/nfdump_private.psv")
            if data is None or not csv_path.is_file():
                continue
            tables[pipeline] = {row["traffic_id"]: row for row in pd.read_csv(csv_path)}
            rows[pipeline] = pc.parse_table(data).rows

        def resolve(row: dict[str, Any]) -> dict[str, Any]:
            if row["traffic_pipeline"] not in tables:
                return {"resolved": False, "reason": "no committed exporter output of the pipeline"}
            return pd.resolve_selected(tables[row["traffic_pipeline"]], rows[row["traffic_pipeline"]], row["selected_traffic_id"])

        return resolve

    def frozen_resolver(self, seed: str):
        public = self.env.frozen / "in/r3analysis/public_inputs" / self.pool_id[seed]
        tables = {p: {row["traffic_id"]: row for row in pd.read_csv(public / f"traffic_{p}.csv")} for p in pd.PIPELINES}
        rows = {p: self.frozen_table(seed, p).rows for p in pd.PIPELINES}
        return lambda row: pd.resolve_selected(tables[row["traffic_pipeline"]], rows[row["traffic_pipeline"]],
                                               row["selected_traffic_id"])

    @staticmethod
    def witness_rows(rows: list[dict[str, Any]], resolve) -> list[dict[str, Any]]:
        out = []
        for row in rows:
            if row["rule"] != "declared_contract":
                continue
            resolution = resolve(row) if row["decision_class"] == pd.ACCEPTED else None
            for rule, decision in pd.witness_decisions(row, resolution).items():
                identity = resolution["identity"] if resolution and resolution.get("resolved") else None
                out.append({"seed": row["seed"], "arm": row["arm"], "traffic_pipeline": row["traffic_pipeline"],
                            "threat_engine": row["threat_engine"], "event_id": row["event_id"], "witness_rule": rule,
                            "selected_identity": identity, **decision})
        return out

    def decisions(self) -> None:
        self.ctx.set_stage("decisions")
        decision_files, witness_files, public_tables = {}, {}, {}
        missing = []
        for job in self.env.jobs:
            seed = str(job["seed"])
            records = {}
            for pipeline in pd.PIPELINES:
                relative = f"raw/twin/{seed}/{ARM}/{pipeline.lower()}/nfdump_private.psv"
                data = self.committed(relative)
                table = pc.parse_table(data) if data is not None else None
                if table is None or table.malformed:
                    missing.append({"seed": seed, "pipeline": pipeline,
                                    "reason": "no committed exporter output" if table is None else "malformed exporter output"})
                    continue
                records[pipeline] = pd.traffic_table(self.analyzer, self.root / relative, self.pool_id[seed], pipeline)
                target = f"{OUT}/public_inputs/{self.pool_id[seed]}/traffic_{pipeline}.csv"
                pd.write_traffic_csv(self.analyzer, self.root / target, records[pipeline])
                public_tables[target] = self.ctx.record_outputs([target])[target]
            contract = json.loads((self.root / job["contract"]).read_text(encoding="utf-8"))
            rows = pd.decide_pool(self.analyzer, int(seed), ARM, self.events(seed), records, contract)
            self.twin_rows[seed] = rows
            relative = f"{OUT}/decisions/{seed}.json"
            decision_files[relative] = rl.write_new_json(self.root / relative, rows)
            relative = f"{OUT}/witness_decisions/{seed}.json"
            witness_files[relative] = rl.write_new_json(self.root / relative, self.witness_rows(rows, self.twin_resolver(seed)))
        hash_file = f"{OUT}/decision_hashes.json"
        hash_sha = rl.write_new_json(self.root / hash_file, {
            "arm": ARM, "files": decision_files, "witness_files": witness_files, "public_traffic_tables": public_tables,
            "threat_tables_used": self.threat_source, "missing_pipelines": missing,
            "note": "written before any truth file of a twin pool is read (0.3 (ii), 6.8, S9)"})
        self.ctx.update_manifest(lambda data: (data.setdefault("decision_files_sha256", {}).update(decision_files),
                                               data.setdefault("witness_decision_files_sha256", {}).update(witness_files),
                                               data.setdefault("decision_hash_files", {}).update({hash_file: hash_sha})))
        self.ctx.record_outputs([hash_file, *decision_files, *witness_files])
        self.gate.open_after_hashes(sorted(decision_files), [hash_file])
        self.summary["decisions"] = {"decision_files": len(decision_files), "missing_pipelines": len(missing),
                                     "rows": sum(len(rows) for rows in self.twin_rows.values())}

    # ---- 2.6: record comparison (after the gate; needs the provisional E2 replay assessment) ---------------------
    def e2_replay_provisional(self) -> dict[str, Any]:
        """3.4: the provisional assessment of the E2 replay control, recomputed from the E2 run folder's committed
        replay outputs in all 288 units. It reads no terminal status and admits nothing."""
        root = self.env.e2_root
        if root is None or not (root / "RUN_MANIFEST.json").is_file():
            return {"assessed": False, "all_units_identical": False, "reason": "no E2 run folder with a run manifest"}
        recorded = rl.read_json(root / "RUN_MANIFEST.json").get("outputs_sha256", {})
        locked = {row["path"]: row["sha256"] for row in self.env.locked_manifest()["frozen_psv"]}
        failing, units = [], 0
        for job in self.env.all_jobs:
            for pipeline in pd.PIPELINES:
                units += 1
                relative = f"raw/replay/{job['seed']}/{job['arm']}/{pipeline.lower()}/nfdump_private.psv"
                frozen_rel = f"in/r3run/raw/{job['seed']}/{job['arm']}/{pipeline.lower()}/nfdump_private.psv"
                path = root / relative
                if relative not in recorded or not path.is_file() or rl.sha_file(path) != recorded[relative]:
                    failing.append(relative)
                    continue
                frozen = pc.parse_table((self.env.frozen / frozen_rel).read_bytes())
                if frozen.sha256 != locked[frozen_rel]:
                    raise RuntimeError(f"frozen output {frozen_rel} differs from the locked input manifest (S2)")
                if not pc.compare_tables(frozen, pc.parse_table(path.read_bytes()))["identical"]:
                    failing.append(relative)
        return {"assessed": True, "units": units, "units_identical": units - len(failing), "failing_units": failing[:40],
                "all_units_identical": units == 288 and not failing, "e2_run_folder": root.as_posix(),
                "assessment": "provisional (3.4): selects whether the record comparison of 2.6 is computed; admits nothing"}

    def record_comparison(self) -> None:
        self.ctx.set_stage("record_comparison")
        prerequisite = self.e2_replay_provisional()
        if not prerequisite["all_units_identical"]:
            self.out(f"{OUT}/record_comparison.json", {"computed": False, "prerequisite": prerequisite,
                     "reason": "the provisional assessment of the E2 replay control did not pass in all 288 units; "
                               "the record comparison of 2.6 is not computed (S5)"})
            self.summary["record_comparison"] = {"computed": False}
            return
        support = [float(value) for value in rl.read_json(self.env.config_path)["reuse_gap_support_s"]]
        sessions_all = self.gate.read_json(self.env.frozen / "in/corpus/private/session_manifest.json", "pairs of 2.6")
        pairs, defects = [], []
        for seed in self.seeds:
            sessions = [s for s in sessions_all if str(s["seed"]) == seed and s["arm"] == ARM]
            threat = [s for s in sessions if s["threat"]]
            benign = [s for s in sessions if not s["threat"]]
            twin_tables = {}
            for pipeline in pd.PIPELINES:
                data = self.committed(f"raw/twin/{seed}/{ARM}/{pipeline.lower()}/nfdump_private.psv")
                table = pc.parse_table(data) if data is not None else None
                twin_tables[pipeline] = (table, "missing or differing twin output" if table is None
                                         else "malformed twin output" if table.malformed else None)
            for session in threat:
                key = pd.session_key(session["post"])
                partners = [b for b in benign if pd.session_key(b["post"]) == key]
                gap = session.get("reuse_gap_s")
                base = {"seed": seed, "threat_session_id": session["session_id"], "forward_key": list(key), "reuse_gap_s": gap}
                reason = (f"{len(partners)} benign partners" if len(partners) != 1
                          else "no gap level of the configuration" if gap is None or float(gap) not in support else None)
                for pipeline in pd.PIPELINES:
                    table, table_reason = twin_tables[pipeline]
                    entry = base | {"pipeline": pipeline}
                    frozen_set = pc.select_rows(self.frozen_table(seed, pipeline).rows, key)
                    problem = reason or table_reason or (None if frozen_set else "empty frozen comparison set")
                    if problem:
                        defects.append(entry | {"reason": problem})
                        continue
                    result = pc.classify_sets(frozen_set, pc.select_rows(table.rows, key))
                    pairs.append(entry | {"class": result["class"], "rows_frozen": result["rows_a"], "rows_twin": result["rows_b"],
                                          "differing_fields": result["differing_fields"],
                                          "paired_field_differences": result.get("paired_field_differences", []),
                                          "unmatched_rows_frozen": result.get("unmatched_rows_a", []),
                                          "unmatched_rows_twin": result.get("unmatched_rows_b", []),
                                          "unmatched_row_difference": result.get("unmatched_row_difference", False),
                                          "copy_differences": result.get("copy_differences", [])})
        aggregate = []
        for pipeline in pd.PIPELINES:
            for gap in support:
                level = [p for p in pairs if p["pipeline"] == pipeline and float(p["reuse_gap_s"]) == gap]
                per_pool = Counter(p["seed"] for p in level)
                field_value = [p for p in level if p["class"] == "field_value"]
                fields = Counter(name for p in field_value for name in p["differing_fields"])
                aggregate.append({
                    "pipeline": pipeline, "reuse_gap_s": gap, "pairs_passing_population_check": len(level),
                    "pairs_identical": sum(p["class"] == "identical" for p in level),
                    "pairs_multiplicity_only": sum(p["class"] == "multiplicity_only" for p in level),
                    "pairs_field_value": len(field_value),
                    "field_value_pairs_per_differing_field": {name: fields[name] for name in pc.FIELDS if fields[name]},
                    "field_value_pairs_with_unmatched_rows": sum(p["unmatched_row_difference"] for p in field_value),
                    "complete": len(self.seeds) == 12 and all(per_pool[seed] == 6 for seed in self.seeds)})
        self.out(f"{OUT}/record_comparison.json", {
            "computed": True, "prerequisite": prerequisite, "fields_compared": list(pc.FIELDS),
            "format_string": pc.FORMAT_STRING, "reference": "frozen rows of the same pool and pipeline (2.6)",
            "aggregate": aggregate, "structural_defects": defects, "pairs": pairs})
        self.summary["record_comparison"] = {"computed": True, "pairs": len(pairs), "structural_defects": len(defects),
                                             "classes": dict(Counter(p["class"] for p in pairs))}

    # ---- 2.7: decision comparison with the frozen decisions ----------------------------------------------------
    def load_frozen_decisions(self) -> None:
        self.frozen_rows: dict[str, list[dict[str, Any]]] = defaultdict(list)
        rows = self.gate.read_json(self.env.frozen / "in/r3analysis/private/decision_rows.json", "frozen decisions of 2.7")
        for row in rows:
            if row["arm"] == ARM and str(row["seed"]) in self.pool_id:
                self.frozen_rows[str(row["seed"])].append(row)

    def decision_comparison(self) -> None:
        self.ctx.set_stage("decision_comparison")
        self.load_frozen_decisions()
        units, defects, witness_units, witness_defects = [], [], [], []
        for seed in self.seeds:
            frozen_eight = [eight(row) for row in self.frozen_rows[seed]]
            resolve_twin, resolve_frozen = self.twin_resolver(seed), self.frozen_resolver(seed)
            result = pd.compare_decisions(self.twin_rows[seed], frozen_eight, resolve_twin, resolve_frozen)
            units += result["units"]
            defects += result["defects"]
            bad = {(d["traffic_pipeline"], d["threat_engine"], d["event_id"]) for d in result["defects"]
                   if d["rule"] == "declared_contract"}
            twin_w = {(w["traffic_pipeline"], w["threat_engine"], w["event_id"], w["witness_rule"]): w
                      for w in self.witness_rows(self.twin_rows[seed], resolve_twin)}
            frozen_w = {(w["traffic_pipeline"], w["threat_engine"], w["event_id"], w["witness_rule"]): w
                        for w in self.witness_rows(frozen_eight, resolve_frozen)}
            for key in sorted(set(twin_w) | set(frozen_w)):
                base = {"seed": int(seed), "traffic_pipeline": key[0], "threat_engine": key[1], "event_id": key[2],
                        "witness_rule": key[3], "post_hoc": True}
                a, b = twin_w.get(key), frozen_w.get(key)
                if a is None or b is None or key[:3] in bad or a["witness_class"] is None or b["witness_class"] is None:
                    witness_defects.append(base | {"reason": "its declared-contract unit failed the population check or a "
                                                             "field that the rule reads failed the format check"})
                    continue
                equal = a["witness_class"] == b["witness_class"] and (
                    a["selected_identity"] == b["selected_identity"] if a["witness_class"] == pd.ACCEPTED
                    else a.get("carried_class") == b.get("carried_class") if a["witness_class"] == "not_applicable" else True)
                witness_units.append(base | {"twin_class": a["witness_class"], "frozen_class": b["witness_class"],
                                             "twin_carried": a.get("carried_class"), "frozen_carried": b.get("carried_class"),
                                             "equal": equal})
        expected = 24 * len(self.seeds)
        scopes = []
        for rule in pd.RULES:
            for engine in pd.ENGINES:
                for pipeline in pd.PIPELINES:
                    mine = [u for u in units if (u["rule"], u["threat_engine"], u["traffic_pipeline"]) == (rule, engine, pipeline)]
                    flawed = [d for d in defects if (d["rule"], d["threat_engine"], d["traffic_pipeline"]) == (rule, engine, pipeline)]
                    scopes.append({"rule": rule, "threat_engine": engine, "traffic_pipeline": pipeline, "units_passing": len(mine),
                                   "units_equal": sum(u["equal"] for u in mine), "units_differing": sum(not u["equal"] for u in mine),
                                   "structural_defects": len(flawed), "complete": len(mine) == expected and not flawed and expected == 288})
        witness_scopes = []
        for rule in pd.WITNESS_RULES:
            for engine in pd.ENGINES:
                for pipeline in pd.PIPELINES:
                    mine = [u for u in witness_units if (u["witness_rule"], u["threat_engine"], u["traffic_pipeline"]) == (rule, engine, pipeline)]
                    flawed = [d for d in witness_defects if (d["witness_rule"], d["threat_engine"], d["traffic_pipeline"]) == (rule, engine, pipeline)]
                    witness_scopes.append({"witness_rule": rule, "post_hoc": True, "threat_engine": engine, "traffic_pipeline": pipeline,
                                           "units_passing": len(mine), "units_equal": sum(u["equal"] for u in mine),
                                           "units_differing": sum(not u["equal"] for u in mine),
                                           "classes_twin": dict(Counter(u["twin_class"] for u in mine)),
                                           "classes_frozen": dict(Counter(u["frozen_class"] for u in mine)),
                                           "structural_defects": len(flawed), "complete": len(mine) == expected and not flawed and expected == 288})
        self.out(f"{OUT}/decision_comparison.json", {
            "threat_tables_used": self.threat_source, "four_rules": scopes, "witness_rules": witness_scopes,
            "structural_defects": defects, "witness_structural_defects": witness_defects,
            "differing_units": [u for u in units if not u["equal"]],
            "differing_witness_units": [u for u in witness_units if not u["equal"]]})
        self.summary["decision_comparison"] = {"units": len(units), "units_equal": sum(u["equal"] for u in units),
                                               "structural_defects": len(defects), "witness_units": len(witness_units),
                                               "witness_units_equal": sum(u["equal"] for u in witness_units),
                                               "witness_structural_defects": len(witness_defects)}

    # ---- 2.7: exact truth labels, two separately identified tables ---------------------------------------------
    def truth_labels(self) -> None:
        self.ctx.set_stage("truth_labels")
        twin_manifest = self.gate.read_json(self.root / "private" / "twin_session_manifest.json", "twin sessions")
        twin_ledger = self.gate.read_json(self.root / "private" / "twin_packet_ledger.json", "twin packet ledger")
        frozen_manifest = self.gate.read_json(self.env.frozen / "in/corpus/private/session_manifest.json", "frozen sessions")
        frozen_ledger = self.gate.read_json(self.env.frozen / "in/corpus/private/packet_ledger.json", "frozen packet ledger")
        twin_pools, frozen_pools, differences = [], [], Counter()
        for job in self.env.jobs:
            seed = str(job["seed"])
            frozen = self.frozen_rows[seed]
            intended = {(row["threat_engine"], row["event_id"]): row["nonce"] for row in frozen}
            frozen_eight = [eight(row) for row in frozen]
            history = {pd.unit_key(e): row["outcome"] for e, row in zip(frozen_eight, frozen)}
            twin_sessions = [{"session_id": s["twin_session_id"], "nonce": s["nonce"], "key": pd.session_key(s["flow"])}
                             for s in twin_manifest if str(s["seed"]) == seed]
            twin_packets = pd.session_packets([r for r in twin_ledger if str(r["seed"]) == seed],
                                              self.gate.read_bytes(self.root / job["traffic_pcap"], "twin capture times"))
            frozen_sessions = [{"session_id": s["session_id"], "nonce": s["nonce"], "key": pd.session_key(s["post"])}
                               for s in frozen_manifest if str(s["seed"]) == seed and s["arm"] == ARM]
            frozen_packets = pd.session_packets(
                [r for r in frozen_ledger if str(r["seed"]) == seed and r["arm"] == ARM and r["surface"] == "traffic"],
                self.gate.read_bytes(self.env.frozen / "in/corpus" / job["traffic_pcap"], "frozen capture times"))
            twin_table = pd.label_table(self.twin_rows[seed], self.twin_resolver(seed), twin_sessions, twin_packets, intended, "twin")
            frozen_table = pd.label_table(frozen_eight, self.frozen_resolver(seed), frozen_sessions, frozen_packets, intended,
                                          "frozen", history)
            twin_pools.append({"seed": seed, **twin_table})
            frozen_pools.append({"seed": seed, **frozen_table})
            labels_twin = {pd.unit_key(row): row["exact_label"] for row in twin_table["rows"]}
            for row in frozen_table["rows"]:
                differences[(row["rule"], row["exact_label"], labels_twin.get(pd.unit_key(row), "no twin unit"))] += 1
                if row["exact_label"] != row["frozen_engine_label"] and row["decision_class"] == pd.ACCEPTED:
                    differences[("arithmetic difference: frozen-engine against exact label", row["frozen_engine_label"], row["exact_label"])] += 1
        note = ("exact labels (0.7): one exact membership implementation wrote both tables; a label difference is "
                "attributed to the twin construction only between these two tables")
        self.out(f"{OUT}/exact_labels_twin.json", {"table": "twin decisions on the twin ledger and the twin exporter outputs",
                                                   "note": note, "pools": twin_pools})
        self.out(f"{OUT}/exact_labels_frozen.json", {"table": "frozen decisions on the frozen ledger and the frozen exporter "
                                                     "outputs; frozen-engine labels beside them as history", "note": note,
                                                     "pools": frozen_pools})
        self.out(f"{OUT}/exact_label_crosstab.json", {
            "note": "rule, exact label in the frozen pool, exact label in the twin pool, number of units; descriptive",
            "cells": [{"rule": rule, "frozen": frozen, "twin": twin_label, "n": n}
                      for (rule, frozen, twin_label), n in sorted(differences.items(), key=lambda item: str(item[0]))],
            "truth_reads_after_hash": self.gate.reads, "truth_read_violations": self.gate.violations})
        self.summary["truth_labels"] = {"twin_rows": sum(len(pool["rows"]) for pool in twin_pools),
                                        "frozen_rows": sum(len(pool["rows"]) for pool in frozen_pools),
                                        "label_defects": sum(len(pool["defects"]) for pool in twin_pools + frozen_pools),
                                        "truth_read_violations": len(self.gate.violations)}

    def results_summary(self) -> None:
        self.ctx.set_stage("summary")
        lines = ["# E1 attempt summary (counts only)", "",
                 f"Run {self.ctx.run_id}, attempt {self.ctx.attempt_id}, written {rl.now_iso()} on {self.ctx.host}.",
                 "No outcome label of protocol 0.5 is assigned in this folder (6.7). Every figure below is provisional",
                 "until the attempt's terminal status and E1's replay prerequisite (2.9, 3.4) are checked.",
                 "The witness rules are post hoc rules of the audit (2.7).", ""]
        for key, value in self.summary.items():
            lines.append(f"- {key}: " + json.dumps(value, sort_keys=True))
        path = self.root / OUT / "RESULTS_SUMMARY.md"
        if path.exists():
            raise FileExistsError(path)
        rl.write_bytes_atomic(path, ("\n".join(lines) + "\n").encode("utf-8"))
        self.ctx.record_outputs([f"{OUT}/RESULTS_SUMMARY.md"])

    def execute(self) -> None:
        self.generator_tests_and_generation()
        self.engines()
        self.determinism_control()
        self.decisions()
        self.record_comparison()
        self.decision_comparison()
        self.truth_labels()
        if (self.root / COMMAND_RECORD).is_file():
            digest = self.ctx.record_outputs([COMMAND_RECORD])[COMMAND_RECORD]
            self.ctx.update_manifest(lambda data: data["command_record"].update(sha256=digest))
        self.results_summary()


def cmd_run(env: Env) -> int:
    args = env.args
    manifest_path = env.out_root / "RUN_MANIFEST.json"
    if not manifest_path.is_file():
        raise rl.Refusal("no planned run manifest: run `init` and the 6.9 preflights first")
    manifest = rl.read_json(manifest_path)
    if manifest.get("status") != "planned" or manifest.get("attempt_id") != args.attempt_id or manifest.get("finalized"):
        raise rl.Refusal(f"the run manifest is not a planned manifest of attempt {args.attempt_id}: "
                         f"status={manifest.get('status')}, attempt_id={manifest.get('attempt_id')}")
    if manifest.get("command") != env.launch_command():
        raise rl.Refusal("this launch differs from the command recorded in the planned manifest; the preflights "
                         "checked that command")
    if manifest.get("code_snapshot") != rl.code_snapshot(env.code_dir):
        raise rl.Refusal("src/ changed after `init`: the planned manifest no longer describes this code")
    # 6.9: a binding launch needs a passing preflight record of this unchanged manifest (development: on request only);
    # added 2026-11-17 20:20 +03:00
    preflight = None
    if not env.dev or os.environ.get("PKGB_DEV_REQUIRE_PREFLIGHT"):
        preflight = rl.require_preflight(env.out_root, manifest_path, args.attempt_id, binding=not env.dev)
    lock = subprocess.run([sys.executable, str(env.central / "<protocol-lock-tool>"), "verify", str(env.project),
                           "--change-id", rl.CHANGE_ID, "--protocol", rl.PROTOCOL_REL],
                          capture_output=True, text=True, encoding="utf-8", errors="replace", timeout=600)
    if lock.returncode != 0 or rl.sha_file(env.project / rl.PROTOCOL_REL) != rl.PROTOCOL_SHA256:
        print(json.dumps({"exit_code": EXIT_S1, "stop_rule": "S1", "lock_rc": lock.returncode, "tail": lock.stdout[-400:]}))
        return EXIT_S1
    locked = env.locked_inputs()
    differing = [rel for rel, digest in locked.items()
                 if not (env.frozen / rel).is_file() or rl.sha_file(env.frozen / rel) != digest]
    frozen_code = {twin.GENERATOR_REL: twin.GENERATOR_SHA256, twin.CONFIG_REL: twin.CONFIG_SHA256,
                   pd.ANALYZER_REL: pd.ANALYZER_SHA256}
    differing += [rel for rel, digest in frozen_code.items() if rl.sha_file(env.frozen / rel) != digest]
    if differing or len(locked) != 4 * len(env.jobs):
        print(json.dumps({"exit_code": EXIT_S2, "stop_rule": "S2", "differing_inputs": differing[:10]}))
        return EXIT_S2
    runtime_limits = dict(env.limits)
    if env.dev and os.environ.get("PKGB_DEV_CEILING_S"):  # development only: exercises the S8 path end to end
        runtime_limits["whole_run_ceiling_s"] = int(os.environ["PKGB_DEV_CEILING_S"])
    ctx = rl.RunContext(env.out_root, env.run_id, args.attempt_id, runtime_limits)
    if ctx.free_bytes() < env.limits["min_free_bytes"]:
        raise rl.Refusal(f"{ctx.free_bytes()} bytes free, fewer than {env.limits['min_free_bytes']} (6.10)")
    attempt = Attempt(env, ctx)
    ctx.update_manifest(lambda data: data.update(status="running", started_at=ctx.started_at,
                                                 lock_verify={"rc": lock.returncode}, inputs_verified=len(locked) + 3,
                                                 preflight_record=preflight))
    ctx.log(f"attempt {args.attempt_id} begins on {ctx.host}; {env.invocations} invocations; dev={env.dev}")

    def terminated(_signum: int, _frame: Any) -> None:
        raise KeyboardInterrupt("terminated by signal")

    signal.signal(signal.SIGTERM, terminated)
    try:
        attempt.execute()
    except rl.ControlledStop as stop:
        ctx.finalize("CONTROLLED_STOP", rl.EXIT_CONTROLLED_STOP, stop_rule=stop.stop_rule, error=stop.reason)
        return rl.EXIT_CONTROLLED_STOP
    except rl.TruthReadBeforeHash as exc:  # S9: the arm's decisions are void for comparison; reported as such
        ctx.finalize("FAILED", rl.EXIT_FAILED, stop_rule="S9", error=f"truth read before the decision hashes: {exc}"[:800])
        return rl.EXIT_FAILED
    except BaseException as exc:  # a failure is recorded and preserved, never hidden (7.3)
        ctx.finalize("FAILED", rl.EXIT_FAILED, error=f"{type(exc).__name__}: {exc}"[:800])
        return rl.EXIT_FAILED
    ctx.finalize("COMPLETED", rl.EXIT_COMPLETED, extra={"attempt_summary": attempt.summary})
    return rl.EXIT_COMPLETED


def cmd_archive(env: Env) -> int:
    """7.3: an attempt is preserved under attempts/<attempt id>/ with its generated inputs; nothing is deleted."""
    manifest_path = env.out_root / "RUN_MANIFEST.json"
    if not manifest_path.is_file():
        raise rl.Refusal("there is no attempt to archive")
    manifest = rl.read_json(manifest_path)
    attempt_id = manifest.get("attempt_id")
    if attempt_id != env.args.attempt_id:
        raise rl.Refusal(f"the run folder holds attempt {attempt_id!r}, not {env.args.attempt_id!r}")
    target = env.out_root / "attempts" / attempt_id
    if target.exists():
        raise rl.Refusal(f"{target} exists: nothing is overwritten")
    target.mkdir(parents=True)
    moved = []
    for name in ("RUN_MANIFEST.json", "raw", "out", "logs", *GENERATED):
        if (env.out_root / name).exists():
            (target / name).parent.mkdir(parents=True, exist_ok=True)
            shutil.move(str(env.out_root / name), str(target / name))
            moved.append(name)
    rl.write_new_json(target / "ARCHIVED.json", {"attempt_id": attempt_id, "archived_at": rl.now_iso(), "moved": moved,
                                                 "manifest_status": manifest.get("status"),
                                                 "note": "preserved as recovery evidence only (protocol 7.3)"})
    print(json.dumps({"archived": str(target), "moved": moved}))
    return 0


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="E1 run controller of the package B run stage (protocol v10, section 2).")
    parser.add_argument("command", choices=["init", "run", "archive-attempt"])
    parser.add_argument("--attempt-id", required=True)
    parser.add_argument("--run-folder")
    parser.add_argument("--project")
    parser.add_argument("--central")
    parser.add_argument("--r3env")
    parser.add_argument("--e2-run-folder", help="the E2 run folder whose committed replay outputs give the provisional "
                                                "assessment of 3.4 (binding default: the sibling E2 run folder)")
    parser.add_argument("--freeze-contract", help="project-relative stage freeze contract (binding init)")
    parser.add_argument("--dev", action="store_true")
    parser.add_argument("--dev-root")
    parser.add_argument("--docker")
    parser.add_argument("--dev-seeds", help="development only: seed,seed")
    parser.add_argument("--no-timeout-wrapper", action="store_true")
    rl.add_limit_arguments(parser)
    args = parser.parse_args(argv)
    try:
        env = Env(args)
        return {"init": cmd_init, "run": cmd_run, "archive-attempt": cmd_archive}[args.command](env)
    except rl.Refusal as refusal:
        print(json.dumps({"exit_code": rl.EXIT_REFUSED, "refused": str(refusal)}))
        return rl.EXIT_REFUSED


if __name__ == "__main__":
    raise SystemExit(main())
