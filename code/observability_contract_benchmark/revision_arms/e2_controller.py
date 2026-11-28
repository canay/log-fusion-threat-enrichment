"""E2 controller: default-profile re-export of the 144 frozen traffic captures with the replay control
(MC-20261115-R1-PACKAGE-B, locked protocol v10: 3.1-3.6, 6.7-6.10, 7.1, 7.3, 7.5).




Fixed path of one attempt (7.1), in this order and never reordered:
  fixtures   the comparator fixtures X-1 to X-6 of 3.4, before the comparison code reads any real output
  replay     288 units with the frozen arm-specific profiles (144 x F1, then 144 x F2, as the frozen harness ordered)
  replay_assessment   PROVISIONAL: each committed replay output against its frozen rows by the rule of 3.5; a unit
             without a committed output fails; this only selects the continuation or the branch of S5 and admits nothing
  default    288 units with the default profile (3.2), only after a passing provisional assessment
  default_comparison  PROVISIONAL: computed only when every default invocation passed the argument check, every unit
             has exactly one default invocation and every default output is present with its recorded SHA-256
  secondary  3.6, only when the provisional default comparison finds a differing unit, on exactly those pools:
             decisions from public inputs, hashed and recorded in the run manifest BEFORE any truth file is read,
             then the two exact-label tables
  finalize   outputs, run manifest and terminal status
The controller assigns NO outcome label (6.7): it writes counts and tables. Readings are assigned after the attempt
is finalized, outside this folder, from what is then admitted (7.1).

Subcommands: init (writes the planned run manifest that the 6.9 preflights inspect), run, archive-attempt.
Order of a binding attempt: init, then src/preflight_pkgb.py, then run; `run` refuses without a passing preflight
record of the unchanged planned manifest (added 2026-11-17 20:20 +03:00, same tool, model and operation).
A development run (--dev) writes outside the run folder, uses a stand-in docker command and is never evidence.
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
from collections import Counter, defaultdict
from pathlib import Path
from typing import Any

sys.path.insert(0, str(Path(__file__).resolve().parent))

import pkgb_compare as pc  # noqa: E402
import pkgb_decisions as pd  # noqa: E402
import pkgb_runlib as rl  # noqa: E402

RUN_ID = "default_profile_arm"
JOBS_SHA256 = "50828A5864CBA83E755ED77BC156A67238E1EB51849A90BB35EBD7B442A6A91D"
INPUT_MANIFEST_REL = "<audit-records>/package_b_protocol/protocol_drafts/out/input_manifest_pcap_psv.json"
INPUT_MANIFEST_SHA256 = "33071ACC94DD1F066A85203F423723AAEBA09E2F7115477A3D0C16E7300AB12E"
FIXTURE_REL = "in/r3run/raw/20260901/reuse_gap/f1/nfdump_private.psv"
COMMAND_RECORD = "logs/command_record.jsonl"
PIPELINES = ("F1", "F2")
EXIT_S1, EXIT_S2 = 10, 20
REMOTE_ROOT = "<project>"


class Env:
    """Paths, frozen inputs and limits of one invocation of this controller."""

    def __init__(self, args: argparse.Namespace) -> None:
        self.args = args
        self.dev = bool(args.dev)
        self.code_dir = Path(__file__).resolve().parent
        self.run_folder = Path(args.run_folder).resolve() if args.run_folder else self.code_dir.parent
        self.project = Path(args.project).resolve() if args.project else self.run_folder.parents[1]
        self.central = (Path(args.central).resolve() if args.central
                        else self.project.parents[2] / "<authors-workflow>" / "pipeline" / "tools")
        self.frozen = self.project / rl.FROZEN_RUN_REL
        if self.dev:
            if not args.dev_root:
                raise rl.Refusal("--dev needs --dev-root, a folder outside the project")
            self.out_root = Path(args.dev_root).resolve()
            if self.project in self.out_root.parents or self.out_root == self.project:
                raise rl.Refusal("a development run writes outside the project")
        else:
            if args.dev_root or args.docker or args.dev_jobs or args.no_timeout_wrapper:
                raise rl.Refusal("--dev-root, --docker, --dev-jobs and --no-timeout-wrapper need --dev")
            self.out_root = self.run_folder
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
        jobs = json.loads(jobs_path.read_text(encoding="utf-8"))
        if rl.job_plan_text(jobs).encode("utf-8") != (self.r3env / "attempt22" / "job_plan.tsv").read_bytes():
            raise rl.Refusal("the job plan built from jobs.json differs from the frozen run's job_plan.tsv")
        if len(jobs) != 144:
            raise rl.Refusal(f"{len(jobs)} jobs, expected 144 (3.1)")
        if self.dev and args.dev_jobs:
            wanted = [tuple(item.split(":")) for item in args.dev_jobs.split(",")]
            jobs = [job for job in jobs if (str(job["seed"]), job["arm"]) in wanted]
            if len(jobs) != len(wanted):
                raise rl.Refusal("--dev-jobs names a pool that the frozen job list does not hold")
        self.jobs = jobs
        self.units = 2 * len(jobs)

    def images(self) -> dict[str, str]:
        if self.dev:
            return {"F1": "sha256:dev-f1", "F2": "sha256:dev-f2"}
        found = rl.load_step0_images(self.run_folder, "e2")
        return {"F1": found["F1"], "F2": found["F2"]}

    def launch_command(self) -> str:
        """The canonical text of the `run` launch; `init` records it and `run` refuses to start under another one."""
        parts = ["python3", f"<runs>/{RUN_ID}/src/e2_controller.py", "run", "--attempt-id", self.args.attempt_id,
                 *rl.limit_flags(self.limits)]
        if self.dev:
            parts += ["--dev", "--dev-root", self.out_root.as_posix(), "--docker", self.args.docker or "docker"]
            if self.args.dev_jobs:
                parts += ["--dev-jobs", self.args.dev_jobs]
            if self.args.no_timeout_wrapper:
                parts.append("--no-timeout-wrapper")
        return " ".join(shlex.quote(part) for part in parts)

    def frozen_psv(self, seed: str, arm: str, pipeline: str) -> Path:
        return self.frozen / "in/r3run/raw" / seed / arm / pipeline.lower() / "nfdump_private.psv"

    def locked_inputs(self) -> dict[str, str]:
        """Path (relative to the frozen run folder) -> SHA-256 of the locked input manifest (6.5)."""
        manifest_path = self.project / INPUT_MANIFEST_REL
        if rl.sha_file(manifest_path) != INPUT_MANIFEST_SHA256:
            raise rl.Refusal("the locked input manifest differs from 6.5 (S2)")
        manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
        wanted = {(str(job["seed"]), job["arm"]) for job in self.jobs}
        table = {row["path"]: row["sha256"] for row in manifest["pcaps"]
                 if row["surface"] == "traffic" and (str(row["seed"]), row["arm"]) in wanted}
        table.update({row["path"]: row["sha256"] for row in manifest["frozen_psv"]
                      if (str(row["seed"]), row["arm"]) in wanted})
        return table


def durability_fields(env: Env) -> dict[str, str]:
    return rl.durability_block({
        "atomic_unit": "one exporter invocation: variant (replay or default), seed, arm, pipeline (protocol 6.8)",
        "planned_unit_count": f"{env.units} replay units, then {env.units} default-profile units only after a passing "
                              "provisional replay assessment; the secondary analysis of 3.6 covers 0 to "
                              f"{len(env.jobs)} pools and has no exporter invocation",
        "checkpoint_path_and_schema": "raw/<variant>/<seed>/<arm>/<f1|f2>/ committed by rename, each output with its "
                                      "SHA-256 under outputs_sha256 of RUN_MANIFEST.json; one line per invocation in "
                                      "logs/command_record.jsonl",
        "interruption_smoke_evidence": "src/test_pkgb_runlib.py (a failed unit keeps its partial folder and is not "
                                       "recorded; the whole-run ceiling interrupts a unit; a controlled stop writes no "
                                       "completion marker) and src/test_e2_controller.py (an interrupted attempt is "
                                       "preserved and a relaunch is refused until it is archived)",
        "eta_basis_and_margin": "576 exporter invocations at most; the frozen run finished its 576 invocations, 288 of "
                                "them Suricata, inside the same 10,800 s ceiling; no shorter estimate is asserted",
        "raw_output_contract": "raw/<variant>/<seed>/<arm>/<f1|f2>/nfdump_private.psv (F2 also softflowd.log and "
                               "nfcapd.log), recorded with SHA-256 at commit; a failed unit keeps <name>.partial",
        "aggregate_script_and_inputs": "the comparison stages of src/e2_controller.py with src/pkgb_compare.py read "
                                       "only the committed outputs and the frozen psv files and can be recomputed "
                                       "from them",
        "decision_artifact_path_and_criterion_schema": "out/replay_control_provisional.json and "
                                                       "out/default_comparison_provisional.json: per unit committed, "
                                                       "identical, differing pairs with their fields, rows only in one "
                                                       "table; when 3.6 is triggered, out/<arm>/decisions/<seed>.json "
                                                       "hashed in out/<arm>/decision_hashes.json before any truth read",
        "decision_discriminator_statistics_persisted": "for every unit, identical or not: matched identical rows, "
                                                       "differing pairs with fields, rows only in the frozen output and "
                                                       "rows only in the other output",
        "predecessor_terminal_status_poll_rule": "not_applicable: E2 has no predecessor run; step 0 is a recorded "
                                                 "precondition read from step0/STEP0_RECORD.json",
    })


# ------------------------------------------------------------------------------------------------------- init
def cmd_init(env: Env) -> int:
    args = env.args
    if not env.dev and not args.freeze_contract:
        raise rl.Refusal("a binding manifest names its stage freeze contract (--freeze-contract, project-relative)")
    images = env.images()
    env.out_root.mkdir(parents=True, exist_ok=True)
    for name in ("raw", "out", "logs"):
        if (env.out_root / name).exists():
            raise rl.Refusal(f"{env.out_root / name} exists: archive the earlier attempt first (7.3)")
    run_kind = "smoke" if env.dev else "canonical"
    rl.create_manifest(env.out_root, env.project, env.central, env.run_id, run_kind,
                       None if env.dev else args.freeze_contract)
    manifest_path = env.out_root / "RUN_MANIFEST.json"
    manifest = rl.read_json(manifest_path)
    protocol_sha = rl.sha_file(env.project / rl.PROTOCOL_REL)
    if protocol_sha != rl.PROTOCOL_SHA256:
        raise rl.Refusal("the live protocol differs from the locked version 10 (S1)")
    manifest.update({
        "attempt_id": args.attempt_id,
        "status": "planned",
        "finalized": False,
        "arm": "E2",
        "change_id": rl.CHANGE_ID,
        "operation_id": rl.OPERATION_ID,
        "protocol": {"path": rl.PROTOCOL_REL, "locked_copy": rl.PROTOCOL_LOCKED_REL, "sha256": protocol_sha},
        "run_kind": ("smoke development run of the E2 controller with a stand-in docker command; not evidence" if env.dev
                     else "canonical preregistered E2 default-profile re-export with the replay control (R1 revision)"),
        "command": env.launch_command(),
        "script": "src/e2_controller.py",
        "config": f"{rl.FROZEN_RUN_REL}/in/r3pkg/configs/full_r3_execution_relaunch2.json",
        "hyperparameters": dict(env.limits) | {
            "default_profile_nfpcapd_e": "intended absence (protocol 3.2): the default profile removes nfpcapd's -e "
                                         "<active>,<inactive>; it is not an unpassed parameter",
            "default_profile_softflowd_t": "intended absence (protocol 3.2): the default profile removes softflowd's "
                                           "-t <spec>; it is not an unpassed parameter",
            "replay_profiles": "the frozen arm-specific values of jobs.json, read per unit from the frozen job list",
        },
        "dataset": "the 144 frozen traffic captures of full_r3 (protocol 3.1)",
        "seed": "20260901-20260912, 144 pools; no new PRNG seed (6.4)",
        "host_label": "vps",
        "local_run_folder": f"<runs>/{RUN_ID}/",
        "remote_run_folder": f"{REMOTE_ROOT}/<runs>/{RUN_ID}",
        "working_directory": env.project.as_posix(),
        "inputs": {
            "jobs_sha256": JOBS_SHA256,
            "locked_input_manifest": {"path": INPUT_MANIFEST_REL, "sha256": INPUT_MANIFEST_SHA256},
            "harness": {"path": env.harness.path.as_posix(), "sha256": env.harness.sha256},
            "r3env_receipt_sha256": _sha_or_none(env.r3env / "R3ENV_EXTRACTION_RECEIPT.json"),
            "step0_record_sha256": _sha_or_none(env.run_folder / "step0" / "STEP0_RECORD.json") if not env.dev else None,
            "fixture_table": FIXTURE_REL,
        },
        "images": images,
        "planned_unit_count": {"fixtures": 6, "replay": env.units, "default": env.units},
        "atomic_unit": "one exporter invocation (variant, seed, arm, pipeline)",
        "durability_preflight": durability_fields(env),
        "code_snapshot": rl.code_snapshot(env.code_dir),
        "terminal_status_paths": "logs/terminal_status.json, logs/RUN_COMPLETE",
        "command_record": {"path": COMMAND_RECORD, "format": "JSON lines, one object per exporter invocation with "
                           "variant, seed, arm, pipeline, command_line (the text given to sh -lc) and argument_check"},
        "partial_result_promotion_policy": "prohibited",
    })
    rl.write_json_atomic(manifest_path, manifest)
    print(json.dumps({"manifest": str(manifest_path), "sha256": rl.sha_file(manifest_path), "attempt_id": args.attempt_id,
                      "units": env.units, "command": manifest["command"]}, indent=1))
    return 0


def _sha_or_none(path: Path) -> str | None:
    return rl.sha_file(path) if Path(path).is_file() else None


# -------------------------------------------------------------------------------------------------------- run
class Attempt:
    def __init__(self, env: Env, ctx: rl.RunContext) -> None:
        self.env, self.ctx = env, ctx
        self.images = env.images()
        self.index = 0
        self.locked = env.locked_inputs()
        self.summary: dict[str, Any] = {}

    def out(self, relative: str, value: Any) -> None:
        rl.write_new_json(self.ctx.run_folder / relative, value)
        self.ctx.record_outputs([relative])

    def frozen_table(self, seed: str, arm: str, pipeline: str) -> pc.Table:
        path = self.env.frozen_psv(seed, arm, pipeline)
        table = pc.parse_table(path.read_bytes())
        relative = path.relative_to(self.env.frozen).as_posix()
        if table.sha256 != self.locked[relative]:
            raise RuntimeError(f"frozen output {relative} differs from the locked input manifest (S2)")
        return table

    # ---- 3.4 fixtures --------------------------------------------------------------------------------------
    def fixtures(self) -> None:
        self.ctx.set_stage("fixtures")
        table = pc.parse_table((self.env.frozen / FIXTURE_REL).read_bytes())
        report = pc.run_fixtures(table.rows) | {"fixture_table": FIXTURE_REL, "fixture_table_sha256": table.sha256}
        self.out("out/comparator_fixtures.json", report)
        self.ctx.log(f"comparator fixtures: all_pass={report['all_pass']}")
        if not report["all_pass"]:
            raise RuntimeError("a comparator fixture of 3.4 failed: the comparison code is defective; no real "
                               "comparison output is read before it is fixed and every fixture re-run")

    # ---- exporter stages -----------------------------------------------------------------------------------
    def exporter_stage(self, variant: str, profile: str) -> None:
        self.ctx.set_stage(variant)
        for pipeline in PIPELINES:
            for job in self.env.jobs:
                self.index += 1
                rendered = self.env.harness.render(pipeline, rl.job_variables(job, pipeline), profile)
                spec = rl.UnitSpec(variant, str(job["seed"]), job["arm"], pipeline, rendered, self.images[pipeline],
                                   self.env.frozen / "in/corpus")
                record = rl.run_unit(self.ctx, spec, self.index, self.env.docker_cmd, self.env.timeout_wrapper)
                stop = record.pop("_stop", None)
                record["argument_check"] = rl.argument_check(rendered.script, pipeline)
                with (self.ctx.run_folder / COMMAND_RECORD).open("a", encoding="utf-8", newline="\n") as handle:
                    handle.write(json.dumps(record, sort_keys=True) + "\n")
                    handle.flush()
                    os.fsync(handle.fileno())
                if stop is not None:
                    raise stop

    def command_records(self, variant: str) -> list[dict[str, Any]]:
        path = self.ctx.run_folder / COMMAND_RECORD
        lines = path.read_text(encoding="utf-8").splitlines() if path.is_file() else []
        return [row for row in map(json.loads, lines) if row["variant"] == variant]

    # ---- provisional comparison of one variant with the frozen rows (3.4, 3.5) -------------------------------
    def compare_variant(self, variant: str) -> list[dict[str, Any]]:
        recorded = self.ctx.manifest().get("outputs_sha256", {})
        units = []
        for pipeline in PIPELINES:
            for job in self.env.jobs:
                seed, arm = str(job["seed"]), job["arm"]
                relative = f"raw/{variant}/{seed}/{arm}/{pipeline.lower()}/nfdump_private.psv"
                unit: dict[str, Any] = {"seed": seed, "arm": arm, "pipeline": pipeline, "output": relative}
                path = self.ctx.run_folder / relative
                if relative not in recorded or not path.is_file():
                    unit.update(committed=False, identical=False, reason="no committed output")
                else:
                    data = path.read_bytes()
                    if rl.sha_bytes(data) != recorded[relative]:
                        unit.update(committed=True, identical=False, reason="output differs from its recorded SHA-256")
                    else:
                        result = pc.compare_tables(self.frozen_table(seed, arm, pipeline), pc.parse_table(data))
                        unit.update(committed=True, identical=result["identical"], reason=None,
                                    rows_frozen=result["rows_a"], rows_other=result["rows_b"],
                                    matched_identical_rows=result["matched_identical_rows"],
                                    differing_pairs=result["differing_pairs"], rows_only_in_frozen=result["only_in_a"],
                                    rows_only_in_other=result["only_in_b"],
                                    differing_field_counts=result["differing_field_counts"],
                                    order_equal=result["order_equal"], structural_defect=result["structural_defect"],
                                    malformed_other=result["malformed_b"], output_sha256=result["sha256_b"],
                                    frozen_sha256=result["sha256_a"])
                units.append(unit)
        assert len(units) == self.env.units, "TOOL FAULT: the unit list does not cover the plan"
        return units

    def per_arm(self, units: list[dict[str, Any]], name: str) -> dict[str, Any]:
        """Pool-level counts per arm and pipeline, with the row-level diagnostics kept apart (3.5); also one table
        per arm under out/<arm>/ (6.7)."""
        table = []
        by_arm: dict[str, list[dict[str, Any]]] = defaultdict(list)
        for unit in units:
            by_arm[unit["arm"]].append(unit)
        for arm in sorted(by_arm):
            self.out(f"out/{arm}/{name}.json", by_arm[arm])
            for pipeline in PIPELINES:
                rows = [u for u in by_arm[arm] if u["pipeline"] == pipeline]
                compared = [u for u in rows if u["committed"] and u["reason"] is None]
                fields: Counter = Counter()
                for u in compared:
                    fields.update(u["differing_field_counts"])
                table.append({"arm": arm, "pipeline": pipeline, "units": len(rows),
                              "identical_units": sum(u["identical"] for u in rows),
                              "frozen_rows": sum(u["rows_frozen"] for u in compared),
                              "matched_identical_rows": sum(u["matched_identical_rows"] for u in compared),
                              "differing_pairs": sum(len(u["differing_pairs"]) for u in compared),
                              "rows_only_in_frozen": sum(len(u["rows_only_in_frozen"]) for u in compared),
                              "rows_only_in_other": sum(len(u["rows_only_in_other"]) for u in compared),
                              "differing_fields": dict(fields)})
        return {"per_arm_and_pipeline": table}

    def replay_assessment(self) -> bool:
        self.ctx.set_stage("replay_assessment")
        units = self.compare_variant("replay")
        identical = sum(u["identical"] for u in units)
        report = {"assessment": "provisional (protocol 3.4): it selects the fixed continuation of 7.1 or the branch of "
                                "S5 during the attempt; it reads no terminal status and admits nothing",
                  "units": len(units), "identical_units": identical,
                  "units_without_committed_output": [u["output"] for u in units if not u["committed"]],
                  "units_not_identical": [u["output"] for u in units if u["committed"] and not u["identical"]],
                  "all_units_identical": identical == len(units)} | self.per_arm(units, "replay_comparison")
        self.out("out/replay_control_provisional.json", report)
        self.summary["replay"] = {key: report[key] for key in ("units", "identical_units", "all_units_identical")}
        self.ctx.log(f"provisional replay assessment: {identical} of {len(units)} units identical")
        return report["all_units_identical"]

    def default_comparison(self) -> list[tuple[str, str]]:
        """Returns the differing pools (seed, arm) of the provisional default comparison, empty when none differs
        or when the comparison was not computed."""
        self.ctx.set_stage("default_comparison")
        records = self.command_records("default")
        per_unit = Counter((r["seed"], r["arm"], r["pipeline"]) for r in records)
        expected = [(str(job["seed"]), job["arm"], pipeline) for pipeline in PIPELINES for job in self.env.jobs]
        failed: list[dict[str, Any]] = []
        bad_arguments = [f"{r['seed']}/{r['arm']}/{r['pipeline']}" for r in records
                         if r["argument_check"]["flag_present"] or r["argument_check"]["program_invocations"] != 1]
        if bad_arguments:
            failed.append({"condition": "argument check of 3.2", "units": bad_arguments})
        not_once = [f"{s}/{a}/{p}: {per_unit[(s, a, p)]}" for s, a, p in expected if per_unit[(s, a, p)] != 1]
        if not_once or len(records) != len(expected):
            failed.append({"condition": "exactly one default-profile invocation per unit", "units": not_once})
        units = self.compare_variant("default")
        absent = [u["output"] for u in units if not u["committed"] or u["reason"]]
        if absent:
            failed.append({"condition": "every default-profile output present with its recorded SHA-256", "units": absent})
        report: dict[str, Any] = {
            "assessment": "provisional (protocol 3.4, 3.5): computed during the attempt; it admits nothing",
            "comparison_computed": not failed, "failed_conditions": failed, "units": len(units)}
        differing: list[tuple[str, str]] = []
        if not failed:
            report |= {"identical_units": sum(u["identical"] for u in units),
                       "units_not_identical": [u["output"] for u in units if not u["identical"]]}
            report |= self.per_arm(units, "default_comparison")
            differing = sorted({(u["seed"], u["arm"]) for u in units if not u["identical"]})
            report["differing_pools"] = [f"{seed}/{arm}" for seed, arm in differing]
        self.out("out/default_comparison_provisional.json", report)
        self.summary["default"] = {key: report.get(key) for key in ("comparison_computed", "units", "identical_units")}
        self.summary["default"]["failed_conditions"] = [item["condition"] for item in failed]
        self.ctx.log(f"provisional default comparison: computed={not failed}, differing pools={len(differing)}")
        return differing

    # ---- 3.6 secondary analysis ------------------------------------------------------------------------------
    def secondary(self, pools: list[tuple[str, str]]) -> None:
        self.ctx.set_stage("secondary")
        analyzer = pd.load_analyzer(self.env.frozen)
        jobs = {(str(job["seed"]), job["arm"]): job for job in self.env.jobs}
        decision_files: dict[str, str] = {}
        tables: dict[tuple[str, str], dict[str, Any]] = {}
        by_arm: dict[str, dict[str, str]] = defaultdict(dict)
        for seed, arm in pools:  # public inputs only: default-profile records, frozen threat tables, frozen contract
            job = jobs[(seed, arm)]
            pool_id = str(job["pool_id"])
            public = self.env.frozen / "in/r3analysis/public_inputs" / pool_id
            records, written = {}, {}
            for pipeline in PIPELINES:
                psv = self.ctx.run_folder / f"raw/default/{seed}/{arm}/{pipeline.lower()}/nfdump_private.psv"
                records[pipeline] = pd.traffic_table(analyzer, psv, pool_id, pipeline)
                relative = f"out/{arm}/public_inputs/{pool_id}/traffic_{pipeline}.csv"
                pd.write_traffic_csv(analyzer, self.ctx.run_folder / relative, records[pipeline])
                written[pipeline] = relative
            self.ctx.record_outputs(list(written.values()))
            events = {engine: pd.threat_table_from_csv(public / f"threat_{engine}.csv") for engine in pd.ENGINES}
            contract = json.loads((self.env.frozen / "in/corpus" / job["contract"]).read_text(encoding="utf-8"))
            rows = pd.decide_pool(analyzer, int(seed), arm, events, records, contract)
            relative = f"out/{arm}/decisions/{seed}.json"
            decision_files[relative] = rl.write_new_json(self.ctx.run_folder / relative, rows)
            by_arm[arm][relative] = decision_files[relative]
            tables[(seed, arm)] = {"rows": rows, "pool_id": pool_id, "traffic_csv": written}
        hash_files = {}
        for arm, files in sorted(by_arm.items()):
            relative = f"out/{arm}/decision_hashes.json"
            hash_files[relative] = rl.write_new_json(self.ctx.run_folder / relative, {
                "arm": arm, "files": files, "note": "written before any truth file is read (0.3 (ii), 6.8, S9)"})
        self.ctx.update_manifest(lambda data: (data.setdefault("decision_files_sha256", {}).update(decision_files),
                                               data.setdefault("decision_hash_files", {}).update(hash_files)))
        gate = rl.TruthGate(self.ctx)
        gate.open_after_hashes(sorted(decision_files), sorted(hash_files))
        # ---- from here on truth may be read (S9 satisfied) ----
        frozen_rows = defaultdict(list)
        for row in gate.read_json(self.env.frozen / "in/r3analysis/private/decision_rows.json", "frozen decisions"):
            if (str(row["seed"]), row["arm"]) in tables:
                frozen_rows[(str(row["seed"]), row["arm"])].append(row)
        ledger = gate.read_json(self.env.frozen / "in/corpus/private/packet_ledger.json", "frozen packet ledger")
        sessions_all = gate.read_json(self.env.frozen / "in/corpus/private/session_manifest.json", "frozen sessions")
        differences = []
        for (seed, arm), entry in sorted(tables.items()):
            job = jobs[(seed, arm)]
            sessions = [{"session_id": s["session_id"], "nonce": s["nonce"], "key": pd.session_key(s["post"])}
                        for s in sessions_all if str(s["seed"]) == seed and s["arm"] == arm]
            packets = pd.session_packets(
                [r for r in ledger if str(r["seed"]) == seed and r["arm"] == arm and r["surface"] == "traffic"],
                gate.read_bytes(self.env.frozen / "in/corpus" / job["traffic_pcap"], "capture times"))
            frozen = frozen_rows[(seed, arm)]
            intended = {(r["threat_engine"], r["event_id"]): r["nonce"] for r in frozen}
            frozen_eight = [{"seed": int(r["seed"]), "arm": r["arm"], "traffic_pipeline": r["traffic_pipeline"],
                             "threat_engine": r["threat_engine"], "rule": r["rule"], "event_id": r["event_id"],
                             "decision_class": pd.CANONICAL[r["outcome"]], "selected_traffic_id": r["selected_traffic_id"]}
                            for r in frozen]
            history = {pd.unit_key(e): r["outcome"] for e, r in zip(frozen_eight, frozen)}
            resolvers = {}
            for side, psv_root, csv_of in (
                    ("default", self.ctx.run_folder / "raw/default", lambda p: self.ctx.run_folder / entry["traffic_csv"][p]),
                    ("frozen", self.env.frozen / "in/r3run/raw",
                     lambda p: self.env.frozen / "in/r3analysis/public_inputs" / entry["pool_id"] / f"traffic_{p}.csv")):
                csv_tables = {p: {row["traffic_id"]: row for row in pd.read_csv(csv_of(p))} for p in PIPELINES}
                psv_rows = {p: pc.parse_table((psv_root / seed / arm / p.lower() / "nfdump_private.psv").read_bytes()).rows
                            for p in PIPELINES}
                resolvers[side] = (lambda row, t=csv_tables, r=psv_rows: pd.resolve_selected(
                    t[row["traffic_pipeline"]], r[row["traffic_pipeline"]], row["selected_traffic_id"]))
            default_table = pd.label_table(entry["rows"], resolvers["default"], sessions, packets, intended, "default")
            frozen_table = pd.label_table(frozen_eight, resolvers["frozen"], sessions, packets, intended, "frozen", history)
            comparison = pd.compare_decisions(entry["rows"], frozen_eight, resolvers["default"], resolvers["frozen"])
            labels_default = {pd.unit_key(r): r["exact_label"] for r in default_table["rows"]}
            labels_frozen = {pd.unit_key(r): r["exact_label"] for r in frozen_table["rows"]}
            differences.append({"seed": seed, "arm": arm, "decision_units_equal": comparison["units_equal"],
                                "decision_units_differing": comparison["units_differing"],
                                "structural_defects": comparison["defects"] + default_table["defects"] + frozen_table["defects"],
                                "exact_label_differences": sum(labels_default.get(k) != v for k, v in labels_frozen.items()),
                                "differing_units": [u for u in comparison["units"] if not u["equal"]]})
            entry["default_table"], entry["frozen_table"] = default_table, frozen_table
        for arm in sorted(by_arm):  # the two derived exact-label tables of 3.6, one pair per arm
            pools_of_arm = [key for key in sorted(tables) if key[1] == arm]
            self.out(f"out/{arm}/exact_labels_default.json",
                     {"arm": arm, "pools": [{"seed": s, **tables[(s, a)]["default_table"]} for s, a in pools_of_arm]})
            self.out(f"out/{arm}/exact_labels_frozen.json",
                     {"arm": arm, "pools": [{"seed": s, **tables[(s, a)]["frozen_table"]} for s, a in pools_of_arm]})
        self.out("out/secondary_analysis_provisional.json", {
            "analysis": "provisional execution branch of 3.6 on exactly the differing pools of the provisional default "
                        "comparison; admitted or withheld after finalization",
            "pools": [f"{seed}/{arm}" for seed, arm in pools], "truth_reads_after_hash": gate.reads,
            "truth_read_violations": gate.violations, "differences": differences})
        self.summary["secondary"] = {"pools": len(pools), "truth_read_violations": len(gate.violations)}

    # ---- summary ---------------------------------------------------------------------------------------------
    def results_summary(self) -> None:
        self.ctx.set_stage("summary")
        lines = ["# E2 attempt summary (counts only)", "",
                 f"Run {self.ctx.run_id}, attempt {self.ctx.attempt_id}, written {rl.now_iso()} on {self.ctx.host}.",
                 "No outcome label of protocol 0.5 is assigned in this folder (6.7). Every figure below is provisional",
                 "until the attempt's terminal status is checked and the evidentiary assessment of 3.4 is made.", ""]
        for key, value in self.summary.items():
            lines.append(f"- {key}: " + json.dumps(value, sort_keys=True))
        path = self.ctx.run_folder / "out" / "RESULTS_SUMMARY.md"
        if path.exists():
            raise FileExistsError(path)
        rl.write_bytes_atomic(path, ("\n".join(lines) + "\n").encode("utf-8"))
        self.ctx.record_outputs(["out/RESULTS_SUMMARY.md"])

    def execute(self) -> None:
        self.fixtures()
        self.exporter_stage("replay", "frozen")
        if self.replay_assessment():
            self.exporter_stage("default", "default")
            pools = self.default_comparison()
            if pools:
                self.secondary(pools)
            else:
                self.summary["secondary"] = {"pools": 0}
        else:  # S5 ends E2's path, not the attempt: no default-profile invocation follows
            self.ctx.log("S5: the provisional replay assessment did not pass in every unit; no default-profile "
                         "invocation is made and no exporter run supplies an output")
            self.summary["branch"] = "S5: no default-profile invocation"
        if (self.ctx.run_folder / COMMAND_RECORD).is_file():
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
    # 6.9: a binding launch needs a passing preflight record of this unchanged manifest (development: on request only)
    preflight = None
    if not env.dev or os.environ.get("PKGB_DEV_REQUIRE_PREFLIGHT"):
        preflight = rl.require_preflight(env.out_root, manifest_path, args.attempt_id, binding=not env.dev)
    lock = subprocess.run([sys.executable, str(env.central / "<protocol-lock-tool>"), "verify", str(env.project),
                           "--change-id", rl.CHANGE_ID, "--protocol", rl.PROTOCOL_REL],
                          capture_output=True, text=True, encoding="utf-8", errors="replace", timeout=600)
    if lock.returncode != 0 or rl.sha_file(env.project / rl.PROTOCOL_REL) != rl.PROTOCOL_SHA256:
        print(json.dumps({"exit_code": EXIT_S1, "stop_rule": "S1", "lock_rc": lock.returncode, "tail": lock.stdout[-400:]}))
        return EXIT_S1
    differing = [rel for rel, digest in env.locked_inputs().items()
                 if not (env.frozen / rel).is_file() or rl.sha_file(env.frozen / rel) != digest]
    if differing or len(env.locked_inputs()) != 3 * len(env.jobs):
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
                                                 lock_verify={"rc": lock.returncode}, inputs_verified=len(attempt.locked),
                                                 preflight_record=preflight))
    ctx.log(f"attempt {args.attempt_id} begins on {ctx.host}; {env.units} units per variant; dev={env.dev}")

    def terminated(_signum: int, _frame: Any) -> None:
        raise KeyboardInterrupt("terminated by signal")

    signal.signal(signal.SIGTERM, terminated)
    try:
        attempt.execute()
    except rl.ControlledStop as stop:
        ctx.finalize("CONTROLLED_STOP", rl.EXIT_CONTROLLED_STOP, stop_rule=stop.stop_rule, error=stop.reason)
        return rl.EXIT_CONTROLLED_STOP
    except BaseException as exc:  # a failure is recorded and preserved, never hidden (7.3)
        ctx.finalize("FAILED", rl.EXIT_FAILED, error=f"{type(exc).__name__}: {exc}"[:800])
        return rl.EXIT_FAILED
    ctx.finalize("COMPLETED", rl.EXIT_COMPLETED, extra={"attempt_summary": attempt.summary})
    return rl.EXIT_COMPLETED


def cmd_archive(env: Env) -> int:
    """7.3: a finished or broken attempt is preserved under attempts/<attempt id>/; nothing is deleted."""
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
    for name in ("RUN_MANIFEST.json", "raw", "out", "logs"):
        if (env.out_root / name).exists():
            shutil.move(str(env.out_root / name), str(target / name))
            moved.append(name)
    rl.write_new_json(target / "ARCHIVED.json", {"attempt_id": attempt_id, "archived_at": rl.now_iso(), "moved": moved,
                                                 "manifest_status": manifest.get("status"),
                                                 "note": "preserved as recovery evidence only (protocol 7.3)"})
    print(json.dumps({"archived": str(target), "moved": moved}))
    return 0


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="E2 controller of the package B run stage (protocol v10, section 3).")
    parser.add_argument("command", choices=["init", "run", "archive-attempt"])
    parser.add_argument("--attempt-id", required=True)
    parser.add_argument("--run-folder")
    parser.add_argument("--project")
    parser.add_argument("--central")
    parser.add_argument("--r3env")
    parser.add_argument("--freeze-contract", help="project-relative stage freeze contract (binding init)")
    parser.add_argument("--dev", action="store_true")
    parser.add_argument("--dev-root")
    parser.add_argument("--docker")
    parser.add_argument("--dev-jobs", help="development only: seed:arm,seed:arm")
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
