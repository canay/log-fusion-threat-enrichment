"""Tests of pkgb_runlib.py: the command lines taken from the frozen harness (two methods), the argument check of
3.2, the frozen job plan, the atomic unit commit, the run manifest and terminal status, the ceilings and the truth
gate of S9. No exporter, engine or container runs: units use dev_fake_docker.py.




Run: python <run folder>/src/test_pkgb_runlib.py   (standard library only; exit code 0 means every test passed)
"""

from __future__ import annotations

import argparse
import json
import os
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))

import pkgb_runlib as rl  # noqa: E402

RUN = HERE.parent
PROJECT = HERE.parents[2]
FROZEN = PROJECT / rl.FROZEN_RUN_REL
CENTRAL = PROJECT.parents[2] / "<authors-workflow>" / "pipeline" / "tools"
DEV_R3ENV = PROJECT / "<audit-records>" / "package_b_run" / "W1" / "w1c" / "dev_r3env"
R3ENV = RUN / "inputs" / "r3env" if (RUN / "inputs" / "r3env" / "harness").is_dir() else DEV_R3ENV
HARNESS = R3ENV / "harness" / "run_full_r3_relaunch2_phased.sh"
FAKE = [sys.executable, str(HERE / "dev_fake_docker.py")]
CORPUS = "/work/input_revision10_full_r3_relaunch2/local_full_r3/corpus_revision1/inputs/pcap/20260901/reuse_gap"
RAW = "/work/full_run/attempt22_full_r3_single_revision_relaunch2/raw/20260901/reuse_gap"
FMT = "fmt:%tsr|%ter|%sa|%da|%sp|%dp|%pr|%ipkt|%ibyt|%opkt|%obyt|%fl"


def jobs() -> list[dict]:
    return json.loads((FROZEN / "in/corpus/inputs/jobs.json").read_text(encoding="utf-8"))


def job(seed: int = 20260901, arm: str = "reuse_gap") -> dict:
    return next(row for row in jobs() if int(row["seed"]) == seed and row["arm"] == arm)


def find_bash() -> str | None:
    for candidate in (shutil.which("bash"), "C:/Program Files/Git/bin/bash.exe", "C:/Program Files/Git/usr/bin/bash.exe"):
        if candidate and Path(candidate).is_file():
            try:
                probe = subprocess.run([candidate, "--version"], capture_output=True, text=True, timeout=20)
            except (OSError, subprocess.SubprocessError):
                continue
            if probe.returncode == 0 and "GNU bash" in probe.stdout:
                return candidate
    return None


class HarnessCommands(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.harness = rl.Harness(HARNESS)

    def test_harness_hash_and_job_plan(self) -> None:
        self.assertEqual(self.harness.sha256, rl.HARNESS_SHA256)
        plan = (R3ENV / "attempt22" / "job_plan.tsv").read_bytes()
        self.assertEqual(rl.job_plan_text(jobs()).encode("utf-8"), plan)  # the frozen run's own plan, byte for byte
        self.assertEqual(len(jobs()), 144)

    def test_f1_frozen_and_default_against_hand_typed_text(self) -> None:
        unit = RAW + "/f1.partial"
        frozen = (f"nfpcapd -r '{CORPUS}/traffic.pcap' -w '{unit}/flows' -e '300,1' -t 60 && nfdump -R '{unit}/flows' "
                  f"-N -q -o '{FMT}' >'{unit}/nfdump_private.psv'")
        default = (f"nfpcapd -r '{CORPUS}/traffic.pcap' -w '{unit}/flows' -t 60 && nfdump -R '{unit}/flows' "
                   f"-N -q -o '{FMT}' >'{unit}/nfdump_private.psv'")
        variables = rl.job_variables(job(), "F1")
        self.assertEqual(self.harness.render("F1", variables, "frozen").script, frozen)
        self.assertEqual(self.harness.render("F1", variables, "default").script, default)
        self.assertEqual(self.harness.render("F1", variables).docker_head,
                         ("--cpus=2", "--memory=4g", "--pids-limit=512", "--network", "none"))

    def test_f2_frozen_and_default_against_hand_typed_text(self) -> None:
        unit = RAW + "/f2.partial"
        head = f"set -eu; nfcapd -w '{unit}/flows' -p 9995 -t 60 >'{unit}/nfcapd.log' 2>&1 & collector=$!; sleep 1; "
        tail = (f" >'{unit}/softflowd.log' 2>&1; sleep 1; kill -TERM \"$collector\" || true; wait \"$collector\" || true; "
                f"nfdump -R '{unit}/flows' -N -q -o '{FMT}' >'{unit}/nfdump_private.psv'")
        soft = f"softflowd -r '{CORPUS}/traffic.pcap' -n '127.0.0.1:9995' -v 10 -m 100000 -A milli"
        variables = rl.job_variables(job(), "F2")
        self.assertEqual(self.harness.render("F2", variables, "frozen").script, head + soft + " -t 'maxlife=300'" + tail)
        self.assertEqual(self.harness.render("F2", variables, "default").script, head + soft + tail)

    def test_suricata_line_against_hand_typed_text(self) -> None:
        rendered = self.harness.render("T1", rl.job_variables(job(), "T1"))
        self.assertEqual(rendered.script, 'suricata "$@"; rc=$?; sleep 0.5; exit "$rc"')
        self.assertEqual(list(rendered.args), [
            "--", "-r", CORPUS + "/threat.pcap", "-S", "/work/input_revision10_full_r3_relaunch2/rules/fw3_r23.rules",
            "-l", RAW + "/suricata_7.partial", "--runmode=single", "--set", "outputs.1.eve-log.community-id=true"])
        self.assertEqual(rendered.docker_head,
                         ("--cpus=2", "--memory=4g", "--pids-limit=512", "--network", "none", "-e", "TZ=UTC"))
        self.assertEqual(self.harness.render("T2", rl.job_variables(job(), "T2")).args[6], RAW + "/suricata_8.partial")
        with self.assertRaises(rl.Refusal):
            self.harness.render("T1", rl.job_variables(job(), "T1"), "default")

    def test_second_method_real_bash_expands_the_same_text(self) -> None:
        bash = find_bash()
        if bash is None:
            self.skipTest("no GNU bash on this host; the hand-typed texts above remain the second source")
        for engine in ("F1", "F2"):
            variables = rl.job_variables(job(20260907, "combined_stress"), engine)
            body = "".join(f"{name}={value}\n" for name, value in variables.items())
            body += "printf '%s' " + self.harness.line(rl.HARNESS_LINES[engine]["script"]).strip() + "\n"
            with tempfile.TemporaryDirectory() as folder:
                script = Path(folder) / "expand.sh"
                script.write_bytes(body.encode("utf-8"))
                done = subprocess.run([bash, str(script)], capture_output=True, timeout=60)
            self.assertEqual(done.returncode, 0, done.stderr)
            self.assertEqual(done.stdout.decode("utf-8"), self.harness.render(engine, variables, "frozen").script)

    def test_every_unit_renders_and_default_differs_by_the_removed_argument_only(self) -> None:
        count = 0
        for row in jobs():
            for engine in ("F1", "F2"):
                variables = rl.job_variables(row, engine)
                frozen = self.harness.render(engine, variables, "frozen")
                default = self.harness.render(engine, variables, "default")
                removed = (f" -e '{variables['active']},{variables['inactive']}'" if engine == "F1"
                           else f" -t '{variables['soft_timeout']}'")
                self.assertEqual(frozen.script.count(removed), 1)
                self.assertEqual(frozen.script.replace(removed, ""), default.script)
                self.assertEqual(len(frozen.script) - len(default.script), len(removed))
                self.assertTrue((FROZEN / "in/corpus" / row["traffic_pcap"]).is_file())
                count += 1
        self.assertEqual(count, 288)

    def test_argument_check_with_its_positive_control(self) -> None:
        for engine in ("F1", "F2"):
            variables = rl.job_variables(job(), engine)
            frozen = rl.argument_check(self.harness.render(engine, variables, "frozen").script, engine)
            default = rl.argument_check(self.harness.render(engine, variables, "default").script, engine)
            self.assertEqual((frozen["program_invocations"], frozen["flag_present"]), (1, True))  # positive control
            self.assertEqual((default["program_invocations"], default["flag_present"]), (1, False))
        attached = rl.argument_check("nfpcapd -r 'x' -e300,60 -t 60 && nfdump -R y", "F1")
        self.assertTrue(attached["flag_present"])  # "alone or with its value attached"
        kept = rl.argument_check("nfpcapd -r 'x' -w 'y' -t 60 && nfdump -R 'y'", "F1")
        self.assertFalse(kept["flag_present"])  # the kept rotation argument -t 60 is not the removed one

    def test_expander_refuses_what_it_does_not_implement(self) -> None:
        with self.assertRaises(ValueError):
            rl.expand_double_quoted("a $(date) b", {})
        with self.assertRaises(KeyError):
            rl.expand_double_quoted("$unknown", {})
        with self.assertRaises(rl.Refusal):
            self.harness.render("F1", rl.job_variables(job(), "F1") | {"arm": "reuse gap; rm"}, "frozen")
        self.assertEqual(rl.expand_double_quoted(rl.BACKSLASH + "$! " + rl.BACKSLASH + rl.DQUOTE + "$a" + rl.BACKSLASH
                                                 + rl.DQUOTE, {"a": "x"}), '$! "x"')

    def test_limits_are_explicit_flags(self) -> None:
        parser = argparse.ArgumentParser()
        rl.add_limit_arguments(parser)
        self.assertEqual(rl.limit_values(parser.parse_args(rl.limit_flags())), rl.PROTOCOL_LIMITS)
        wrong = rl.limit_flags(rl.PROTOCOL_LIMITS | {"per_invocation_timeout_s": 60})
        with self.assertRaises(rl.Refusal):
            rl.limit_values(parser.parse_args(wrong))


class UnitsAndManifest(unittest.TestCase):
    def setUp(self) -> None:
        self.folder = tempfile.TemporaryDirectory()
        self.run = Path(self.folder.name) / "dev_run"
        self.run.mkdir()
        self.harness = rl.Harness(HARNESS)
        os.environ["FAKE_DOCKER_FROZEN_RUN"] = str(FROZEN)
        os.environ.pop("FAKE_DOCKER_SCENARIO", None)
        rl.create_manifest(self.run, PROJECT, CENTRAL, "dev_run", "smoke", None)
        self.ctx = rl.RunContext(self.run, "dev_run", "dev01", dict(rl.PROTOCOL_LIMITS))
        manifest = rl.read_json(self.ctx.manifest_path)
        manifest["attempt_id"] = "dev01"
        rl.write_json_atomic(self.ctx.manifest_path, manifest)
        self.ctx.set_stage("replay")

    def tearDown(self) -> None:
        os.environ.pop("FAKE_DOCKER_SCENARIO", None)
        self.folder.cleanup()

    def spec(self, engine: str = "F1", profile: str = "frozen", variant: str = "replay") -> rl.UnitSpec:
        rendered = self.harness.render(engine, rl.job_variables(job(), engine), profile)
        return rl.UnitSpec(variant, "20260901", "reuse_gap", engine, rendered, "sha256:dev", FROZEN / "in/corpus",
                           FROZEN / "in/r3pkg/rules")

    def test_manifest_comes_from_the_central_writer(self) -> None:
        manifest = self.ctx.manifest()
        self.assertTrue(manifest["environment"]["os_family"])
        self.assertEqual(manifest["run_id"], "dev_run")
        self.assertEqual(manifest["run_kind"], "smoke")
        with self.assertRaises(rl.Refusal):
            rl.create_manifest(self.run, PROJECT, CENTRAL, "dev_run", "smoke", None)  # never overwritten

    def test_committed_unit(self) -> None:
        record = rl.run_unit(self.ctx, self.spec(), 1, FAKE, timeout_wrapper=False)
        self.assertEqual(record["status"], "committed", record)
        final = self.run / "raw/replay/20260901/reuse_gap/f1/nfdump_private.psv"
        frozen = FROZEN / "in/r3run/raw/20260901/reuse_gap/f1/nfdump_private.psv"
        self.assertEqual(final.read_bytes(), frozen.read_bytes())
        self.assertFalse((self.run / "raw/replay/20260901/reuse_gap/f1.partial").exists())
        recorded = self.ctx.manifest()["outputs_sha256"]
        self.assertEqual(recorded, {"raw/replay/20260901/reuse_gap/f1/nfdump_private.psv": rl.sha_file(frozen)})
        events = [json.loads(line)["event"] for line in (self.run / "logs/heartbeat_replay.jsonl").read_text().splitlines()]
        self.assertEqual(events, ["stage_start", "unit_start", "unit_end"])
        self.assertIn("-e '300,1'", record["command_line"])
        with self.assertRaises(FileExistsError):
            rl.run_unit(self.ctx, self.spec(), 2, FAKE, timeout_wrapper=False)  # a unit is never run twice

    def test_f2_and_suricata_units_commit(self) -> None:
        record = rl.run_unit(self.ctx, self.spec("F2"), 1, FAKE, timeout_wrapper=False)
        self.assertEqual(record["status"], "committed", record)
        self.assertEqual(len(record["outputs"]), 3)
        record = rl.run_unit(self.ctx, self.spec("T1", variant="twin"), 2, FAKE, timeout_wrapper=False)
        self.assertEqual(record["status"], "committed", record)
        self.assertTrue((self.run / "raw/twin/20260901/reuse_gap/t1/eve.json").is_file())

    def test_failed_unit_keeps_its_partial_and_is_not_recorded(self) -> None:
        os.environ["FAKE_DOCKER_SCENARIO"] = json.dumps({"frozen/20260901/reuse_gap/F1": "fail"})
        record = rl.run_unit(self.ctx, self.spec(), 1, FAKE, timeout_wrapper=False)
        self.assertEqual((record["status"], record["reason"]), ("failed", "exit code 3"))
        self.assertTrue((self.run / "raw/replay/20260901/reuse_gap/f1.partial").is_dir())
        self.assertFalse((self.run / "raw/replay/20260901/reuse_gap/f1").exists())
        self.assertNotIn("outputs_sha256", self.ctx.manifest())
        os.environ["FAKE_DOCKER_SCENARIO"] = json.dumps({"default/20260901/reuse_gap/F1": "timeout"})
        record = rl.run_unit(self.ctx, self.spec(profile="default", variant="default"), 2, FAKE, timeout_wrapper=False)
        self.assertEqual((record["status"], record["reason"]), ("failed", "invocation_timeout"))

    def test_whole_run_ceiling_interrupts_a_unit(self) -> None:
        os.environ["FAKE_DOCKER_SCENARIO"] = json.dumps({"*": "sleep:6"})
        self.ctx.limits["whole_run_ceiling_s"] = 1
        record = rl.run_unit(self.ctx, self.spec(), 1, FAKE, timeout_wrapper=False)
        self.assertEqual(record["status"], "interrupted")
        self.assertEqual(record["_stop"].stop_rule, "S8")
        with self.assertRaises(rl.ControlledStop):
            self.ctx.check_ceiling()

    def test_terminal_status_and_final_manifest(self) -> None:
        rl.run_unit(self.ctx, self.spec(), 1, FAKE, timeout_wrapper=False)
        terminal = self.ctx.finalize("COMPLETED", rl.EXIT_COMPLETED)
        self.assertEqual(rl.read_json(self.run / "logs/terminal_status.json"), terminal)
        self.assertTrue((self.run / "logs/RUN_COMPLETE").is_file())
        manifest = self.ctx.manifest()
        self.assertTrue(manifest["finalized"])
        self.assertEqual(manifest["terminal_status"]["status"], "COMPLETED")
        self.assertIn("logs/terminal_status.json", manifest["logs_sha256"])
        with self.assertRaises(RuntimeError):
            self.ctx.update_manifest(lambda data: data.update(late=True))  # 6.8: nothing after finalization
        with self.assertRaises(FileExistsError):
            self.ctx.finalize("FAILED", rl.EXIT_FAILED)

    def test_controlled_stop_writes_no_completion_marker(self) -> None:
        self.ctx.finalize("CONTROLLED_STOP", rl.EXIT_CONTROLLED_STOP, stop_rule="S8")
        self.assertFalse((self.run / "logs/RUN_COMPLETE").exists())
        self.assertFalse(self.ctx.manifest()["compute_complete"])

    def test_truth_gate_opens_only_after_recorded_hashes(self) -> None:
        gate = rl.TruthGate(self.ctx)
        truth = self.run / "private_truth.json"
        truth.write_text("{}", encoding="ascii")
        with self.assertRaises(rl.TruthReadBeforeHash):
            gate.read_bytes(truth, "test")
        self.assertEqual(len(gate.violations), 1)
        decision, hash_file = "out/reuse_gap/decisions/20260901.json", "out/reuse_gap/decision_hashes.json"
        digest = rl.write_new_json(self.run / decision, [])
        with self.assertRaises((RuntimeError, OSError)):
            gate.open_after_hashes([decision], [hash_file])  # no decision-hash file yet
        hash_sha = rl.write_new_json(self.run / hash_file, {"files": {decision: digest}})
        with self.assertRaises(RuntimeError):
            gate.open_after_hashes([decision], [hash_file])  # not yet in the manifest
        self.ctx.update_manifest(lambda data: data.update(decision_hash_files={hash_file: hash_sha}))
        with self.assertRaises(RuntimeError):
            gate.open_after_hashes([decision], [hash_file])  # the decision file itself is not in the manifest
        self.ctx.update_manifest(lambda data: data.update(decision_files_sha256={decision: digest}))
        gate.open_after_hashes([decision], [hash_file])
        self.assertEqual(gate.read_json(truth, "test"), {})
        self.assertEqual(len(gate.reads), 1)
        self.assertFalse(rl.TruthGate(self.ctx).is_open)  # a new gate starts shut

    def test_preflight_gate_admits_only_a_passing_record_of_the_unchanged_manifest(self) -> None:
        """6.9 gate of the controllers' `run` (added 2026-11-17 20:20 +03:00, same tool, model and operation)."""
        manifest_path = self.ctx.manifest_path
        with self.assertRaises(rl.Refusal):
            rl.require_preflight(self.run, manifest_path, "dev01")  # no record at all
        folder = self.run / "preflight"
        base = {"attempt_id": "dev01", "binding": True, "pass": True, "exit_code": 0, "failures": [],
                "manifest_sha256": rl.sha_file(manifest_path)}
        rejected = {
            "failed": base | {"pass": False, "exit_code": 30, "failures": [{"check": "arguments", "reason": "x"}]},
            "development": base | {"binding": False},
            "other_attempt": base | {"attempt_id": "dev02"},
            "other_manifest": base | {"manifest_sha256": "0" * 64},
        }
        for index, (name, record) in enumerate(rejected.items(), start=2):
            rl.write_new_json(folder / f"PREFLIGHT_RECORD_dev01_try{index}.json", record)
            with self.assertRaises(rl.Refusal, msg=name):
                rl.require_preflight(self.run, manifest_path, "dev01")
        digest = rl.write_new_json(folder / "PREFLIGHT_RECORD_dev01_try9.json", base)
        admitted = rl.require_preflight(self.run, manifest_path, "dev01")
        self.assertEqual(admitted, {"path": "preflight/PREFLIGHT_RECORD_dev01_try9.json", "sha256": digest})
        # the kind is part of the record: a development launch is admitted by the development record, never the reverse
        development = rl.require_preflight(self.run, manifest_path, "dev01", binding=False)
        self.assertEqual(development["path"], "preflight/PREFLIGHT_RECORD_dev01_try3.json")
        self.ctx.update_manifest(lambda data: data.update(note="changed after the preflight"))
        with self.assertRaises(rl.Refusal):
            rl.require_preflight(self.run, manifest_path, "dev01")  # the manifest text changed after the record

    def test_mounts_keep_inputs_read_only(self) -> None:
        mounts = rl.unit_mounts("T1", "20260901", "reuse_gap", Path("/corpus"), Path("/out/t1.partial"), Path("/rules"))
        self.assertEqual(mounts, ["-v", "/corpus/inputs:" + rl.IN_CORPUS + "/inputs:ro", "-v", "/rules:" + rl.IN_RULES_DIR + ":ro",
                                  "-v", "/out/t1.partial:" + rl.IN_RAW + "/20260901/reuse_gap/suricata_7.partial"])
        self.assertFalse(any("private" in item for item in mounts))  # no private folder is ever mounted


if __name__ == "__main__":
    unittest.main(verbosity=1)
