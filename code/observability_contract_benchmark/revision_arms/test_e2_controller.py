"""Development tests of e2_controller.py: every branch of the attempt's fixed path, end to end, with the stand-in
docker command. No exporter, engine or container runs; every folder is temporary and outside the project.




Run: python <run folder>/src/test_e2_controller.py   (standard library only; exit code 0 means every test passed)
WHEN: before an attempt starts (development, L1, L2); the secondary-analysis test reads private truth of the frozen
corpus through the controller's own truth gate.
"""

from __future__ import annotations

import json
import os
import shlex
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))

import pkgb_runlib as rl  # noqa: E402

PROJECT = HERE.parents[2]
FROZEN = PROJECT / rl.FROZEN_RUN_REL
CONTROLLER = HERE / "e2_controller.py"
DOCKER = shlex.quote(Path(sys.executable).as_posix()) + " " + shlex.quote((HERE / "dev_fake_docker.py").as_posix())
JOBS = "20260901:reuse_gap,20260902:unique_control"


class Controller(unittest.TestCase):
    def setUp(self) -> None:
        self.folder = tempfile.TemporaryDirectory()
        self.root = Path(self.folder.name) / "e2"

    def tearDown(self) -> None:
        self.folder.cleanup()

    def call(self, command: str, attempt: str = "dev01", scenario: dict | None = None, docker: str = DOCKER,
             limits: dict | None = None, ceiling: int | None = None, gated: bool = False) -> tuple[int, dict]:
        argv = [sys.executable, str(CONTROLLER), command, "--attempt-id", attempt, *rl.limit_flags(limits),
                "--dev", "--dev-root", str(self.root), "--docker", docker, "--dev-jobs", JOBS, "--no-timeout-wrapper"]
        env = dict(os.environ, FAKE_DOCKER_FROZEN_RUN=str(FROZEN), FAKE_DOCKER_SCENARIO=json.dumps(scenario or {}))
        env.pop("PKGB_DEV_CEILING_S", None)
        env.pop("PKGB_DEV_REQUIRE_PREFLIGHT", None)
        if ceiling is not None:
            env["PKGB_DEV_CEILING_S"] = str(ceiling)
        if gated:  # development only: the 6.9 gate of a binding launch, exercised on a development manifest
            env["PKGB_DEV_REQUIRE_PREFLIGHT"] = "1"
        done = subprocess.run(argv, capture_output=True, text=True, encoding="utf-8", errors="replace", env=env, timeout=600)
        try:
            payload = json.loads(done.stdout) if done.stdout.strip().startswith("{") else {}
        except ValueError:
            payload = {}
        return done.returncode, payload | {"_stdout": done.stdout[-800:], "_stderr": done.stderr[-800:]}

    def attempt(self, scenario: dict | None = None, **kwargs) -> int:
        code, payload = self.call("init")
        self.assertEqual(code, 0, payload)
        code, payload = self.call("run", scenario=scenario, **kwargs)
        self.last = payload
        return code

    def read(self, relative: str):
        return rl.read_json(self.root / relative)

    def records(self) -> list[dict]:
        path = self.root / "logs/command_record.jsonl"
        return [json.loads(line) for line in path.read_text(encoding="utf-8").splitlines()]

    def test_identical_replay_and_identical_default(self) -> None:
        self.assertEqual(self.attempt(), 0, getattr(self, "last", None))
        terminal = self.read("logs/terminal_status.json")
        self.assertEqual((terminal["status"], terminal["exit_code"], terminal["attempt_id"]), ("COMPLETED", 0, "dev01"))
        self.assertTrue((self.root / "logs/RUN_COMPLETE").is_file())
        self.assertTrue(self.read("out/comparator_fixtures.json")["all_pass"])
        replay = self.read("out/replay_control_provisional.json")
        self.assertEqual((replay["units"], replay["identical_units"], replay["all_units_identical"]), (4, 4, True))
        default = self.read("out/default_comparison_provisional.json")
        self.assertEqual((default["comparison_computed"], default["identical_units"], default["differing_pools"]), (True, 4, []))
        records = self.records()
        self.assertEqual([(r["variant"], r["pipeline"]) for r in records],
                         [("replay", "F1")] * 2 + [("replay", "F2")] * 2 + [("default", "F1")] * 2 + [("default", "F2")] * 2)
        self.assertTrue(all(r["argument_check"]["flag_present"] for r in records if r["variant"] == "replay"))
        self.assertFalse(any(r["argument_check"]["flag_present"] for r in records if r["variant"] == "default"))
        self.assertTrue(all(r["status"] == "committed" for r in records))
        manifest = self.read("RUN_MANIFEST.json")
        self.assertTrue(manifest["finalized"])
        self.assertEqual(manifest["status"], "completed")
        self.assertEqual(len([k for k in manifest["outputs_sha256"] if k.endswith("nfdump_private.psv")]), 8)
        self.assertEqual(manifest["command_record"]["sha256"], rl.sha_file(self.root / "logs/command_record.jsonl"))
        self.assertFalse((self.root / "out/secondary_analysis_provisional.json").exists())
        text = (self.root / "out/RESULTS_SUMMARY.md").read_text(encoding="utf-8")
        for label in ("reading A", "reading B", "reading C", "protocol_only"):
            self.assertNotIn(label, text)  # 6.7: no outcome label in the run folder
        # 7.3: the finished attempt is never overwritten
        self.assertEqual(self.call("init")[0], rl.EXIT_REFUSED)
        self.assertEqual(self.call("run")[0], rl.EXIT_REFUSED)
        self.assertEqual(self.call("archive-attempt")[0], 0)
        self.assertTrue((self.root / "attempts/dev01/logs/terminal_status.json").is_file())
        self.assertEqual(self.call("init", attempt="dev02")[0], 0)

    def test_s5_branch_after_a_differing_replay_unit(self) -> None:
        code = self.attempt({"frozen/20260901/reuse_gap/F1": "alter_end"})
        self.assertEqual(code, 0, self.last)  # S5 ends E2's path, not the attempt
        replay = self.read("out/replay_control_provisional.json")
        self.assertEqual((replay["identical_units"], replay["all_units_identical"]), (3, False))
        self.assertEqual(replay["units_not_identical"], ["raw/replay/20260901/reuse_gap/f1/nfdump_private.psv"])
        self.assertEqual({r["variant"] for r in self.records()}, {"replay"})  # no default-profile invocation follows
        self.assertFalse((self.root / "raw/default").exists())
        self.assertFalse((self.root / "out/default_comparison_provisional.json").exists())
        self.assertEqual(self.read("logs/terminal_status.json")["status"], "COMPLETED")
        unit = self.read("out/reuse_gap/replay_comparison.json")[0]
        self.assertEqual([pair["fields"] for pair in unit["differing_pairs"]], [["ter"]])

    def test_s5_branch_after_a_missing_replay_output(self) -> None:
        code = self.attempt({"frozen/20260902/unique_control/F2": "fail"})
        self.assertEqual(code, 0, self.last)
        replay = self.read("out/replay_control_provisional.json")
        self.assertEqual(replay["units_without_committed_output"], ["raw/replay/20260902/unique_control/f2/nfdump_private.psv"])
        self.assertTrue((self.root / "raw/replay/20260902/unique_control/f2.partial").is_dir())  # preserved, not promoted
        self.assertEqual({r["variant"] for r in self.records()}, {"replay"})

    def test_blank_line_is_a_structural_defect_of_the_unit(self) -> None:
        code = self.attempt({"frozen/20260901/reuse_gap/F2": "blank_line"})
        self.assertEqual(code, 0, self.last)
        unit = [u for u in self.read("out/reuse_gap/replay_comparison.json") if u["pipeline"] == "F2"][0]
        self.assertTrue(unit["structural_defect"])
        self.assertFalse(unit["identical"])

    def test_default_comparison_is_not_computed_without_every_output(self) -> None:
        code = self.attempt({"default/20260901/reuse_gap/F2": "fail"})
        self.assertEqual(code, 0, self.last)
        default = self.read("out/default_comparison_provisional.json")
        self.assertFalse(default["comparison_computed"])
        self.assertEqual([item["condition"] for item in default["failed_conditions"]],
                         ["every default-profile output present with its recorded SHA-256"])
        self.assertNotIn("identical_units", default)
        self.assertFalse((self.root / "out/secondary_analysis_provisional.json").exists())

    def test_secondary_analysis_hashes_decisions_before_truth(self) -> None:
        code = self.attempt({"default/20260901/reuse_gap/F1": "alter_end"})
        self.assertEqual(code, 0, self.last)
        default = self.read("out/default_comparison_provisional.json")
        self.assertEqual(default["differing_pools"], ["20260901/reuse_gap"])
        manifest = self.read("RUN_MANIFEST.json")
        decision, hashes = "out/reuse_gap/decisions/20260901.json", "out/reuse_gap/decision_hashes.json"
        self.assertEqual(manifest["decision_files_sha256"], {decision: rl.sha_file(self.root / decision)})
        self.assertEqual(manifest["decision_hash_files"], {hashes: rl.sha_file(self.root / hashes)})
        self.assertEqual(self.read(hashes)["files"], manifest["decision_files_sha256"])
        rows = self.read(decision)
        self.assertEqual(len(rows), 384)
        self.assertEqual(sorted(rows[0]), sorted(["seed", "arm", "traffic_pipeline", "threat_engine", "rule", "event_id",
                                                  "decision_class", "selected_traffic_id"]))  # no truth-derived field
        secondary = self.read("out/secondary_analysis_provisional.json")
        self.assertEqual(secondary["truth_read_violations"], [])
        self.assertGreaterEqual(len(secondary["truth_reads_after_hash"]), 4)
        self.assertEqual(secondary["pools"], ["20260901/reuse_gap"])
        difference = secondary["differences"][0]
        self.assertEqual(difference["structural_defects"], [])
        self.assertGreaterEqual(difference["decision_units_differing"], 1)
        self.assertEqual(difference["decision_units_equal"] + difference["decision_units_differing"], 384)
        for name in ("exact_labels_default.json", "exact_labels_frozen.json"):
            table = self.read("out/reuse_gap/" + name)["pools"][0]
            self.assertEqual(table["label_arithmetic"], "exact")
            self.assertEqual(len(table["rows"]), 384)
            self.assertIn("out/reuse_gap/" + name, manifest["outputs_sha256"])
        frozen_table = self.read("out/reuse_gap/exact_labels_frozen.json")["pools"][0]
        self.assertEqual(frozen_table["rows"][0]["frozen_engine_label_arithmetic"], "frozen-engine")

    def test_whole_run_ceiling_ends_as_controlled_stop(self) -> None:
        code = self.attempt({"*": "sleep:6"}, ceiling=1)
        self.assertEqual(code, rl.EXIT_CONTROLLED_STOP, self.last)
        terminal = self.read("logs/terminal_status.json")
        self.assertEqual((terminal["status"], terminal["stop_rule"], terminal["stage"]), ("CONTROLLED_STOP", "S8", "replay"))
        self.assertFalse((self.root / "logs/RUN_COMPLETE").exists())
        manifest = self.read("RUN_MANIFEST.json")
        self.assertEqual((manifest["status"], manifest["finalized"], manifest["compute_complete"]),
                         ("controlled_stop", True, False))
        self.assertFalse((self.root / "out/replay_control_provisional.json").exists())  # no count from this attempt

    def test_failure_is_recorded_and_preserved(self) -> None:
        self.assertEqual(self.call("init", docker="no_such_docker_command_pkgb")[0], 0)
        code, payload = self.call("run", docker="no_such_docker_command_pkgb")
        self.assertEqual(code, rl.EXIT_FAILED, payload)
        terminal = self.read("logs/terminal_status.json")
        self.assertEqual((terminal["status"], terminal["stage"]), ("FAILED", "replay"))
        self.assertTrue(terminal["error"])
        self.assertTrue((self.root / "raw/replay/20260901/reuse_gap/f1.partial").is_dir())
        self.assertEqual(self.call("run", docker="no_such_docker_command_pkgb")[0], rl.EXIT_REFUSED)  # no relaunch in place

    def preflight(self, manifest: Path | None = None) -> tuple[int, dict]:
        done = subprocess.run([sys.executable, str(HERE / "preflight_pkgb.py"), "--manifest",
                               str(manifest or self.root / "RUN_MANIFEST.json"), "--project", str(PROJECT)],
                              capture_output=True, text=True, encoding="utf-8", errors="replace", timeout=900)
        try:
            payload = json.loads(done.stdout)
        except ValueError:
            payload = {}
        return done.returncode, payload | {"_stdout": done.stdout[-800:], "_stderr": done.stderr[-800:]}

    def test_preflights_pass_on_the_planned_manifest_and_gate_the_launch(self) -> None:
        """Protocol 6.9 (added 2026-11-17 20:20 +03:00, same tool, model and operation): the lock, durability and
        protocol-argument preflights pass on the planned manifest; each has a negative control on an altered copy;
        `run` starts only under a passing record of the unchanged manifest. The step-0 and freeze checks apply to a
        binding manifest only and are exercised at L2."""
        self.assertEqual(self.call("init")[0], 0)
        manifest_path = self.root / "RUN_MANIFEST.json"
        planned = manifest_path.read_bytes()
        code, payload = self.call("run", gated=True)
        self.assertEqual(code, rl.EXIT_REFUSED, payload)  # no preflight record yet
        self.assertIn("preflight", payload.get("refused", ""))
        code, payload = self.preflight()
        self.assertEqual((code, payload.get("pass"), payload.get("failures")), (0, True, []), payload)
        record_path = Path(payload["record"])
        record = rl.read_json(record_path)
        checks = record["checks"]
        self.assertEqual((record["arm"], record["binding"], record["manifest_sha256"]), ("E2", False, rl.sha_bytes(planned)))
        self.assertEqual(checks["lock"]["command"]["rc"], 0)
        self.assertEqual((checks["durability"]["section10_fields"], checks["durability"]["missing_fields"],
                          checks["durability"]["plan_check"]["rc"]), (31, [], 0))
        arguments = checks["arguments"]
        self.assertEqual(arguments["problems"], [])
        self.assertEqual(arguments["numeric_hyperparameters"], rl.PROTOCOL_LIMITS)
        self.assertTrue(arguments["control_changed_value_reported"] and arguments["control_removed_flag_reported"])
        self.assertEqual(arguments["intended_absences"], ["default_profile_nfpcapd_e", "default_profile_softflowd_t"])
        # negative controls on altered copies of the planned manifest: each defect is found by its own check
        flag = "--per-invocation-timeout-s 600"
        self.assertIn(flag, json.loads(planned)["command"])
        cases = {
            "arguments_value": lambda m: m.update(command=m["command"].replace(flag, "--per-invocation-timeout-s 601")),
            "arguments_absence": lambda m: m["hyperparameters"].pop("default_profile_softflowd_t"),
            "durability_field": lambda m: m["durability_preflight"].pop("whole_run_watchdog"),
            "lock_protocol": lambda m: m["protocol"].update(sha256="0" * 64),
        }
        for name, mutate in cases.items():
            copy_dir = Path(self.folder.name) / f"neg_{name}"
            copy_dir.mkdir()
            altered = json.loads(planned)
            mutate(altered)
            (copy_dir / "RUN_MANIFEST.json").write_text(json.dumps(altered), encoding="utf-8")
            code, payload = self.preflight(copy_dir / "RUN_MANIFEST.json")
            self.assertEqual(code, 30, (name, payload))
            self.assertEqual({item["check"] for item in payload["failures"]}, {name.split("_")[0]}, (name, payload))
        # the gate: a manifest changed after the preflight is refused; the unchanged one starts and completes
        changed = json.loads(planned)
        changed["note"] = "changed after the preflight"
        manifest_path.write_text(json.dumps(changed), encoding="utf-8")
        code, payload = self.call("run", gated=True)
        self.assertEqual(code, rl.EXIT_REFUSED, payload)
        self.assertIn("preflight", payload.get("refused", ""))
        manifest_path.write_bytes(planned)
        code, payload = self.call("run", gated=True)
        self.assertEqual(code, 0, payload)
        self.assertEqual(self.read("RUN_MANIFEST.json")["preflight_record"],
                         {"path": "preflight/" + record_path.name, "sha256": rl.sha_file(record_path)})

    def test_refusals_before_an_attempt_begins(self) -> None:
        wrong = rl.PROTOCOL_LIMITS | {"whole_run_ceiling_s": 99999}
        code, payload = self.call("init", limits=wrong)
        self.assertEqual(code, rl.EXIT_REFUSED, payload)
        self.assertFalse((self.root / "RUN_MANIFEST.json").exists())
        self.assertEqual(self.call("run")[0], rl.EXIT_REFUSED)  # no planned manifest
        self.assertEqual(self.call("init")[0], 0)
        self.assertEqual(self.call("run", attempt="dev99")[0], rl.EXIT_REFUSED)  # another attempt's manifest
        self.assertFalse((self.root / "logs").exists())  # a refusal starts no attempt


if __name__ == "__main__":
    unittest.main(verbosity=1)
