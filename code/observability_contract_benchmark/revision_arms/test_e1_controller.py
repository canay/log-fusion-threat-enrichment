"""Development tests of e1_controller.py: the whole fixed path of an E1 attempt and its branches, with the stand-in
docker command. No exporter, engine or container runs; every folder is temporary and outside the project.




Run: python <run folder>/src/test_e1_controller.py   (standard library only; exit code 0 means every test passed)
The record comparison of 2.6 needs a full development run of the E2 controller (288 replay units). Set
PKGB_E2_DEV_ROOT to an existing one to reuse it; otherwise this file builds one first (a few minutes).
WHEN: before an attempt starts (development, L1, L2); truth of the frozen corpus is read only through the
controller's own gate, after its decision files are hashed.
In these runs the stand-in exporter COPIES the frozen output, so "twin equals frozen" is an artefact of the stand-in
and says nothing about the real exporters.
"""

from __future__ import annotations

import json
import os
import subprocess
import sys
import tempfile
import unittest
from collections import Counter
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))

import pkgb_runlib as rl  # noqa: E402

PROJECT = HERE.parents[2]
FROZEN = PROJECT / rl.FROZEN_RUN_REL
CONTROLLER = HERE / "e1_controller.py"
E2_CONTROLLER = PROJECT / "<runs>" / "default_profile_arm" / "src" / "e2_controller.py"
DOCKER = "python " + (HERE / "dev_fake_docker.py").as_posix()
TWO_SEEDS = "20260901,20260902"
LABELS = ("reading I", "reading II", "reading A", "reading B", "reading C", "protocol_only")


def environment(scenario: dict | None = None, ceiling: int | None = None, gated: bool = False) -> dict:
    env = dict(os.environ, FAKE_DOCKER_FROZEN_RUN=str(FROZEN), FAKE_DOCKER_SCENARIO=json.dumps(scenario or {}))
    env.pop("PKGB_DEV_CEILING_S", None)
    env.pop("PKGB_DEV_REQUIRE_PREFLIGHT", None)
    if ceiling is not None:
        env["PKGB_DEV_CEILING_S"] = str(ceiling)
    if gated:  # development only: the 6.9 gate of a binding launch, exercised on a development manifest
        env["PKGB_DEV_REQUIRE_PREFLIGHT"] = "1"
    return env


class Controller(unittest.TestCase):
    e2_root: Path
    _own = None

    @classmethod
    def setUpClass(cls) -> None:
        given = os.environ.get("PKGB_E2_DEV_ROOT")
        if given and (Path(given) / "logs" / "terminal_status.json").is_file():
            cls.e2_root = Path(given)
            return
        cls._own = tempfile.TemporaryDirectory()
        cls.e2_root = Path(cls._own.name) / "e2_full"
        common = ["--attempt-id", "devfull", *rl.limit_flags(), "--dev", "--dev-root", str(cls.e2_root),
                  "--docker", "python " + (E2_CONTROLLER.parent / "dev_fake_docker.py").as_posix(), "--no-timeout-wrapper"]
        for command in ("init", "run"):
            done = subprocess.run([sys.executable, str(E2_CONTROLLER), command, *common], capture_output=True, text=True,
                                  env=environment(), timeout=3600)
            if done.returncode != 0:
                raise RuntimeError(f"the full E2 development run failed at {command}: {done.stdout[-400:]}")

    @classmethod
    def tearDownClass(cls) -> None:
        if cls._own is not None:
            cls._own.cleanup()

    def setUp(self) -> None:
        self.folder = tempfile.TemporaryDirectory()
        self.root = Path(self.folder.name) / "e1"

    def tearDown(self) -> None:
        self.folder.cleanup()

    def call(self, command: str, attempt: str = "dev01", scenario: dict | None = None, seeds: str | None = TWO_SEEDS,
             e2: bool = True, limits: dict | None = None, ceiling: int | None = None,
             gated: bool = False) -> tuple[int, str]:
        argv = [sys.executable, str(CONTROLLER), command, "--attempt-id", attempt, *rl.limit_flags(limits), "--dev",
                "--dev-root", str(self.root), "--docker", DOCKER, "--no-timeout-wrapper"]
        if seeds:
            argv += ["--dev-seeds", seeds]
        if e2:
            argv += ["--e2-run-folder", str(self.e2_root)]
        done = subprocess.run(argv, capture_output=True, text=True, encoding="utf-8", errors="replace",
                              env=environment(scenario, ceiling, gated), timeout=1800)
        return done.returncode, (done.stdout[-600:] + done.stderr[-900:])

    def test_binding_launch_text_names_the_e2_evidence_folder(self) -> None:
        """Added 2026-11-17 20:42 +03:00 (same tool, model and operation). No folder is written: only the canonical
        launch text of a binding invocation is built, with the development extraction of the harness."""
        import argparse

        import e1_controller as e1

        r3env = PROJECT / "<audit-records>" / "package_b_run" / "W1" / "w1c" / "dev_r3env"
        base = dict(command="run", attempt_id="a1", run_folder=None, project=None, central=None, r3env=str(r3env),
                    e2_run_folder=None, freeze_contract=None, dev=False, dev_root=None, docker=None, dev_seeds=None,
                    no_timeout_wrapper=False, **rl.PROTOCOL_LIMITS)
        plain = e1.Env(argparse.Namespace(**base)).launch_command()
        named = e1.Env(argparse.Namespace(**(base | {"e2_run_folder": "<runs>/x/attempts/a0"}))).launch_command()
        self.assertEqual(plain, "python3 <runs>/twin_witness_arm/src/e1_controller.py run "
                                "--attempt-id a1 " + " ".join(rl.limit_flags()))
        self.assertEqual(named, plain + " --e2-run-folder <runs>/x/attempts/a0")

    def test_preflights_pass_on_the_planned_manifest_and_gate_the_launch(self) -> None:
        """Protocol 6.9 (added 2026-11-17 20:20 +03:00, same tool, model and operation): the lock, durability and
        protocol-argument preflights pass on the planned E1 manifest, and `run` starts only under a passing record of
        it. The negative controls of the three checks are in the E2 folder's controller tests (the script is shared)."""
        code, text = self.call("init")
        self.assertEqual(code, 0, text)
        code, text = self.call("run", gated=True)
        self.assertEqual(code, rl.EXIT_REFUSED, text)  # no preflight record yet
        self.assertIn("preflight", text)
        done = subprocess.run([sys.executable, str(HERE / "preflight_pkgb.py"), "--manifest",
                               str(self.root / "RUN_MANIFEST.json"), "--project", str(PROJECT)],
                              capture_output=True, text=True, encoding="utf-8", errors="replace", timeout=900)
        self.assertEqual(done.returncode, 0, done.stdout[-900:] + done.stderr[-900:])
        record_path = Path(json.loads(done.stdout)["record"])
        record = rl.read_json(record_path)
        checks = record["checks"]
        self.assertEqual((record["arm"], record["binding"], record["pass"], record["failures"]), ("E1", False, True, []))
        self.assertEqual((checks["lock"]["command"]["rc"], checks["durability"]["missing_fields"],
                          checks["durability"]["plan_check"]["rc"], checks["arguments"]["problems"]), (0, [], 0, []))
        self.assertEqual(checks["arguments"]["numeric_hyperparameters"], rl.PROTOCOL_LIMITS)
        self.assertTrue(checks["arguments"]["control_changed_value_reported"]
                        and checks["arguments"]["control_removed_flag_reported"])
        self.assertEqual(checks["arguments"]["intended_absences"], [])  # E1 removes no argument
        code, text = self.call("run", gated=True)
        self.assertEqual(code, 0, text)
        self.assertEqual(self.read("RUN_MANIFEST.json")["preflight_record"],
                         {"path": "preflight/" + record_path.name, "sha256": rl.sha_file(record_path)})

    def attempt(self, scenario: dict | None = None, **kwargs) -> int:
        code, text = self.call("init", **{k: v for k, v in kwargs.items() if k != "ceiling"})
        self.assertEqual(code, 0, text)
        code, self.last = self.call("run", scenario=scenario, **kwargs)
        return code

    def read(self, relative: str):
        return rl.read_json(self.root / relative)

    def test_whole_path_on_the_twelve_twin_pools(self) -> None:
        self.assertEqual(self.attempt(seeds=None), 0, getattr(self, "last", None))
        terminal = self.read("logs/terminal_status.json")
        self.assertEqual((terminal["status"], terminal["exit_code"]), ("COMPLETED", 0))
        manifest = self.read("RUN_MANIFEST.json")
        summary = manifest["attempt_summary"]
        self.assertEqual(summary["generator_tests"]["overall"], "PASS")
        self.assertEqual(summary["invocations"], {"planned": 48, "committed": 48})
        self.assertEqual(summary["determinism_control"], {"units": 24, "units_equal": 24, "threat_tables_used": "today"})
        self.assertEqual(summary["decisions"], {"decision_files": 12, "missing_pipelines": 0, "rows": 4608})
        # decision files: exactly the eight fields, no truth label, hashed and recorded before any truth read
        rows = self.read("out/reuse_gap/decisions/20260901.json")
        self.assertEqual(len(rows), 384)
        self.assertEqual(sorted(rows[0]), sorted(["seed", "arm", "traffic_pipeline", "threat_engine", "rule", "event_id",
                                                  "decision_class", "selected_traffic_id"]))
        hashes = self.read("out/reuse_gap/decision_hashes.json")
        self.assertEqual(len(hashes["files"]), 12)
        self.assertEqual(manifest["decision_files_sha256"], hashes["files"])
        self.assertEqual(manifest["decision_hash_files"],
                         {"out/reuse_gap/decision_hashes.json": rl.sha_file(self.root / "out/reuse_gap/decision_hashes.json")})
        crosstab = self.read("out/reuse_gap/exact_label_crosstab.json")
        self.assertEqual(crosstab["truth_read_violations"], [])
        self.assertGreaterEqual(len(crosstab["truth_reads_after_hash"]), 5)
        # the manifest lists every twin psv and every twin public traffic table (evaluation packet)
        outputs = manifest["outputs_sha256"]
        self.assertEqual(len([k for k in outputs if k.startswith("raw/twin/") and k.endswith("nfdump_private.psv")]), 24)
        self.assertEqual(len([k for k in outputs if "/public_inputs/" in k and "/traffic_F" in k]), 24)
        self.assertIn("out/reuse_gap/decision_hashes.json", outputs)
        # 2.6 record comparison: 288 pairs per exporter, six per pool and gap level
        record = self.read("out/reuse_gap/record_comparison.json")
        self.assertTrue(record["computed"])
        self.assertEqual(record["prerequisite"]["units_identical"], 288)
        self.assertEqual((len(record["pairs"]), record["structural_defects"]), (576, []))
        self.assertEqual(len(record["aggregate"]), 8)
        for scope in record["aggregate"]:
            self.assertEqual((scope["pairs_passing_population_check"], scope["complete"]), (72, True))
            self.assertEqual(scope["pairs_identical"] + scope["pairs_multiplicity_only"] + scope["pairs_field_value"], 72)
        # 2.7 decision comparison: 4,608 units of the four rules and 1,152 per witness rule
        decision = self.read("out/reuse_gap/decision_comparison.json")
        self.assertEqual(sum(s["units_passing"] for s in decision["four_rules"]), 4608)
        self.assertTrue(all(s["complete"] and s["units_passing"] == 288 for s in decision["four_rules"]))
        for rule in ("duration_filter", "count_check"):
            self.assertEqual(sum(s["units_passing"] for s in decision["witness_rules"] if s["witness_rule"] == rule), 1152)
        self.assertEqual(decision["structural_defects"], [])
        # exact labels: two separately identified tables, each naming its arithmetic
        twin_table = self.read("out/reuse_gap/exact_labels_twin.json")
        frozen_table = self.read("out/reuse_gap/exact_labels_frozen.json")
        self.assertEqual(sum(len(pool["rows"]) for pool in twin_table["pools"]), 4608)
        self.assertEqual(sum(len(pool["rows"]) for pool in frozen_table["pools"]), 4608)
        self.assertEqual({row["label_arithmetic"] for pool in twin_table["pools"] for row in pool["rows"]}, {"exact"})
        self.assertNotIn("frozen_engine_label", twin_table["pools"][0]["rows"][0])
        self.assertEqual(frozen_table["pools"][0]["rows"][0]["frozen_engine_label_arithmetic"], "frozen-engine")
        # the twin ledger holds session A only, so a record that was mixed in the frozen pool is not mixed here
        twin_labels = Counter(row["exact_label"] for pool in twin_table["pools"] for row in pool["rows"])
        self.assertNotIn("UNIQUE_MIXED", twin_labels)
        self.assertGreater(twin_labels["UNIQUE_CORRECT"], 0)
        text = (self.root / "out/reuse_gap/RESULTS_SUMMARY.md").read_text(encoding="utf-8")
        for label in LABELS:
            self.assertNotIn(label, text)  # 6.7: no outcome label in the run folder

    def test_a_differing_twin_row_is_classified_and_carried_into_the_decisions(self) -> None:
        self.assertEqual(self.attempt({"frozen/20260901/reuse_gap/F1": "alter_end"}), 0, getattr(self, "last", None))
        record = self.read("out/reuse_gap/record_comparison.json")
        differing = [pair for pair in record["pairs"] if pair["class"] != "identical"]
        self.assertEqual(len(differing), 1)
        self.assertEqual((differing[0]["class"], differing[0]["differing_fields"], differing[0]["pipeline"]),
                         ("field_value", ["ter"], "F1"))
        self.assertFalse(differing[0]["unmatched_row_difference"])
        decision = self.read("out/reuse_gap/decision_comparison.json")
        self.assertGreaterEqual(len(decision["differing_units"]), 1)
        self.assertTrue(all(unit["traffic_pipeline"] == "F1" and unit["seed"] == 20260901 for unit in decision["differing_units"]))
        self.assertEqual(decision["differing_witness_units"], [])  # 721 ms and 720 ms are both rejected by the filter
        self.assertTrue(all(not scope["complete"] for scope in decision["four_rules"]))  # two pools are not the 288 units

    def test_without_the_e2_replay_prerequisite_no_record_comparison_is_computed(self) -> None:
        self.assertEqual(self.attempt(e2=False), 0, getattr(self, "last", None))
        record = self.read("out/reuse_gap/record_comparison.json")
        self.assertFalse(record["computed"])
        self.assertNotIn("pairs", record)
        self.assertTrue((self.root / "out/reuse_gap/decision_comparison.json").is_file())
        # 7.3: the attempt and its generated inputs are preserved by archiving, never overwritten
        self.assertEqual(self.call("init", e2=False)[0], rl.EXIT_REFUSED)
        self.assertEqual(self.call("archive-attempt", e2=False)[0], 0)
        self.assertTrue((self.root / "attempts/dev01/inputs/pcap/20260901/reuse_gap/traffic.pcap").is_file())
        self.assertTrue((self.root / "attempts/dev01/private/twin_packet_ledger.json").is_file())
        self.assertFalse((self.root / "inputs/pcap").exists())
        self.assertEqual(self.call("init", attempt="dev02", e2=False)[0], 0)

    def test_engine_failure_falls_back_to_the_frozen_threat_tables(self) -> None:
        self.assertEqual(self.attempt({"frozen/20260901/reuse_gap/T1": "fail"}), 0, getattr(self, "last", None))
        control = self.read("out/reuse_gap/threat_determinism_control.json")
        self.assertEqual((control["units"], control["units_equal"], control["all_units_equal"]), (4, 3, False))
        self.assertEqual(control["threat_tables_used_for_decisions"], "frozen (6.6 fallback)")
        self.assertEqual(len(self.read("out/reuse_gap/decisions/20260901.json")), 384)
        decision = self.read("out/reuse_gap/decision_comparison.json")
        self.assertEqual(decision["threat_tables_used"], "frozen (6.6 fallback)")
        self.assertEqual(decision["structural_defects"], [])

    def test_missing_exporter_output_is_a_structural_defect_never_an_empty_table(self) -> None:
        self.assertEqual(self.attempt({"frozen/20260902/reuse_gap/F2": "fail"}), 0, getattr(self, "last", None))
        hashes = self.read("out/reuse_gap/decision_hashes.json")
        self.assertEqual(hashes["missing_pipelines"], [{"seed": "20260902", "pipeline": "F2", "reason": "no committed exporter output"}])
        self.assertEqual(len(self.read("out/reuse_gap/decisions/20260902.json")), 192)
        record = self.read("out/reuse_gap/record_comparison.json")
        self.assertEqual(len(record["structural_defects"]), 24)
        self.assertEqual({d["reason"] for d in record["structural_defects"]}, {"missing or differing twin output"})
        decision = self.read("out/reuse_gap/decision_comparison.json")
        self.assertEqual(len(decision["structural_defects"]), 192)
        self.assertEqual(len(decision["witness_structural_defects"]), 96)
        self.assertTrue((self.root / "raw/twin/20260902/reuse_gap/f2.partial").is_dir())

    def test_whole_run_ceiling_ends_as_controlled_stop(self) -> None:
        self.assertEqual(self.attempt({"*": "sleep:6"}, ceiling=1), rl.EXIT_CONTROLLED_STOP, getattr(self, "last", None))
        terminal = self.read("logs/terminal_status.json")
        self.assertEqual((terminal["status"], terminal["stop_rule"], terminal["stage"]), ("CONTROLLED_STOP", "S8", "engines"))
        self.assertFalse((self.root / "logs/RUN_COMPLETE").exists())
        self.assertFalse((self.root / "out/reuse_gap/decision_hashes.json").exists())

    def test_refusals_before_an_attempt_begins(self) -> None:
        code, text = self.call("init", limits=rl.PROTOCOL_LIMITS | {"container_cpus": 8})
        self.assertEqual(code, rl.EXIT_REFUSED, text)
        self.assertEqual(self.call("run")[0], rl.EXIT_REFUSED)
        self.assertEqual(self.call("init")[0], 0)
        self.assertEqual(self.call("run", attempt="dev99")[0], rl.EXIT_REFUSED)
        self.assertFalse((self.root / "logs").exists())


if __name__ == "__main__":
    unittest.main(verbosity=1)
