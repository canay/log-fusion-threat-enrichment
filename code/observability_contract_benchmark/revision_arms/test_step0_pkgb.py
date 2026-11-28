"""Development tests of step0_pkgb.py: the docker-dependent checks of step 0 (6.2, 6.3, 6.7), exercised with the
stand-in of dev_fake_docker_step0.py, which answers from the frozen r3 environment records. No container starts.




Run: python <run folder>/src/test_step0_pkgb.py   (standard library only; exit code 0 means every test passed)
The lineage check depends on the host (SAME_ENV only on the run host), so the tests assert on every other check and
leave `lineage` out. The r3 records come from the development extraction of step0_extract_r3env.py.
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
PROJECT = HERE.parents[2]
R3ENV = PROJECT / "<audit-records>" / "package_b_run" / "W1" / "w1c" / "dev_r3env"
DOCKER = shlex.quote(Path(sys.executable).as_posix()) + " " + shlex.quote((HERE / "dev_fake_docker_step0.py").as_posix())
R3_IDS = {"T1": "sha256:aed2b2f53b52cfd04741b2a5d98a567e16173b50745f693c21bb56edec9c8f4c",
          "T2": "sha256:ca6a3fad1e7765a8cf9f20a1f5e2cc3698dcda3ac10901a979b296e50601f99e",
          "F1": "sha256:84b233d0b347701b9bfddc3627427aefc8968fc28ac3761647cdd3e78add3e37",
          "F2": "sha256:e4ddf0dad095dce818dc1849c077e2aced76be6ba30119f1c724e8610b492861"}
ENV_FILES = {"ENV_HASHES.json", "host.json", "image_ids.json", "python_packages.txt", "versions.json",
             *(f"{engine}_image_inspect.json" for engine in R3_IDS), *(f"{engine}_packages.txt" for engine in R3_IDS)}


class Step0(unittest.TestCase):
    def setUp(self) -> None:
        self.folder = tempfile.TemporaryDirectory()
        self.out = Path(self.folder.name) / "step0_dev"

    def tearDown(self) -> None:
        self.folder.cleanup()

    def step0(self, arm: str = "e1", scenario: dict | None = None, *extra: str) -> tuple[int, dict]:
        argv = [sys.executable, str(HERE / "step0_pkgb.py"), "--arm", arm, "--dev", "--output-dir", str(self.out),
                "--docker", DOCKER, "--harness-root", str(R3ENV), "--r3-env-records", str(R3ENV / "attempt22" / "env"),
                *extra]
        env = dict(os.environ, FAKE_DOCKER_R3ENV=str(R3ENV / "attempt22" / "env"), FAKE_DOCKER_STEP0=json.dumps(scenario or {}))
        done = subprocess.run(argv, capture_output=True, text=True, encoding="utf-8", errors="replace", env=env, timeout=900)
        record = json.loads((self.out / "STEP0_RECORD.json").read_text(encoding="utf-8"))
        return done.returncode, record

    @staticmethod
    def failed(record: dict) -> set[str]:
        return {item["check"] for item in record["failures"]} - {"lineage"}  # lineage is host-dependent

    def test_the_frozen_images_pass_every_docker_dependent_check(self) -> None:
        _code, record = self.step0()
        self.assertEqual(self.failed(record), set(), record["failures"])
        self.assertNotIn("tool_fault", record)
        checks = record["checks"]
        self.assertEqual({engine: checks["images"][f"{engine}_image"].get("actual_id") or checks["images"][f"{engine}_image"]["id"]
                          for engine in R3_IDS}, R3_IDS)
        self.assertEqual(len(checks["images"]["F2_candidates"]), 2)  # the r3 F2 image has two tags and is one image
        versions = checks["versions"]
        self.assertEqual((versions["T1"]["version"], versions["T2"]["version"], versions["F1"]["nfdump_version"],
                          versions["F2"]["softflowd_version"]), ("7.0.17", "8.0.6", "1.7.3", "1.1.1"))
        self.assertEqual(len(checks["harness"]["matches"]), 1)
        r3 = checks["r3_records"]
        self.assertEqual((r3["found"], r3["differences"], r3["rebuilt"]), ({k: [v] for k, v in R3_IDS.items()}, [], []))
        environment = checks["environment"]
        self.assertEqual((environment["problems"], environment["complete"]), ([], True))
        env_dir = self.out / "env"
        self.assertEqual({path.name for path in env_dir.iterdir()}, ENV_FILES)
        table = json.loads((env_dir / "image_ids.json").read_text(encoding="utf-8"))
        self.assertTrue(all(table[engine]["id"] == R3_IDS[engine] and table[engine]["equal_to_r3_record"]
                            and not table[engine]["declared_rebuilt"] for engine in R3_IDS))
        self.assertEqual(json.loads((env_dir / "F1_image_inspect.json").read_text(encoding="utf-8"))[0]["Id"], R3_IDS["F1"])
        self.assertIn("1.1.1", json.loads((env_dir / "versions.json").read_text(encoding="utf-8"))["F2"]["softflowd_help"])
        hashes = json.loads((env_dir / "ENV_HASHES.json").read_text(encoding="utf-8"))
        self.assertEqual(set(hashes), ENV_FILES - {"ENV_HASHES.json"})

    def test_a_rebuilt_exporter_image_needs_the_declaration(self) -> None:
        scenario = {"rebuilt": ["F1", "F2"]}
        _code, record = self.step0("e1", scenario)
        self.assertEqual(self.failed(record), {"r3_records"}, record["failures"])  # undeclared: S3 stops
        self.assertEqual([item["code"] for item in record["failures"] if item["check"] == "r3_records"], [30])
        self.folder.cleanup()
        self.setUp()
        code, record = self.step0("e1", scenario, "--rebuilt-images", "F1,F2")
        self.assertEqual(self.failed(record), set(), record["failures"])
        r3 = record["checks"]["r3_records"]
        self.assertEqual((r3["declared_rebuilt"], [item["engine"] for item in r3["rebuilt"]], r3["differences"]),
                         (["F1", "F2"], ["F1", "F2"], []))
        self.assertTrue(all(item["present"] not in item["r3"] and "protocol 6.3" in item["disposition"] for item in r3["rebuilt"]))
        table = json.loads((self.out / "env" / "image_ids.json").read_text(encoding="utf-8"))
        self.assertEqual({engine: (table[engine]["declared_rebuilt"], table[engine]["equal_to_r3_record"]) for engine in R3_IDS},
                         {"T1": (False, True), "T2": (False, True), "F1": (True, False), "F2": (True, False)})

    def test_a_declared_rebuild_never_excuses_a_version_difference(self) -> None:
        _code, record = self.step0("e1", {"rebuilt": ["F2"], "softflowd_version": "1.1.2"}, "--rebuilt-images", "F2")
        self.assertEqual(self.failed(record), {"versions"}, record["failures"])
        self.assertEqual(record["checks"]["versions"]["F2"]["softflowd_version"], "1.1.2")
        self.folder.cleanup()
        self.setUp()
        _code, record = self.step0("e1", {"rebuilt": ["F1"], "nfdump_version": "1.7.4"}, "--rebuilt-images", "F1")
        self.assertEqual(self.failed(record), {"versions"}, record["failures"])

    def test_an_absent_or_declared_suricata_image_stops(self) -> None:
        _code, record = self.step0("e1", {"absent": ["T1"]})
        self.assertIn("images", self.failed(record))
        self.assertIn("T1: no image ID was measured", record["checks"]["environment"]["problems"])
        # --rebuilt-images cannot name a Suricata image: its ID is fixed by 0.2
        done = subprocess.run([sys.executable, str(HERE / "step0_pkgb.py"), "--arm", "e1", "--dev", "--output-dir",
                               str(self.out), "--rebuilt-images", "T1"], capture_output=True, text=True, timeout=120)
        self.assertEqual(done.returncode, 2)
        self.assertIn("invalid choice", done.stderr)

    def test_e2_records_the_usage_texts_for_the_effective_defaults(self) -> None:
        _code, record = self.step0("e2")
        self.assertEqual(self.failed(record), set(), record["failures"])
        defaults = json.loads((self.out / "e2_effective_defaults.json").read_text(encoding="utf-8"))
        self.assertEqual(set(defaults["tools"]), {"nfpcapd_help", "softflowd_help"})
        self.assertTrue(any("default 8192" in item["text"] for item in defaults["tools"]["softflowd_help"]["default_lines"]))

    def test_a_binding_step0_refuses_a_stand_in_docker(self) -> None:
        run_folder = Path(self.folder.name) / "run_folder"
        run_folder.mkdir()
        done = subprocess.run([sys.executable, str(HERE / "step0_pkgb.py"), "--arm", "e1", "--run-folder", str(run_folder),
                               "--project", str(PROJECT), "--docker", DOCKER], capture_output=True, text=True, timeout=120)
        self.assertNotEqual(done.returncode, 0)
        self.assertIn("a binding run uses the docker command itself", done.stderr)
        self.assertEqual(list(run_folder.iterdir()), [])  # refused before anything was written


if __name__ == "__main__":
    unittest.main(verbosity=1)
