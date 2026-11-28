"""Manifest-bound preflights of protocol 6.9 for a planned package B run manifest (MC-20261115-R1-PACKAGE-B, v10).



Stamp note: the first write of this file (measured 20:10:30) carried a typed 20:12; this stamp is the measured time
of the revision that follows the first development run of the script.

It inspects the RUN_MANIFEST.json that the controller's `init` wrote (status `planned`) and runs, in this order:
  lock        <protocol-lock-tool> verify must return 0 and the live protocol must have the locked SHA-256 (S1)
  step0       binding only: the step-0 record of the run folder passed (exit code 0, SAME_ENV, not a development run)
  durability  the 31 section-10 fields are present and non-empty in `durability_preflight`, and the central
              <durability-plan-gate> plan-check accepts the manifest (content of the fields, prelaunch freeze chain
              and freeze binding of a manuscript-facing manifest, retired run roots, run_kind classification)
  arguments   the central protocol_argument_problems() finds no mismatch and no unpassed numeric value; every numeric
              hyperparameter equals protocol 6.10; the comparison is shown to be live by two controls (a changed value
              must be reported as a mismatch, a removed flag as unpassed); for E2 the two removed timeout arguments
              are declared as non-numeric intended absences, so they are not reported as unpassed parameters
  freeze      binding only: <freeze-tool> <project> --phase prelaunch --contract <freeze_contract_path> returns 0
              and the contract's post_gate_continuation block forbids confirmatory_on_primary_fail and authorizes no
              exploratory continuation
Nothing is launched and no exporter, engine or container runs. The record is written once to
<output root>/preflight/PREFLIGHT_RECORD_<attempt id>.json and binds the manifest by SHA-256; the controller's `run`
refuses a binding launch without a passing record of the unchanged manifest.

Usage: python <run folder>/src/preflight_pkgb.py [--manifest PATH] [--project DIR] [--central DIR]
Exit codes: 0 every applicable preflight passed; 30 a preflight failed; 2 refused (no planned manifest).
"""

from __future__ import annotations

import argparse
import copy
import json
import subprocess
import sys
from pathlib import Path
from typing import Any

sys.path.insert(0, str(Path(__file__).resolve().parent))

import pkgb_runlib as rl  # noqa: E402


def run(argv: list[str]) -> dict[str, Any]:
    done = subprocess.run([str(a) for a in argv], capture_output=True, text=True, encoding="utf-8", errors="replace", timeout=900)
    return {"argv": [str(a) for a in argv], "rc": done.returncode, "stdout": done.stdout[-3000:], "stderr": done.stderr[-1500:]}


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Manifest-bound preflights of protocol 6.9.")
    parser.add_argument("--manifest")
    parser.add_argument("--project")
    parser.add_argument("--central")
    args = parser.parse_args(argv)
    code_dir = Path(__file__).resolve().parent
    run_folder = code_dir.parent
    project = Path(args.project).resolve() if args.project else run_folder.parents[1]
    central = (Path(args.central).resolve() if args.central
               else project.parents[2] / "<authors-workflow>" / "pipeline" / "tools")
    manifest_path = Path(args.manifest).resolve() if args.manifest else run_folder / "RUN_MANIFEST.json"
    if not manifest_path.is_file():
        print(json.dumps({"exit_code": 2, "refused": f"no run manifest at {manifest_path}"}))
        return 2
    manifest = rl.read_json(manifest_path)
    if manifest.get("status") != "planned" or manifest.get("finalized"):
        print(json.dumps({"exit_code": 2, "refused": f"the manifest is not planned (status {manifest.get('status')})"}))
        return 2
    out_root = manifest_path.parent
    binding = str(manifest.get("run_kind", "")).split()[0:1] == ["canonical"]
    arm = manifest.get("arm")
    record: dict[str, Any] = {"schema": "fw3-pkgb-preflight-v1", "manifest": str(manifest_path),
                              "manifest_sha256": rl.sha_file(manifest_path), "attempt_id": manifest.get("attempt_id"),
                              "arm": arm, "binding": binding, "started": rl.now_iso(), "checks": {}, "failures": []}

    def fail(check: str, reason: str) -> None:
        record["failures"].append({"check": check, "reason": reason})

    # ---- lock (S1) ------------------------------------------------------------------------------------------
    lock = run([sys.executable, central / "<protocol-lock-tool>", "verify", project, "--change-id", rl.CHANGE_ID,
                "--protocol", rl.PROTOCOL_REL])
    protocol_sha = rl.sha_file(project / rl.PROTOCOL_REL)
    record["checks"]["lock"] = {"command": lock, "protocol_sha256": protocol_sha}
    if lock["rc"] != 0 or protocol_sha != rl.PROTOCOL_SHA256 or manifest.get("protocol", {}).get("sha256") != protocol_sha:
        fail("lock", f"lock verify rc={lock['rc']}; protocol sha256 {protocol_sha[:12]}")

    # ---- step 0 (binding) -----------------------------------------------------------------------------------
    if binding:
        step0_path = run_folder / "step0" / "STEP0_RECORD.json"
        if not step0_path.is_file():
            record["checks"]["step0"] = {"present": False}
            fail("step0", "no binding step-0 record (7.1: step 0 comes first)")
        else:
            step0 = rl.read_json(step0_path)
            lineage = step0.get("checks", {}).get("lineage", {})
            record["checks"]["step0"] = {"present": True, "exit_code": step0.get("exit_code"), "dev_run": step0.get("dev_run"),
                                         "arm": step0.get("arm"), "same_env": lineage.get("same_env"),
                                         "sha256": rl.sha_file(step0_path)}
            if step0.get("exit_code") != 0 or step0.get("dev_run") or not lineage.get("same_env") or step0.get("arm") != str(arm).lower():
                fail("step0", "step 0 did not pass for this arm, or lineage is not SAME_ENV (S3)")
            if manifest.get("inputs", {}).get("step0_record_sha256") != rl.sha_file(step0_path):
                fail("step0", "the manifest names another step-0 record")
    else:
        record["checks"]["step0"] = {"applicable": False, "reason": "development manifest"}

    # ---- durability preflight ---------------------------------------------------------------------------------
    block = manifest.get("durability_preflight") if isinstance(manifest.get("durability_preflight"), dict) else {}
    missing = [name for name in rl.SECTION10_FIELDS if not str(block.get(name, "")).strip()]
    plan = run([sys.executable, central / "<durability-plan-gate>", "plan-check", manifest_path, "--project", project,
                "--measure-disk", out_root, "--human"])
    record["checks"]["durability"] = {"section10_fields": len(rl.SECTION10_FIELDS), "missing_fields": missing, "plan_check": plan}
    if missing:
        fail("durability", f"{len(missing)} section-10 field(s) missing: {missing[:5]}")
    if plan["rc"] != 0 or not plan["stdout"].lstrip().startswith("OK"):
        fail("durability", f"<durability-plan-gate> plan-check rc={plan['rc']}")

    # ---- protocol-argument preflight ----------------------------------------------------------------------------
    sys.path.insert(0, str(central))
    from experiment_freeze import protocol_argument_problems  # the mechanical owner of the rule

    config_path = project / str(manifest.get("config", ""))
    config_text = config_path.read_text(encoding="utf-8") if manifest.get("config") and config_path.is_file() else ""
    hyper = manifest.get("hyperparameters") or {}
    numeric = {key: value for key, value in hyper.items() if isinstance(value, (int, float)) and not isinstance(value, bool)}
    problems = protocol_argument_problems(manifest, config_text=config_text)
    changed, removed = copy.deepcopy(manifest), copy.deepcopy(manifest)
    probe = "per_invocation_timeout_s"
    flag = "--" + probe.replace("_", "-")
    changed["command"] = str(manifest.get("command", "")).replace(f"{flag} {rl.PROTOCOL_LIMITS[probe]}", f"{flag} 601")
    removed["command"] = str(manifest.get("command", "")).replace(f"{flag} {rl.PROTOCOL_LIMITS[probe]}", "")
    control_changed = protocol_argument_problems(changed, config_text="")
    control_removed = protocol_argument_problems(removed, config_text="")
    absences = {key: value for key, value in hyper.items() if isinstance(value, str) and value.startswith("intended absence")}
    record["checks"]["arguments"] = {
        "numeric_hyperparameters": numeric, "problems": problems, "intended_absences": sorted(absences),
        "control_changed_value_reported": any("protocol_argument_mismatch" in p and probe in p for p in control_changed),
        "control_removed_flag_reported": any("protocol_argument_unpassed" in p and probe in p for p in control_removed),
        "config": manifest.get("config"), "config_present": bool(config_text)}
    if problems:
        fail("arguments", "; ".join(problems)[:600])
    if numeric != rl.PROTOCOL_LIMITS:
        fail("arguments", f"numeric hyperparameters differ from protocol 6.10: {numeric}")
    if not record["checks"]["arguments"]["control_changed_value_reported"] or not record["checks"]["arguments"]["control_removed_flag_reported"]:
        fail("arguments", "the comparison is not live: a control was not reported (the manifest date or its command is off)")
    if arm == "E2" and sorted(absences) != ["default_profile_nfpcapd_e", "default_profile_softflowd_t"]:
        fail("arguments", "the E2 manifest does not declare the two removed timeout arguments as intended absences")

    # ---- prelaunch freeze (binding) ------------------------------------------------------------------------------
    if binding:
        contract_rel = manifest.get("freeze_contract_path")
        freeze: dict[str, Any] = {"contract": contract_rel}
        if not contract_rel:
            fail("freeze", "a binding manifest names no freeze_contract_path")
        else:
            freeze["command"] = run([sys.executable, central / "<freeze-tool>", project, "--phase", "prelaunch",
                                     "--contract", contract_rel])
            contract = rl.read_json(project / contract_rel) if (project / contract_rel).is_file() else {}
            continuation = contract.get("post_gate_continuation") or {}
            freeze["confirmatory_on_primary_fail"] = continuation.get("confirmatory_on_primary_fail")
            freeze["exploratory_authorization"] = (continuation.get("exploratory_non_rescue") or {}).get("authorization")
            freeze["run_id_equal"] = contract.get("run_id") == manifest.get("run_id")
            freeze["freeze_id_equal"] = contract.get("freeze_id") == (manifest.get("freeze") or {}).get("freeze_id")
            if freeze["command"]["rc"] != 0:
                fail("freeze", f"<freeze-tool> --phase prelaunch rc={freeze['command']['rc']}")
            if freeze["confirmatory_on_primary_fail"] != "forbidden" or freeze["exploratory_authorization"] != "none":
                fail("freeze", "the continuation block is not `forbidden` and `none`")
            if not freeze["run_id_equal"] or not freeze["freeze_id_equal"]:
                fail("freeze", "the contract's run_id or freeze_id differs from the manifest's")
        record["checks"]["freeze"] = freeze
    else:
        record["checks"]["freeze"] = {"applicable": False, "reason": "development manifest (run_kind smoke) names no contract"}

    record["ended"] = rl.now_iso()
    record["pass"] = not record["failures"]
    record["exit_code"] = 0 if record["pass"] else 30
    target = out_root / "preflight" / f"PREFLIGHT_RECORD_{manifest.get('attempt_id')}.json"
    if target.exists():  # a failed preflight is kept; a repeat is written beside it
        index = 2
        while target.with_name(f"{target.stem}_try{index}.json").exists():
            index += 1
        target = target.with_name(f"{target.stem}_try{index}.json")
    digest = rl.write_new_json(target, record)
    print(json.dumps({"exit_code": record["exit_code"], "pass": record["pass"], "failures": record["failures"],
                      "record": str(target), "record_sha256": digest}, indent=1))
    return record["exit_code"]


if __name__ == "__main__":
    raise SystemExit(main())
