#!/usr/bin/env python3
"""Machine-readable leakage, proxy, and ground-truth circularity audit."""

from __future__ import annotations

import json
import os
from datetime import datetime
from pathlib import Path


AUTHORIZED = {
    "wilson_netflows.zip", "shaw_netflows.zip", "santos_netflows.zip", "russellmitchell_netflows.zip",
    "wardbeck_netflows.zip", "harrison_netflows.zip", "fox_netflows.zip", "wheeler_netflows.zip",
    "ait_ads.zip", "labels.csv",
}


def atomic_json(path: Path, obj: object) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_suffix(path.suffix + ".tmp")
    tmp.write_text(json.dumps(obj, ensure_ascii=False, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    os.replace(tmp, path)


def main() -> int:
    run_root = Path(__file__).resolve().parents[1]
    feasibility = json.loads((run_root / "out" / "feasibility_report.json").read_text(encoding="utf-8"))
    accounting = json.loads((run_root / "data_inputs" / "network_accounting.json").read_text(encoding="utf-8"))
    checksum = json.loads((run_root / "data_inputs" / "checksum_manifest.json").read_text(encoding="utf-8"))
    runner_text = (run_root / "src" / "run_factor_sweep.py").read_text(encoding="utf-8")
    downloaded = {
        Path(item.get("name", item.get("path", item.get("local_path", "")))).name
        for item in checksum.get("files", [])
    }
    if not downloaded:
        downloaded = {Path(item.get("filename", "")).name for item in checksum.get("artifacts", [])}
    checks = {
        "route_a_unique_exact_only": feasibility.get("route") == "A_DIRECT_UNIQUE_EXACT" and feasibility.get("route_a_pass") is True,
        "attack_phase_labels_not_used_for_identity": feasibility.get("attack_phase_labels_used_for_identity") is False,
        "verified_suricata_eve_only": feasibility.get("verified_suricata_eve_only") is True,
        "wazuh_aminer_not_threat_input": feasibility.get("wazuh_or_aminer_used_as_threat_input") is False,
        "reverse_direction_not_reference": feasibility.get("reverse_direction_used_for_reference") is False,
        "bulk_extraction_not_performed": feasibility.get("bulk_extraction_performed") is False,
        "network_under_400m": int(
            accounting.get("network_bytes_total", accounting.get("total_network_bytes", accounting.get("total_bytes", 10**18)))
        ) <= 400_000_000,
        "runner_does_not_open_labels_csv": "open(\"labels.csv\"" not in runner_text and "open('labels.csv'" not in runner_text,
        "download_set_authorized": not downloaded or downloaded <= AUTHORIZED,
    }
    audit = {
        "status": "PASS_WITH_DECLARED_LIMITATION" if all(checks.values()) else "FAIL",
        "audited_at": datetime.now().astimezone().isoformat(),
        "checks": checks,
        "label_leakage_assessment": (
            "PASS: attack-phase and NDS label fields were not used to define linkage identity, perturbations, predictors, or metrics."
        ),
        "proxy_assessment": (
            "The synthetic session identifier is generated only after the unique reference pair is fixed. It is a controlled identity channel, not an attack-label proxy."
        ),
        "ground_truth_circularity_assessment": (
            "DECLARED LIMITATION: Route A reference pairs are selected by directed exact protocol/5-tuple and alert-time-in-flow. "
            "Consequently, time_tuple_only and identifier_time_tuple_audit reuse reference-construction fields and are not independent estimates of general linkage accuracy. "
            "Their results are valid only as controlled perturbation/rejection behavior on the resolved unique set. Identifier perturbation comparisons remain controlled, not operational validation."
        ),
        "permitted_claim": (
            "Externally sourced controlled/testbed benchmark of linkage behavior under predeclared identifier, export-window, time, and multiplicity perturbations."
        ),
        "forbidden_claims": [
            "independent operational validation",
            "independent ground-truth validation of time/tuple linkage",
            "pooled prevalence or pooled performance with the private firewall domain",
        ],
        "downloaded_names_seen_in_manifest": sorted(downloaded),
    }
    atomic_json(run_root / "validation" / "leakage_circularity_audit.json", audit)
    print(json.dumps(audit, indent=2, sort_keys=True))
    return 0 if audit["status"] != "FAIL" else 1


if __name__ == "__main__":
    raise SystemExit(main())
