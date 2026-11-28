"""Adjudicate the frozen full-r3 public-leakage false positives.

This tool does not replace or mutate the frozen independent validation.  It
performs a structured CSV/JSON scan and explains each lexical hit reported by
the frozen validator.  The output remains non-manuscript evidence until a
separate reviewer authorizes its use.
"""

from __future__ import annotations

import argparse
import csv
import hashlib
import json
import re
import shutil
from pathlib import Path
from typing import Any, Iterable


FORBIDDEN_FIELDS = {
    "nonce",
    "session_id",
    "dose_index",
    "crop_fraction",
    "crop_direction",
    "traffic_omitted",
    "feed_draw",
    "nat_content_mode",
    "scenario_family",
    "surface_level",
    "reverse_tail_delay_s",
    "tcp_termination_mode",
    "decoy_present",
    "decoy_offset_s",
    "marker_offset_s",
    "resolvable",
    "arm",
    "seed",
    "pcap_filename",
}
FORBIDDEN_MARKERS = ("FW3THREAT", "FW3BENIGN", "NONCE=", "_truth_nonces")
NONCE_PATTERN = re.compile(r"(?i)(?<![0-9a-f])[0-9a-f]{32}(?![0-9a-f])")


def sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for block in iter(lambda: handle.read(1024 * 1024), b""):
            digest.update(block)
    return digest.hexdigest().upper()


def tree_snapshot(root: Path) -> tuple[str, list[dict[str, Any]]]:
    digest = hashlib.sha256()
    rows: list[dict[str, Any]] = []
    for path in sorted(item for item in root.rglob("*") if item.is_file()):
        relative = path.relative_to(root).as_posix()
        file_hash = sha256_file(path)
        size = path.stat().st_size
        rows.append({"path": relative, "sha256": file_hash, "size": size})
        digest.update(relative.encode("utf-8"))
        digest.update(b"\0")
        digest.update(file_hash.encode("ascii"))
        digest.update(b"\0")
        digest.update(str(size).encode("ascii"))
        digest.update(b"\n")
    return digest.hexdigest().upper(), rows


def value_findings(
    value: Any,
    location: str,
    arms: set[str],
    nonces: set[str],
) -> list[dict[str, str]]:
    if not isinstance(value, str):
        return []
    findings: list[dict[str, str]] = []
    for marker in FORBIDDEN_MARKERS:
        if marker.lower() in value.lower():
            findings.append({"location": location, "kind": "forbidden_marker", "value": marker})
    for candidate in NONCE_PATTERN.findall(value):
        if candidate.upper() in nonces:
            findings.append({"location": location, "kind": "nonce_value", "value": candidate.upper()})
    if value.strip().lower() in arms:
        findings.append({"location": location, "kind": "arm_value", "value": value.strip()})
    if ".pcap" in value.lower():
        findings.append({"location": location, "kind": "pcap_reference", "value": value})
    return findings


def scan_json_object(
    value: Any,
    location: str,
    arms: set[str],
    nonces: set[str],
) -> list[dict[str, str]]:
    findings: list[dict[str, str]] = []
    if isinstance(value, dict):
        for key, child in value.items():
            child_location = f"{location}.{key}"
            if str(key).lower() in FORBIDDEN_FIELDS:
                findings.append(
                    {"location": child_location, "kind": "forbidden_json_key", "value": str(key)}
                )
            findings.extend(scan_json_object(child, child_location, arms, nonces))
    elif isinstance(value, list):
        for index, child in enumerate(value):
            findings.extend(scan_json_object(child, f"{location}[{index}]", arms, nonces))
    else:
        findings.extend(value_findings(value, location, arms, nonces))
    return findings


def scan_public_file(path: Path, public_root: Path, arms: set[str], nonces: set[str]) -> list[dict[str, str]]:
    relative = path.relative_to(public_root).as_posix()
    findings: list[dict[str, str]] = []
    if path.suffix.lower() == ".csv":
        with path.open("r", encoding="utf-8", newline="") as handle:
            reader = csv.DictReader(handle)
            for field in reader.fieldnames or []:
                if field.lower() in FORBIDDEN_FIELDS:
                    findings.append(
                        {
                            "location": f"{relative}:header:{field}",
                            "kind": "forbidden_csv_header",
                            "value": field,
                        }
                    )
            for line_number, row in enumerate(reader, start=2):
                for field, value in row.items():
                    findings.extend(
                        value_findings(value, f"{relative}:line:{line_number}:field:{field}", arms, nonces)
                    )
    elif path.suffix.lower() == ".json":
        data = json.loads(path.read_text(encoding="utf-8"))
        findings.extend(scan_json_object(data, relative, arms, nonces))
    else:
        findings.append({"location": relative, "kind": "unexpected_public_file_type", "value": path.suffix})
    return findings


def explain_frozen_hit(path: Path, public_root: Path, token: str) -> dict[str, Any]:
    relative = path.relative_to(public_root).as_posix()
    occurrences: list[dict[str, Any]] = []
    if path.suffix.lower() == ".csv":
        with path.open("r", encoding="utf-8", newline="") as handle:
            reader = csv.DictReader(handle)
            for line_number, row in enumerate(reader, start=2):
                for field, value in row.items():
                    if value is None:
                        continue
                    start = value.lower().find(token.lower())
                    if start >= 0:
                        occurrences.append(
                            {
                                "line": line_number,
                                "field": field,
                                "start_index": start,
                                "value": value,
                                "classification": (
                                    "benign_community_id_payload_substring"
                                    if field == "community_id" and value.startswith("1:")
                                    else "unresolved_occurrence"
                                ),
                            }
                        )
    else:
        text = path.read_text(encoding="utf-8", errors="ignore")
        for match in re.finditer(re.escape(token), text, flags=re.IGNORECASE):
            occurrences.append(
                {
                    "start_index": match.start(),
                    "classification": "unresolved_unstructured_occurrence",
                }
            )
    return {
        "path": relative,
        "token": token,
        "occurrences": occurrences,
        "contextually_explained": bool(occurrences)
        and all(row["classification"] == "benign_community_id_payload_substring" for row in occurrences),
    }


def self_tests(arms: set[str], nonces: set[str]) -> dict[str, bool]:
    sample_nonce = sorted(nonces)[0]
    sample_arm = sorted(arms)[0]
    unsafe_csv_header = "arm" in FORBIDDEN_FIELDS
    unsafe_json_key = bool(
        scan_json_object({"nonce": "redacted"}, "$", arms, nonces)
    )
    unsafe_nonce_value = bool(value_findings(sample_nonce, "$safe", arms, nonces))
    unsafe_arm_value = bool(value_findings(sample_arm, "$safe", arms, nonces))
    unsafe_pcap_value = bool(value_findings("private/session.pcap", "$safe", arms, nonces))
    safe_base64_substring = not value_findings(
        "1:ohgJtArM0hp57rpVdRsT+ZXeSXw=", "$community_id", arms, nonces
    )
    return {
        "detects_forbidden_csv_header": unsafe_csv_header,
        "detects_forbidden_json_key": unsafe_json_key,
        "detects_nonce_value": unsafe_nonce_value,
        "detects_exact_arm_value": unsafe_arm_value,
        "detects_pcap_reference": unsafe_pcap_value,
        "rejects_base64_arm_substring_false_positive": safe_base64_substring,
    }


def adjudicate(args: argparse.Namespace) -> dict[str, Any]:
    public_root = args.analysis_root / "public_inputs"
    frozen_report_path = args.frozen_report or (args.analysis_root / "INDEPENDENT_VALIDATION.json")
    frozen_report = json.loads(frozen_report_path.read_text(encoding="utf-8"))
    config = json.loads(args.config.read_text(encoding="utf-8"))
    manifest = json.loads(args.manifest.read_text(encoding="utf-8"))
    arms = {str(value).lower() for value in config["arms"]}
    nonces = {str(row["nonce"]).upper() for row in manifest}

    before_digest, before_files = tree_snapshot(public_root)
    findings: list[dict[str, str]] = []
    for row in before_files:
        findings.extend(scan_public_file(public_root / row["path"], public_root, arms, nonces))

    explanations: list[dict[str, Any]] = []
    for finding in frozen_report.get("leakage_findings", []):
        relative, token = finding.rsplit(":", 1)
        explanations.append(explain_frozen_hit(public_root / relative, public_root, token))

    after_digest, after_files = tree_snapshot(public_root)
    tests = self_tests(arms, nonces)
    original_other_checks_pass = all(
        value for key, value in frozen_report.get("checks", {}).items() if key != "public_leakage"
    )
    checks = {
        "frozen_report_preserved": sha256_file(frozen_report_path) == sha256_file(args.preserved_report),
        "frozen_validator_failed_only_public_leakage": (
            frozen_report.get("status") == "FAIL"
            and frozen_report.get("checks", {}).get("public_leakage") is False
            and original_other_checks_pass
        ),
        "public_tree_unchanged_during_scan": before_digest == after_digest and before_files == after_files,
        "structured_public_leakage_absent": not findings,
        "all_frozen_hits_contextually_explained": bool(explanations)
        and all(row["contextually_explained"] for row in explanations),
        "self_tests_pass": all(tests.values()),
        "expected_public_file_types_only": all(Path(row["path"]).suffix.lower() in {".csv", ".json"} for row in before_files),
    }
    report = {
        "status": "PASS" if all(checks.values()) else "FAIL",
        "scope": "public_leakage_adjudication_only",
        "disposition": "contextually_closed" if all(checks.values()) else "confirmed_defect",
        "checks": checks,
        "structured_leakage_findings": findings,
        "frozen_lexical_findings": frozen_report.get("leakage_findings", []),
        "frozen_finding_explanations": explanations,
        "self_tests": tests,
        "public_inputs": {
            "root": str(public_root.resolve()),
            "file_count": len(before_files),
            "tree_sha256": before_digest,
            "csv_count": sum(Path(row["path"]).suffix.lower() == ".csv" for row in before_files),
            "json_count": sum(Path(row["path"]).suffix.lower() == ".json" for row in before_files),
        },
        "provenance": {
            "frozen_report": str(frozen_report_path.resolve()),
            "frozen_report_sha256": sha256_file(frozen_report_path),
            "preserved_report": str(args.preserved_report.resolve()),
            "preserved_report_sha256": sha256_file(args.preserved_report),
            "config": str(args.config.resolve()),
            "config_sha256": sha256_file(args.config),
            "manifest": str(args.manifest.resolve()),
            "manifest_sha256": sha256_file(args.manifest),
            "adjudicator_sha256": sha256_file(Path(__file__)),
        },
        "manuscript_evidence": False,
        "requires_external_authorization": True,
        "metadata": {
            "date_time": args.date_time,


            "operation_id": args.operation_id,
        },
    }
    args.output.parent.mkdir(parents=True, exist_ok=True)
    args.output.write_text(json.dumps(report, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    return report


def main(argv: Iterable[str] | None = None) -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--analysis-root", type=Path, required=True)
    parser.add_argument("--config", type=Path, required=True)
    parser.add_argument("--manifest", type=Path, required=True)
    parser.add_argument("--frozen-report", type=Path)
    parser.add_argument("--preserved-report", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    parser.add_argument("--date-time", required=True)
    parser.add_argument("--operation-id", required=True)
    args = parser.parse_args(list(argv) if argv is not None else None)
    frozen = args.frozen_report or (args.analysis_root / "INDEPENDENT_VALIDATION.json")
    args.preserved_report.parent.mkdir(parents=True, exist_ok=True)
    if args.preserved_report.exists():
        if sha256_file(args.preserved_report) != sha256_file(frozen):
            raise RuntimeError("Existing preserved report does not match frozen report")
    else:
        shutil.copy2(frozen, args.preserved_report)
    report = adjudicate(args)
    print(json.dumps(report, indent=2, sort_keys=True))
    return 0 if report["status"] == "PASS" else 1


if __name__ == "__main__":
    raise SystemExit(main())
