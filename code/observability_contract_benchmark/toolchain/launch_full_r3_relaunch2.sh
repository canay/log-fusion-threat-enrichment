#!/usr/bin/env bash
set -euo pipefail

root=<project>/<runs>/confirmatory_run
input="$root/input_revision10_full_r3_relaunch2"
attempt="$root/full_run/attempt22_full_r3_single_revision_relaunch2"
package=/tmp/fw3_observability_full_r3_relaunch2_input_20260828.tar.gz
sidecar="${package}.sha256"
harness=/tmp/run_full_r3_relaunch2_phased.sh
archive=/tmp/fw3_full_r3_attempt22_single_revision_relaunch2.tar.gz
archive_partial="${archive}.partial"
pid_file=/tmp/fw3_full_r3_attempt22_relaunch2.pid
launch_log=/tmp/fw3_full_r3_attempt22_relaunch2.launch.log
expected_package=8681813c4f6a9b071319d7a9ad3c68003b18cbc9f88201c2d383fc76c2515b01
expected_manifest=10461c80e266ebfff82c3aa9c8eef3e3a3d6c5ac88637f0164147452f8342d95
expected_harness=424249d841d8a290dd54ad915b3229fbbb0ba7ce11b08b12198aa6d6f4938257

test -s "$package"
test -s "$sidecar"
test -s "$harness"
test "$(sha256sum "$package" | awk '{print $1}')" = "$expected_package"
test "$(awk '{print $1}' "$sidecar")" = "$expected_package"
test "$(sha256sum "$harness" | awk '{print $1}')" = "$expected_harness"

for path in "$input" "$attempt" "$archive" "$archive_partial" "$pid_file" "$launch_log"; do
  if [[ -e "$path" ]]; then
    printf 'REFUSE_EXISTING_ATTEMPT22_INPUT_OR_OUTPUT|%s\n' "$path" >&2
    exit 71
  fi
done

python3 - "$package" "$harness" "$expected_manifest" <<'PY'
import hashlib, json, pathlib, sys, tarfile
package, harness = pathlib.Path(sys.argv[1]), pathlib.Path(sys.argv[2])
expected_manifest = sys.argv[3].upper()

def digest_bytes(value):
    return hashlib.sha256(value).hexdigest().upper()

def digest_file(path):
    return digest_bytes(path.read_bytes())

with tarfile.open(package, "r:gz") as archive:
    manifest_bytes = archive.extractfile("PACKAGE_MANIFEST.json").read()
    manifest = json.loads(manifest_bytes.decode("utf-8"))

required = {
    "status": "FROZEN_PRELAUNCH_PASS",
    "authorization_verdict": "AUTHORIZE_FULL_COMPUTE",
    "authorization_binding_path": "separate_record",
    "authorized_review_manifest_sha256": "5989FECAA53E6D3CBC178030EED8C1F622725DD0CD0326ED3E7C975C94FE0F19",
    "authorization_stdout_sha256": "063359442CDBFC79D3B531E39E7F7D80CFDB57E1E0CAA6E3E8FE0D60617D6CFA",
    "external_harness_sha256": "424249D841D8A290DD54AD915B3229FBBB0BA7CE11B08B12198AA6D6F4938257",
    "invocation_one_started": False,
    "raw_reuse_allowed": False,
    "attempt22_is_final_route_attempt": True,
    "manuscript_integration_authorized": False,
}
for key, expected in required.items():
    if manifest.get(key) != expected:
        raise SystemExit(f"PACKAGE_MANIFEST_GATE_FAIL:{key}")
if digest_bytes(manifest_bytes) != expected_manifest:
    raise SystemExit("PACKAGE_MANIFEST_HASH_FAIL")
if digest_file(harness) != required["external_harness_sha256"]:
    raise SystemExit("HARNESS_HASH_FAIL")
for member in manifest["files"]:
    lowered = member.lower()
    if any(token in lowered for token in ("attempt21_full", "failure_evidence", ".partial", "fw3_full_r3_attempt21")):
        raise SystemExit(f"PRIOR_ATTEMPT_INPUT_MEMBER:{member}")
PY

nohup setsid bash "$harness" >"$launch_log" 2>&1 </dev/null &
pid=$!
printf '%s\n' "$pid" >"${pid_file}.tmp"
mv "${pid_file}.tmp" "$pid_file"
sleep 2
kill -0 "$pid"
ps -o pid,ppid,lstart,etime,stat,args -p "$pid"
printf 'FULL_R3_RELAUNCH2_LAUNCHED pid=%s log=%s attempt=%s\n' "$pid" "$launch_log" "$attempt"
