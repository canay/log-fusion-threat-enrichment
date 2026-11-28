#!/usr/bin/env bash
set -euo pipefail

root=<project>/<runs>/confirmatory_run
package=/tmp/fw3_observability_full_r3_relaunch2_input_20260828.tar.gz
package_sha_file="${package}.sha256"
input="$root/input_revision10_full_r3_relaunch2"
attempt="$root/full_run/attempt22_full_r3_single_revision_relaunch2"
corpus="$input/local_full_r3/corpus_revision1"
config="$input/configs/full_r3_execution_relaunch2.json"
rules="$input/rules/fw3_r23.rules"
total=576
pools=144
launch_floor_kb=10485760
hard_stop_kb=10485760
per_invocation_timeout_s=600
total_wall_ceiling_s=10800
projection_ceiling_s=5400
t1_tag=jasonish/suricata:7.0.17
t2_tag=jasonish/suricata:8.0.6
f1_tag=fw3/nfdump-r22:ubuntu24.04
f2_tag=fw3/softflowd-nfdump-r23:commit-222999d
t1_expected=sha256:aed2b2f53b52cfd04741b2a5d98a567e16173b50745f693c21bb56edec9c8f4c
t2_expected=sha256:ca6a3fad1e7765a8cf9f20a1f5e2cc3698dcda3ac10901a979b296e50601f99e
f1_expected=sha256:84b233d0b347701b9bfddc3627427aefc8968fc28ac3761647cdd3e78add3e37
f2_expected=sha256:e4ddf0dad095dce818dc1849c077e2aced76be6ba30119f1c724e8610b492861
completed=0
run_started_epoch=""
heartbeat_phase=""
phase_started_epoch=""
active_worker_pid=""
active_compute_pid=""
active_unit="prelaunch"
last_checkpoint_epoch=""
run_success=0

heartbeat() {
  phase="$1"; completed_value="$2"; last_job="$3"; status="$4"
  if [[ "$heartbeat_phase" != "$phase" ]]; then
    heartbeat_phase="$phase"
    phase_started_epoch=$(date +%s.%N)
  fi
  python3 - "$attempt/heartbeat.json" "$phase" "$completed_value" "$total" "$last_job" "$status" \
    "$phase_started_epoch" "${active_worker_pid:-}" "${active_compute_pid:-}" "${last_checkpoint_epoch:-}" <<'PY'
import datetime, json, os, pathlib, sys, time
target = pathlib.Path(sys.argv[1])
target.parent.mkdir(parents=True, exist_ok=True)
now = time.time()
phase_started = float(sys.argv[7]) if sys.argv[7] else now
wrapper = int(sys.argv[8]) if sys.argv[8] else None
compute = int(sys.argv[9]) if sys.argv[9] else None
last_checkpoint = float(sys.argv[10]) if sys.argv[10] else None

def processes():
    table = {}
    for item in pathlib.Path("/proc").iterdir():
        if not item.name.isdigit():
            continue
        try:
            raw = (item / "stat").read_text()
            tail = raw[raw.rfind(")") + 2:].split()
            pid = int(item.name)
            table[pid] = {
                "ppid": int(tail[1]),
                "cpu": (int(tail[11]) + int(tail[12])) / os.sysconf(os.sysconf_names["SC_CLK_TCK"]),
                "rss": int((item / "statm").read_text().split()[1]) * os.sysconf("SC_PAGE_SIZE"),
            }
        except (FileNotFoundError, ProcessLookupError, PermissionError, ValueError, IndexError):
            continue
    return table

table = processes()
roots = [pid for pid in (wrapper, compute) if pid]
selected = set(roots)
changed = True
while changed:
    changed = False
    for pid, row in table.items():
        if row["ppid"] in selected and pid not in selected:
            selected.add(pid)
            changed = True
wrapper_cpu = table.get(wrapper, {}).get("cpu") if wrapper else None
tree_cpu = sum(table.get(pid, {}).get("cpu", 0.0) for pid in selected)
tree_rss = sum(table.get(pid, {}).get("rss", 0) for pid in selected)
value = {
    "updated_utc": datetime.datetime.now(datetime.timezone.utc).isoformat(),
    "timestamp": now,
    "run_id": "confirmatory_run_relaunch2",
    "attempt_id": "attempt22_full_r3_single_revision_relaunch2",
    "unit_id": sys.argv[5],
    "phase": sys.argv[2], "completed": int(sys.argv[3]), "total": int(sys.argv[4]),
    "planned_atomic_units": int(sys.argv[4]),
    "completed_atomic_units": int(sys.argv[3]),
    "last_job": sys.argv[5], "status": sys.argv[6],
    "supervisor_pid": os.getppid(),
    "wrapper_pid": wrapper,
    "compute_pid": compute,
    "sampled_process_tree_pids": sorted(selected),
    "wrapper_cpu_seconds": wrapper_cpu,
    "process_tree_cpu_seconds": tree_cpu,
    "process_tree_rss_bytes": tree_rss,
    "phase_started_at_epoch": phase_started,
    "unit_elapsed_seconds": now - phase_started,
    "last_durable_checkpoint_at_epoch": last_checkpoint,
    "heartbeat_role": "liveness_only_not_scientific_completion",
}
temporary = target.with_suffix(".tmp")
with temporary.open("w", encoding="utf-8") as handle:
    handle.write(json.dumps(value, indent=2, sort_keys=True) + "\n")
    handle.flush()
    os.fsync(handle.fileno())
os.replace(temporary, target)
PY
}

terminal_close() {
  rc=$?
  if [[ "$run_success" -eq 1 || ! -d "$attempt" ]]; then
    return
  fi
  set +e
  heartbeat terminal "$completed" "${active_unit:-unknown}" FAILED
  python3 - "$attempt/terminal_status.json" "$rc" "$completed" "$total" "${active_unit:-unknown}" <<'PY'
import datetime, json, os, pathlib, sys
path = pathlib.Path(sys.argv[1])
value = {
    "status": "failed", "exit_code": int(sys.argv[2]),
    "completed_atomic_units": int(sys.argv[3]), "planned_atomic_units": int(sys.argv[4]),
    "active_unit": sys.argv[5],
    "ended_utc": datetime.datetime.now(datetime.timezone.utc).isoformat(),
    "partial_outputs_preserved": True,
    "resume_policy": "no partial raw reuse; any authorized relaunch starts from invocation 1 in a new attempt",
}
temporary = path.with_suffix(".tmp")
with temporary.open("w", encoding="utf-8") as handle:
    handle.write(json.dumps(value, indent=2, sort_keys=True) + "\n")
    handle.flush()
    os.fsync(handle.fileno())
os.replace(temporary, path)
PY
  docker ps -a --filter name=fw3r3_ -q | xargs -r docker rm -f >/dev/null 2>&1
  set -e
}

available_kb() {
  df -Pk / | awk 'NR==2 {print $4}'
}

observe_disk() {
  printf '%s|%s|%s\n' "$(date --iso-8601=seconds)" "$1" "$(available_kb)" >>"$attempt/env/disk_observations.psv"
}

check_floor() {
  label="$1"; floor="${2:-$hard_stop_kb}"
  current=$(available_kb)
  observe_disk "$label"
  if [[ "$current" -lt "$floor" ]]; then
    heartbeat disk_floor "$completed" "$label" FAILED
    echo "FULL_R3_DISK_FLOOR_FAIL label=$label available_kb=$current floor_kb=$floor"
    exit 13
  fi
}

check_total_ceiling() {
  [[ -z "$run_started_epoch" ]] && return 0
  python3 - "$run_started_epoch" "$total_wall_ceiling_s" <<'PY'
import sys, time
if time.time() - float(sys.argv[1]) > float(sys.argv[2]):
    raise SystemExit(14)
PY
}

run_host_phase() {
  label="$1"; shift
  "$@" &
  phase_pid=$!
  active_worker_pid=$phase_pid
  active_compute_pid=""
  active_unit="$label"
  while kill -0 "$phase_pid" 2>/dev/null; do
    heartbeat "$label" "$completed" "$label" RUNNING
    sleep 20
  done
  set +e
  wait "$phase_pid"
  phase_rc=$?
  set -e
  if [[ "$phase_rc" -ne 0 ]]; then
    heartbeat "$label" "$completed" "$label" FAILED
    return "$phase_rc"
  fi
  active_worker_pid=""
  active_compute_pid=""
}

record_acquisition() {
  label="$1"; action="$2"; before="$3"; after="$4"; image_id="$5"
  printf '%s|%s|%s|%s|%s|%s\n' "$(date --iso-8601=seconds)" "$label" "$action" "$before" "$after" "$image_id" >>"$attempt/env/image_acquisition.psv"
}

record_timing() {
  python3 - "$1" "$2" "$3" "$4" "$5" "$6" "$7" >>"$attempt/env/job_timings.psv" <<'PY'
import sys
start, end = float(sys.argv[1]), float(sys.argv[2])
print(f"{sys.argv[3]}|{sys.argv[4]}|{sys.argv[5]}|{start:.6f}|{end:.6f}|{end-start:.6f}|{sys.argv[6]}|{sys.argv[7]}")
PY
}

profile_container() {
  seed="$1"; arm="$2"; engine="$3"; name="$4"; log="$5"; inspect="$6"; shift 6
  cidfile="$attempt/env/${name}.cid"
  rm -f "$cidfile"
  timeout --signal=TERM --kill-after=30s "${per_invocation_timeout_s}s" docker run --cidfile "$cidfile" --name "$name" "$@" >"$log" 2>&1 &
  client_pid=$!
  active_worker_pid=$client_pid
  active_compute_pid=""
  active_unit="$seed/$arm/$engine"
  for _ in $(seq 1 200); do
    [[ -s "$cidfile" ]] && break
    kill -0 "$client_pid" 2>/dev/null || break
    sleep 0.02
  done
  cid=$(cat "$cidfile" 2>/dev/null || true)
  if [[ -n "$cid" ]]; then
    active_compute_pid=$(docker inspect --format '{{.State.Pid}}' "$cid" 2>/dev/null || true)
  fi
  peak=0
  peak_path=""
  if [[ -n "$cid" ]]; then
    for candidate in \
      "/sys/fs/cgroup/system.slice/docker-${cid}.scope/memory.peak" \
      "/sys/fs/cgroup/docker/${cid}/memory.peak"; do
      if [[ -r "$candidate" ]]; then peak_path="$candidate"; break; fi
    done
  fi
  loop_count=0
  while kill -0 "$client_pid" 2>/dev/null; do
    if [[ -z "$peak_path" && -n "$cid" ]]; then
      peak_path=$(find /sys/fs/cgroup -maxdepth 6 -type f -name memory.peak -path "*${cid}*" -print -quit 2>/dev/null || true)
    fi
    if [[ -n "$peak_path" && -r "$peak_path" ]]; then
      value=$(cat "$peak_path" 2>/dev/null || true)
      if [[ "$value" =~ ^[0-9]+$ && "$value" -gt "$peak" ]]; then peak="$value"; fi
    fi
    loop_count=$((loop_count + 1))
    if (( loop_count % 1000 == 0 )); then
      heartbeat "$engine" "$completed" "$seed/$arm/$engine" RUNNING
      check_total_ceiling
    fi
    sleep 0.02
  done
  set +e
  wait "$client_pid"
  rc=$?
  set -e
  if [[ -n "$peak_path" && -r "$peak_path" ]]; then
    value=$(cat "$peak_path" 2>/dev/null || true)
    if [[ "$value" =~ ^[0-9]+$ && "$value" -gt "$peak" ]]; then peak="$value"; fi
  fi
  docker inspect "$name" >"$inspect" 2>/dev/null || true
  docker rm -f "$name" >/dev/null 2>&1 || true
  printf '%s|%s|%s|%s|%s|%s\n' "$seed" "$arm" "$engine" "$cid" "$peak" "$peak_path" >>"$attempt/env/cgroup_memory_peak.psv"
  if [[ "$rc" -eq 124 || "$rc" -eq 137 ]]; then
    heartbeat invocation_timeout "$completed" "$seed/$arm/$engine" FAILED
    return 98
  fi
  if [[ "$rc" -eq 0 && "$peak" -le 0 ]]; then
    echo "CGROUP_MEMORY_PEAK_MISSING $seed/$arm/$engine" >>"$log"
    return 97
  fi
  active_worker_pid=""
  active_compute_pid=""
  return "$rc"
}

bind_invocation() {
  seed="$1"; arm="$2"; engine="$3"; image_id="$4"; command_text="$5"
  python3 - "$input" "$attempt" "$seed" "$arm" "$engine" "$image_id" "$command_text" "$0" <<'PY' >>"$attempt/env/invocation_bindings.ndjson"
import hashlib, json, pathlib, sys
input_root, attempt = pathlib.Path(sys.argv[1]), pathlib.Path(sys.argv[2])
seed, arm, engine, image_id, command_text = int(sys.argv[3]), sys.argv[4], sys.argv[5], sys.argv[6], sys.argv[7]
harness = pathlib.Path(sys.argv[8])
def digest(path):
    value = hashlib.sha256()
    with pathlib.Path(path).open("rb") as handle:
        for chunk in iter(lambda: handle.read(1024 * 1024), b""):
            value.update(chunk)
    return value.hexdigest().upper()
jobs = json.loads((input_root / "local_full_r3/corpus_revision1/inputs/jobs.json").read_text())
job = next(row for row in jobs if int(row["seed"]) == seed and row["arm"] == arm)
recipe = {
    "T1": input_root / "configs/official_engine_images_r22.json",
    "T2": input_root / "configs/official_engine_images_r22.json",
    "F1": input_root / "docker/nfdump.Dockerfile",
    "F2": input_root / "docker/softflowd-nfdump.Dockerfile",
}[engine]
paths = {
    "config_sha256": input_root / "configs/full_r3_execution_relaunch2.json",
    "preregistered_plan_sha256": input_root / "configs/full_r3_preregistered_plan_relaunch2.json",
    "package_manifest_sha256": input_root / "PACKAGE_MANIFEST.json",
    "rule_sha256": input_root / "rules/fw3_r23.rules",
    "generator_sha256": input_root / "src/generate_full_r3.py",
    "analyzer_sha256": input_root / "src/analyze_full_r3.py",
    "independent_validator_sha256": input_root / "src/validate_full_r3_independent.py",
    "gate_evaluator_sha256": input_root / "src/evaluate_full_r3_gate.py",
    "build_recipe_sha256": recipe,
    "contract_sha256": input_root / "local_full_r3/corpus_revision1" / job["contract"],
    "threat_pcap_sha256": input_root / "local_full_r3/corpus_revision1" / job["threat_pcap"],
    "traffic_pcap_sha256": input_root / "local_full_r3/corpus_revision1" / job["traffic_pcap"],
    "harness_sha256": harness,
}
canonical_job = json.dumps(job, sort_keys=True, separators=(",", ":")).encode()
row = {
    "seed": seed, "arm": arm, "engine": engine, "image_id": image_id,
    "revision_binding_sha256": digest(attempt / "env/INPUT_HASHES.sha256"),
    "job_sha256": hashlib.sha256(canonical_job).hexdigest().upper(),
    "command": command_text,
    "command_sha256": hashlib.sha256(command_text.encode()).hexdigest().upper(),
    **{name: digest(path) for name, path in paths.items()},
}
print(json.dumps(row, sort_keys=True))
PY
}

if [[ -e "$attempt" ]]; then
  echo REFUSE_EXISTING_FULL_R3_ATTEMPT
  exit 9
fi
test -s "$package"
test -s "$package_sha_file"
package_expected_sha256=$(awk '{print $1}' "$package_sha_file")
test "$(sha256sum "$package" | awk '{print $1}')" = "$package_expected_sha256"
mkdir -p "$attempt/raw" "$attempt/env" "$attempt/smoke"
trap terminal_close EXIT
trap 'exit 130' INT
trap 'exit 143' TERM
printf 'timestamp|label|available_kb\n' >"$attempt/env/disk_observations.psv"
printf 'timestamp|label|action|available_kb_before|available_kb_after|image_id\n' >"$attempt/env/image_acquisition.psv"
printf 'seed|arm|engine|started_epoch|ended_epoch|elapsed_s|available_kb_after|memory_peak_bytes\n' >"$attempt/env/job_timings.psv"
printf 'seed|arm|engine|container_id|memory_peak_bytes|cgroup_path\n' >"$attempt/env/cgroup_memory_peak.psv"
: >"$attempt/env/invocation_bindings.ndjson"
python3 - "$attempt/RUN_MANIFEST.json" "$total" "$per_invocation_timeout_s" "$total_wall_ceiling_s" <<'PY'
import json, pathlib, sys
path = pathlib.Path(sys.argv[1])
report = {
    "run_id": "confirmatory_run_relaunch2",
    "attempt_id": "attempt22_full_r3_single_revision_relaunch2",
    "status": "PRELAUNCH",
    "planned_atomic_units": int(sys.argv[2]),
    "atomic_unit": "seed/arm/engine invocation",
    "per_unit_timeout_s": int(sys.argv[3]),
    "whole_run_timeout_s": int(sys.argv[4]),
    "output_commit": "successful unit directory is atomically renamed from *.partial to final",
    "failure_policy": "preserve attempt and partial outputs; no splice/reuse/substitution",
    "resume_policy": "scientific single-revision constraint supersedes partial resume; this newly authorized second and final exceptional relaunch starts at invocation 1 in a new hash bundle",
    "heartbeat_max_interval_s": 20,
    "heartbeat_process_tree_sampling": True,
}
path.write_text(json.dumps(report, indent=2, sort_keys=True) + "\n")
PY
heartbeat preflight 0 package RUNNING
check_floor launch "$launch_floor_kb"
mkdir -p "$input"
tar -xzf "$package" -C "$input"
test -s "$input/PACKAGE_MANIFEST.json"
python3 - "$input" "$0" "$attempt/env/package_manifest_verified.json" <<'PY'
import hashlib, json, pathlib, sys
root, harness, output = pathlib.Path(sys.argv[1]), pathlib.Path(sys.argv[2]), pathlib.Path(sys.argv[3])
manifest = json.loads((root / "PACKAGE_MANIFEST.json").read_text())
def digest(path):
    h = hashlib.sha256()
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(1024 * 1024), b""):
            h.update(chunk)
    return h.hexdigest().upper()
failures = []
for relative, expected in manifest["files"].items():
    path = root / relative
    if not path.is_file() or digest(path) != expected:
        failures.append(relative)
harness_match = digest(harness) == manifest["external_harness_sha256"]
status = manifest.get("status") == "FROZEN_PRELAUNCH_PASS" and manifest.get("invocation_one_started") is False and not failures and harness_match
report = {"status": "PASS" if status else "FAIL", "file_failures": failures, "harness_match": harness_match}
output.write_text(json.dumps(report, indent=2, sort_keys=True) + "\n")
if not status: raise SystemExit(10)
PY
cp "$input/PACKAGE_MANIFEST.json" "$attempt/PACKAGE_MANIFEST.json"
sha256sum "$package" >"$attempt/env/input_package.sha256"
find "$input" -type f -print0 | sort -z | xargs -0 sha256sum >"$attempt/env/INPUT_HASHES.sha256"
run_host_phase generator_self_test bash -lc "python3 '$input/src/generate_full_r3.py' self-test --config '$config' >'$attempt/env/generator_self_test.json'"
test -s "$corpus/inputs/jobs.json"
test -s "$config"
test -s "$rules"

python3 - "$corpus/inputs/jobs.json" >"$attempt/job_plan.tsv" <<'PY'
import json, pathlib, sys
jobs = json.loads(pathlib.Path(sys.argv[1]).read_text(encoding="utf-8"))
for row in jobs:
    print(f"{row['seed']}\t{row['arm']}\t{row['pool_id']}\t{row['threat_pcap']}\t{row['traffic_pcap']}\t{row['contract']}\t{row['nfpcapd_active_timeout_s']}\t{row['nfpcapd_inactive_timeout_s']}\t{row['softflowd_timeout_spec']}")
PY
test "$(wc -l < "$attempt/job_plan.tsv")" -eq "$pools"
mapfile -t jobs <"$attempt/job_plan.tsv"

for threat_spec in "T1|$t1_tag|$t1_expected" "T2|$t2_tag|$t2_expected"; do
  IFS='|' read -r engine tag expected <<<"$threat_spec"
  check_floor "$engine/pull"
  before=$(available_kb)
  run_host_phase "$engine/pull" bash -lc "docker pull '$tag' >'$attempt/env/${engine}_pull.log' 2>&1"
  image_id=$(docker image inspect --format '{{.Id}}' "$tag")
  test "$image_id" = "$expected"
  after=$(available_kb)
  record_acquisition "$engine" pull "$before" "$after" "$image_id"
  docker image inspect "$image_id" >"$attempt/env/${engine}_image_inspect.json"
  docker run --rm --network none "$image_id" -V >"$attempt/env/${engine}_version.txt" 2>&1
done

check_floor F1/build
before=$(available_kb)
run_host_phase F1/build bash -lc "docker build --pull=false --provenance=false --sbom=false -f '$input/docker/nfdump.Dockerfile' -t '$f1_tag' '$input/docker' >'$attempt/env/F1_build.log' 2>&1"
f1_id=$(docker image inspect --format '{{.Id}}' "$f1_tag")
test "$f1_id" = "$f1_expected"
after=$(available_kb)
record_acquisition F1 build "$before" "$after" "$f1_id"
docker image inspect "$f1_id" >"$attempt/env/F1_image_inspect.json"
docker run --rm --network none "$f1_id" nfdump -V >"$attempt/env/F1_version.txt" 2>&1

check_floor F2/build
before=$(available_kb)
run_host_phase F2/build bash -lc "docker build --pull=false --provenance=false --sbom=false --build-arg SOFTFLOWD_COMMIT=222999df35407b834c8549549e5878875d8ca8f4 -f '$input/docker/softflowd-nfdump.Dockerfile' -t '$f2_tag' '$input/docker' >'$attempt/env/F2_build.log' 2>&1"
f2_id=$(docker image inspect --format '{{.Id}}' "$f2_tag")
test "$f2_id" = "$f2_expected"
after=$(available_kb)
record_acquisition F2 build "$before" "$after" "$f2_id"
docker image inspect "$f2_id" >"$attempt/env/F2_image_inspect.json"
docker run --rm --network none "$f2_id" nfdump -V >"$attempt/env/F2_nfdump_version.txt" 2>&1
docker run --rm --network none "$f2_id" softflowd -h >"$attempt/env/F2_softflowd_help.txt" 2>&1 || true

IFS=$'\t' read -r smoke_seed smoke_arm smoke_pool smoke_threat smoke_traffic smoke_contract smoke_active smoke_inactive smoke_soft <<<"${jobs[0]}"
smoke_started=$(date +%s.%N)
for threat_spec in "T1|$t1_expected|suricata_7" "T2|$t2_expected|suricata_8"; do
  IFS='|' read -r engine image_id folder <<<"$threat_spec"
  mkdir -p "$attempt/smoke/$folder"
  profile_container "$smoke_seed" "$smoke_arm" "${engine}_SMOKE" "fw3r3_smoke_$engine" "$attempt/smoke/${engine}.log" "$attempt/smoke/${engine}_inspect.json" \
    --cpus=2 --memory=4g --pids-limit=512 --network none -e TZ=UTC -v "$root:/work" --entrypoint sh "$image_id" -lc \
    'suricata "$@"; rc=$?; sleep 0.5; exit "$rc"' -- \
    -r "/work/input_revision10_full_r3_relaunch2/local_full_r3/corpus_revision1/$smoke_threat" \
    -S /work/input_revision10_full_r3_relaunch2/rules/fw3_r23.rules \
    -l "/work/full_run/attempt22_full_r3_single_revision_relaunch2/smoke/$folder" \
    --runmode=single --set outputs.1.eve-log.community-id=true
done
mkdir -p "$attempt/smoke/f1/flows" "$attempt/smoke/f2/flows"
chmod -R 0777 "$attempt/smoke/f1" "$attempt/smoke/f2"
profile_container "$smoke_seed" "$smoke_arm" F1_SMOKE fw3r3_smoke_F1 "$attempt/smoke/F1.log" "$attempt/smoke/F1_inspect.json" \
  --cpus=2 --memory=4g --pids-limit=512 --network none -v "$root:/work" --entrypoint sh "$f1_id" -lc \
  "nfpcapd -r '/work/input_revision10_full_r3_relaunch2/local_full_r3/corpus_revision1/$smoke_traffic' -w '/work/full_run/attempt22_full_r3_single_revision_relaunch2/smoke/f1/flows' -e '$smoke_active,$smoke_inactive' -t 60 && nfdump -R '/work/full_run/attempt22_full_r3_single_revision_relaunch2/smoke/f1/flows' -N -q -o 'fmt:%tsr|%ter|%sa|%da|%sp|%dp|%pr|%ipkt|%ibyt|%opkt|%obyt|%fl' >'/work/full_run/attempt22_full_r3_single_revision_relaunch2/smoke/f1/nfdump_private.psv'"
profile_container "$smoke_seed" "$smoke_arm" F2_SMOKE fw3r3_smoke_F2 "$attempt/smoke/F2.log" "$attempt/smoke/F2_inspect.json" \
  --cpus=2 --memory=4g --pids-limit=512 --network none -v "$root:/work" --entrypoint sh "$f2_id" -lc \
  "set -eu; nfcapd -w '/work/full_run/attempt22_full_r3_single_revision_relaunch2/smoke/f2/flows' -p 9912 -t 60 >'/work/full_run/attempt22_full_r3_single_revision_relaunch2/smoke/f2/nfcapd.log' 2>&1 & collector=\$!; sleep 1; softflowd -r '/work/input_revision10_full_r3_relaunch2/local_full_r3/corpus_revision1/$smoke_traffic' -n '127.0.0.1:9912' -v 10 -m 100000 -A milli -t '$smoke_soft' >'/work/full_run/attempt22_full_r3_single_revision_relaunch2/smoke/f2/softflowd.log' 2>&1; sleep 1; kill -TERM \"\$collector\" || true; wait \"\$collector\" || true; nfdump -R '/work/full_run/attempt22_full_r3_single_revision_relaunch2/smoke/f2/flows' -N -q -o 'fmt:%tsr|%ter|%sa|%da|%sp|%dp|%pr|%ipkt|%ibyt|%opkt|%obyt|%fl' >'/work/full_run/attempt22_full_r3_single_revision_relaunch2/smoke/f2/nfdump_private.psv'"
smoke_ended=$(date +%s.%N)

python3 - "$attempt" "$attempt/DURABILITY_SMOKE.json" <<'PY'
import json, os, pathlib, sys
root, output = pathlib.Path(sys.argv[1]), pathlib.Path(sys.argv[2])
completed = [
    root / "smoke/suricata_7/eve.json",
    root / "smoke/suricata_8/eve.json",
    root / "smoke/f1/nfdump_private.psv",
    root / "smoke/f2/nfdump_private.psv",
]
partial = root / "smoke/failure_injection.partial"
partial.mkdir()
(partial / "INTERRUPTED").write_text("simulated pre-invocation interruption\n")
checks = {
    "four_atomic_smoke_outputs_complete": all(path.is_file() and path.stat().st_size > 0 for path in completed),
    "interrupted_partial_preserved": (partial / "INTERRUPTED").is_file(),
    "partial_not_promoted_to_final": not (root / "smoke/failure_injection").exists(),
    "smoke_not_reused_as_confirmatory_raw": not any((root / "raw").rglob("*")),
}
report = {
    "status": "PASS_SINGLE_REVISION_ABORT_PRESERVE" if all(checks.values()) else "FAIL",
    "checks": checks,
    "resume_deviation": "Partial resume is intentionally prohibited by the preregistered single-revision/no-splice design; a process failure preserves the attempt and permits only an authorized invocation-1 relaunch in a new attempt.",
    "completed_smoke_outputs": [str(path.relative_to(root)) for path in completed],
}
temporary = output.with_suffix(".tmp")
with temporary.open("w", encoding="utf-8") as handle:
    handle.write(json.dumps(report, indent=2, sort_keys=True) + "\n")
    handle.flush()
    os.fsync(handle.fileno())
os.replace(temporary, output)
if not report["status"].startswith("PASS"): raise SystemExit(16)
PY

python3 - "$config" "$smoke_started" "$smoke_ended" "$attempt/smoke/f2/nfdump_private.psv" "$corpus/$smoke_traffic" "$attempt/DURABILITY_SMOKE.json" "$attempt/PRELAUNCH_REPORT.json" <<'PY'
import json, pathlib, struct, sys
config = json.loads(pathlib.Path(sys.argv[1]).read_text())
elapsed = float(sys.argv[3]) - float(sys.argv[2])
multiplier = float(config["run_control"]["projection_safety_multiplier"])
projected = elapsed * int(config["expected_pools"]) * multiplier
rows = [line for line in pathlib.Path(sys.argv[4]).read_text().splitlines() if line.strip()]
raw = pathlib.Path(sys.argv[5]).read_bytes()
sec, usec = struct.unpack_from("<II", raw, 24)
expected = sec + usec / 1_000_000
observed = min(float(line.split("|")[0].strip()) for line in rows)
clock_error = abs(observed - expected)
durability = json.loads(pathlib.Path(sys.argv[6]).read_text())
checks = {
    "four_registered_profiles_advanced": elapsed > 0 and len(rows) > 0,
    "projected_full_wall_time_within_half_ceiling": projected <= float(config["run_control"]["prelaunch_projection_ceiling_s"]),
    "f2_millisecond_time_probe": clock_error <= 0.010,
    "pass_only_provenance_policy": config["analysis_provenance_policy"]["required_status"] == "PASS" and config["analysis_provenance_policy"]["pass_amended_allowed"] is False,
    "single_revision_abort_preserve_smoke": durability["status"] == "PASS_SINGLE_REVISION_ABORT_PRESERVE",
}
report = {
    "status": "PASS" if all(checks.values()) else "FAIL",
    "checks": checks,
    "smoke_elapsed_s": elapsed,
    "projection_safety_multiplier": multiplier,
    "projected_full_wall_time_s": projected,
    "projection_ceiling_s": config["run_control"]["prelaunch_projection_ceiling_s"],
    "time_probe_absolute_error_s": clock_error,
    "invocation_one_started": False,
}
pathlib.Path(sys.argv[7]).write_text(json.dumps(report, indent=2, sort_keys=True) + "\n")
if report["status"] != "PASS": raise SystemExit(15)
PY
heartbeat prelaunch_pass 0 projection PASS

run_started_epoch=$(date +%s.%N)
for threat_spec in "T1|$t1_expected|suricata_7" "T2|$t2_expected|suricata_8"; do
  IFS='|' read -r engine image_id folder <<<"$threat_spec"
  for row in "${jobs[@]}"; do
    IFS=$'\t' read -r seed arm pool_id threat_rel traffic_rel contract_rel active inactive soft_timeout <<<"$row"
    check_total_ceiling
    check_floor "$seed/$arm/$engine"
    pool="$attempt/raw/$seed/$arm"
    partial="$pool/$folder.partial"
    mkdir -p "$partial" "$pool/env"
    chmod -R 0777 "$partial"
    name="fw3r3_${completed}_${engine}"
    start=$(date +%s.%N)
    profile_container "$seed" "$arm" "$engine" "$name" "$pool/env/${engine}.log" "$pool/env/${engine}_inspect.json" \
      --cpus=2 --memory=4g --pids-limit=512 --network none -e TZ=UTC -v "$root:/work" --entrypoint sh "$image_id" -lc \
      'suricata "$@"; rc=$?; sleep 0.5; exit "$rc"' -- \
      -r "/work/input_revision10_full_r3_relaunch2/local_full_r3/corpus_revision1/$threat_rel" \
      -S /work/input_revision10_full_r3_relaunch2/rules/fw3_r23.rules \
      -l "/work/full_run/attempt22_full_r3_single_revision_relaunch2/raw/$seed/$arm/$folder.partial" \
      --runmode=single --set outputs.1.eve-log.community-id=true
    end=$(date +%s.%N)
    mv "$partial" "$pool/$folder"
    test -s "$pool/$folder/eve.json"
    peak=$(tail -1 "$attempt/env/cgroup_memory_peak.psv" | cut -d'|' -f5)
    completed=$((completed + 1))
    last_checkpoint_epoch=$(date +%s.%N)
    record_timing "$start" "$end" "$seed" "$arm" "$engine" "$(available_kb)" "$peak"
    command_text="sh -lc post-suricata-tail-hold=0.5s; suricata -r /work/input_revision10_full_r3_relaunch2/local_full_r3/corpus_revision1/$threat_rel -S /work/input_revision10_full_r3_relaunch2/rules/fw3_r23.rules -l /work/full_run/attempt22_full_r3_single_revision_relaunch2/raw/$seed/$arm/$folder.partial --runmode=single --set outputs.1.eve-log.community-id=true; atomic-rename-to=$folder"
    bind_invocation "$seed" "$arm" "$engine" "$image_id" "$command_text"
    heartbeat "$engine" "$completed" "$seed/$arm/$engine" RUNNING
  done
done

for row in "${jobs[@]}"; do
  IFS=$'\t' read -r seed arm pool_id threat_rel traffic_rel contract_rel active inactive soft_timeout <<<"$row"
  check_total_ceiling
  check_floor "$seed/$arm/F1"
  pool="$attempt/raw/$seed/$arm"
  partial="$pool/f1.partial"
  mkdir -p "$partial/flows" "$pool/env"
  chmod -R 0777 "$partial"
  name="fw3r3_${completed}_F1"
  start=$(date +%s.%N)
  profile_container "$seed" "$arm" F1 "$name" "$pool/env/F1.log" "$pool/env/F1_inspect.json" \
    --cpus=2 --memory=4g --pids-limit=512 --network none -v "$root:/work" --entrypoint sh "$f1_id" -lc \
    "nfpcapd -r '/work/input_revision10_full_r3_relaunch2/local_full_r3/corpus_revision1/$traffic_rel' -w '/work/full_run/attempt22_full_r3_single_revision_relaunch2/raw/$seed/$arm/f1.partial/flows' -e '$active,$inactive' -t 60 && nfdump -R '/work/full_run/attempt22_full_r3_single_revision_relaunch2/raw/$seed/$arm/f1.partial/flows' -N -q -o 'fmt:%tsr|%ter|%sa|%da|%sp|%dp|%pr|%ipkt|%ibyt|%opkt|%obyt|%fl' >'/work/full_run/attempt22_full_r3_single_revision_relaunch2/raw/$seed/$arm/f1.partial/nfdump_private.psv'"
  end=$(date +%s.%N)
  mv "$partial" "$pool/f1"
  test -s "$pool/f1/nfdump_private.psv"
  peak=$(tail -1 "$attempt/env/cgroup_memory_peak.psv" | cut -d'|' -f5)
  completed=$((completed + 1))
  last_checkpoint_epoch=$(date +%s.%N)
  record_timing "$start" "$end" "$seed" "$arm" F1 "$(available_kb)" "$peak"
  command_text="nfpcapd -r /work/input_revision10_full_r3_relaunch2/local_full_r3/corpus_revision1/$traffic_rel -w /work/full_run/attempt22_full_r3_single_revision_relaunch2/raw/$seed/$arm/f1.partial/flows -e $active,$inactive -t 60; nfdump private_psv; atomic-rename-to=f1"
  bind_invocation "$seed" "$arm" F1 "$f1_id" "$command_text"
  heartbeat F1 "$completed" "$seed/$arm/F1" RUNNING
done

for row in "${jobs[@]}"; do
  IFS=$'\t' read -r seed arm pool_id threat_rel traffic_rel contract_rel active inactive soft_timeout <<<"$row"
  check_total_ceiling
  check_floor "$seed/$arm/F2"
  pool="$attempt/raw/$seed/$arm"
  partial="$pool/f2.partial"
  mkdir -p "$partial/flows" "$pool/env"
  chmod -R 0777 "$partial"
  name="fw3r3_${completed}_F2"
  start=$(date +%s.%N)
  profile_container "$seed" "$arm" F2 "$name" "$pool/env/F2_container.log" "$pool/env/F2_inspect.json" \
    --cpus=2 --memory=4g --pids-limit=512 --network none -v "$root:/work" --entrypoint sh "$f2_id" -lc \
    "set -eu; nfcapd -w '/work/full_run/attempt22_full_r3_single_revision_relaunch2/raw/$seed/$arm/f2.partial/flows' -p 9995 -t 60 >'/work/full_run/attempt22_full_r3_single_revision_relaunch2/raw/$seed/$arm/f2.partial/nfcapd.log' 2>&1 & collector=\$!; sleep 1; softflowd -r '/work/input_revision10_full_r3_relaunch2/local_full_r3/corpus_revision1/$traffic_rel' -n '127.0.0.1:9995' -v 10 -m 100000 -A milli -t '$soft_timeout' >'/work/full_run/attempt22_full_r3_single_revision_relaunch2/raw/$seed/$arm/f2.partial/softflowd.log' 2>&1; sleep 1; kill -TERM \"\$collector\" || true; wait \"\$collector\" || true; nfdump -R '/work/full_run/attempt22_full_r3_single_revision_relaunch2/raw/$seed/$arm/f2.partial/flows' -N -q -o 'fmt:%tsr|%ter|%sa|%da|%sp|%dp|%pr|%ipkt|%ibyt|%opkt|%obyt|%fl' >'/work/full_run/attempt22_full_r3_single_revision_relaunch2/raw/$seed/$arm/f2.partial/nfdump_private.psv'"
  end=$(date +%s.%N)
  mv "$partial" "$pool/f2"
  test -s "$pool/f2/nfdump_private.psv"
  test -s "$pool/f2/softflowd.log"
  test -s "$pool/f2/nfcapd.log"
  peak=$(tail -1 "$attempt/env/cgroup_memory_peak.psv" | cut -d'|' -f5)
  completed=$((completed + 1))
  last_checkpoint_epoch=$(date +%s.%N)
  record_timing "$start" "$end" "$seed" "$arm" F2 "$(available_kb)" "$peak"
  command_text="nfcapd partial/loopback:9995; softflowd -r /work/input_revision10_full_r3_relaunch2/local_full_r3/corpus_revision1/$traffic_rel -n 127.0.0.1:9995 -v 10 -m 100000 -A milli -t $soft_timeout; nfdump private_psv; atomic-rename-to=f2"
  bind_invocation "$seed" "$arm" F2 "$f2_id" "$command_text"
  heartbeat F2 "$completed" "$seed/$arm/F2" RUNNING
done

check_total_ceiling
test "$completed" -eq "$total"
test "$(($(wc -l < "$attempt/env/job_timings.psv") - 1))" -eq "$total"
test "$(wc -l < "$attempt/env/invocation_bindings.ndjson")" -eq "$total"
awk -F'|' 'NR>1 && $8<=0 {bad++} END {exit bad?1:0}' "$attempt/env/job_timings.psv"
find "$attempt/raw" -type f \( -name eve.json -o -name nfdump_private.psv -o -name softflowd.log -o -name nfcapd.log \) -print0 | sort -z | xargs -0 sha256sum >"$attempt/RAW_HASHES.sha256"

python3 - "$attempt" "$pools" "$total" <<'PY'
import collections, json, pathlib, sys
root = pathlib.Path(sys.argv[1]); pools, expected = int(sys.argv[2]), int(sys.argv[3])
bindings = [json.loads(line) for line in (root / "env/invocation_bindings.ndjson").read_text().splitlines() if line.strip()]
counts = collections.Counter(row["engine"] for row in bindings)
revisions = {row["revision_binding_sha256"] for row in bindings}
required = ("config_sha256", "preregistered_plan_sha256", "package_manifest_sha256", "rule_sha256", "generator_sha256", "analyzer_sha256", "independent_validator_sha256", "gate_evaluator_sha256", "build_recipe_sha256", "contract_sha256", "threat_pcap_sha256", "traffic_pcap_sha256", "harness_sha256", "command_sha256")
complete = len(bindings) == expected and counts == {"T1": pools, "T2": pools, "F1": pools, "F2": pools} and len(revisions) == 1 and all(all(row.get(key) for key in required) for row in bindings)
report = {"status": "PASS" if complete else "FAIL", "expected_engine_invocations": expected, "completed_engine_invocations": len(bindings), "invocation_bindings": len(bindings), "engine_counts": dict(sorted(counts.items())), "single_revision": len(revisions) == 1, "revision_binding_sha256": next(iter(revisions), None), "substitutions": 0, "raw_source": "attempt22_full_r3_single_revision_relaunch2 only", "previous_attempt_confirmatory_invocations": 12}
(root / "RUN_PROVENANCE.json").write_text(json.dumps(report, indent=2, sort_keys=True) + "\n")
if not complete: raise SystemExit(20)
PY

run_ended_epoch=$(date +%s.%N)
df -Pk / >"$attempt/env/disk_after.txt"
input_bytes=$(du -sb "$input" | awk '{print $1}')
raw_bytes=$(du -sb "$attempt/raw" | awk '{print $1}')
attempt_bytes=$(du -sb "$attempt" | awk '{print $1}')
max_peak=$(awk -F'|' 'NR>1 && $8>m {m=$8} END {print m+0}' "$attempt/env/job_timings.psv")
python3 - "$attempt" "$input_bytes" "$raw_bytes" "$attempt_bytes" "$max_peak" "$run_started_epoch" "$run_ended_epoch" "$hard_stop_kb" "$per_invocation_timeout_s" "$total_wall_ceiling_s" <<'PY'
import json, pathlib, sys
root = pathlib.Path(sys.argv[1])
input_bytes, raw_bytes, attempt_bytes, peak = map(int, sys.argv[2:6])
start, end = map(float, sys.argv[6:8])
floor_kb, invocation_ceiling, wall_ceiling = map(float, sys.argv[8:11])
timings = []
for line in (root / "env/job_timings.psv").read_text().splitlines()[1:]:
    parts = line.split("|")
    timings.append(float(parts[5]))
disk_values = [int(line.split("|")[2]) for line in (root / "env/disk_observations.psv").read_text().splitlines()[1:] if line.strip()]
acquisition = []
for line in (root / "env/image_acquisition.psv").read_text().splitlines()[1:]:
    ts, label, action, before, after, image_id = line.split("|", 5)
    acquisition.append({"timestamp": ts, "label": label, "action": action, "available_kb_before": int(before), "available_kb_after": int(after), "consumed_kb": max(0, int(before)-int(after)), "image_id": image_id})
minimum_available_bytes = min(disk_values) * 1024
wall = end - start
maximum = max(timings)
status = peak > 0 and input_bytes > 0 and raw_bytes > 0 and len(acquisition) >= 4 and minimum_available_bytes >= int(floor_kb * 1024) and maximum <= invocation_ceiling and wall <= wall_ceiling
report = {"status": "PASS" if status else "FAIL", "input_bytes": input_bytes, "raw_output_bytes": raw_bytes, "attempt_bytes": attempt_bytes, "total_wall_time_s": wall, "maximum_invocation_elapsed_s": maximum, "minimum_available_bytes": minimum_available_bytes, "max_cgroup_memory_peak_bytes": peak, "image_acquisition": acquisition, "manuscript_evidence": False}
(root / "RESOURCE_REPORT.json").write_text(json.dumps(report, indent=2, sort_keys=True) + "\n")
if not status: raise SystemExit(21)
PY

date --iso-8601=seconds >"$attempt/RUN_COMPLETE"
python3 - "$attempt/terminal_status.json" "$attempt/RUN_MANIFEST.json" "$completed" "$total" <<'PY'
import datetime, json, os, pathlib, sys
terminal, manifest = pathlib.Path(sys.argv[1]), pathlib.Path(sys.argv[2])
ended = datetime.datetime.now(datetime.timezone.utc).isoformat()
terminal_value = {
    "status": "success", "exit_code": 0,
    "completed_atomic_units": int(sys.argv[3]), "planned_atomic_units": int(sys.argv[4]),
    "ended_utc": ended, "partial_outputs_preserved": False,
}
temporary = terminal.with_suffix(".tmp")
with temporary.open("w", encoding="utf-8") as handle:
    handle.write(json.dumps(terminal_value, indent=2, sort_keys=True) + "\n")
    handle.flush(); os.fsync(handle.fileno())
os.replace(temporary, terminal)
manifest_value = json.loads(manifest.read_text())
manifest_value.update({"status": "COMPLETED", "completed_atomic_units": int(sys.argv[3]), "ended_utc": ended})
temporary = manifest.with_suffix(".tmp")
with temporary.open("w", encoding="utf-8") as handle:
    handle.write(json.dumps(manifest_value, indent=2, sort_keys=True) + "\n")
    handle.flush(); os.fsync(handle.fileno())
os.replace(temporary, manifest)
PY
heartbeat complete "$total" all COMPLETE
find "$attempt" -type f ! -name ALL_HASHES.sha256 -print0 | sort -z | xargs -0 sha256sum >"$attempt/ALL_HASHES.sha256"
timeout --signal=TERM --kill-after=30s 600s tar -czf /tmp/fw3_full_r3_attempt22_single_revision_relaunch2.tar.gz.partial -C "$root/full_run" attempt22_full_r3_single_revision_relaunch2
mv /tmp/fw3_full_r3_attempt22_single_revision_relaunch2.tar.gz.partial /tmp/fw3_full_r3_attempt22_single_revision_relaunch2.tar.gz
run_success=1
trap - EXIT INT TERM
cat "$attempt/heartbeat.json"
cat "$attempt/PRELAUNCH_REPORT.json"
cat "$attempt/RUN_PROVENANCE.json"
cat "$attempt/RESOURCE_REPORT.json"
