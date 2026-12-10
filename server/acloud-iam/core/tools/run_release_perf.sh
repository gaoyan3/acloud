#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")/.."
data="$1"
logs="${2:-release-evidence-v311}"
mkdir -p "$logs"
export IAM_CHECK_TOKEN="$(python3 -c 'import secrets;print(secrets.token_hex(32))')" IAM_BENCH_PHASES=1 IAM_WORKERS=6
target="${CARGO_TARGET_DIR:-target}/release"
port=8796
server=""
trap 'if [ -n "$server" ]; then kill "$server" 2>/dev/null || true; fi' EXIT
{
    echo "version=$(sed -n '/^version/{s/.*= //;p;q}' Cargo.toml)"
    uname -srmo
    rustc -V
    echo "available_cpus=$(nproc)"
    grep -m1 '^model name' /proc/cpuinfo
    for k in cpu.max memory.max; do if test -r "/sys/fs/cgroup/$k"; then echo "$k=$(cat "/sys/fs/cgroup/$k")"; fi; done
    stat -c 'data_bytes=%s' "$data"
    test -f generation-10m.json && cat generation-10m.json
} > "$logs/test-environment.txt"
started=$(date +%s%3N)
"$target/iam-gateway" iam-serve "$data" "127.0.0.1:$port" > "$logs/perf-server.log" 2>&1 &
server=$!
for _ in $(seq 1 1600); do
    if curl -fs "http://127.0.0.1:$port/ready" >"$logs/ready.json"; then break; fi
    if ! kill -0 "$server" 2>/dev/null; then cat "$logs/perf-server.log"; exit 1; fi
    sleep .25
done
curl -fs "http://127.0.0.1:$port/ready" >/dev/null
echo "startup_to_ready_ms=$(($(date +%s%3N)-started))" >>"$logs/test-environment.txt"
memory() { awk '/^(VmRSS|VmHWM):/ {print}' "/proc/$server/status"; }
{ echo ready; memory; } >"$logs/server-memory.txt"
for c in 1 64 256 512; do
  "$target/hot_load" "$port" closed 100000 "$c" 0
  { echo "after_closed_${c}"; memory; } >>"$logs/server-memory.txt"
done
"$target/hot_load" "$port" fixed 100000 64 60000
python3 tools/check_wide_exact.py "$port"
"$target/hot_load" "$port" single 12000 1 0
{ echo final; memory; } >>"$logs/server-memory.txt"
