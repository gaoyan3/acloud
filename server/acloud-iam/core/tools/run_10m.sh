#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")/.."
input="$1"
export IAM_CHECK_TOKEN="$(python3 -c 'import secrets; print(secrets.token_hex(32))')"
export IAM_SNAPSHOT_MAX_RULES=10000000 IAM_BENCH_PHASES=1
export IAM_WORKERS=6 IAM_HEAVY_SLOTS=2 IAM_DEADLINE_MS=100 IAM_RULE_BUDGET=4096 IAM_MAX_IN_FLIGHT=256
server=""
trap 'if [ -n "$server" ]; then kill "$server" 2>/dev/null || true; fi' EXIT
target="target/release"
if [ -n "$(printenv CARGO_TARGET_DIR || true)" ]; then target="$CARGO_TARGET_DIR/release"; fi
echo 'One subject; same-host Rust HTTP/1.1; service 6 workers; heavy capacity 2; budget 4096.'
uname -sm
printf 'cpus='; nproc
grep -m1 '^model name' /proc/cpuinfo || true
begin="$SECONDS"
"$target/iam-gateway" iam-serve "$input" 127.0.0.1:8793 >compile-10m.log 2>&1 & server=$!
for _ in $(seq 1 1600); do
    if curl -fs http://127.0.0.1:8793/ready; then printf '\n'; break; fi
    if ! kill -0 "$server" 2>/dev/null; then cat compile-10m.log; exit 1; fi
    sleep .25
done
curl -fs http://127.0.0.1:8793/ready >/dev/null
printf 'wall_to_ready_s=%s\n' "$((SECONDS-begin))"
cat compile-10m.log
grep -E '^Vm(RSS|HWM):' "/proc/$server/status"
test -x "$target/scale_load"
"$target/scale_load" 8793 closed 100000 64 0
"$target/scale_load" 8793 fixed-selective 100000 64 15000
"$target/scale_load" 8793 fixed 100000 64 15000
"$target/scale_load" 8793 fixed 100000 64 60000
"$target/scale_load" 8793 phases 5000 1 0
grep -E '^Vm(RSS|HWM):' "/proc/$server/status"

