#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")/.."
input="$1"
export IAM_CHECK_TOKEN="$(python3 -c 'import secrets; print(secrets.token_hex(32))')"
export IAM_SNAPSHOT_MAX_RULES=10000000 IAM_BENCH_PHASES=1
export IAM_WORKERS=6 IAM_HEAVY_SLOTS=2 IAM_DEADLINE_MS=100 IAM_RULE_BUDGET=4096 IAM_MAX_IN_FLIGHT=256 IAM_HEAVY_QUEUE_SLOTS=8 IAM_HEAVY_QUEUE_US=1500
server=""
trap 'if [ -n "$server" ]; then kill "$server" 2>/dev/null || true; fi' EXIT
target="target/release"
if [ -n "$(printenv CARGO_TARGET_DIR || true)" ]; then target="$CARGO_TARGET_DIR/release"; fi
port=8795
echo "Warm snapshot only. Same-host HTTP/1.1, 64 clients, 6 workers, 2 expensive lanes, 4096-rule cap."
"$target/iam-gateway" iam-serve "$input" "127.0.0.1:$port" >hot-ready.log 2>&1 & server=$!
for _ in $(seq 1 1600); do
    if curl -fs "http://127.0.0.1:$port/ready"; then printf '\n'; break; fi
    if ! kill -0 "$server" 2>/dev/null; then cat hot-ready.log; exit 1; fi
    sleep .25
done
curl -fs "http://127.0.0.1:$port/ready" >/dev/null
test -x "$target/hot_load"
python3 tools/slow_body.py "$port"
"$target/hot_load" "$port" fixed-before 100000 64 15000
"$target/hot_load" "$port" fixed 100000 64 15000
"$target/hot_load" "$port" fixed-index-only 100000 64 60000
"$target/hot_load" "$port" fixed 100000 64 60000
"$target/hot_load" "$port" fixed-before 100000 64 60000
"$target/hot_load" "$port" closed 100000 64 0

