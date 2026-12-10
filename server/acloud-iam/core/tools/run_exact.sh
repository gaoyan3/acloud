#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")/.."
input="$1"
export IAM_CHECK_TOKEN="$(python3 -c 'import secrets; print(secrets.token_hex(32))')"
export IAM_BENCH_PHASES=1 IAM_WORKERS=6
unset IAM_SNAPSHOT_MAX_RULES IAM_RULE_BUDGET IAM_DEADLINE_MS IAM_HEAVY_QUEUE_SLOTS IAM_HEAVY_QUEUE_US
server=""
trap 'if [ -n "$server" ]; then kill "$server" 2>/dev/null || true; fi' EXIT
target="target/release"
if [ -n "$(printenv CARGO_TARGET_DIR || true)" ]; then target="$CARGO_TARGET_DIR/release"; fi
port=8797
echo "Warm HTTP, unlimited policy/evaluation counts, same-host Rust, 6 async workers, no application admission queue."
"$target/iam-gateway" iam-serve "$input" "127.0.0.1:$port" >exact-ready.log 2>&1 & server=$!
for _ in $(seq 1 1600); do
    if curl -fs "http://127.0.0.1:$port/ready"; then printf '\n'; break; fi
    if ! kill -0 "$server" 2>/dev/null; then cat exact-ready.log; return 1 2>/dev/null || exit 1; fi
    sleep .25
done
curl -fs http://127.0.0.1:8797/ready >/dev/null
"$target/hot_load" "$port" closed 100000 64 0
"$target/hot_load" "$port" closed 100000 256 0
"$target/hot_load" "$port" closed 100000 512 0
"$target/hot_load" "$port" fixed 100000 64 60000
python3 tools/check_wide_exact.py "$port"

