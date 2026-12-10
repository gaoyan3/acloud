#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")/.."
export IAM_CHECK_TOKEN="$(python3 -c 'import secrets;print(secrets.token_hex(32))')" IAM_BENCH_PHASES=1 IAM_WORKERS=1
port=8798
target="${CARGO_TARGET_DIR:-target}/release"
"$target/iam-gateway" iam-serve "$1" "127.0.0.1:$port" >single-ready.log 2>&1 &
server=$!
trap 'kill "$server" 2>/dev/null || true' EXIT
for _ in $(seq 1 1600); do
    if curl -fs "http://127.0.0.1:$port/ready"; then printf '\n'; break; fi
    if ! kill -0 "$server" 2>/dev/null; then cat single-ready.log; exit 1; fi
    sleep .25
done
curl -fs "http://127.0.0.1:$port/ready" >/dev/null
"$target/hot_load" "$port" single 12000 1 80
python3 tools/compare_scan_scheduling.py "$port"
