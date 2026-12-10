#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")/.."
data="${1:?Usage: run_wildcard_10m.sh 10-million.jsonl [evidence-directory] [port]}"
logs="${2:-wildcard-evidence}"
port="${3:-8796}"
mkdir -p "$logs"
export IAM_CHECK_TOKEN="$(python3 -c 'import secrets;print(secrets.token_hex(32))')" IAM_WORKERS=6
target="${CARGO_TARGET_DIR:-target}/release"
"$target/iam-gateway" iam-serve "$data" "127.0.0.1:$port" >"$logs/original-server.log" 2>&1 &
p=$!; trap 'kill "$p" 2>/dev/null || true' EXIT
for i in $(seq 1 1600); do
    if curl -fs "http://127.0.0.1:$port/ready" >"$logs/original-ready.json"; then break; fi
    kill -0 "$p" || exit 1
    sleep .25
done
curl -fs "http://127.0.0.1:$port/ready" >/dev/null
for c in 1 64; do "$target/hot_load" "$port" closed 100000 "$c" 0; done >"$logs/original-closed.jsonl"
"$target/hot_load" "$port" fixed 100000 64 45000 >"$logs/original-fixed.jsonl"
