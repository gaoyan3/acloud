#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")/.."
dir="${1:-wildcard-evidence}"
mkdir -p "$dir"
port="${2:-8797}"
export IAM_CHECK_TOKEN="$(python3 -c 'import secrets;print(secrets.token_hex(32))')"
export IAM_EXPLAIN_TOKEN="$(python3 -c 'import secrets;print(secrets.token_hex(32))')" IAM_WORKERS=6
if [[ ! -s "$dir/bundle.jsonl" ]]; then python3 tools/wildcard_fixture.py generate "$dir/bundle.jsonl"; fi
{
  uname -srmo; grep -m1 'model name' /proc/cpuinfo; echo "visible_cpu=$(nproc) workers=$IAM_WORKERS"
  stat -c 'bundle_bytes=%s' "$dir/bundle.jsonl"
  sha256sum "$dir/bundle.jsonl" target/release/iam-gateway
} >"$dir/wildcard-env.txt"
target/release/iam-gateway iam-serve "$dir/bundle.jsonl" "127.0.0.1:$port" >"$dir/wildcard-server.log" 2>&1 &
p=$!
trap 'kill "$p" 2>/dev/null || true' EXIT
for i in $(seq 1 200); do
 if curl -fs "http://127.0.0.1:$port/ready" >"$dir/wildcard-ready.json"; then break; fi
 kill -0 "$p" || { cat "$dir/wildcard-server.log"; exit 1; }
 sleep .25
done
curl -fs "http://127.0.0.1:$port/ready" >/dev/null
python3 -u tools/wildcard_fixture.py check "$port" >"$dir/wildcard-functional.jsonl"
g++ -std=c++17 -O3 -pthread tools/wildcard_http_bench.cpp -lcurl -o "$dir/wildcard_http_bench"
"$dir/wildcard_http_bench" "$port" >"$dir/wildcard-perf.jsonl"
