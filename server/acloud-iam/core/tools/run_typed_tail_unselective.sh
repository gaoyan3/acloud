#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")/.."
d="${1:-../iam-wild-build}"
port="${2:-8801}"
export IAM_CHECK_TOKEN="$(python3 -c 'import secrets;print(secrets.token_hex(32))')"
export IAM_EXPLAIN_TOKEN="$(python3 -c 'import secrets;print(secrets.token_hex(32))')" IAM_WORKERS=6
trap 'if [[ -n "${server:-}" ]]; then kill "$server" 2>/dev/null || true; fi' EXIT
: >"$d/typed-tail-unselective-perf.jsonl"
for arm in gate typed-tail-final; do
  "$d/engine-$arm" iam-serve "$d/typed-tail-unselective.jsonl" "127.0.0.1:$port" >"$d/typed-tail-unselective-$arm.server.log" 2>&1 & server=$!
  for i in $(seq 1 600); do
    if curl -fs "http://127.0.0.1:$port/ready" >"$d/typed-tail-unselective-$arm.ready.json"; then break; fi
    kill -0 "$server" || { cat "$d/typed-tail-unselective-$arm.server.log"; exit 1; }
    sleep .25
  done
  curl -fs "http://127.0.0.1:$port/ready" >/dev/null
  python3 tools/typed_tail_unselective.py check "$port" >"$d/typed-tail-unselective-$arm.check.json"
  for round in 1 2; do
    "$d/typed_tail_unselective_bench" "$port" unselective 100000 64 256 64 "$((round*100000))" "$arm-$round" >>"$d/typed-tail-unselective-perf.jsonl"
  done
  kill "$server"; wait "$server" || true; server=""
done
