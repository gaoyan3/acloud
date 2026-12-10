#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")/.."
d="${1:-../iam-wild-build}"
port="${2:-8798}"
task="${3:-ab}"
export IAM_CHECK_TOKEN="$(python3 -c 'import secrets;print(secrets.token_hex(32))')"
export IAM_EXPLAIN_TOKEN="$(python3 -c 'import secrets;print(secrets.token_hex(32))')" IAM_WORKERS=6
trap 'if [[ -n "${server:-}" ]]; then kill "$server" 2>/dev/null || true; fi' EXIT
start() {
  arm="$1"
  start_ms=$(date +%s%3N)
  "$d/engine-$arm" iam-serve "$d/bmfirst.jsonl" "127.0.0.1:$port" >"$d/bm-server-$arm.log" 2>&1 & server=$!
  for i in $(seq 1 600); do
    if curl -fs "http://127.0.0.1:$port/ready" >"$d/bm-ready-$arm.json"; then break; fi
    kill -0 "$server" || { cat "$d/bm-server-$arm.log"; return 1; }
    sleep .25
  done
  curl -fs "http://127.0.0.1:$port/ready" >/dev/null
  { echo "startup_ms=$(($(date +%s%3N)-start_ms))"; awk '/^(VmRSS|VmHWM):/' "/proc/$server/status"; } > "$d/bm-memory-$arm.txt"
}
stop() { kill "$server"; wait "$server" || true; server=""; }
bench() { "$d/bmfirst_bench" "$port" "$1" 100000 "$2" "$3" "$4" "$5" "$6" >>"$d/bm-perf.jsonl"; }
if [[ "$task" == ab ]]; then
  : >"$d/bm-perf.jsonl"
  for arm in ordered-v2 bmfirst; do
    start "$arm"
    python3 -u tools/bmfirst_fixture.py verify "$port" >"$d/bm-func-$arm.jsonl"
    if [[ "$arm" == ordered-v2 ]]; then cases=(exact shared selective selective-dense dense-miss); else cases=(dense-miss selective-dense selective shared exact); fi
    for round in 1 2; do
      for s in "${cases[@]}"; do
        case "$s" in
          exact|shared|selective) n1=12000; n64=100000; warm=1024;;
          selective-dense) n1=256; n64=4096; warm=64;;
          dense-miss) n1=128; n64=1024; warm=64;;
        esac
        bench "$s" 1 "$n1" 8 "$((round*100000))" "$arm-$round"
        bench "$s" 64 "$n64" "$warm" "$((round*100000))" "$arm-$round"
      done
      reverse=()
      for s in "${cases[@]}"; do reverse=("$s" "${reverse[@]}"); done
      cases=("${reverse[@]}")
    done
    stop
  done
fi
