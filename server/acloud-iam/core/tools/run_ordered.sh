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
  "$d/engine-$arm" iam-serve "$d/ordered.jsonl" "127.0.0.1:$port" >"$d/ord-server-$arm.log" 2>&1 & server=$!
  for i in $(seq 1 600); do
    if curl -fs "http://127.0.0.1:$port/ready" >"$d/ord-ready-$arm.json"; then break; fi
    kill -0 "$server" || { cat "$d/ord-server-$arm.log"; return 1; }
    sleep .25
  done
  curl -fs "http://127.0.0.1:$port/ready" >/dev/null
  { echo "startup_ms=$(($(date +%s%3N)-start_ms))"; awk '/^(VmRSS|VmHWM):/' "/proc/$server/status"; } > "$d/ord-memory-$arm.txt"
}
stop() { kill "$server"; wait "$server" || true; server=""; }
bench() { "$d/ordered_bench" "$port" "$1" 100000 "$2" "$3" "$4" "$5" "$6" >>"$d/ord-perf.jsonl"; }
if [[ "$task" == ab || "$task" == ordered-only ]]; then
  if [[ "$task" == ab ]]; then
    : >"$d/ord-perf.jsonl"; arms=(after ordered)
  else
    arms=(ordered)
  fi
  for arm in "${arms[@]}"; do
    start "$arm"
    python3 -u tools/ordered_fixture.py verify "$port" >"$d/ord-func-$arm.jsonl"
    if [[ "$arm" = after ]]; then cases=(exact shared dense-miss dense-late mixed); else cases=(mixed dense-late dense-miss shared exact); fi
    for round in 1 2; do
      for s in "${cases[@]}"; do
        case "$s" in
           exact) n1=12000; n64=100000;;
           mixed) n1=1200; n64=6000;;
           *) n1=256; n64=1024;;
        esac
        bench "$s" 1 "$n1" 8 "$((round*100000))" "$arm-$round"
        bench "$s" 64 "$n64" 64 "$((round*100000))" "$arm-$round"
      done
      # The two repetitions use the reverse group order.
      reverse=()
      for s in "${cases[@]}"; do reverse=("$s" "${reverse[@]}"); done
      cases=("${reverse[@]}")
    done
    if [[ "$arm" = ordered ]]; then
      for round in 1 2; do
        if [[ "$round" = 1 ]]; then cases=(exact shared mixed); else cases=(mixed shared exact); fi
        for s in "${cases[@]}"; do
          bench "$s" 64 100000 1024 "$(((round+2)*100000))" "large-$round"
        done
      done
    fi
    stop
  done
fi
