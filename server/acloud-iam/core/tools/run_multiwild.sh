#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")/.."
d="${1:-../iam-wild-build}"
port="${2:-8799}"
task="${3:-ab}"
export IAM_CHECK_TOKEN="$(python3 -c 'import secrets;print(secrets.token_hex(32))')"
export IAM_EXPLAIN_TOKEN="$(python3 -c 'import secrets;print(secrets.token_hex(32))')" IAM_WORKERS=6
trap 'if [[ -n "${server:-}" ]]; then kill "$server" 2>/dev/null || true; fi' EXIT
start() {
  arm="$1"; data="$2"; label="$3"
  start_ms=$(date +%s%3N)
  "$d/engine-$arm" iam-serve "$data" "127.0.0.1:$port" >"$d/server-$label.log" 2>&1 & server=$!
  for i in $(seq 1 1600); do
    if curl -fs "http://127.0.0.1:$port/ready" >"$d/ready-$label.json"; then break; fi
    if ! kill -0 "$server" 2>/dev/null; then cat "$d/server-$label.log"; return 1; fi
    sleep .25
  done
  curl -fs "http://127.0.0.1:$port/ready" >/dev/null
  { echo "startup_ms=$(($(date +%s%3N)-start_ms))"; awk '/^(VmRSS|VmHWM):/' "/proc/$server/status"; } > "$d/memory-$label.txt"
}
stop() { kill "$server"; wait "$server" || true; server=""; }
bench() { "$d/multiwild_bench" "$port" "$@" >>"$d/ab.jsonl"; }
if [[ "$task" == verify-* ]]; then
  arm=${task#verify-}
  start "$arm" "$d/multi.jsonl" "$task"
  python3 -u tools/multiwild_fixture.py verify "$port" > "$d/func-$arm.jsonl"
elif [[ "$task" == ab ]]; then
  : >"$d/ab.jsonl"
  for arm in before after; do
    start "$arm" "$d/multi.jsonl" "$arm"
    if [[ "$arm" = before ]]; then cases=(exact condition all resource shared mixed); else cases=(mixed shared resource all condition exact); fi
    for s in "${cases[@]}"; do
        count=100000; [[ "$s" = mixed ]] && count=1000000
        if [[ "$s" = exact ]]; then n1=12000; n64=40000;
        elif [[ "$s" = mixed ]]; then n1=96; n64=384;
        else n1=256; n64=1024; fi
        bench "$s" "$count" 1 "$n1" 8 0 "$arm"
        bench "$s" "$count" 64 "$n64" 64 0 "$arm"
    done
    if [[ "$arm" = after ]]; then
      # Higher-sample replay for P99 and throughput near the exact reference.
      for rep in 1 2; do
        if [[ "$rep" = 1 ]]; then cases=(exact condition all resource mixed); else cases=(mixed resource all condition exact); fi
        for s in "${cases[@]}"; do
          count=100000; [[ "$s" = mixed ]] && count=1000000
          bench "$s" "$count" 64 100000 2048 "$((rep*100000))" "after-long-$rep"
        done
      done
    fi
    stop
  done
fi
