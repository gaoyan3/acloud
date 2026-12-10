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
  "$d/engine-$arm" iam-serve "$d/integrated.jsonl" "127.0.0.1:$port" >"$d/merge-server-$arm.log" 2>&1 & server=$!
  for i in $(seq 1 600); do
    if curl -fs "http://127.0.0.1:$port/ready" >"$d/merge-ready-$arm.json"; then break; fi
    kill -0 "$server" || { cat "$d/merge-server-$arm.log"; return 1; }
    sleep .25
  done
  curl -fs "http://127.0.0.1:$port/ready" >/dev/null
  { echo "startup_ms=$(($(date +%s%3N)-start_ms))"; awk '/^(VmRSS|VmHWM):/' "/proc/$server/status"; } > "$d/merge-memory-$arm.txt"
}
stop() { kill "$server"; wait "$server" || true; server=""; }
bench() { "$d/integrated_bench" "$port" "$1" 100000 "$2" "$3" "$4" "$5" "$6" >>"$d/merge-perf.jsonl"; }
if [[ "$task" == ab ]]; then
  : >"$d/merge-perf.jsonl"
  for arm in bmfirst integrated; do
    start "$arm"
    python3 -u tools/integrated_fixture.py verify "$port" >"$d/merge-func-$arm.jsonl"
    if [[ "$arm" == bmfirst ]]; then cases=(exact shared dense-miss dense-late mixed dedup typed distinct); else cases=(distinct typed dedup mixed dense-late dense-miss shared exact); fi
    for round in 1 2; do
      for s in "${cases[@]}"; do
        case "$s" in
          exact|shared) n64=100000; warm=1024;;
          mixed) n64=100000; warm=1024;;
          dedup|typed) n64=1024; warm=64;;
          dense-miss|dense-late|distinct) n64=768; warm=64;;
        esac
        bench "$s" 64 "$n64" "$warm" "$((round*100000))" "$arm-$round"
        if [[ "$round" == 1 ]]; then
          case "$s" in exact|shared) single=12000;; mixed) single=1200;; *) single=96;; esac
          bench "$s" 1 "$single" 8 "$((round*100000))" "$arm-$round"
        fi
      done
      reverse=()
      for s in "${cases[@]}"; do reverse=("$s" "${reverse[@]}"); done
      cases=("${reverse[@]}")
    done
    stop
  done
fi
