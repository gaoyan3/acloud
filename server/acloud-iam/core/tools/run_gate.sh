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
  "$d/engine-$arm" iam-serve "$d/gate.jsonl" "127.0.0.1:$port" >"$d/gate-server-$arm.log" 2>&1 & server=$!
  for i in $(seq 1 600); do
    if curl -fs "http://127.0.0.1:$port/ready" >"$d/gate-ready-$arm.json"; then break; fi
    kill -0 "$server" || { cat "$d/gate-server-$arm.log"; return 1; }
    sleep .25
  done
  curl -fs "http://127.0.0.1:$port/ready" >/dev/null
  { echo "startup_ms=$(($(date +%s%3N)-start_ms))"; awk '/^(VmRSS|VmHWM):/' "/proc/$server/status"; } > "$d/gate-memory-$arm.txt"
}
stop() { kill "$server"; wait "$server" || true; server=""; }
bench() { "$d/gate_bench" "$port" "$1" 100000 "$2" "$3" "$4" "$5" "$6" >>"$d/gate-perf.jsonl"; }
if [[ "$task" == ab ]]; then
  : >"$d/gate-perf.jsonl"
  for arm in integrated gate; do
    start "$arm"
    python3 -u tools/gate_fixture.py verify "$port" >"$d/gate-func-$arm.jsonl"
    if [[ "$arm" == integrated ]]; then cases=(exact shared ordinary late-first partial late-last mixed); else cases=(mixed late-last partial late-first ordinary shared exact); fi
    for round in 1 2; do
      for s in "${cases[@]}"; do
        case "$s" in
          exact|shared|mixed) n64=100000; warm=1024;;
          late-first) n64=12000; warm=256;;
          ordinary) n64=768; warm=64;;
          partial|late-last) n64=384; warm=64;;
        esac
        bench "$s" 64 "$n64" "$warm" "$((round*100000))" "$arm-$round"
        if [[ "$round" == 1 ]]; then
          case "$s" in exact|shared|late-first) single=10000;; mixed) single=1200;; *) single=64;; esac
          bench "$s" 1 "$single" 8 "$((round*100000))" "$arm-$round"
        fi
      done
      reverse=()
      for s in "${cases[@]}"; do reverse=("$s" "${reverse[@]}"); done
      cases=("${reverse[@]}")
    done
    if [[ "$arm" == gate ]]; then
      for r in 1 2; do bench ordinary 64 100000 1024 "$((400000+r*100000))" "large-$r"; done
    fi
    stop
  done
fi
