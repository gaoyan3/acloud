#!/usr/bin/env bash
set -euo pipefail
d="$(realpath "$1")"; data="$(realpath "$2")"; out="$d/release-condition-qa"; mkdir -p "$out"
p="${3:-8769}"
export IAM_CHECK_TOKEN="$(python3 -c 'import secrets;print(secrets.token_hex(32))')" IAM_WORKERS=6 IAM_BENCH_PHASES=1
trap 'if [[ -n "${server:-}" ]]; then kill "$server" 2>/dev/null || true; fi' EXIT
run() { "${CARGO_TARGET_DIR:-target}/release/hot_load" "$p" "$@" | sed "s/^{/{\"arm\":\"$arm\",/" ; }
: >"$out/ten-million-perf.jsonl"
for arm in general-gates condition-catalog; do
    started=$(date +%s%3N)
    "$d/engine-$arm" iam-serve "$data" "127.0.0.1:$p" >"$out/ten-$arm.log" 2>&1 &
    server=$!
    for i in $(seq 1 1400); do
        if curl -fs "http://127.0.0.1:$p/ready" >"$out/ten-ready-$arm.json"; then break; fi
        kill -0 "$server" || { cat "$out/ten-$arm.log"; exit 1; }
        sleep .2
    done
    curl -fs "http://127.0.0.1:$p/ready" >/dev/null
    { echo "wall_ready_ms=$(($(date +%s%3N)-started))"; awk '/^(VmRSS|VmHWM):/' "/proc/$server/status"; } >"$out/ten-memory-$arm.txt"
    run closed 8000 64 0 >"$out/ten-warm-$arm.jsonl"
    for c in 1 64 256 512; do
      run closed 100000 "$c" 0 >>"$out/ten-million-perf.jsonl"
    done
    for r in 20000 60000; do
      run fixed 100000 64 "$r" >>"$out/ten-million-perf.jsonl"
    done
    kill "$server"; wait "$server" || true; server=""
done
