#!/usr/bin/env bash
set -euo pipefail
d="$(realpath "$1")"
p="${2:-8799}"
export IAM_CHECK_TOKEN="$(python3 -c 'import secrets;print(secrets.token_hex(32))')" IAM_WORKERS=6 IAM_BENCH_PHASES=1
trap 'if [[ -n "${server:-}" ]]; then kill "$server" 2>/dev/null || true; fi' EXIT
run() { "$d/condition_combo_load_range" "$p" "$@" | sed "s/^{/{\"arm\":\"$arm\",\"round\":$round,/" >>"$d/prebuilt-perf.jsonl"; }
: >"$d/prebuilt-perf.jsonl"
for round in 1 2 3 4; do
    if ((round==1 || round==4)); then arm=condition-combo; else arm=prebuilt-bitmap; fi
    "$d/engine-$arm" iam-serve "$d/prebuilt-data.jsonl" "127.0.0.1:$p" >"$d/prebuilt-server-$round.log" 2>&1 &
    server=$!
    for i in $(seq 1 600); do
        if curl -fs "http://127.0.0.1:$p/ready" >"$d/prebuilt-ready-$round.json"; then break; fi
        kill -0 "$server" || { cat "$d/prebuilt-server-$round.log"; exit 1; }
        sleep .2
    done
    curl -fs "http://127.0.0.1:$p/ready" >/dev/null
    awk '/^(VmRSS|VmHWM):/' "/proc/$server/status" >"$d/prebuilt-memory-$round.txt"
    run exact 8000 64 0 # warmup
    run exact 50000 64 0
    run exact 8000 1 0
    run combo 100000 64 0
    run combo 10000 1 0
    run range 100000 64 0
    run range 10000 1 0
    run overlap 50000 64 0
    run ordinary 50000 64 0
    run slow 20000 64 0
    run unselective 128 64 0
    python3 "$(dirname "$0")/profile_prebuilt_bitmap.py" "$p" >"$d/prebuilt-profile-$round.jsonl"
    kill "$server"; wait "$server" || true; server=""
done
