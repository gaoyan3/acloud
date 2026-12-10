#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")/.."
d="${1:-../iam-wild-build}"
port="${2:-8799}"
export IAM_CHECK_TOKEN="$(python3 -c 'import secrets;print(secrets.token_hex(32))')" IAM_WORKERS=6
trap 'if [[ -n "${server:-}" ]]; then kill "$server" 2>/dev/null || true; fi' EXIT
run() {
    local tag="$1"
    shift
    "$d/stable_eval_load" "$port" "$@" | sed "s/^{/{\"arm\":\"$tag\",/" >>"$d/stable-perf.jsonl"
}
: >"$d/stable-perf.jsonl"
for arm in typed-tail-final stable-eval; do
    "$d/engine-$arm" iam-serve "$d/stable-data.jsonl" "127.0.0.1:$port" >"$d/stable-server-$arm.log" 2>&1 &
    server=$!
    for i in $(seq 1 600); do
        if curl -fs "http://127.0.0.1:$port/ready" >"$d/stable-ready-$arm.json"; then break; fi
        kill -0 "$server" || { cat "$d/stable-server-$arm.log"; exit 1; }
        sleep .25
    done
    curl -fs "http://127.0.0.1:$port/ready" >/dev/null
    awk '/^(VmRSS|VmHWM):/' "/proc/$server/status" >"$d/stable-memory-$arm.txt"
    if [[ "$arm" == typed-tail-final ]]; then cases=(exact ordinary fast-deny slow); else cases=(slow fast-deny ordinary exact); fi
    for round in 1 2; do
        for scenario in "${cases[@]}"; do
            if [[ "$scenario" == slow ]]; then closed=256; single=64; else closed=50000; single=10000; fi
            run "$arm-$round" "$scenario" "$closed" 64 0
            if [[ "$round" == 1 ]]; then run "$arm-$round" "$scenario" "$single" 1 0; fi
        done
        if [[ "$round" == 1 ]]; then rates=(12000 24000); else rates=(24000 12000); fi
        for rate in "${rates[@]}"; do run "$arm-$round" mixed 100000 64 "$rate"; done
        reverse=(); for x in "${cases[@]}"; do reverse=("$x" "${reverse[@]}"); done
        cases=("${reverse[@]}")
    done
    kill "$server"; wait "$server" || true; server=""
done
