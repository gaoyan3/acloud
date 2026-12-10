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
    "$d/condition_combo_load" "$port" "$@" | sed "s/^{/{\"arm\":\"$tag\",/" >>"$d/combo-perf.jsonl"
}
: >"$d/combo-perf.jsonl"
for arm in stable-eval condition-combo; do
    "$d/engine-$arm" iam-serve "$d/condition-combo-data.jsonl" "127.0.0.1:$port" >"$d/combo-server-$arm.log" 2>&1 &
    server=$!
    for i in $(seq 1 600); do
        if curl -fs "http://127.0.0.1:$port/ready" >"$d/combo-ready-$arm.json"; then break; fi
        kill -0 "$server" || { cat "$d/combo-server-$arm.log"; exit 1; }
        sleep .25
    done
    curl -fs "http://127.0.0.1:$port/ready" >/dev/null
    awk '/^(VmRSS|VmHWM):/' "/proc/$server/status" >"$d/combo-memory-$arm.txt"
    if [[ "$arm" == stable-eval ]]; then cases=(exact ordinary fast-deny slow combo overlap unselective); else cases=(unselective overlap combo slow fast-deny ordinary exact); fi
    for round in 1 2; do
        for scenario in "${cases[@]}"; do
            case "$scenario" in
                slow|unselective) closed=256; single=64;;
                combo) closed=512; single=128;;
                *) closed=50000; single=10000;;
            esac
            run "$arm-$round" "$scenario" "$closed" 64 0
            if [[ "$round" == 1 ]]; then run "$arm-$round" "$scenario" "$single" 1 0; fi
        done
        for m in mixed mixed-residual; do run "$arm-$round" "$m" 50000 64 12000; done
        reverse=(); for x in "${cases[@]}"; do reverse=("$x" "${reverse[@]}"); done
        cases=("${reverse[@]}")
    done
    if [[ "$arm" == condition-combo ]]; then
      for r in 1 2; do
        run "large-$r" slow 100000 64 0
        run "large-$r" combo 100000 64 0
      done
    fi
    kill "$server"; wait "$server" || true; server=""
done
