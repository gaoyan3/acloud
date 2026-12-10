#!/usr/bin/env bash
set -euo pipefail
d="$(realpath "$1")"; out="$d/release-condition-qa"; mkdir -p "$out"
p="${2:-8770}"
export IAM_CHECK_TOKEN="$(python3 -c 'import secrets;print(secrets.token_hex(32))')" IAM_WORKERS=6 IAM_BENCH_PHASES=1
trap 'if [[ -n "${server:-}" ]]; then kill "$server" 2>/dev/null || true; fi' EXIT
run() { "${CARGO_TARGET_DIR:-target}/release/catalog_mixed_load" "$p" "$@" | sed "s/^{/{\"arm\":\"$arm\",\"round\":$round,/" ; }
: >"$out/mixed-perf.jsonl"
for round in 1 2 3 4; do
    if ((round==1||round==4)); then arm=general-gates; else arm=condition-catalog; fi
    "$d/engine-$arm" iam-serve "$out/mixed.jsonl" "127.0.0.1:$p" >"$out/mixed-server-$round.log" 2>&1 &
    server=$!
    for i in $(seq 1 600); do
        if curl -fs "http://127.0.0.1:$p/ready" >"$out/mixed-ready-$round.json"; then break; fi
        kill -0 "$server" || { cat "$out/mixed-server-$round.log"; exit 1; }
        sleep .2
    done
    curl -fs "http://127.0.0.1:$p/ready" >/dev/null
    awk '/^(VmRSS|VmHWM):/' "/proc/$server/status" >"$out/mixed-memory-$round.txt"
    run exact 8000 64 0 >"$out/mixed-warm-$round.jsonl"
    for c in 64 256; do run catalog-mixed 100000 "$c" 0 >>"$out/mixed-perf.jsonl"; done
    for m in catalog-mixed catalog-residual; do run "$m" 50000 64 12000 >>"$out/mixed-perf.jsonl"; done
    kill "$server"; wait "$server" || true; server=""
done
