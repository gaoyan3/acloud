#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")/.."
export IAM_CHECK_TOKEN="$(python3 -c 'import secrets;print(secrets.token_hex(32))')" IAM_BENCH_PHASES=1 IAM_WORKERS=6
port=8794
target="${CARGO_TARGET_DIR:-target}/release"
temp=$(mktemp -d)
server=""
trap 'if [ -n "$server" ]; then kill "$server" 2>/dev/null || true; fi; rm -r "$temp"' EXIT
run() {
    local name="$1" input="$2" n="$3" crossing="$4"
    "$target/iam-gateway" iam-serve "$input" "127.0.0.1:$port" >"bitmap-ready-$name.log" 2>&1 &
    server=$!
    for _ in $(seq 1 1600); do
        if curl -fs "http://127.0.0.1:$port/ready"; then printf '\n'; break; fi
        if ! kill -0 "$server" 2>/dev/null; then cat "bitmap-ready-$name.log"; exit 1; fi
        sleep .25
    done
    curl -fs "http://127.0.0.1:$port/ready" >/dev/null
    "$target/hot_load" "$port" bitmap-ab "$n" 1 "$crossing"
    kill "$server"; wait "$server" 2>/dev/null || true; server=""
}
run ten-million "$1" 24000 0
python3 tools/generate_bitmap_cross.py >"$temp/cross.jsonl"
run crossing "$temp/cross.jsonl" 6000 1
