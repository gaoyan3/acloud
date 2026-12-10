#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")/.."
d="${1:-../iam-wild-build}"; port="${2:-8802}"
export IAM_CHECK_TOKEN="$(python3 -c 'import secrets;print(secrets.token_hex(32))')" IAM_WORKERS=1
trap 'if [[ -n "${server:-}" ]]; then kill "$server" 2>/dev/null || true; fi' EXIT
: >"$d/stable-single-worker.jsonl"
for arm in typed-tail-final stable-eval; do
    "$d/engine-$arm" iam-serve "$d/stable-data.jsonl" "127.0.0.1:$port" >"$d/stable-single-worker-$arm.log" 2>&1 &
    server=$!
    for i in $(seq 1 600); do
        if curl -fs "http://127.0.0.1:$port/ready" >/dev/null; then break; fi
        kill -0 "$server" || exit 1
        sleep .25
    done
    curl -fs "http://127.0.0.1:$port/ready" >/dev/null
    for cl in exact fast-deny slow; do
        [[ "$cl" == slow ]] && n=64 || n=20000
        "$d/stable_eval_load" "$port" "$cl" "$n" 1 0 | sed "s/^{/{\"arm\":\"$arm\",\"server_workers\":1,/" >>"$d/stable-single-worker.jsonl"
    done
    kill "$server"; wait "$server" || true; server=""
done
