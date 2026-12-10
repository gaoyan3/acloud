#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")/.."
input="$1"
work="$(mktemp -d)"
server=""
trap 'if [ -n "$server" ]; then kill "$server" 2>/dev/null || true; fi; rm -rf -- "$work"' EXIT
cp "$input" "$work/guarded.jsonl"
cat >>"$work/guarded.jsonl" <<'POLICIES'
{"kind":"gateway_endpoint","scope":"vpce-bench","policy":{"Version":"2012-10-17","Statement":{"Effect":"Allow","Principal":"*","Action":"docs:*","Resource":"*","Condition":{"Bool":{"approved":true}}}}}
{"kind":"scope_down","scope":"guard-a","policy":{"Version":"2012-10-17","Statement":{"Effect":"Allow","Action":"docs:*","Resource":"*"}}}
{"kind":"scope_down","scope":"guard-b","policy":{"Version":"2012-10-17","Statement":{"Effect":"Allow","Action":"docs:*","Resource":"arn:jaco:docs:::bucket/*"}}}
POLICIES
export IAM_CHECK_TOKEN="$(python3 -c 'import secrets; print(secrets.token_hex(32))')"
export IAM_WORKERS=6 IAM_HEAVY_SLOTS=2 IAM_DEADLINE_MS=100 IAM_RULE_BUDGET=4096 IAM_MAX_IN_FLIGHT=256
target/release/iam-gateway iam-serve "$work/guarded.jsonl" 127.0.0.1:8790 >"$work/server.log" 2>&1 & server=$!
for _ in $(seq 1 240); do
    if curl -fs http://127.0.0.1:8790/ready; then
        printf '\n';
        target/release/http_load 8790 64 100000 1000000 iam-guarded
        exit 0
    fi
    if ! kill -0 "$server" 2>/dev/null; then cat "$work/server.log"; exit 1; fi
    sleep 0.25
done
cat "$work/server.log"; exit 1

