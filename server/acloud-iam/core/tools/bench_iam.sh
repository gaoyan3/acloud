#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")/.."
export IAM_CHECK_TOKEN="$(python3 -c 'import secrets; print(secrets.token_hex(32))')"
export IAM_WORKERS=6 IAM_HEAVY_SLOTS=2 IAM_DEADLINE_MS=100 IAM_RULE_BUDGET=4096 IAM_MAX_IN_FLIGHT=256
port=8789
server=""
log="$(mktemp)"
trap 'if [ -n "$server" ]; then kill "$server" 2>/dev/null || true; fi; rm -f -- "$log"' EXIT
start() {
  local begin="$SECONDS"
  target/release/iam-gateway iam-serve "$1" "127.0.0.1:$port" >"$log" 2>&1 & server=$!
  for _ in $(seq 1 480); do
    if curl -fs "http://127.0.0.1:$port/ready"; then
      printf '\nstartup_wall_s=%s\n' "$((SECONDS-begin))"
      if [ -r "/proc/$server/status" ]; then grep -E '^Vm(RSS|HWM):' "/proc/$server/status"; fi
      return
    fi
    if ! kill -0 "$server" 2>/dev/null; then cat "$log"; return 1; fi
    sleep 0.25
  done
  cat "$log"; return 1
}
echo 'V3 AWS-shaped HTTP endpoint; Linux same-host HTTP/1.1; 6 service workers, 2 heavy slots; cap 4096 evaluated rules.'
uname -sm
rustc --version
start "$1"
target/release/http_load "$port" 1 10000 1000000 iam-indexed
target/release/http_load "$port" 16 40000 1000000 iam-indexed
target/release/http_load "$port" 64 100000 1000000 iam-indexed
target/release/http_load "$port" 32 40000 1000000 iam-mixed
kill "$server"; wait "$server" || true; server=""
if [ "$#" -gt 1 ]; then
  start "$2"
  target/release/http_load "$port" 16 20000 1000000 iam-opaque
fi

