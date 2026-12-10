#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")/.."
export IAM_CHECK_TOKEN="$(python3 -c 'import secrets; print(secrets.token_hex(32))')"
export IAM_WORKERS=6 IAM_HEAVY_SLOTS=2 IAM_DEADLINE_MS=100
server=""
trap 'if [ -n "$server" ]; then kill "$server" 2>/dev/null || true; fi' EXIT
start() {
  python3 - "$1" <<'PY'
import resource,subprocess,sys,time
t=time.perf_counter()
subprocess.run(["target/release/iam-gateway","validate",sys.argv[1]],check=True)
print("validate_wall_s=%.3f maxrss_platform_units=%d"%(time.perf_counter()-t,resource.getrusage(resource.RUSAGE_CHILDREN).ru_maxrss))
PY
  target/release/iam-gateway serve "$1" 127.0.0.1:8787 >"$log" 2>&1 & server=$!
  for _ in $(seq 1 240); do
    if curl -fs http://127.0.0.1:8787/ready; then
      printf '\n'
      if [ -r "/proc/$server/status" ]; then grep -E '^Vm(RSS|HWM):' "/proc/$server/status"; fi
      return
    fi
    if ! kill -0 "$server" 2>/dev/null; then cat "$log"; return 1; fi
    sleep 0.25
  done
  cat "$log"; return 1
}
log="$(mktemp)"
trap 'if [ -n "$server" ]; then kill "$server" 2>/dev/null || true; fi; rm -f -- "$log"' EXIT
echo 'Same-host Rust HTTP/1.1 keep-alive clients, 6 Tokio workers, 2 heavy slots, evaluation budget 4096, 100ms elapsed limit.'
uname -sm
rustc --version
start "$1"
target/release/http_load 8787 1 20000 1000000 indexed
target/release/http_load 8787 16 50000 1000000 indexed
target/release/http_load 8787 64 100000 1000000 indexed
target/release/http_load 8787 32 50000 1000000 mixed-traffic
kill "$server"; wait "$server" || true; server=""
if [ "$#" -gt 1 ]; then
  start "$2"
  target/release/http_load 8787 16 20000 1000000 opaque
fi

