#!/usr/bin/env bash
set -euo pipefail
d="$(realpath "$1")"; ten="$(realpath "$2")"; out="$d/current-bneck"; mkdir -p "$out"
p="${3:-8773}"; engine="$d/engine-condition-catalog"
export IAM_CHECK_TOKEN="$(python3 -c 'import secrets;print(secrets.token_hex(32))')" IAM_BENCH_PHASES=1
target="${CARGO_TARGET_DIR:-target}/release"
trap 'if [[ -n "${server:-}" ]]; then kill "$server" 2>/dev/null || true; fi' EXIT
start() {
  local data="$1"; label="$2"; export IAM_WORKERS="$3"
  local started; started="$(date +%s%3N)"
  "$engine" iam-serve "$data" "127.0.0.1:$p" >"$out/$label-server.log" 2>&1 &
  server=$!
  for i in $(seq 1 1400); do
    if curl -fs "http://127.0.0.1:$p/ready" >"$out/$label-ready.json"; then break; fi
    kill -0 "$server" || { cat "$out/$label-server.log"; exit 1; }
    sleep .2
  done
  curl -fs "http://127.0.0.1:$p/ready" >/dev/null
  { echo "wall_ready_ms=$(($(date +%s%3N)-started))"; awk '/^(VmRSS|VmHWM):/' "/proc/$server/status"; } >"$out/$label-memory.txt"
}
stop() { kill "$server"; wait "$server" || true; server=""; }
ticks() { awk '{print $14+$15}' "/proc/$server/stat"; }
annotate() {
  python3 -c 'import sys,json,os; a,b,label,workers=sys.argv[1:]; print(json.dumps(dict(**json.load(sys.stdin),server_cpu_s=(int(b)-int(a))/os.sysconf("SC_CLK_TCK"),arm=label,server_workers=int(workers))))' "$1" "$2" "$label" "$IAM_WORKERS"
}
run() {
  local a b result
  a="$(ticks)"
  result="$("$target/current_bneck_load" "$p" "$@")"
  b="$(ticks)"
  printf '%s\n' "$result" | annotate "$a" "$b" >>"$out/mixed-metrics.jsonl"
}
run10() {
  local a b result
  a="$(ticks)"
  result="$("$target/hot_load" "$p" "$@")"
  b="$(ticks)"
  printf '%s\n' "$result" | annotate "$a" "$b" >>"$out/ten-metrics.jsonl"
}
: >"$out/ten-metrics.jsonl"; : >"$out/mixed-metrics.jsonl"
export IAM_QA_PROFILE=0 IAM_QA_RARE_EVERY=500
start "$ten" ten-six 6
"$target/hot_load" "$p" closed 8000 64 0 >"$out/ten-warm.jsonl"
for c in 1 32 64 128 256 512; do run10 closed 100000 "$c" 0; done
run10 fixed 100000 64 60000
stop
start "$out/diagnostics.jsonl" mixed-six 6
"$target/current_bneck_load" "$p" exact 6000 64 0 >"$out/mixed-warm.jsonl"
for c in 1 64 256 512; do run exact 40000 "$c" 0; done
for c in 64 256; do run catalog-mixed 100000 "$c" 0; done
for q in 12000 40000 80000; do run catalog-mixed 60000 64 "$q"; done
export IAM_QA_PROFILE=1
for c in 1 64 256 512; do run exact 30000 "$c" 0; done
run catalog-mixed 60000 64 12000
for rare in 5000 500 100; do
  export IAM_QA_RARE_EVERY="$rare"
  run catalog-residual 60000 64 12000
done
for s in ordinary range cat-compound; do run "$s" 5000 1 0; done
for s in scan-literal scan-variable scan-constant-glob unselective; do run "$s" 64 1 0; done
for s in unselective scan-constant-glob scan-variable scan-literal; do run "$s" 64 1 0; done
stop
start "$out/diagnostics.jsonl" mixed-one 1
export IAM_QA_RARE_EVERY=500
run exact 30000 64 0
run catalog-mixed 60000 64 12000
run catalog-residual 60000 64 12000
stop
