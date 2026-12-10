#!/usr/bin/env bash
set -euo pipefail
d="$(realpath "$1")"; o="$d/current-bneck"; e="$d/engine-condition-catalog"
cmp "$e" "${CARGO_TARGET_DIR:-target}/release/iam-gateway"
cargo test --locked --release >"$o/unit.log" 2>&1
python3 tools/function_matrix.py --label unchanged-engine --report "$o/function.json" >"$o/function.log"
python3 tools/policy_condition_matrix.py --label unchanged-engine --report "$o/conditions.json" >"$o/conditions.log"
python3 tools/audit_condition_catalog.py "$o/conditions.json" >"$o/coverage.json"
python3 tools/verify_condition_catalog.py "$d/engine-general-gates" "$e" >"$o/index-regression.jsonl"
python3 tools/verify_prebuilt_bitmap.py "$e" "$d/prebuilt-data.jsonl" >"$o/prebuilt.jsonl"
python3 tools/verify_stable_eval.py "$e" >"$o/stable.jsonl"
python3 tools/verify_iam_http.py >"$o/http.log"
python3 tools/verify_explain.py >"$o/explain.json"
python3 tools/verify_no_rule_caps.py >"$o/no-caps.json"
python3 tools/verify_catalog_service_shapes.py "$e" >"$o/service.jsonl"
python3 tools/verify_bitmap_reload.py "$e" "$d/prebuilt-data.jsonl" >"$o/reload.json"
python3 tools/verify_current_seeded.py "$e" >"$o/seeded.jsonl"
