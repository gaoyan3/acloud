#!/usr/bin/env python3
"""Fail a release that claims full AWS policy parity without evidence."""
import argparse
import json
from pathlib import Path

ROOT=Path(__file__).resolve().parent.parent
REQUIRED={"identity","resource","endpoint","boundary","scp","rcp","acl","ram","session","scope_down",
          "syntax","context_applicability","service_rules","aws_execution_parity"}
def verify(rows):
    ids=[r["id"] for r in rows]
    if len(ids)!=len(set(ids)) or not REQUIRED.issubset(ids):
        raise ValueError("duplicate or missing mandatory coverage rows")
    blockers=[]
    for r in rows:
        if r["id"] not in REQUIRED:continue
        if uses_live:=r["verification"]=="aws_live_differential_verified":
            if not r.get("evidence_id"):raise ValueError(f"live claim missing evidence reference: {r['id']}")
        if r["implementation"]!="complete" or not uses_live:
            blockers.append({"id":r["id"],"implementation":r["implementation"],"verification":r["verification"],"missing":r["missing"]})
    return blockers
def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument("--require-full",action="store_true")
    a=p.parse_args()
    m=json.loads((ROOT/"aws-policy-coverage.json").read_text())
    b=verify(m["capabilities"])
    print(json.dumps({"claim":"FULL_AWS_POLICY_PARITY","allowed":not b,"blocking":b},ensure_ascii=False,indent=2))
    if a.require_full and b:return 2
    return 0
if __name__=="__main__":
    raise SystemExit(main())

