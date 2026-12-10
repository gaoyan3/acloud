#!/usr/bin/env python3
"""Local expected outcomes + optional comparison against exported AWS simulator JSON.

Does not contact AWS, load credentials, or deploy policies.
"""
import argparse
import json
from pathlib import Path
import subprocess
from tempfile import TemporaryDirectory

ROOT=Path(__file__).resolve().parents[1]
ACTION="s3:GetObject"
ACCOUNT="111111111111"
POLICY={"Version":"2012-10-17","Statement":[
    {"Effect":"Allow","Action":ACTION,"Resource":"arn:aws:s3:::iam-parity-demo/*",
     "Condition":{"StringEquals":{"aws:PrincipalTag/team":"engineering"},
                  "IpAddress":{"aws:SourceIp":"192.0.2.0/24"}}},
    {"Effect":"Deny","Action":ACTION,"Resource":"arn:aws:s3:::iam-parity-demo/private/*"},
]}
CASES=[
    ("matched","public/a","engineering","192.0.2.8","allow"),
    ("missing-tag","public/a",None,"192.0.2.8","implicit_deny"),
    ("outside-cidr","public/a","engineering","198.51.100.8","implicit_deny"),
    ("explicit-wins","private/a","engineering","192.0.2.8","explicit_deny"),
]
AWS_DECISIONS={"allowed":"allow","implicitDeny":"implicit_deny","explicitDeny":"explicit_deny"}
def main():
    p=argparse.ArgumentParser()
    p.add_argument("--write-inputs",type=Path)
    p.add_argument("--aws-results",type=Path)
    args=p.parse_args()
    if args.write_inputs:args.write_inputs.mkdir(parents=True,exist_ok=True)
    with TemporaryDirectory() as tmp:
        path=Path(tmp)/"bundle.jsonl"
        head={"revision":1,"actions":{ACTION:{"resource_types":{"object":"arn:aws:s3:::iam-parity-demo/*"}}}}
        path.write_text(json.dumps(head)+"\n"+json.dumps({"kind":"identity","scope":"alice","policy":POLICY})+"\n")
        mismatches=0
        for name,suffix,team,ip,expected in CASES:
            resource=f"arn:aws:s3:::iam-parity-demo/{suffix}"
            attrs={"aws:SourceIp":ip}
            if team:attrs["aws:PrincipalTag/team"]=team
            local={"action":ACTION,"caller":{"id":f"arn:aws:iam::{ACCOUNT}:user/alice","kind":"user",
                "account":ACCOUNT,"identity_scopes":["alice"],"attributes":attrs},
                "checks":[{"action":ACTION,"resource":resource,"resource_type":"object","resource_account":ACCOUNT}]}
            result=subprocess.run([ROOT/"target"/"release"/"iam-gateway","iam-check",path],input=json.dumps(local),
                                  capture_output=True,text=True,check=True)
            decision=json.loads(result.stdout)["decision"]
            assert decision==expected,(name,decision,expected)
            aws_in={"PolicyInputList":[json.dumps(POLICY)],"ActionNames":[ACTION],"ResourceArns":[resource],
                   "ContextEntries":[{"ContextKeyName":k,"ContextKeyValues":[v],
                                      "ContextKeyType":"ip" if k=="aws:SourceIp" else "string"} for k,v in attrs.items()]}
            if args.write_inputs:
                (args.write_inputs/(name+".json")).write_text(json.dumps(aws_in,indent=2)+"\n")
            remote=None
            if args.aws_results:
                exported=json.loads((args.aws_results/(name+".json")).read_text())
                row,=exported["EvaluationResults"]
                assert row["EvalActionName"].lower()==ACTION.lower() and row["EvalResourceName"]==resource
                remote=AWS_DECISIONS[row["EvalDecision"]]
                mismatches+=int(remote!=decision)
            print(json.dumps({"case":name,"local":decision,"aws":remote}))
        if mismatches:raise SystemExit(f"{mismatches} AWS parity mismatches")
if __name__=="__main__":
    main()

