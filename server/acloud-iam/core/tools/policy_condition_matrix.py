#!/usr/bin/env python3
"""Offline cross-product of policy kinds and condition forms, through production HTTP handlers."""
import argparse
import copy
import http.client
import json
import os
import secrets
import socket
import subprocess
import time
from collections import Counter
from pathlib import Path
from tempfile import TemporaryDirectory
from function_matrix import A, ALICE, SESSION, ROLE, GET, PUT, PREFIX, ROOT, OPERATORS, MISS

KINDS=("identity","resource","trust","boundary","session","scp","rcp","endpoint","gateway_endpoint","scope_down")
NEGATED={"StringNotEquals","StringNotEqualsIgnoreCase","StringNotLike","ArnNotEquals",
         "ArnNotLike","NumericNotEquals","DateNotEquals","NotIpAddress"}
guardrail={"boundary":"boundary_scope","session":"session_scope","scp":"scp_path","scope_down":"scope_down_path"}
DENY_ONLY={"rcp"}
def row(kind,scope,statements):
    return {"kind":kind,"scope":scope,"policy":{"Version":"2012-10-17","Statement":statements}}
def stmt(kind,effect,condition=None):
    s={"Sid":effect+"Test","Effect":effect,"Action":"sts:AssumeRole" if kind=="trust" else GET}
    if kind!="trust":s["Resource"]="*"
    if kind=="resource":s["Principal"]={"AWS":ALICE}
    if kind=="trust":s["Principal"]={"Service":"compute.example"}
    if kind in {"endpoint","gateway_endpoint","rcp"}:s["Principal"]="*"
    if condition is not None:s["Condition"]=condition
    return s
def request(kind,scope,attrs):
    caller={"kind":"user","id":ALICE,"account":A,"identity_scopes":["base"],"attributes":attrs}
    target={"action":GET,"resource":PREFIX+"public/a","resource_type":"object","resource_account":A}
    if kind=="identity":caller["identity_scopes"]=[scope]
    if kind=="resource":
        caller["identity_scopes"]=[]
        target["resource_policy"]=scope
    if kind=="trust":
        caller={"kind":"service","id":"compute.example","attributes":attrs}
        target={"action":"sts:AssumeRole","resource":ROLE,"resource_type":"role","resource_account":A,"resource_policy":scope}
    if kind=="session":caller.update(kind="assumed_role",id=SESSION,role_arn=ROLE)
    if kind in guardrail:
        k=guardrail[kind];caller[k]=[scope] if k.endswith("_path") else scope
    if kind in {"endpoint","gateway_endpoint"}:target.update(via_endpoint=True,endpoint_scope=scope)
    if kind=="rcp":target["rcp_path"]=[scope]
    return {"revision_floor":11,"action":target["action"],"caller":caller,"checks":[target]}
def inputs(op,yes,no):
    """Tuple: suffix, points (case, value or missing, predicate truth/unknown)."""
    if op=="Null":
        yield "", [("missing",MISS,True),("empty",[],True),("present",no,False)]
        return
    yield "", [("hit",yes,True),("miss",no,False),("missing",MISS,op in NEGATED),("wrong-shape",[yes],None)]
    yield "IfExists", [("hit",yes,True),("miss",no,False),("missing",MISS,True)]
    for setname,all_ in [("ForAnyValue:",False),("ForAllValues:",True)]:
        for extension in ["","IfExists"]:
            yield setname+extension,[
                ("all-hit",[yes,yes],True),("all-miss",[no,no],False),
                ("mixed",[yes,no],not all_),("empty",[],all_ or bool(extension)),
                ("missing",MISS,all_ or bool(extension)),("wrong-shape",yes,None)]
def oper(base,form):
    if ":" in form:
        prefix,ext=form.split(":");return prefix+":"+base+ext
    return base+form
def truth_verdict(effect,truth):
    if truth is None:return [503,"indeterminate"]
    if effect=="Deny":return [200,"explicit_deny" if truth else "allow"]
    return [200,"allow" if truth else "implicit_deny"]

def generate():
    data=[row("identity","base",[stmt("identity","Allow")])]
    test=[]
    for kind in KINDS:
        for base,key,v,yes,no in OPERATORS:
            if kind in {"endpoint","gateway_endpoint"} and base=="StringLike":
                v,yes,no="platform-?","platform-甲","platform-ab"
            if kind in {"endpoint","gateway_endpoint"} and base=="StringNotLike":
                v,yes,no="platform-*","outside","platform-a"
            for form,examples in inputs(base,yes,no):
                op=oper(base,form)
                for effect in (["Deny"] if kind in DENY_ONLY else ["Allow","Deny"]):
                    scope=f"test-{len(data)}"
                    statements=[stmt(kind,effect,{op:{key:v}})]
                    if effect=="Deny" and kind not in DENY_ONLY:
                        statements.append(stmt(kind,"Allow"))
                    data.append(row(kind,scope,statements))
                    for label,value,truth in examples:
                        q=request(kind,scope,{} if value is MISS else {key:value})
                        test.append((kind,effect,op,label,q,truth_verdict(effect,truth)))
    special=[
        ("CompoundAnd",{"StringEquals":{"env":"prod","team":"ops"},"IpAddress":{"aws:SourceIp":"192.0.2.0/24"}},
         [("all-match",{"env":"prod","team":"ops","aws:SourceIp":"192.0.2.8"},True),
          ("one-key-miss",{"env":"stage","team":"ops","aws:SourceIp":"192.0.2.8"},False),
          ("second-op-miss",{"env":"prod","team":"ops","aws:SourceIp":"198.51.100.8"},False),
          ("second-op-absent",{"env":"prod","team":"ops"},False)]),
        ("PolicyVariable",{"StringEquals":{"project":"${aws:PrincipalTag/project}"}},
         [("same",{"project":"order","aws:PrincipalTag/project":"order"},True),
          ("other",{"project":"billing","aws:PrincipalTag/project":"order"},False)]),
        ("NullFalse",{"Null":{"team":False}},
         [("missing",{},False),("empty",{"team":[]},False),("present",{"team":"ops"},True)]),
    ]
    for kind in KINDS:
        for op,cond,examples in special:
            for effect in (["Deny"] if kind in DENY_ONLY else ["Allow","Deny"]):
                scope=f"test-{len(data)}"
                statements=[stmt(kind,effect,cond)]
                if effect=="Deny" and kind not in DENY_ONLY:statements.append(stmt(kind,"Allow"))
                data.append(row(kind,scope,statements))
                for label,attrs,truth in examples:
                    test.append((kind,effect,op,label,request(kind,scope,attrs),truth_verdict(effect,truth)))

    # Separate request checks independent mandatory constraints (no one layer's
    # conditional Allow can replace another layer or overrule a matched Deny).
    layers=[("boundary","allow-env",{"StringEquals":{"env":"prod"}}),
            ("session","allow-role",{"Bool":{"mfa":True}}),
            ("scope_down","allow-time",{"DateLessThan":{"now":"2027-01-01T00:00:00Z"}}),
            ("scp","allow-score",{"NumericGreaterThanEquals":{"score":5}}),
            ("endpoint","allow-ip",{"IpAddress":{"aws:SourceIp":"192.0.2.0/24"}}),
            ("rcp","deny-review",{"StringNotEqualsIfExists":{"review":"approved"}})]
    for kind,scope,cond in layers:
        data.append(row(kind,scope,[stmt(kind,"Deny" if kind=="rcp" else "Allow",cond)]))
    attrs={"env":"prod","mfa":True,"now":"2026-12-04T10:00:00Z","score":9,
           "aws:SourceIp":"192.0.2.8","review":"approved"}
    run=request("session","allow-role",attrs)
    run["caller"].update(boundary_scope="allow-env",scp_path=["allow-score"],scope_down_path=["allow-time"])
    run["checks"][0].update(via_endpoint=True,endpoint_scope="allow-ip",rcp_path=["deny-review"])
    test.append(("cross-layer","mixed","AllPolicyLayers","all-pass",copy.deepcopy(run),[200,"allow"]))
    for key,value in [("env","test"),("mfa",False),("score",0),("now","2028-01-01T00:00:00Z"),
                      ("aws:SourceIp","198.51.100.8"),("review","rejected")]:
        q=copy.deepcopy(run);q["caller"]["attributes"][key]=value
        test.append(("cross-layer","mixed","AllPolicyLayers",key,q,[200,"explicit_deny" if key=="review" else "implicit_deny"]))
    q=copy.deepcopy(run);del q["caller"]["attributes"]["review"];q["caller"]["attributes"]["mfa"]=False
    test.append(("cross-layer","mixed","AllPolicyLayers","missing-review-overrides-failed-mfa",q,[200,"explicit_deny"]))
    return data,test

def main():
    p=argparse.ArgumentParser()
    p.add_argument("--report",type=Path,required=True)
    p.add_argument("--label",default="V3.11")
    p.add_argument("--skip-reference",action="store_true")
    args=p.parse_args()
    data,test=generate()
    base=ROOT/"target/release/iam-gateway"
    header={"revision":11,"actions":{GET:{"resource_types":{"object":PREFIX+"*"}},
        "sts:AssumeRole":{"resource_types":{"role":"arn:aws:iam::*:role/*"},"mode":"trust"}}}
    auth,explain=secrets.token_hex(24),secrets.token_hex(24)
    records=[]
    def record(group,kind,effect,op,label,expected,actual,detail=None):
        records.append({"group":group,"kind":kind,"effect":effect,"operator":op,"case":label,
                        "expected":expected,"actual":actual,"passed":expected==actual,"detail":detail})
    def run_cli(tmp,name,kind,s,expect):
        f=Path(tmp)/"check.json"
        f.write_text(json.dumps({"Version":"2012-10-17","Statement":s}))
        proc=subprocess.run([base,"iam-format",kind,"json",f],capture_output=True,text=True)
        record("invalid-policy",kind,s["Effect"],"",name,expect,proc.returncode==0,proc.stderr.strip())
    with TemporaryDirectory() as tmp:
        bundle=Path(tmp)/"matrix.jsonl"
        bundle.write_text("\n".join(json.dumps(r,ensure_ascii=False) for r in [header,*data])+"\n")
        with socket.socket() as sock:
            sock.bind(("127.0.0.1",0));port=sock.getsockname()[1]
        with subprocess.Popen([base,"iam-serve",bundle,f"127.0.0.1:{port}"],
           env={**os.environ,"IAM_CHECK_TOKEN":auth,"IAM_EXPLAIN_TOKEN":explain,"IAM_BENCH_PHASES":"1"},stderr=subprocess.PIPE) as proc:
            try:
                c=http.client.HTTPConnection("127.0.0.1",port,timeout=5)
                for _ in range(100):
                    try:
                        c.request("GET","/ready");r=c.getresponse();ready=json.loads(r.read());assert r.status==200;break
                    except OSError:
                        c.close()
                        if proc.poll() is not None:raise RuntimeError(proc.stderr.read().decode())
                        time.sleep(.03)
                else:raise RuntimeError("server not ready")
                def call(route,q,secret=auth):
                    c.request("POST",route,json.dumps(q,ensure_ascii=False).encode(),{"Authorization":"Bearer "+secret})
                    r=c.getresponse();return r.status,r.read()
                witnesses=set()
                for kind,effect,op,label,q,exp in test:
                    status,body=call("/v1/iam/check",q)
                    v=json.loads(body)
                    actual=[status,v.get("decision")]
                    record("condition",kind,effect,op,label,exp,actual,None if exp==actual else v)
                    if not args.skip_reference:
                        st,b=call("/v1/iam/check-reference",q);ref=[st,json.loads(b).get("decision")]
                        record("reference",kind,effect,op,label,actual,ref)
                    if effect=="Deny" and op=="NumericGreaterThan" and label in {"hit","miss","wrong-shape"}:
                        st,b=call("/v1/iam/explain",q,explain)
                        key=(kind,label)
                        if key not in witnesses:
                            witnesses.add(key)
                            out=[json.loads(line) for line in b.splitlines()]
                            target_kind="endpoint" if kind=="gateway_endpoint" else kind
                            found=[z["record"] for z in out[1:-1] if z.get("policy_kind")==target_kind
                                   and z.get("statement",{}).get("Effect")=="Deny"]
                            expected=["match"] if label=="hit" else ["uncertain_deny"] if label=="wrong-shape" else []
                            actual=[st,found,out[-1]["record"]]
                            record("explain",kind,effect,op,label,[200,expected,"complete"],actual)
                c.close()
            finally:
                proc.terminate()
        for kind in KINDS:
            run_cli(tmp,"NullIfExists forbidden",kind,stmt(kind,"Deny",{"NullIfExists":{"flag":True}}),False)
        for kind in ("endpoint","gateway_endpoint"):
            for name,op,key,v in [("short-wildcard","StringLike","tag","short*"),
                ("account-wildcard","StringLike","aws:PrincipalAccount","111111*"),
                ("account-numeric","NumericEquals","aws:PrincipalAccount",111111111111)]:
                run_cli(tmp,name,kind,stmt(kind,"Deny",{op:{key:v}}),False)
        run_cli(tmp,"conditional RCP Allow prohibited","rcp",stmt("rcp","Allow",{"Bool":{"flag":True}}),False)
    ss={}
    for r in records:
        c=ss.setdefault(r["kind"],{}).setdefault(r["group"],{"pass":0,"fail":0})
        c["pass" if r["passed"] else "fail"]+=1
    by_group={}
    for r in records:by_group.setdefault(r["group"],Counter())["pass" if r["passed"] else "fail"]+=1
    output={"version":args.label,"scope":"offline own gateway; no live AWS or service-key availability assertions",
      "policy_bundles":len(data),"by_kind":ss,"summary":{k:dict(v) for k,v in by_group.items()},"cases":records}
    args.report.write_text(json.dumps(output,ensure_ascii=False,indent=2)+"\n")
    print(json.dumps(output["summary"]))
    failures=[x for x in records if not x["passed"]]
    for r in failures[:50]:print(json.dumps(r,ensure_ascii=False))
    print("failed",len(failures),"total",len(records))
    if failures:raise SystemExit(1)
if __name__=="__main__":main()
