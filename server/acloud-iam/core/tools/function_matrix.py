#!/usr/bin/env python3
"""Offline black-box validation: policy bundles -> HTTP verdicts, explains and CLI formats."""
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
from urllib.parse import quote

ROOT=Path(__file__).resolve().parents[1]
A,B="111111111111","222222222222"
ALICE=f"arn:aws:iam::{A}:user/alice"
SESSION=f"arn:aws:sts::{A}:assumed-role/dev/alice"
ROLE=f"arn:aws:iam::{A}:role/dev"
GET,PUT="s3:GetObject","s3:PutObject"
PREFIX="arn:aws:s3:::matrix/"
MISS=object()
CAP="allow"; IMP="implicit_deny"; DENY="explicit_deny"; BAD="indeterminate"
OPERATORS=[
 ("StringEquals","team",["ops","dev"],"ops","prod"),
 ("StringNotEquals","team",["ops","dev"],"prod","ops"),
 ("StringEqualsIgnoreCase","team","ops","OPS","prod"),
 ("StringNotEqualsIgnoreCase","team","ops","PROD","OPS"),
 ("StringLike","team","team-?","team-甲","team-ab"),
 ("StringNotLike","team","team-*","prod","team-x"),
 ("ArnEquals","origin","arn:aws:iam::111111111111:role/dev","arn:aws:iam::111111111111:role/dev","arn:aws:iam::111111111111:role/test"),
 ("ArnNotEquals","origin","arn:aws:iam::111111111111:role/dev","arn:aws:iam::111111111111:role/test","arn:aws:iam::111111111111:role/dev"),
 ("ArnLike","origin","arn:aws:iam::*:role/dev-*","arn:aws:iam::111111111111:role/dev-a","arn:aws:iam::111111111111:role/prod-a"),
 ("ArnNotLike","origin","arn:aws:iam::*:role/dev-*","arn:aws:iam::111111111111:role/prod-a","arn:aws:iam::111111111111:role/dev-a"),
 ("NumericEquals","score","9007199254740993.125","9.007199254740993125e15","9007199254740993.124"),
 ("NumericNotEquals","score","7.00","7.01",7),
 ("NumericLessThan","score",2,-3,2),
 ("NumericLessThanEquals","score",2,2,3),
 ("NumericGreaterThan","score",2,3,2),
 ("NumericGreaterThanEquals","score",2,2,-3),
 ("DateEquals","when","2026-12-04T10:00:00Z","2026-12-04T18:00:00+08:00","2026-12-04T10:00:01Z"),
 ("DateNotEquals","when","2026-12-04T10:00:00Z","2026-12-04T10:00:01Z","2026-12-04T10:00:00Z"),
 ("DateLessThan","when","2026-12-04T10:00:00Z","2026-12-04T09:59:59Z","2026-12-04T10:00:00Z"),
 ("DateLessThanEquals","when","2026-12-04T10:00:00Z","2026-12-04T10:00:00Z","2026-12-04T10:00:01Z"),
 ("DateGreaterThan","when","2026-12-04T10:00:00Z","2026-12-04T10:00:01Z","2026-12-04T10:00:00Z"),
 ("DateGreaterThanEquals","when","2026-12-04T10:00:00Z","2026-12-04T10:00:00Z","2026-12-04T09:59:59Z"),
 ("Bool","approved",True,True,False),
 ("BinaryEquals","token","YQ==","YQ==","Yg=="),
 ("IpAddress","source",["192.0.2.0/24","2001:db8::/32"],"2001:db8::1","2001:db9::1"),
 ("NotIpAddress","source","192.0.2.0/24","198.51.100.1","192.0.2.255"),
 ("Null","target",True,MISS,"present"),
]
rows=[]
cases=[]
def rule(effect="Allow",action=GET,resource="*",**kw):
    return {"Effect":effect,"Action":action,"Resource":resource,**kw}
def bind(kind,scope,statements):
    rows.append({"kind":kind,"scope":scope,"policy":{"Version":"2012-10-17","Statement":statements}})
def req(scope="grant",attrs=None,resource="public/1",action=GET):
    return {"revision_floor":7,"action":action,"caller":{"kind":"user","id":ALICE,"account":A,
               "identity_scopes":[scope] if scope else [],"attributes":attrs or {}},
            "checks":[{"action":action,"resource":PREFIX+resource,"resource_type":"object","resource_account":A}]}
def add(family,name,q,decision,status=None):
    cases.append((family,name,q,status or (503 if decision in [BAD,"stale"] else 200),decision))
def identity_case(name,condition,attrs,decision,effect="Allow"):
    bind("identity",name,rule(effect=effect,Condition=condition))
    add("conditions",name,req(name,attrs),decision)

for op,key,value,yes,no in OPERATORS:
    bind("identity",op,rule(Condition={op:{key:value}}))
    for tag,actual,decision in [("match",yes,CAP),("nonmatch",no,IMP)]:
        add("conditions",f"{op}/{tag}",req(op,{} if actual is MISS else {key:actual}),decision)
    if op!="Null":
        bind("identity",op+"IfExists",rule(Condition={op+"IfExists":{key:value}}))
        add("conditions",op+"IfExists/missing",req(op+"IfExists"),CAP)
        add("conditions",op+"IfExists/present-nonmatch",req(op+"IfExists",{key:no}),IMP)

for name,op,val,attrs,outcome in [
 ("any-match","ForAnyValue:StringEquals","ops",{"k":["dev","ops"]},CAP),
 ("any-miss","ForAnyValue:StringEquals","ops",{"k":["qa","dev"]},IMP),
 ("any-missing","ForAnyValue:StringEquals","ops",{},IMP),
 ("all-yes","ForAllValues:StringEquals",["ops","dev"],{"k":["dev","ops"]},CAP),
 ("all-no","ForAllValues:StringEquals",["ops","dev"],{"k":["dev","qa"]},IMP),
 ("all-empty","ForAllValues:StringEquals","ops",{"k":[]},CAP),
 ("all-missing","ForAllValues:StringEquals","ops",{},CAP),
 ("all-negated-one-false","ForAllValues:StringNotEquals",["ops","admin"],{"k":["dev","ops"]},IMP),
 ("negated-multiple-pass","StringNotEquals",["ops","admin"],{"k":"dev"},CAP),
 ("negated-multiple-veto","StringNotEquals",["ops","admin"],{"k":"admin"},IMP),
 ("negated-missing","StringNotEquals","blocked",{},CAP),
 ("positive-missing","StringEquals","ops",{},IMP),
 ("numeric-invalid","NumericGreaterThan",3,{"k":"NaN"},BAD),
 ("date-invalid","DateGreaterThan","2026-12-04T00:00:00Z",{"k":"n/a"},BAD),
 ("ip-invalid","IpAddress","192.0.2.0/24",{"k":"invalid"},BAD),
 ("binary-invalid","BinaryEquals","YQ==",{"k":"###"},BAD),
 ("decimal-huge","NumericGreaterThan","9007199254740993.125",{"k":"9007199254740993.126"},CAP),
 ("case-normalized-key","StringEquals","ops",{"K":"ops"},CAP),
]:
    identity_case(name,{op:{"k":val}},attrs,outcome)
identity_case("and-null-required",{"ForAllValues:StringEquals":{"k":"ops"},"Null":{"k":False}}, {}, IMP)
identity_case("and-across-keys",{"StringEquals":{"team":"ops","env":"prod"}},{"team":"ops","env":"dev"},IMP)
identity_case("and-across-operators",{"StringEquals":{"team":"ops"},"NumericGreaterThan":{"score":3}},{"team":"ops","score":4},CAP)
identity_case("explicit-ifexists-missing",{"StringNotEqualsIfExists":{"k":"ops"}},{},DENY,"Deny")
identity_case("indeterminate-deny",{"NumericGreaterThan":{"k":4}},{"k":"invalid"},BAD,"Deny")

bind("identity","grant",[rule(),rule("Deny",resource=PREFIX+"private/*",Sid="Private")])
bind("identity","complement",[
 {"Effect":"Allow","NotAction":PUT,"NotResource":PREFIX+"private/*"},
])
bind("identity","variable",rule(resource=PREFIX+"home/${aws:username}/*"))
bind("identity","triples",[
 rule(action="compute:Attach"),rule(action="kms:Decrypt"),
 rule("Deny",action="compute:Attach",resource=f"arn:jaco:compute:east:{A}:disk/blocked"),
])
bind("resource","same",rule(Principal={"AWS":ALICE}))
bind("resource","cross",rule(Principal={"AWS":A}))
bind("resource","kms",rule(action="kms:Decrypt",Principal={"AWS":ALICE}))
bind("resource","public",rule(Principal="*"))
bind("resource","not-principal",
     {"Effect":"Deny","Action":GET,"Resource":"*","NotPrincipal":{"AWS":ALICE}})
bind("trust","svc-trust",{"Effect":"Allow","Action":"sts:AssumeRole","Principal":{"Service":"compute.example"}})
for k in ["boundary","session","scp","scope_down"]:
    bind(k,k+"-permit",rule())
    bind(k,k+"-other",rule(action=PUT))
    bind(k,k+"-deny",rule("Deny"))
bind("rcp","rcp-deny",rule("Deny",Principal="*"))
bind("endpoint","ep-permit",rule(Principal="*"))
bind("endpoint","ep-other",rule(action=PUT,Principal="*"))
bind("gateway_endpoint","ep-default",rule(action="*",Principal="*"))

def variant(name,decision,caller=None,tuple_=None,*,status=None,scope="grant"):
    j=req(scope)
    j["caller"].update(caller or {})
    j["checks"][0].update(tuple_ or {})
    add("composition",name,j,decision,status)
variant("identity",CAP)
variant("default",IMP,scope=None)
add("composition","explicit-over-allow",req(resource="private/2"),DENY)
variant("same-account-resource-direct",CAP,tuple_={"resource_policy":"same"},scope=None)
variant("cross-account-both",CAP,tuple_={"resource_policy":"cross","resource_account":B})
variant("cross-account-only-resource",IMP,tuple_={"resource_policy":"cross","resource_account":B},scope=None)
variant("cross-account-only-identity",IMP,tuple_={"resource_account":B})
variant("anon-resource",CAP,caller={"kind":"anonymous","id":"anonymous","account":None},tuple_={"resource_policy":"public"},scope=None)
variant("notprincipal-excluded-identity",CAP,tuple_={"resource_policy":"not-principal"})
variant("notprincipal-with-boundary",DENY,caller={"boundary_scope":"boundary-permit"},tuple_={"resource_policy":"not-principal"})
for kind,field in [("boundary","boundary_scope"),("session","session_scope"),("scp","scp_path"),("scope_down","scope_down_path")]:
    for suffix,expected in [("permit",CAP),("other",IMP),("deny",DENY)]:
        scope=kind+"-"+suffix
        caller={field:([scope] if field.endswith("_path") else scope)}
        if kind=="session": caller.update(kind="assumed_role",id=SESSION,role_arn=ROLE)
        variant(scope,expected,caller=caller)
variant("scp-layer-and",IMP,caller={"scp_path":["scp-permit","scp-other"]})
variant("scope-down-layer-and",IMP,caller={"scope_down_path":["scope_down-permit","scope_down-other"]})
variant("rcp-overrides",DENY,tuple_={"rcp_path":["rcp-deny"]})
for scope,decision in [("ep-permit",CAP),("ep-other",IMP),("ep-default",CAP)]:
    variant(scope,decision,tuple_={"via_endpoint":True,"endpoint_scope":scope})
variant("endpoint-without-scope",None,tuple_={"via_endpoint":True},status=400)
variant("scope-without-endpoint",None,tuple_={"endpoint_scope":"ep-permit"},status=400)
for name,action,resource,decision in [("complement-hit",GET,"public/x",CAP),
    ("complement-action-exclusion",PUT,"public/x",IMP),("complement-resource-exclusion",GET,"private/x",IMP)]:
    add("syntax-runtime",name,req("complement",resource=resource,action=action),decision)
add("syntax-runtime","action-case",req(action="S3:GETOBJECT"),CAP)
add("syntax-runtime","variable-own",req("variable",resource="home/alice/file"),CAP)
add("syntax-runtime","variable-other",req("variable",resource="home/bob/file"),IMP)
j=req("triples","",action="compute:Attach")
j["checks"]=[
 {"action":"compute:Attach","resource":f"arn:jaco:compute:east:{A}:instance/1","resource_type":"instance","resource_account":A},
 {"action":"compute:Attach","resource":f"arn:jaco:compute:east:{A}:disk/ok","resource_type":"disk","resource_account":A},
 {"action":"kms:Decrypt","resource":f"arn:aws:kms:east:{A}:key/1","resource_type":"key","resource_account":A,"resource_policy":"kms"},
]
add("composition","required-and-dependent",copy.deepcopy(j),CAP)
miss=copy.deepcopy(j);miss["checks"].pop();add("validation","missing-dependent",miss,None,400)
miss=copy.deepcopy(j);miss["checks"].pop(1);add("validation","missing-required-type",miss,None,400)
j["checks"][1]["resource"]=f"arn:jaco:compute:east:{A}:disk/blocked"
add("composition","late-tuple-deny",j,DENY)
j=req(None);j["action"]="sts:AssumeRole"
j["caller"]={"kind":"service","id":"compute.example"}
j["checks"]=[{"action":"sts:AssumeRole","resource":ROLE,"resource_type":"role","resource_account":A,"resource_policy":"svc-trust"}]
add("composition","service-trust",j,CAP)
j=copy.deepcopy(j);j["caller"]["id"]="other.example";add("composition","service-trust-wrong-principal",j,IMP)
variant("unknown-active-scope",None,caller={"identity_scopes":["not-defined"]},status=400)
variant("duplicate-scopes",None,caller={"identity_scopes":["grant","grant"]},status=400)
variant("invalid-account-context",None,caller={"account":B},status=400)
variant("duplicate-attribute-key",None,caller={"attributes":{"Team":"a","team":"b"}},status=400)
j=req();j["revision_floor"]=8;add("validation","stale-version",j,"stale")

def main():
    p=argparse.ArgumentParser();p.add_argument("--report",type=Path,required=True);p.add_argument("--label",default="V3.9");args=p.parse_args()
    header={"revision":7,"actions":{
      GET:{"resource_types":{"object":PREFIX+"*"}},PUT:{"resource_types":{"object":PREFIX+"*"}},
      "compute:Attach":{"resource_types":{"instance":"arn:jaco:compute:*:*:instance/*","disk":"arn:jaco:compute:*:*:disk/*"},"required_types":["instance","disk"],"dependencies":["kms:Decrypt"]},
      "kms:Decrypt":{"resource_types":{"key":"arn:aws:kms:*:*:key/*"},"required_types":["key"],"mode":"require_both"},
      "sts:AssumeRole":{"resource_types":{"role":"arn:aws:iam::*:role/*"},"mode":"trust"}
    }}
    token,explain=secrets.token_hex(24),secrets.token_hex(24)
    results=[]
    def record(family,name,expected,actual,detail=None):
        results.append(dict(family=family,case=name,expected=expected,actual=actual,passed=expected==actual,detail=detail))
    binary=ROOT/"target/release/iam-gateway"
    with TemporaryDirectory() as tmp:
        path=Path(tmp)/"bundle.jsonl"
        path.write_text("\n".join(json.dumps(x) for x in [header,*rows])+"\n")
        with socket.socket() as sock:
            sock.bind(("127.0.0.1",0));port=sock.getsockname()[1]
        with subprocess.Popen([binary,"iam-serve",path,f"127.0.0.1:{port}"],env={**os.environ,"IAM_CHECK_TOKEN":token,"IAM_EXPLAIN_TOKEN":explain,"IAM_BENCH_PHASES":"1"},stderr=subprocess.PIPE) as child:
            try:
                conn=http.client.HTTPConnection("127.0.0.1",port,timeout=5)
                for _ in range(100):
                    try:
                        conn.request("GET","/ready");res=conn.getresponse();report=json.loads(res.read());assert res.status==200;break
                    except OSError:
                        conn.close()
                        if child.poll() is not None: raise RuntimeError(child.stderr.read().decode())
                        time.sleep(.02)
                else: raise RuntimeError("server not ready")
                for family,name,q,status,decision in cases:
                    conn.request("POST","/v1/iam/check",json.dumps(q),{"Authorization":"Bearer "+token})
                    r=conn.getresponse();v=json.loads(r.read());actual=[r.status,v.get("decision")]
                    record(family,name,[status,decision],actual,v)
                    for route,headers,tag in [
                        ("/v1/iam/bitmap-ab",{"x-bench-bitmap-off":"1"},"bitmap-off"),
                        ("/v1/iam/check-reference",{},"coarse-reference"),
                    ]:
                        conn.request("POST",route,json.dumps(q),{"Authorization":"Bearer "+token,**headers})
                        r=conn.getresponse();v=json.loads(r.read())
                        record("differential",f"{name}/{tag}",actual,[r.status,v.get("decision")])
                q=req(resource="private/one")
                conn.request("POST","/v1/iam/explain",json.dumps(q),{"Authorization":"Bearer "+explain})
                r=conn.getresponse();v=[json.loads(x) for x in r.read().splitlines()]
                record("explain","deny-and-allow-witnesses",[200,"explicit_deny",["Allow","Deny"],2],
                       [r.status,v[0]["verdict"]["decision"],sorted(x["statement"]["Effect"] for x in v[1:-1]),v[-1]["matching_rules"]])
                conn.close()
            finally:
                child.terminate()
        def cli(name,kind,mode,body,valid):
            f=Path(tmp)/"doc";f.write_text(body)
            p=subprocess.run([binary,"iam-format",kind,mode,f],capture_output=True,text=True)
            record("format",name,valid,p.returncode==0,p.stderr.strip())
        d={"Version":"2012-10-17","Statement":rule()}
        cli("native-object","identity","json",json.dumps(d),True)
        cli("rfc3986","identity","rfc3986",quote(json.dumps(d),safe=""),True)
        cli("rfc3986-malformed","identity","rfc3986","%QQ",False)
        cli("api-envelope","identity","iam-api-json",json.dumps({"PolicyVersion":{"Document":d}}),True)
        for name,x in [
          ("unknown-element",{"Statement":rule(Unknown=True)}),
          ("action-notaction-conflict",{"Statement":rule(NotAction=PUT)}),
          ("resource-notresource-conflict",{"Statement":rule(NotResource=PREFIX+"private/*")}),
          ("null-ifexists-invalid",{"Statement":rule(Condition={"NullIfExists":{"x":True}})}),
          ("unknown-op",{"Statement":rule(Condition={"StringMagic":{"x":"any"}})}),
          ("condition-object",{"Statement":rule(Condition={"StringEquals":{"x":{"a":1}}})}),
          ("empty-statement",{"Statement":[]}),
        ]: cli(name,"identity","json",json.dumps(x),False)
        cli("duplicate-keys","identity","json",'{"Statement":{"Effect":"Allow","Effect":"Deny","Action":"s3:GetObject","Resource":"*"}}',False)
        cli("identity-principal-invalid","identity","json",json.dumps({"Statement":rule(Principal="*")}),False)
        cli("resource-no-principal-invalid","resource","json",json.dumps(d),False)
        # AWS STS documents the incomplete ARN restriction; check formatter and bundle independently.
        partial={"Statement":rule(resource="arn:aws:s3")}
        cli("session-incomplete-arn","session","json",json.dumps(partial),False)
        cli("session-incomplete-arn-encoded","session","rfc3986",quote(json.dumps(partial),safe=""),False)
        cli("session-incomplete-notresource","session","json",json.dumps({"Statement":{"Effect":"Deny","Action":GET,"NotResource":"arn:aws:s3"}}),False)
        cli("identity-incomplete-arn-supported","identity","json",json.dumps(partial),True)
        cli("session-complete-arn","session","json",json.dumps({"Statement":rule(resource=PREFIX+"*")}),True)
        testbundle=Path(tmp)/"partial.jsonl"
        testbundle.write_text(json.dumps(header)+"\n"+json.dumps({"kind":"session","scope":"s","policy":partial})+"\n")
        v=subprocess.run([binary,"iam-validate",testbundle],capture_output=True,text=True)
        record("format","session-incomplete-arn-load",False,v.returncode==0,v.stderr.strip())
    summary={}
    for r in results:
        summary.setdefault(r["family"],{"pass":0,"fail":0})["pass" if r["passed"] else "fail"]+=1
    output={"target":args.label,"reference":"offline expected results, not live AWS simulator","summary":summary,
       "config":report,"conditions_base_operators":len(OPERATORS),"cases":results}
    args.report.write_text(json.dumps(output,ensure_ascii=False,indent=2)+"\n")
    print(json.dumps(summary))
    for r in results:
        if not r["passed"]:print(json.dumps(r,ensure_ascii=False))
    if any(not x["passed"] for x in results):raise SystemExit(1)
if __name__=="__main__":main()
