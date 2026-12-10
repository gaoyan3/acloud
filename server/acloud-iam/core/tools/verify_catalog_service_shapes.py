#!/usr/bin/env python3
"""Local fixture derived from DynamoDB's documented LeadingKeys shapes.
The caller context is injected by the test, not by a live DynamoDB service.
"""
import http.client,json,os,secrets,socket,subprocess,sys,tempfile,time
from pathlib import Path

A="111111111111"; REV=82
ACT="dynamodb:BatchGetItem"; PREFIX=f"arn:aws:dynamodb:us-east-1:{A}:table/"
NUM=PREFIX+"SensorReadings"; BIN=PREFIX+"KeyStore"; K="dynamodb:LeadingKeys"
NAME="aws:PrincipalArn"
route="/v1/iam/check"
p=secrets.token_hex(24)
def grant(resource,op,v,scope="sensor"):
    return dict(kind="identity",scope=scope,policy=dict(Version="2012-10-17",Statement=dict(
      Effect="Allow",Action=ACT,Resource=resource,Condition={op:{K:v},"Null":{K:False}})))
rules=[
 grant(NUM,"ForAllValues:NumericEquals","9007199254740993.125"),
 grant(BIN,"ForAllValues:BinaryEquals","YQ==")
]
for op in ("ArnLike","ArnEquals"):
    rules.append(dict(kind="identity",scope=op,policy=dict(Version="2012-10-17",Statement=dict(
      Effect="Allow",Action=ACT,Resource=NUM,Condition={op:{"origin":"arn:aws:iam::*:role/Team-?"}}))))
def check(table,values):
    return dict(action=ACT,resource=table,resource_type="table",resource_account=A,
                attributes={K:values} if values is not None else {})
cases=[
 ("numeric exponent keeps exact decimal","sensor",[check(NUM,["9.007199254740993125e15"])],{},200,"allow"),
 ("numeric distinct after binary float precision","sensor",[check(NUM,["9007199254740993.124"])],{},200,"implicit_deny"),
 ("binary allowed","sensor",[check(BIN,["YQ==","YQ=="])],{},200,"allow"),
 ("binary batch mixed","sensor",[check(BIN,["YQ==","Yg=="])],{},200,"implicit_deny"),
 ("numeric batch mixed","sensor",[check(NUM,["9007199254740993.125","9007199254740994"])],{},200,"implicit_deny"),
 ("shared key on numeric and binary tables","sensor",[check(NUM,["9007199254740993.125"]),check(BIN,["YQ=="])],{},200,"allow"),
 ("opposite tuple order","sensor",[check(BIN,["YQ=="]),check(NUM,["9007199254740993.125"])],{},200,"allow"),
 ("not all required tables allowed","sensor",[check(NUM,["9007199254740993.125"]),check(BIN,["Yg=="])],{},200,"implicit_deny"),
 ("missing key cannot grant via vacuous all","sensor",[check(NUM,None)],{},200,"implicit_deny"),
 ("empty key cannot grant via vacuous all","sensor",[check(BIN,[])],{},200,"implicit_deny"),
 ("invalid element retains unknown","sensor",[check(BIN,["YQ==","not_base64!"])],{},503,"indeterminate"),
]
for op in ("ArnEquals","ArnLike"):
    cases += [
      (op+" wildcard true",op,[check(NUM,None)],{"origin":f"arn:aws:iam::{A}:role/Team-A"},200,"allow"),
      (op+" wildcard false",op,[check(NUM,None)],{"origin":f"arn:aws:iam::{A}:role/Team-AB"},200,"implicit_deny"),
    ]
for binary in sys.argv[1:]:
    with tempfile.TemporaryDirectory() as tmp:
       data=Path(tmp)/"test.jsonl"
       header=dict(revision=REV,actions={ACT:dict(resource_types={"table":PREFIX+"*"},required_types=["table"])})
       data.write_text("\n".join(json.dumps(x) for x in [header,*rules])+"\n")
       with socket.socket() as sock:
           sock.bind(("127.0.0.1",0));port=sock.getsockname()[1]
       binary=Path(binary).resolve()
       proc=subprocess.Popen([binary,"iam-serve",data,f"127.0.0.1:{port}"],env={**os.environ,"IAM_CHECK_TOKEN":p})
       c=http.client.HTTPConnection("127.0.0.1",port,timeout=5)
       try:
           for _ in range(240):
               try:
                   c.request("GET","/ready");r=c.getresponse();r.read()
                   if r.status==200:break
               except OSError:
                   if proc.poll() is not None:raise RuntimeError("server stopped")
                   c.close();time.sleep(.025)
           else:raise RuntimeError("not ready")
           for name,scope,checks,attributes,code,want in cases:
               q=dict(revision_floor=REV,action=ACT,caller=dict(kind="user",id=f"arn:aws:iam::{A}:user/alice",
                     account=A,identity_scopes=[scope],attributes=attributes),checks=checks)
               c.request("POST",route,json.dumps(q),{"Authorization":"Bearer "+p,"Content-Type":"application/json"})
               r=c.getresponse();v=json.loads(r.read())
               assert (r.status,v["decision"])==(code,want),(name,r.status,v)
               print(json.dumps(dict(arm=binary.name,test=name,status=r.status,verdict=v)),flush=True)
       finally:c.close();proc.terminate();proc.wait(timeout=5)
