#!/usr/bin/env python3
"""Generate synthetic wildcard policies and run black-box decision/explanation cases."""
import argparse, http.client, json, os
from pathlib import Path

p = argparse.ArgumentParser()
p.add_argument("mode", choices=["generate", "check"])
p.add_argument("target")
a = p.parse_args()
B = "arn:jaco:docs:::bucket/"
ACTION = "docs:GetItem"
ACCOUNT = "111111111111"
N = 100_000
REV = 311
def rule(sid, act=ACTION, res=B+"*", effect="Allow", **kwargs):
    return dict(Sid=sid, Effect=effect, Action=act, Resource=res, **kwargs)

tests = {
 "action-global": (rule("ActionGlobal", "*"), [("docs:PutItem", "file", {}, True), (ACTION,"file",{},True)]),
 "action-prefix": (rule("ActionPrefix","docs:Get*"), [("DOCS:GETITEM","file",{},True),("docs:Get","file",{},True),("docs:PutItem","file",{},False)]),
 "action-middle": (rule("ActionMiddle","docs:*Item*"), [(ACTION,"file",{},True),("docs:PutItem","file",{},True),("docs:Get","file",{},False)]),
 "action-single": (rule("ActionSingle","docs:G?t"), [("docs:Get","file",{},True),(ACTION,"file",{},False)]),
 "resource-prefix": (rule("ResourcePrefix",res=B+"team/*"),[(ACTION,"team/",{},True),(ACTION,"team/a/b",{},True),(ACTION,"Team/a",{},False)]),
 "resource-middle": (rule("ResourceMiddle",res=B+"*/docs/*.json"), [(ACTION,"a/b/docs/x/y.json",{},True),(ACTION,"/docs/a.json",{},True),(ACTION,"a/docs/a.json.tmp",{},False),(ACTION,"docs/a.json",{},False)]),
 "resource-single": (rule("ResourceSingle",res=B+"file?.json"),[(ACTION,"file1.json",{},True),(ACTION,"file.json",{},False),(ACTION,"file12.json",{},False)]),
 "string-like": (rule("StringLike",Condition={"StringLike":{"tag":"ops-*-prod?"}}),[(ACTION,"file",{"tag":"ops--prod7"},True),(ACTION,"file",{"tag":"ops-eu-prod"},False),(ACTION,"file",{"tag":"OPS-eu-prod7"},False),(ACTION,"file",{},False)]),
 "string-equals-literal": (rule("EqualsLiteral",Condition={"StringEquals":{"tag":"ops-*"}}),[(ACTION,"file",{"tag":"ops-*"},True),(ACTION,"file",{"tag":"ops-dev"},False)]),
 "string-notlike": (rule("StringNotLike",Condition={"StringNotLike":{"tag":"prod-*"}}),[(ACTION,"file",{"tag":"dev-web"},True),(ACTION,"file",{"tag":"prod-web"},False),(ACTION,"file",{},True)]),
 "arn-like": (rule("ArnLike",Condition={"ArnLike":{"role":"arn:aws:iam::*:role/team-*"}}),[(ACTION,"file",{"role":"arn:aws:iam::111111111111:role/team-dev"},True),(ACTION,"file",{"role":"arn:aws:iam::111111111111:user/team-dev"},False)]),
 "set-any": (rule("AnyLike",Condition={"ForAnyValue:StringLike":{"groups":"ops-*"}}),[(ACTION,"file",{"groups":["dev","ops-west"]},True),(ACTION,"file",{"groups":["dev","audit"]},False),(ACTION,"file",{"groups":[]},False)]),
 "not-action": ({k:v for k,v in dict(rule("NotAction"),NotAction="docs:Put*").items() if k!="Action"},[(ACTION,"file",{},True),("docs:PutItem","file",{},False)]),
 "not-resource": ({k:v for k,v in dict(rule("NotResource"),NotResource=B+"private/*").items() if k!="Resource"},[(ACTION,"public/a",{},True),(ACTION,"private/a",{},False)]),
}
stress = ["exact", "action_star", "resource_prefix", "resource_middle", "like_indexed", "like_dense", "all_dense"]
def gen(out):
    hdr = {"revision":REV,"actions":{action:{"resource_types":{"object":B+"*"},"required_types":["object"]} for action in [ACTION,"docs:Get","docs:PutItem"]}}
    def write(scope, row):
        out.write(json.dumps(dict(kind="identity",scope=scope,policy=dict(Version="2012-10-17",Statement=row)),separators=(",",":"))+"\n")
    out.write(json.dumps(hdr)+"\n")
    for name,(stmt,_) in tests.items(): write(name,stmt)
    write("precedence",[rule("BroadAllow","*",res="*"),rule("PrivateDeny","docs:Get*",B+"private/*","Deny")])
    for s in stress:
        for i in range(N):
            sid=f"Rule{i:06}"
            exact=B+f"team-{i:06}/docs/file.json"
            if s=="exact": row=rule(sid,res=exact)
            elif s=="action_star": row=rule(sid,"docs:Get*",exact)
            elif s=="resource_prefix": row=rule(sid,res=B+f"team-{i:06}/*")
            elif s=="resource_middle": row=rule(sid,res=B+f"team-{i:06}/*/file.json")
            elif s=="like_indexed": row=rule(sid,res="*",Condition={"StringLike":{"tag":f"*team-{i:06}?"}})
            elif s=="like_dense": row=rule(sid,res="*",Condition={"StringLike":{"tag":f"*team-{i:06}-*"}})
            else: row=rule(sid,"*",res="*",Condition={"StringLike":{"tag":f"*team-{i:06}-*"}})
            write("bench-"+s,row)

def check():
    def request(scope, action, resource, attrs, path, token):
        con=http.client.HTTPConnection("127.0.0.1",int(a.target),timeout=15)
        q={"revision_floor":REV,"action":action,"caller":{"kind":"user","id":f"arn:aws:iam::{ACCOUNT}:user/alice",
           "account":ACCOUNT,"identity_scopes":[scope],"attributes":attrs},
           "checks":[{"action":action,"resource":B+resource,"resource_type":"object","resource_account":ACCOUNT}]}
        try:
            con.request("POST",path,json.dumps(q),{"Authorization":"Bearer "+os.environ[token],"Content-Type":"application/json"})
            r=con.getresponse()
            return r.status,r.read()
        finally: con.close()
    passed=0
    def one(scope, action, resource, attrs, expected, sids):
        nonlocal passed
        code,res=request(scope,action,resource,attrs,"/v1/iam/check","IAM_CHECK_TOKEN")
        payload=json.loads(res)
        assert code==200 and payload["decision"]==expected,(scope,action,resource,attrs,expected,code,payload)
        code,res=request(scope,action,resource,attrs,"/v1/iam/explain","IAM_EXPLAIN_TOKEN")
        assert code==200,(scope,code,res)
        rows=[json.loads(x) for x in res.splitlines()]
        assert rows[0]["verdict"]["decision"]==expected and {x["statement"]["Sid"] for x in rows[1:-1]}==set(sids) and rows[-1]["matching_rules"]==len(sids), (scope,expected,sids,rows)
        print(json.dumps(dict(scope=scope,action=action,resource=resource,attrs=attrs,actual=expected,sids=sids)))
        passed+=1
    for s,(stmt,cases) in tests.items():
        for action,path,attrs,allow in cases: one(s,action,path,attrs,"allow" if allow else "implicit_deny",[stmt["Sid"]] if allow else [])
    one("precedence",ACTION,"private/a",{},"explicit_deny",["BroadAllow","PrivateDeny"])
    one("precedence","docs:PutItem","private/a",{},"allow",["BroadAllow"])
    print(json.dumps({"passed_decisions_and_explanations":passed}))
if a.mode=="generate":
    with Path(a.target).open("w",buffering=1024*1024) as f: gen(f)
else: check()
