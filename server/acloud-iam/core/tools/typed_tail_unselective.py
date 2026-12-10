#!/usr/bin/env python3
"""Control where every available necessary index condition passes."""
import json, sys, os, http.client
ACTION="docs:GetReportExport"
BASE="arn:jaco:docs:::bucket/"
N=100_000
A="111111111111"
SCOPE="unselective"
def line(v): return json.dumps(v,separators=(",",":"))+"\n"
if sys.argv[1]=="generate":
    with open(sys.argv[2],"w",buffering=1024*1024) as out:
        out.write(line({"revision":313,"actions":{ACTION:{"resource_types":{"object":BASE+"*"},"required_types":["object"]}}}))
        for i in range(N):
            p="*join*grp-*"+"*".join(f"{i:08}")+"*-owner*prod??"
            cond={"NumericGreaterThan":{"score":0},"StringLike":{"tag":p},
                  "StringNotEquals":{"mode":"${aws:PrincipalTag/"+("keep" if i==N-1 else "skip")+"}"}}
            stmt=dict(Sid=f"Stmt{i:08}",Effect="Deny",Action="docs:*Get*Report*Export*",Resource=BASE+"*projects*finance*/*.csv",Condition=cond)
            out.write(line(dict(kind="identity",scope=SCOPE,policy=dict(Version="2012-10-17",Statement=stmt))))
else:
    tag="join/grp-"+"0123456789"*8+"-owner-prodzz"
    req={"revision_floor":313,"action":ACTION,"caller":{"kind":"user","id":f"arn:aws:iam::{A}:user/alice",
         "account":A,"identity_scopes":[SCOPE],"attributes":{"tag":tag,"score":"0.125","mode":"late",
         "aws:principaltag/skip":"late","aws:principaltag/keep":"other"}},
         "checks":[{"action":ACTION,"resource_type":"object","resource_account":A,"resource":BASE+"tenant-00000001/projects/us-east/prod/finance/report.csv"}]}
    c=http.client.HTTPConnection("127.0.0.1",int(sys.argv[2]),timeout=30)
    res=[]
    for route,token in [("check","IAM_CHECK_TOKEN"),("explain","IAM_EXPLAIN_TOKEN")]:
        c.request("POST","/v1/iam/"+route,json.dumps(req),{"Authorization":"Bearer "+os.environ[token]})
        r=c.getresponse(); body=r.read()
        assert r.status==200,(r.status,body[:300])
        res.append(body)
    check=json.loads(res[0]); trace=[json.loads(x) for x in res[1].splitlines()]
    assert (check["decision"],check["candidates"],check["evaluated"])==("explicit_deny",N,N),check
    assert [v["statement"]["Sid"] for v in trace[1:-1]]==["Stmt00099999"],trace[:5]
    print(json.dumps({"decision":check["decision"],"candidates":check["candidates"],"evaluated":check["evaluated"],"matched_sid":"Stmt00099999"}))
