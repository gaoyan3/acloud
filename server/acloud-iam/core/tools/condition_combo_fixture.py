#!/usr/bin/env python3
"""100k per named scope; no result cache, real slow final Deny."""
import json,sys
A="docs:GetReportExport"; B="arn:jaco:docs:::bucket/"; N=100000; W=B+"*projects*finance*/*.csv"
def line(x):return json.dumps(x,separators=(",",":"))+"\n"
with open(sys.argv[1],"w",buffering=1024*1024) as f:
 f.write(line({"revision":315,"actions":{A:{"resource_types":{"object":B+"*"},"required_types":["object"]}}}))
 def add(scope,x):f.write(line(dict(kind="identity",scope=scope,policy=dict(Version="2012-10-17",Statement=x))))
 for i in range(N):
    sid=f"Stmt{i:08}"
    res=B+f"tenant-{i:08}/projects/us-east/prod/finance/report.csv"
    add("exact",dict(Sid=sid,Effect="Allow",Action=A,Resource=res))
    pat="*join*grp-*"+"*".join(f"{i:08}")+"*-owner*prod??"
    shape=dict(Sid=sid,Effect="Deny",Action="docs:*Get*Report*Export*",Resource=W)
    add("ordinary",dict(shape,Condition={"StringLike":{"tag":pat},"StringNotEquals":{"mode":"ordinary"}}))
    ctl={"StringLike":{"tag":pat},"NumericGreaterThan":{"score":0},
         "StringNotEquals":{"mode":"${aws:PrincipalTag/"+("keep" if i==N-1 else "skip")+"}"}}
    add("slow",dict(shape,Condition=ctl))
    residual={**ctl,"StringNotEquals":{"mode":[ctl["StringNotEquals"]["mode"],f"literal-{i}"]}}
    add("unselective",dict(shape,Condition=residual))
    def pair(a,b):
        return {"DateGreaterThan":{"when":"2025-01-01T00:00:00Z" if a else "2026-03-01T00:00:00Z"},
                "IpAddress":{"ip":"198.51.100.9/32" if b else "203.0.113.0/24"}}
    add("combo",dict(shape,Condition=pair(i<N//2 or i==N-1,i>=N//2)))
    add("overlap",dict(shape,Condition=pair(i<N//2,i<N//2)))

    add("fast-deny",dict(shape,Effect="Allow",Condition={"StringLike":{"tag":pat},"NumericGreaterThan":{"score":0}}))
 add("fast-deny",dict(Sid="Immediate",Effect="Deny",Action=A,Resource="*"))
 for i in range(96):
    add("uncovered",dict(Sid=f"Indexed{i}",Effect="Deny",Action=A,Resource="*",Condition={
        "IpAddress":{"ip":"203.0.113.0/24"},"DateGreaterThan":{"when":"2026-03-01T00:00:00Z"}}))
    add("dynamic",dict(Sid=f"Dynamic{i}",Effect="Deny",Action="docs:*Get*Report*Export*",Resource=W,Condition={
        "StringLike":{"tag":"*join*grp-*prod??"},
        "StringNotEquals":{"mode":"${aws:PrincipalTag/gate}"}}))
 add("uncovered",dict(Sid="WithoutIndexedConditions",Effect="Deny",Action=A,Resource="*",Condition={
    "StringEqualsIgnoreCase":{"mode":"late"}}))
