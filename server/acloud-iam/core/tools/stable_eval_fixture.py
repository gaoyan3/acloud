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
    add("fast-deny",dict(shape,Effect="Allow",Condition={"StringLike":{"tag":pat},"NumericGreaterThan":{"score":0}}))
 add("fast-deny",dict(Sid="Immediate",Effect="Deny",Action=A,Resource="*"))
