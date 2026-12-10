#!/usr/bin/env python3
import json,sys
from pathlib import Path
path=Path(sys.argv[1])
act="docs:GetReportExport";base="arn:jaco:docs:::bucket/"
with path.open("wb",buffering=1024*1024) as f:
    def row(v):f.write(json.dumps(v,separators=(",",":")).encode()+b"\n")
    def binding(kind,scope,statement):
        row(dict(kind=kind,scope=scope,policy=dict(Version="2012-10-17",Statement=statement)))
    row({"revision":40,"actions":{act:{"resource_types":{"object":base+"*"},"required_types":["object"]}}})
    for i in range(900000):
        binding("identity",f"team{i%100:02}",dict(Sid=f"Exact{i:07}",Effect="Deny" if i%7==0 else "Allow",Action=act,Resource=base+f"exact/{i:07}"))
    for i in range(100000):
        pattern="*join*grp-*"+ "*".join(f"{i:08}")+"*-owner*prod??"
        cond={"NumericGreaterThan":{"score":0},"StringLike":{"tag":pattern},
              "StringNotEquals":{"mode":"${aws:PrincipalTag/"+("keep" if i==99999 else "skip")+"}"}}
        binding("identity","wide",dict(Sid=f"Wide{i:08}",Effect="Deny",Action="docs:*Get*Report*Export*",
            Resource=base+"*projects*finance*/*.csv",Condition=cond))
