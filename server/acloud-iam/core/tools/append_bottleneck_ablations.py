#!/usr/bin/env python3
"""Same expected last Deny and rule count; vary expression work on the scan."""
from pathlib import Path
import json,shutil,sys
base,out=map(Path,sys.argv[1:]);n=100000
with base.open("rb") as src,out.open("wb") as sink:
    shutil.copyfileobj(src,sink)
    for i in range(n):
        for shape in ("scan-literal","scan-variable","scan-constant-glob"):
            token=("other" if i==n-1 else "late") if shape=="scan-literal" else ("${aws:PrincipalTag/keep}" if i==n-1 else "${aws:PrincipalTag/skip}")
            cond={"NumericGreaterThan":{"score":0},"StringNotEquals":{"mode":[token,f"literal-{i}"]}}
            if shape=="scan-constant-glob":
                # Pattern matches every tag in this test. Distinct rule arrays prevent merging bodies.
                cond["StringLike"]={"tag":"*join*grp-*owner*prod??"}
            stmt=dict(Sid=f"Stmt{i:08}",Effect="Deny",Action="docs:*Get*Report*Export*",
                      Resource="arn:jaco:docs:::bucket/*projects*finance*/*.csv",Condition=cond)
            sink.write((json.dumps(dict(kind="identity",scope=shape,policy=dict(Version="2012-10-17",Statement=stmt)),separators=(",",":"))+"\n").encode())
