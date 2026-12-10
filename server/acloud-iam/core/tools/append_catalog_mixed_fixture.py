#!/usr/bin/env python3
import base64,json,shutil,sys
from pathlib import Path
base,out=map(Path,sys.argv[1:])
with base.open("rb") as src,out.open("wb") as sink:
    shutil.copyfileobj(src,sink)
    for i in range(20000):
        labels=(
            ("binary","BinaryEquals",base64.b64encode(f"token-{i:08}".encode()).decode()),
            ("fold","StringEqualsIgnoreCase",f"T-{i:08}"),
            ("arn","ArnLike",f"arn:aws:iam::*:role/key-{i:08}/*/end?"),
            ("compound","BinaryEquals",base64.b64encode(f"token-{i:08}".encode()).decode()),
        )
        for label,op,v in labels:
            cond={op:{"val":v}}
            if label=="compound":
                cond.update({
                    "Bool":{"secure":True}, "Null":{"groups":False},
                    "DateGreaterThan":{"when":"2025-01-01T00:00:00Z"},
                    "IpAddress":{"ip":"198.51.100.0/24"},
                    "NumericGreaterThan":{"score":0},
                    "ForAllValues:StringEquals":{"groups":["platform","audit"]},
                    "StringNotEqualsIfExists":{"mode":"ordinary"},
                })
            row=dict(kind="identity",scope="cat-"+label,policy=dict(Version="2012-10-17",Statement=dict(
                Sid=f"Stmt{i:08}",Effect="Deny",Action="docs:*Get*Report*Export*",
                Resource="arn:jaco:docs:::bucket/*projects*finance*/*.csv",Condition=cond)))
            sink.write((json.dumps(row,separators=(",",":"))+"\n").encode())
