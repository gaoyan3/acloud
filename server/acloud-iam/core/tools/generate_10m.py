#!/usr/bin/env python3
"""One identity, 10M distinct one-statement AWS-shaped JSON policies."""
import argparse
import json
import sys
from hashlib import sha256
from pathlib import Path
from time import perf_counter

def compact(x):
    return json.dumps(x,separators=(",",":"),ensure_ascii=True)

def main():
    p=argparse.ArgumentParser()
    p.add_argument("output",type=Path)
    p.add_argument("--limit",type=int,default=10_000_000,help="short prefix for smoke test or unmodified gateway capacity gate")
    a=p.parse_args()
    assert 0<a.limit<=10_000_000
    actions={}
    for i in range(1000): actions[f"docs:Fast-{i:04}"]={"resource_types":{"object":"arn:jaco:docs:::bucket/*"},"required_types":["object"]}
    for i in range(100): actions[f"docs:Prefix-{i:03}-Read"]={"resource_types":{"object":"arn:jaco:docs:::bucket/*"},"required_types":["object"]}
    actions["docs:Opaque"]={"resource_types":{"object":"arn:jaco:docs:::bucket/*"},"required_types":["object"]}
    header=compact({"revision":10,"required_text":["team"],"actions":actions})
    assert len(header)<278528
    prefix='{"kind":"identity","scope":"alice","policy":{"Version":"2012-10-17","Statement":{"Effect":'
    effects=['"Allow"','"Deny"']
    condition=[]
    for c in [
        {},
        {"IpAddress":{"sourceip":"192.0.2.0/24"}},
        {"DateGreaterThanEquals":{"stamp":"2025-01-01T00:00:00Z"}},
        {"ForAnyValue:StringEquals":{"groups":["ops","engineer"]}},
        {"NumericGreaterThan":{"score":10}},
        {"Bool":{"approved":True}},
        {"ArnLike":{"role":"arn:aws:iam::*:role/*"}},
        {"BinaryEquals":{"bin":"aGk="}},
        {"StringNotEqualsIfExists":{"env":"blocked"}},
    ]:
        c["StringEquals"]={"team":"ops"}
        condition.append(',"Condition":'+compact(c)+'}}}\n')
    ress=[f'"arn:jaco:docs:::bucket/item-{j:05}"' for j in range(9000)]
    fast=[f'"docs:Fast-{i:04}"' for i in range(1000)]
    fro=[f'"docs:Prefix-{i:03}-*"' for i in range(100)]
    t=perf_counter()
    h=sha256()
    with a.output.open("wb",buffering=1024*1024) as f:
        line=(header+"\n").encode()
        f.write(line);h.update(line)
        for j in range(0,a.limit,5000):
            rows=[]
            for i in range(j,min(j+5000,a.limit)):
                eff=effects[i%7==0]
                if i<9_000_000:
                    q,r=divmod(i,9000)
                    rows.append(prefix+eff+',"Action":'+fast[q]+',"Resource":'+ress[r]+condition[(i//37)%len(condition)])
                elif i<9_500_000:
                    q,r=divmod(i-9_000_000,5000)
                    rows.append(prefix+eff+',"Action":'+fro[q]+',"Resource":'+ress[r]+condition[(i//37)%len(condition)])
                else:
                    q,r=divmod(i-9_500_000,1000)
                    rows.append(prefix+eff+',"Action":"docs:Opaque","Resource":"*","Condition":{"StringLike":{"opaque":"*opaque-'+str(r)+'?"},"NumericGreaterThan":{"score":'+str(q)+'}}}}}\n')
            data=''.join(rows).encode();f.write(data);h.update(data)
    print(json.dumps({"principal":"alice","statements":a.limit,"bytes":a.output.stat().st_size,
                      "sha256":h.hexdigest(),"generation_s":round(perf_counter()-t,3)}))
if __name__=="__main__":
    main()

