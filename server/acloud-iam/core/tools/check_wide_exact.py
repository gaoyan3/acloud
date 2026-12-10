#!/usr/bin/env python3
"""8 simultaneous no-match requests on the diagnostic coarse path.
Each one must actually evaluate all half-million candidate rules.
"""
from concurrent.futures import ThreadPoolExecutor
from http.client import HTTPConnection
from statistics import median
from threading import Barrier
import os,json,sys,time
port=int(sys.argv[1]);token=os.environ["IAM_CHECK_TOKEN"]
n=8
barrier=Barrier(n)
def client(i):
    c=HTTPConnection("127.0.0.1",port,timeout=45)
    try:
        c.request("GET","/ready")
        assert json.loads(c.getresponse().read())["statements"]==10_000_000
        q={"action":"docs:Opaque","revision_floor":10,
           "caller":{"kind":"user","id":"arn:aws:iam::111111111111:user/alice","account":"111111111111",
                     "identity_scopes":["alice"],"attributes":{"team":"ops","opaque":f"not-present-{i}","score":0}},
           "checks":[{"action":"docs:Opaque","resource":f"arn:jaco:docs:::bucket/item-{i:05}",
                      "resource_type":"object","resource_account":"111111111111"}]}
        barrier.wait(timeout=5)
        started=time.perf_counter()
        c.request("POST","/v1/iam/check-reference",json.dumps(q),{"Authorization":"Bearer "+token,"Content-Type":"application/json"})
        r=c.getresponse();v=json.loads(r.read());ms=(time.perf_counter()-started)*1000
        assert r.status==200 and v["decision"]=="implicit_deny" and v["evaluated"]==500_000,(r.status,v)
        return {"http_ms":round(ms,3),**v}
    finally:c.close()
with ThreadPoolExecutor(n) as pool:
    rows=list(pool.map(client,range(n)))
assert all(r["candidates"]==500_000 and "heavy_queue_us" not in r for r in rows)
print(json.dumps({"mode":"coarse_exact_scan","requests":len(rows),"all_precise":True,
    "per_request_evaluated":500_000,"p50_ms":round(median(r["http_ms"] for r in rows),3),
    "max_ms":max(r["http_ms"] for r in rows),
    "heavy_queue_field_absent":True,"rows":rows}))

