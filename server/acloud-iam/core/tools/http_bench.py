#!/usr/bin/env python3
import argparse
import concurrent.futures
import http.client
import itertools
import json
import math
import os
import threading
import time
from collections import Counter

def sample(n,count,mode):
    i=(n*104729+37)%count
    stripe=n%3
    base=i//20*20
    i=base+(i%10 if stripe==0 else (10+i%5 if stripe==1 else 15+i%4))
    q={"tenant":"t1","subject":"alice","action":"s3:GetObject","resource":f"arn:aws:s3:::bench/item-{i}",
       "attributes":{"key":"pass-team","score":i*8+1,"flag":True,"ip":"192.0.2.10",
                     "groups":["engineering","qa"],"stamp":"2026-01-01T00:00:00Z",
                     "arn":"arn:aws:iam::1234:role/team","blob":"aGk="}}
    if mode=="opaque" or (mode=="mixed-traffic" and n%20==0):
        q["action"]="bench:opaque"
        expected="not_evaluated"
    else:
        if stripe==1:
            q["action"]="bench:tag"
            q["attributes"]["key"]=f"t-{i}"
        elif stripe==2:
            q["action"]="bench:range"
        expected="deny" if i%7==0 else "allow"
    return q,expected

def pct(a,p):
    if not a:return None
    a=sorted(a)
    return round(a[math.ceil(len(a)*p)-1],3)

def main():
    p=argparse.ArgumentParser()
    p.add_argument("--port",type=int,default=8787)
    p.add_argument("--clients",type=int,default=16)
    p.add_argument("--queries",type=int,default=16000)
    p.add_argument("--statements",type=int,default=1_000_000)
    p.add_argument("--mode",choices=["indexed","mixed-traffic","opaque"],default="indexed")
    a=p.parse_args()
    assert a.queries>=a.clients
    token=os.environ["IAM_CHECK_TOKEN"]
    headers={"Content-Type":"application/json","Authorization":"Bearer "+token}
    start=threading.Barrier(a.clients+1)
    def client(offset):
        conn=http.client.HTTPConnection("127.0.0.1",a.port,timeout=5)
        conn.request("GET","/ready")
        assert conn.getresponse().read()
        start.wait(timeout=10)
        rows=[]
        try:
            for i in range(offset,a.queries,a.clients):
                q,wanted=sample(i,a.statements,a.mode)
                body=json.dumps(q,separators=(",",":"))
                t=time.perf_counter_ns()
                conn.request("POST","/v1/check",body,headers)
                response=conn.getresponse()
                data=json.loads(response.read())
                elapsed=(time.perf_counter_ns()-t)/1e6
                result=data.get("decision",data.get("error"))
                if wanted=="not_evaluated":
                    assert response.status==503 and result in ("budget_exceeded","expensive evaluation capacity exceeded","evaluation deadline exceeded","request capacity exceeded"),(response.status,data)
                else:
                    assert response.status==200 and result==wanted,(q,response.status,data,wanted)
                rows.append((elapsed,result,data.get("candidates"),data.get("evaluated"),wanted))
        finally:
            conn.close()
        return rows
    with concurrent.futures.ThreadPoolExecutor(a.clients) as pool:
        jobs=[pool.submit(client,i) for i in range(a.clients)]
        t=time.perf_counter()
        start.wait(timeout=10)
        rows=list(itertools.chain.from_iterable(j.result() for j in jobs))
        wall=time.perf_counter()-t
    fast=[r[0] for r in rows if r[4]!="not_evaluated"]
    blocked=[r[0] for r in rows if r[4]=="not_evaluated"]
    print(json.dumps({"mode":a.mode,"clients":a.clients,"queries":len(rows),"wall_s":round(wall,3),
        "qps":round(len(rows)/wall),"decisions":dict(Counter(x[1] for x in rows)),
        "http_ms":{"all_p50":pct([r[0] for r in rows],0.5),"all_p99":pct([r[0] for r in rows],0.99),
                   "exact_decision_p99":pct(fast,0.99),"blocked_p99":pct(blocked,0.99)},
        "max_candidates":max((r[2] for r in rows if r[2] is not None),default=None),
        "max_evaluated":max((r[3] for r in rows if r[3] is not None),default=None),
        "wrong_or_unexpected":0},ensure_ascii=False))
if __name__=="__main__":
    main()

