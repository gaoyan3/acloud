"""Only for the loopback diagnostic server: one worker, long scan plus a point lookup."""
from contextlib import closing
import http.client
import json
import os
import socket
import statistics
import sys
import threading
import time
port=int(sys.argv[1]); token=os.environ["IAM_CHECK_TOKEN"]; acct="111111111111"
def request(action, resource, attrs):
    return {"revision_floor":10,"action":action,
            "caller":{"kind":"user","id":f"arn:aws:iam::{acct}:user/alice",
                      "account":acct,"identity_scopes":["alice"],"attributes":attrs},
            "checks":[{"action":action,"resource":resource,"resource_type":"object","resource_account":acct}]}
light=request("docs:Fast-0000","arn:jaco:docs:::bucket/item-00037",{"team":"ops","sourceip":"192.0.2.4"})
wide=request("docs:Opaque","arn:jaco:docs:::bucket/item-00001",{"team":"ops","opaque":"not-present-bench","score":0})
def connection():
    c=http.client.HTTPConnection("127.0.0.1",port,timeout=10)
    c.connect()
    c.sock.setsockopt(socket.IPPROTO_TCP,socket.TCP_NODELAY,1)
    return c
def call(c, path, q, flags={}, sent=None):
    c.request("POST",path,json.dumps(q),{"Authorization":"Bearer "+token,**flags})
    if sent: sent.set()
    r=c.getresponse(); v=json.loads(r.read())
    assert r.status==200,(r.status,v)
    return v
def trial(coop, loaded):
    sent=threading.Event()
    heavy=[]
    def scan():
        with closing(connection()) as c:
            started=time.perf_counter_ns()
            options={"x-bench-reference":"1"}
            if coop: options["x-bench-cooperative"]="1"
            v=call(c,"/v1/iam/single-profile",wide,options,sent)
            assert (v["decision"],v["evaluated"])==("implicit_deny",500_000),v
            heavy.append((time.perf_counter_ns()-started)/1e6)
    with closing(connection()) as c:
        if loaded:
            t=threading.Thread(target=scan)
            t.start()
            assert sent.wait(2)
            time.sleep(.001) # Light request arrives approximately one ms into the long request.
        t0=time.perf_counter_ns()
        v=call(c,"/v1/iam/check",light)
        ms=(time.perf_counter_ns()-t0)/1e6
        assert (v["decision"],v["evaluated"])==("allow",1),v
        if loaded:
            t.join(); assert len(heavy)==1
        return ms, heavy[0] if heavy else None
out={"idle":[], "direct":[], "cooperative_diagnostic":[]}
for i in range(20):
    out["idle"].append(trial(False,False))
    for k in (["direct","cooperative_diagnostic"] if i%2==0 else ["cooperative_diagnostic","direct"]):
        out[k].append(trial(k!="direct",True))
def summary(samples):
    return {k:round(v,3) for k,v in {"p50_ms":statistics.median(samples),"max_ms":max(samples)}.items()}
print(json.dumps({"scenario":"one worker, small HTTP check arrives after a 500k scan starts",
      **{k:{"light":summary([r[0] for r in rs]),"heavy":(summary([r[1] for r in rs]) if k!="idle" else None),
            "n":len(rs)} for k,rs in out.items()}}))
