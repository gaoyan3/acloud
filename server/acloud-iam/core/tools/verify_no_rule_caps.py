#!/usr/bin/env python3
"""End-to-end regression: late Deny survives former caps without an admission queue."""
import concurrent.futures
import http.client
import json
import os
import secrets
import socket
import subprocess
import time
from pathlib import Path
from tempfile import TemporaryDirectory
from threading import Barrier

root=Path(__file__).resolve().parent.parent
token=secrets.token_hex(24)
head={"revision":7,"actions":{"docs:Get":{"resource_types":{"object":"arn:jaco:docs:::bucket/*"}}}}
count=5001
rules=[{"Effect":"Deny","Action":"docs:Get","Resource":"*","Condition":{"StringEqualsIgnoreCase":{"label":[f"mark-{i}", f"second-{i}"]}}} for i in range(count)]
allow={"Effect":"Allow","Action":"docs:Get","Resource":"*"}
with TemporaryDirectory() as tmp:
    path=Path(tmp)/"bundle.jsonl"
    with path.open("w") as stream:
        stream.write(json.dumps(head)+"\n")
        # Use one large identity document, not several below the old byte cap.
        doc=json.dumps({"kind":"identity","scope":"alice","policy":{"Version":"2012-10-17","Statement":[*rules,allow]}})
        assert len(doc.encode())>256*1024
        stream.write(doc+"\n")
    with socket.socket() as s:
        s.bind(("127.0.0.1",0))
        port=s.getsockname()[1]
    env={**os.environ,"IAM_CHECK_TOKEN":token,"IAM_WORKERS":"1","IAM_HEAVY_SLOTS":"0","IAM_MAX_IN_FLIGHT":"1",
         # Deliberately restrictive historical values must have no effect.
         "IAM_RULE_BUDGET":"4","IAM_SNAPSHOT_MAX_RULES":"3","IAM_DEADLINE_MS":"1","IAM_HEAVY_QUEUE_SLOTS":"1"}
    p=subprocess.Popen([root/"target/release/iam-gateway","iam-serve",path,f"127.0.0.1:{port}"],env=env,stderr=subprocess.PIPE)
    barrier=Barrier(8)
    def query(label,index,wait):
        c=http.client.HTTPConnection("127.0.0.1",port,timeout=15)
        try:
            q={"revision_floor":7,"action":"docs:Get","caller":{"kind":"user","id":"arn:aws:iam::111111111111:user/alice",
               "account":"111111111111","identity_scopes":["alice"],"attributes":{"label":label}},
               "checks":[{"action":"docs:Get","resource":"arn:jaco:docs:::bucket/"+str(index),"resource_type":"object","resource_account":"111111111111"}]}
            if wait:barrier.wait(timeout=5)
            c.request("POST","/v1/iam/check",json.dumps(q),{"Authorization":"Bearer "+token})
            r=c.getresponse();v=json.loads(r.read())
            assert r.status==200,(r.status,v)
            return v
        finally:c.close()
    try:
        for i in range(100):
            c=http.client.HTTPConnection("127.0.0.1",port,timeout=2)
            try:
                c.request("GET","/ready")
                r=c.getresponse()
                assert r.status==200 and json.loads(r.read())["statements"]==count+1
                break
            except OSError:
                if p.poll() is not None:raise RuntimeError(p.stderr.read().decode())
                time.sleep(.05)
            finally:c.close()
        else:raise RuntimeError("test gateway did not start")
        with concurrent.futures.ThreadPoolExecutor(max_workers=8) as pool:
            results=list(pool.map(lambda i: query("mark-5000",i,True),range(8)))
        assert all(v["decision"]=="explicit_deny" and v["evaluated"]==5001 and "heavy_queue_us" not in v for v in results),results
        v=query("absent",999,False)
        assert v["decision"]=="allow" and v["evaluated"]==5002,v
        print(json.dumps({"test":"late_http_deny","http_200":len(results)+1,"policy_count":count+1,
             "deny_found_at":5001,"allow_after_full_deny_scan":5002,"single_async_worker":True,
             "heavy_queue_field_absent":True}))
    finally:
        p.terminate()
        try:p.wait(timeout=2)
        except subprocess.TimeoutExpired:p.kill();p.wait()

