#!/usr/bin/env python3
"""Direct IAM HTTP verification for newly indexed families and Bool variables."""
import base64, concurrent.futures, http.client, json, math, os
from pathlib import Path
import secrets, socket, subprocess, sys, tempfile, time

old,new=map(lambda p:Path(p).resolve(),sys.argv[1:])
A="111111111111"; ACT="docs:GetReportExport"; N=20000
ROOT="arn:jaco:docs:::bucket/"
def enc(n):return base64.b64encode(f"token-{n:08}".encode()).decode()
def arn(n):return f"arn:aws:iam::111111111111:role/key-{n:08}"
W="arn:aws:iam::*:role/"
token,diag=secrets.token_hex(24),secrets.token_hex(24)
with tempfile.TemporaryDirectory() as td:
    t=Path(td)/"data.jsonl"
    with t.open("w") as f:
        def put(x):f.write(json.dumps(x,separators=(",",":"))+"\n")
        put(dict(revision=501,actions={ACT:dict(resource_types={"object":ROOT+"*"},required_types=["object"])}))
        def write(scope,i,op,want,extra=None):
            cond={op:{"val":want},**(extra or {})}
            stmt=dict(Sid=f"Stmt{i:08}",Effect="Deny",Action="docs:*Get*Report*Export*",Resource=ROOT+"*projects*finance*/*.csv",Condition=cond)
            put(dict(kind="identity",scope=scope,policy=dict(Version="2012-10-17",Statement=stmt)))
        for i in range(N):
            write("binary",i,"BinaryEquals",enc(i))
            write("fold",i,"StringEqualsIgnoreCase",f"T-{i:08}")
            write("arn-exact",i,"ArnEquals",arn(i))
            write("arn-wild",i,"ArnLike",f"{W}key-{i:08}/*/end?")
            write("combo",i,"BinaryEquals",enc(i),{"NumericGreaterThanEquals":{"score":i}})
        for i in range(40):
            write("bool",i,"Bool",i==39)
            write("null",i,"Null",i!=39)
        for i in range(120):
            write("repeated-dynamic",i,"StringNotEquals",["${aws:PrincipalTag/flag}","declined"],{"NumericGreaterThan":{"score":i}})
    def run(binary,label):
        with socket.socket() as sock:
            sock.bind(("127.0.0.1",0));port=sock.getsockname()[1]
        proc=subprocess.Popen([binary,"iam-serve",t,f"127.0.0.1:{port}"],
            env={**os.environ,"IAM_CHECK_TOKEN":token,"IAM_EXPLAIN_TOKEN":diag,"IAM_WORKERS":"6"},stderr=None)
        def con():return http.client.HTTPConnection("127.0.0.1",port,timeout=25)
        def req(scope,attr,conn=None,route="check"):
            doc=dict(revision_floor=501,action=ACT,caller=dict(kind="user",id=f"arn:aws:iam::{A}:user/example",
                account=A,identity_scopes=[scope],attributes=attr),
                checks=[dict(resource=ROOT+"tenant/projects/prod/finance/report.csv",action=ACT,resource_type="object",resource_account=A)])
            c=conn or con()
            try:
                c.request("POST","/v1/iam/"+route,json.dumps(doc),{"Authorization":"Bearer "+(diag if route=="explain" else token),"Content-Type":"application/json"})
                r=c.getresponse(); buf=r.read()
                return r.status,([json.loads(x) for x in buf.splitlines()] if route=="explain" else json.loads(buf))
            finally:
                if not conn:c.close()
        try:
            for _ in range(600):
                c=con()
                try:
                    c.request("GET","/ready");r=c.getresponse();r.read()
                    if r.status==200:break
                except OSError:
                    if proc.poll() is not None:raise RuntimeError("server stopped")
                    time.sleep(.05)
                finally:c.close()
            else:raise RuntimeError("not ready")
            e="explicit_deny"; x="implicit_deny"; u="indeterminate"
            tests=[
             ("binary",{"val":enc(N-1)},e,1),("binary",{"val":enc(N)},x,0),("binary",{"val":"?"},u,N),("binary",{},x,0),
             ("fold",{"val":f"t-{N-1:08}"},e,1),("fold",{"val":"other"},x,0),("fold",{"val":99},u,N),
             ("arn-exact",{"val":arn(N-1)},e,1),("arn-exact",{"val":arn(N)},x,0),("arn-exact",{"val":"not-an-arn"},u,N),
             ("arn-wild",{"val":arn(N-1)+"/a/b/end2"},e,1),("arn-wild",{"val":arn(N)+"/a/b/end2"},x,0),
             ("arn-wild",{"val":arn(N-1)+"/a/b/NOPE"},x,1),
             ("arn-wild",{"val":"not-an-arn"},u,N),
             ("bool",{"val":"true"},e,1),("bool",{"val":False},e,39),("bool",{"val":[]},x,0),("bool",{"val":[True]},u,40),
             ("null",{"val":[1,"str"]},e,1),("null",{},e,39),("null",{"val":[]},e,39),
             ("combo",{"val":enc(N-1),"score":N-1},e,1),("combo",{"val":enc(N-1),"score":N-2},x,0),
             ("combo",{"val":enc(N-1),"score":"bad"},u,1),("combo",{"val":"?","score":-1},x,0),
             ("repeated-dynamic",{"val":"closed","aws:principaltag/flag":"closed","score":999},x,0)]
            for scope,attr,want,count in tests:
                status,v=req(scope,attr)
                assert (status,v["decision"])==(503 if want==u else 200,want),(scope,attr,status,v)
                if label=="after":assert v["candidates"]==count,(scope,attr,v,count)
                print(json.dumps(dict(arm=label,scope=scope,input=attr,status=status,verdict=v)),flush=True)
            for scope,value in [("binary",enc(N-1)),("fold",f"t-{N-1:08}"),("arn-wild",arn(N-1)+"/a/b/end2")]:
                assert [r["statement"]["Sid"] for r in req(scope,{"val":value},route="explain")[1][1:-1]]==[f"Stmt{N-1:08}"]
                def worker(_):
                    c=con(); seen=[]
                    try:
                        req(scope,{"val":value},c)
                        for _ in range(50):
                            t0=time.monotonic_ns()
                            status,out=req(scope,{"val":value},c)
                            seen.append((time.monotonic_ns()-t0)/1e6)
                            assert status==200 and out["decision"]==e
                        return seen
                    finally:c.close()
                with concurrent.futures.ThreadPoolExecutor(max_workers=8) as pool:
                    r=sorted(v for group in pool.map(worker,range(8)) for v in group)
                print(json.dumps(dict(arm=label,bench=scope,samples=len(r),connections=8,p50=r[math.ceil(len(r)*.5)-1],p99=r[math.ceil(len(r)*.99)-1])),flush=True)
        finally:
            proc.terminate();proc.wait(timeout=5)
    run(old,"before");run(new,"after")
