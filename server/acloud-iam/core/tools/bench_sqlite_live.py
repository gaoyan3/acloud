#!/usr/bin/env python3
"""Same snapshot and offered load before/during/after local policy updates."""
import concurrent.futures, http.client, json, os, secrets, socket, subprocess, sys, time
from pathlib import Path
binary,driver,seed,out=map(lambda x:Path(x).resolve(),sys.argv[1:])
out.mkdir(parents=True,exist_ok=True)
db=out/"bench-policy.sqlite"
if db.exists():raise RuntimeError("use a fresh output directory for a new seed import")
A="111111111111"; ACT="docs:GetReportExport"; ROOT="arn:jaco:docs:::bucket/"
check,admin=secrets.token_hex(24),secrets.token_hex(24)
with socket.socket() as sock:sock.bind(("127.0.0.1",0));port=sock.getsockname()[1]
cpus=sorted(os.sched_getaffinity(0))
srv=["taskset","-c",",".join(map(str,cpus[:6]))] if len(cpus)>=9 else []
cli=["taskset","-c",",".join(map(str,cpus[6:9]))] if len(cpus)>=9 else []
env={**os.environ,"IAM_CHECK_TOKEN":check,"IAM_ADMIN_TOKEN":admin,"IAM_WORKERS":"6","IAM_QA_PROFILE":"0","IAM_BENCH_PHASES":"1"}
def ask(path,q=None,token=check):
    c=http.client.HTTPConnection("127.0.0.1",port,timeout=120)
    try:
        c.request("GET" if q is None else "POST",path,None if q is None else json.dumps(q),
                  {"Authorization":"Bearer "+token,"Content-Type":"application/json"})
        r=c.getresponse();return r.status,json.loads(r.read())
    finally:c.close()
def update(rev,i):
    resource=ROOT+f"update-{i:04}/projects/us-east/prod/finance/report.csv"
    doc=dict(operation_id=f"bench-{i}",expected_revision=rev,changes=[dict(op="put",id=f"bench-{i}",kind="identity",scope="exact",policy=dict(
        Version="2012-10-17",Statement=dict(Sid=f"Update{i}",Effect="Deny",Action=ACT,Resource=resource)))])
    t=time.monotonic_ns()
    code,r=ask("/admin/update",doc,admin)
    r["client_us"]=(time.monotonic_ns()-t)/1000
    assert code==200 and r["revision"]==rev+1,(code,r)
    return r
def load(tag,n=60000,rate=12000):
    p=subprocess.run([*cli,driver,str(port),"exact",str(n),"64",str(rate)],env=env,text=True,capture_output=True,check=True)
    r=json.loads(p.stdout)
    assert r["overall"]["wrong"]==0,r
    print(json.dumps(dict(kind="requests",tag=tag,**r)),flush=True)
    return r
with (out/"server.log").open("w") as log:
    started=time.monotonic()
    proc=subprocess.Popen([*srv,binary,"iam-serve-sqlite",db,f"127.0.0.1:{port}",seed],env=env,stdout=log,stderr=log)
    try:
        for _ in range(3200):
            try:
                code,ready=ask("/ready")
                if code==200:break
            except OSError:
                if proc.poll() is not None:raise RuntimeError("SQLite gateway stopped")
            time.sleep(.1)
        else:raise RuntimeError("ready timeout")
        assert ready["mode"]=="sqlite",ready
        print(json.dumps(dict(kind="ready",elapsed_s=time.monotonic()-started,ready=ready,host_cpus=cpus)),flush=True)
        load("warm",8000,0)
        load("before-a")
        load("before-b")
        def writer():
            rev=ready["revision"];t=time.monotonic()
            for i in range(125):
                delay=t+(i+1)*0.038-time.monotonic()
                if delay>0:time.sleep(delay)
                v=update(rev,i);rev=v["revision"]
                print(json.dumps(dict(kind="update",i=i,**v)),flush=True)
            return rev
        with concurrent.futures.ThreadPoolExecutor(max_workers=1) as ex:
            future=ex.submit(writer)
            load("while-writing")
            revision=future.result()
        q=dict(revision_floor=revision,action=ACT,caller=dict(kind="user",id=f"arn:aws:iam::{A}:user/alice",account=A,
            identity_scopes=["exact"],attributes={}),checks=[dict(action=ACT,resource=ROOT+"update-0124/projects/us-east/prod/finance/report.csv",
            resource_type="object",resource_account=A)])
        status,v=ask("/v1/iam/check",q)
        assert status==200 and v["decision"]=="explicit_deny" and v["revision"]==revision,(status,v)
        print(json.dumps(dict(kind="probe",verdict=v)),flush=True)
        load("with-delta")
        start=time.monotonic()
        status,v=ask("/admin/compact",{},admin)
        assert status==200 and v["revision"]==revision,(status,v)
        print(json.dumps(dict(kind="compaction",elapsed_s=time.monotonic()-start,**v)),flush=True)
        load("after-compaction")
        print(json.dumps(dict(kind="disk",db_bytes=db.stat().st_size,wal_bytes=(Path(str(db)+"-wal").stat().st_size 
            if Path(str(db)+"-wal").exists() else 0))),flush=True)
    finally:proc.terminate();proc.wait(timeout=10)
