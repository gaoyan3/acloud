#!/usr/bin/env python3
"""10M-row import and single-binding integration test. Does not benchmark another DB."""
from pathlib import Path
import http.client,json,os,secrets,socket,subprocess,sys,time
binary,driver,seed,out=map(lambda x:Path(x).resolve(),sys.argv[1:])
out.mkdir(parents=True,exist_ok=True)
db=out/"policy.sqlite"
if db.exists():raise RuntimeError("use an empty output directory for a cold import")
p,a=secrets.token_hex(24),secrets.token_hex(24)
env={**os.environ,"IAM_CHECK_TOKEN":p,"IAM_ADMIN_TOKEN":a,"IAM_WORKERS":"6","IAM_BENCH_PHASES":"1"}
with socket.socket() as sock:sock.bind(("127.0.0.1",0));port=sock.getsockname()[1]
def ask(path,q=None,token=p):
    c=http.client.HTTPConnection("127.0.0.1",port,timeout=120)
    try:
        c.request("GET" if q is None else "POST",path,None if q is None else json.dumps(q),
                  {"Authorization":"Bearer "+token,"Content-Type":"application/json"})
        r=c.getresponse();return r.status,json.loads(r.read())
    finally:c.close()
def log(obj):print(json.dumps(obj),flush=True)
def workload(label):
    q=subprocess.run([driver,str(port),"closed","100000","64","0"],check=True,capture_output=True,text=True,env=env)
    v=json.loads(q.stdout);assert v["wrong_or_unexpected"]==0 and v["precise"]==100000,v
    log(dict(stage=label,**v))
def check(rev,want):
    code,v=ask("/v1/iam/check",dict(revision_floor=rev,action=act,caller=dict(
        kind="user",id="arn:aws:iam::111111111111:user/alice",account="111111111111",identity_scopes=["alice"],attributes={"team":"ops"}),
        checks=[dict(action=act,resource=arn,resource_type="object",resource_account="111111111111")]))
    assert (code,v["revision"],v["decision"])==(200,rev,want),(code,v)
    log(dict(stage="check",want=want,**v))
def update(rev,tag,effect=None):
    change=dict(op="delete",id="scale-probe") if effect is None else dict(op="put",id="scale-probe",scope="alice",kind="identity",
       policy=dict(Version="2012-10-17",Statement=dict(Effect=effect,Action=act,Resource=arn)))
    started=time.monotonic_ns()
    code,v=ask("/admin/update",dict(operation_id=tag,expected_revision=rev,changes=[change]),a)
    assert code==200 and v["active_revision"]==rev+1,(code,v)
    log(dict(stage=tag,client_us=(time.monotonic_ns()-started)/1000,**v))
    return rev+1
act="docs:Fast-0000";arn="arn:jaco:docs:::bucket/SQLiteProbe-10M"
with (out/"server.log").open("w") as f:
    t=time.monotonic()
    proc=subprocess.Popen([binary,"iam-serve-sqlite",db,f"127.0.0.1:{port}",seed],stdout=f,stderr=f,env=env)
    try:
        for _ in range(3600):
            try:
                code,ready=ask("/ready")
                if code==200:break
            except OSError:
                if proc.poll() is not None:raise RuntimeError("gateway stopped during import")
            time.sleep(.15)
        else:raise RuntimeError("gateway not ready")
        assert ready.get("statements")==10000000 and ready["mode"]=="sqlite",ready
        log(dict(stage="ready",cold_import_s=time.monotonic()-t,**ready,
          process_mem=[x.strip() for x in Path(f"/proc/{proc.pid}/status").read_text().splitlines() if x.startswith(("VmRSS:","VmHWM:"))]))
        rev=ready["revision"]
        check(rev,"implicit_deny")
        workload("before")
        rev=update(rev,"add-allow","Allow");check(rev,"allow")
        rev=update(rev,"replace-with-deny","Deny");check(rev,"explicit_deny")
        workload("after-with-delta")
        rev=update(rev,"delete");check(rev,"implicit_deny")
    finally:proc.terminate();proc.wait(timeout=15)
    log(dict(stage="database_size",bytes=db.stat().st_size))
