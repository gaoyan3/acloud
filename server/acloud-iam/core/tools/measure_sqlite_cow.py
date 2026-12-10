#!/usr/bin/env python3
"""A/B against the cumulative-overlay binary, using the same synthetic seed."""
from pathlib import Path
import contextlib,concurrent.futures,http.client,json,os,secrets,shutil,socket,subprocess,sys,time

old,new,driver,seed,out=map(lambda s:Path(s).resolve(),sys.argv[1:6])
out.mkdir(parents=True,exist_ok=True)
A="111111111111"; ACT="docs:GetReportExport"; B="arn:jaco:docs:::bucket/"
check,admin=secrets.token_hex(24),secrets.token_hex(24)
cpus=sorted(os.sched_getaffinity(0))
srv=["taskset","-c",",".join(map(str,cpus[:6]))] if len(cpus)>=9 else []
cli=["taskset","-c",",".join(map(str,cpus[6:9]))] if len(cpus)>=9 else []
env={**os.environ,"IAM_CHECK_TOKEN":check,"IAM_ADMIN_TOKEN":admin,"IAM_WORKERS":"6"}
ROUNDS=int(os.environ.get("IAM_COW_ROUNDS","2"))
HEAVY=int(os.environ.get("IAM_COW_HEAVY","4096"))
LIGHT=int(os.environ.get("IAM_COW_LIGHT","4096"))
def emit(**d):print(json.dumps(d,separators=(",",":")),flush=True)
def put(i, general=False, version=0):
    # Unrelated ARN edits versus all rules routed to a single dense wildcard.
    res="*" if general else B+f"dynamic-{i}/projects/prod/finance/update.csv"
    st=dict(Sid=f"Update{i}",Effect="Deny",Action=ACT,Resource=res)
    if general:st["Condition"]={"StringEquals":{"mode":f"private-{i}-{version}"}}
    return dict(op="put",id=f"{'wide' if general else 'exact'}-{i}",kind="identity",scope="exact",
        policy=dict(Version="2012-10-17",Statement=st))
def run(mode,exe,round):
    with socket.socket() as s:s.bind(("127.0.0.1",0));port=s.getsockname()[1]
    db=out/f"{round}-{mode}.sqlite"
    assert not db.exists(),db
    template=os.environ.get("IAM_COW_TEMPLATE")
    if template:shutil.copyfile(template,db)
    with (out/f"{round}-{mode}.log").open("w") as log:
        p=subprocess.Popen([*srv,str(exe),"iam-serve-sqlite",str(db),f"127.0.0.1:{port}",str(seed)],env=env,stdout=log,stderr=log)
        rev=0
        def ask(path,data=None,secret=check):
            with contextlib.closing(http.client.HTTPConnection("127.0.0.1",port,timeout=120)) as c:
                c.request("GET" if data is None else "POST",path,None if data is None else json.dumps(data),
                          {"Authorization":"Bearer "+secret,"Content-Type":"application/json"})
                r=c.getresponse()
                return r.status,json.loads(r.read())
        def load(stage,n=60000):
            d=subprocess.run([*cli,str(driver),str(port),"exact",str(n),"64","12000"],env=env,text=True,capture_output=True)
            assert d.returncode==0,(d.stdout[-1000:],d.stderr[-1000:])
            stats=json.loads(d.stdout);assert stats["overall"]["wrong"]==0,stats
            emit(kind="auth",round=round,mode=mode,stage=stage,**stats)
        def probe(resource,decision,attrs=None):
            q=dict(action=ACT,revision_floor=rev,caller=dict(kind="user",id=f"arn:aws:iam::{A}:user/alice",
                account=A,identity_scopes=["exact"],attributes=attrs or {}),
                checks=[dict(action=ACT,resource=resource,resource_type="object",resource_account=A)])
            code,v=ask("/v1/iam/check",q)
            assert (code,v.get("decision"),v.get("revision"))==(200,decision,rev),(q,code,v)
        def upd(label,changes,i=0):
            nonlocal rev
            t=time.monotonic()
            status,d=ask("/admin/update",dict(operation_id=f"{label}-{i}",expected_revision=rev,changes=changes),admin)
            duration=time.monotonic()-t
            assert (status,d.get("active_revision"))==(200,rev+1),(status,d)
            rev+=1
            emit(kind="write",round=round,mode=mode,stage=label,count=len(changes),client_ms=1000*duration,**d)
        def interference(label,n,prepare):
            def writer():
                start=time.monotonic()+.30
                for i in range(n):
                    gap=start+.030*i-time.monotonic()
                    if gap>0:time.sleep(gap)
                    upd(label,[prepare(i)],i)
                emit(kind="writer_end",round=round,mode=mode,stage=label,elapsed_s=time.monotonic()-start)
            with concurrent.futures.ThreadPoolExecutor(max_workers=1) as pool:
                future=pool.submit(writer)
                load(label)
                future.result()
        try:
            for _ in range(3000):
                try:
                    code,r=ask("/ready")
                    if code==200:break
                except OSError:
                    if p.poll() is not None:raise
                time.sleep(.1)
            else:raise RuntimeError("readiness timeout")
            rev=r["revision"]
            emit(kind="ready",round=round,mode=mode,ready=r)
            load("warm",12000);load("before")
            upd("bulk-exact",[put(i) for i in range(LIGHT)])
            probe(put(LIGHT-1)["policy"]["Statement"]["Resource"],"explicit_deny")
            interference("distinct",135,lambda i:put(i+LIGHT))
            probe(put(LIGHT+134)["policy"]["Statement"]["Resource"],"explicit_deny")
            load("after-distinct")
            interference("same-key",135,lambda i:put(LIGHT+134,version=i))
            upd("bulk-wide",[put(i,True) for i in range(HEAVY)])
            i=HEAVY//2
            probe(B+"dynamic-missing","explicit_deny",{"mode":f"private-{i}-0"})
            interference("same-wide",135,lambda j:put(i,True,j+1))
            probe(B+"dynamic-missing","implicit_deny",{"mode":f"private-{i}-0"})
            probe(B+"dynamic-missing","explicit_deny",{"mode":f"private-{i}-135"})
            upd("remove-wide",[dict(op="delete",id=f"wide-{i}")])
            probe(B+"dynamic-missing","implicit_deny",{"mode":f"private-{i}-135"})
            load("after-wide")
            with Path(f"/proc/{p.pid}/status").open() as f:
                emit(kind="memory",round=round,mode=mode,**{line.split(":")[0]:int(line.split()[1]) for line in f if line.startswith(("VmRSS:","VmHWM:"))})
        finally:
            p.terminate();p.wait(timeout=15)
for r in range(1,ROUNDS+1):
    for mode,exe in ([("old",old),("cow",new)] if r%2 else [("cow",new),("old",old)]):run(mode,exe,r)
