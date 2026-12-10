#!/usr/bin/env python3
"""Two matched SQLite/legacy cycles, with real tombstone, growing delta and compact."""
from pathlib import Path
import concurrent.futures,http.client,json,os,secrets,socket,subprocess,sys,time
legacy,sqlite,driver,seed,out=map(lambda s:Path(s).resolve(),sys.argv[1:])
out.mkdir(parents=True,exist_ok=True)
A="111111111111"; ACT="docs:GetReportExport"; B="arn:jaco:docs:::bucket/"
check,admin=secrets.token_hex(24),secrets.token_hex(24)
cpus=sorted(os.sched_getaffinity(0))
srv=["taskset","-c",",".join(map(str,cpus[:6]))] if len(cpus)>=9 else []
cli=["taskset","-c",",".join(map(str,cpus[6:9]))] if len(cpus)>=9 else []
target=(90000*104729+37)%100000 # outside the driver’s first 60k requests
seek=f'"Sid":"Stmt{target:08}"'.encode()
with seed.open("rb") as f:
    f.readline()
    for i,line in enumerate(f,1):
        if b'"scope":"exact"' in line[:70] and seek in line:
            orig=json.loads(line); bind_id=f"seed-{i}"; break
    else: raise RuntimeError("no matching seed binding for the untimed proof")
R=orig["policy"]["Statement"]["Resource"]
assert R==B+f"tenant-{target:08}/projects/us-east/prod/finance/report.csv",R
env={**os.environ,"IAM_CHECK_TOKEN":check,"IAM_ADMIN_TOKEN":admin,"IAM_WORKERS":"6",
     "IAM_QA_PROFILE":"0","IAM_BENCH_PHASES":"1"}
def emit(x):print(json.dumps(x,separators=(",",":")),flush=True)
def q_for(resource,floor):
    return dict(revision_floor=floor,action=ACT,caller=dict(kind="user",id=f"arn:aws:iam::{A}:user/alice",account=A,
         identity_scopes=["exact"],attributes={}),checks=[dict(action=ACT,resource=resource,resource_type="object",resource_account=A)])
def policy(effect,res):
    return dict(Version="2012-10-17",Statement=dict(Effect=effect,Action=ACT,Resource=res))
def push(i):
    return dict(op="put",id=f"eval-{i}",scope="exact",kind="identity",policy=policy("Deny",B+f"other-{i:05}/projects/prod/finance/update.csv"))
for round in (1,2):
    for mode in (("legacy","sqlite") if round==1 else ("sqlite","legacy")):
        with socket.socket() as sock:sock.bind(("127.0.0.1",0));port=sock.getsockname()[1]
        def ask(path,doc=None,token=check):
            c=http.client.HTTPConnection("127.0.0.1",port,timeout=120)
            try:
                c.request("GET" if doc is None else "POST",path,None if doc is None else json.dumps(doc),{"Authorization":"Bearer "+token,"Content-Type":"application/json"})
                r=c.getresponse();return r.status,json.loads(r.read())
            finally:c.close()
        db=out/f"round-{round}.sqlite"
        if mode=="sqlite" and db.exists():raise RuntimeError("fresh database required")
        args=[legacy,"iam-serve",seed,f"127.0.0.1:{port}"] if mode=="legacy" else [sqlite,"iam-serve-sqlite",db,f"127.0.0.1:{port}",seed]
        with (out/f"{round}-{mode}.log").open("w") as f:
            t0=time.monotonic()
            proc=subprocess.Popen([*srv,*map(str,args)],env=env,stdout=f,stderr=f)
            def mem():
                keep=("VmRSS:","VmHWM:")
                return {s.split(":")[0]:int(s.split()[1]) for s in Path(f"/proc/{proc.pid}/status").read_text().splitlines() if s.startswith(keep)}
            def load(stage,mode_,n,conn,rate):
                start=time.monotonic()
                p=subprocess.run([*cli,str(driver),str(port),mode_,str(n),str(conn),str(rate)],env=env,text=True,capture_output=True)
                if p.returncode:
                    raise RuntimeError(p.stderr[:3000]+p.stdout[:4000])
                v=json.loads(p.stdout);assert not v["overall"]["wrong"],v
                emit(dict(kind="auth",stage=stage,round=round,engine=mode,start_monotonic=start,
                     finish_monotonic=time.monotonic(),memory_kib=mem(),**v))
            def stages(label):
                for m,n,c,r in [("exact",60000,64,0),("exact",60000,64,12000),("range",15000,64,0)]:
                    load(label,m,n,c,r)
            def probe(label,revision,want,resource=R):
                code,v=ask("/v1/iam/check",q_for(resource,revision))
                assert (code,v.get("revision"),v.get("decision"))==(200,revision,want),(label,code,v)
                emit(dict(kind="probe",round=round,case=label,verdict=v))
            def update(rev,label,changes):
                start_ns=time.monotonic_ns()
                code,v=ask("/admin/update",dict(operation_id=label,expected_revision=rev,changes=changes),admin)
                elapsed=(time.monotonic_ns()-start_ns)/1000
                assert code==200 and v["active_revision"]==rev+1,(code,v)
                emit(dict(kind="update",round=round,stage=label,changes=len(changes),client_us=elapsed,
                    start_monotonic=start_ns/1e9,finish_monotonic=time.monotonic(),**v))
                return v["active_revision"]
            try:
                for _ in range(2600):
                    try:
                        status,ready=ask("/ready")
                        if status==200:break
                    except OSError:
                        if proc.poll() is not None:raise RuntimeError("gateway exited")
                    time.sleep(.1)
                else:raise RuntimeError("gateway readiness timeout")
                assert ready["statements"]==800194 and ready["revision"]==315,ready
                emit(dict(kind="ready",round=round,engine=mode,ready=ready,cold_ready_s=time.monotonic()-t0,memory_kib=mem()))
                load("warm","exact",8000,64,0)
                if mode=="legacy":
                    stages("legacy")
                    continue
                stages("sqlite-before")
                rev=315
                probe("base Allow",rev,"allow")
                rev=update(rev,"replace-known-base-allow",[dict(op="put",id=bind_id,kind="identity",scope="exact",policy=policy("Deny",R))])
                probe("replacement Deny overrides prior Allow",rev,"explicit_deny")
                rev=update(rev,"delete-known-replacement",[dict(op="delete",id=bind_id)])
                probe("deleted replacement does not revive prior Allow",rev,"implicit_deny")
                proof_resource=B+"other-00119/projects/prod/finance/update.csv"
                probe("new fixture has no grant",rev,"implicit_deny",proof_resource)
                def writer(rev):
                    target=time.monotonic()+.20
                    for i in range(120):
                        rem=target+i*.038-time.monotonic()
                        if rem>0:time.sleep(rem)
                        rev=update(rev,f"concurrent-{i}",[push(i)])
                    return rev
                with concurrent.futures.ThreadPoolExecutor(max_workers=1) as pool:
                    future=pool.submit(writer,rev)
                    load("sqlite-during","exact",60000,64,12000)
                    rev=future.result()
                probe("new Deny active after concurrent writes",rev,"explicit_deny",proof_resource)
                stages("sqlite-after-120")
                rev=update(rev,"bulk-2000",[push(i) for i in range(120,2120)])
                probe("new bulk Deny is active",rev,"explicit_deny",B+"other-02119/projects/prod/finance/update.csv")
                stages("sqlite-after-2120")
                start=time.monotonic()
                code,final=ask("/admin/compact",{},admin)
                assert code==200 and final["revision"]==rev,final
                emit(dict(kind="compact",round=round,elapsed_s=time.monotonic()-start,memory_kib=mem(),**final))
                probe("compaction keeps revocation",rev,"implicit_deny")
                probe("compaction keeps bulk Deny",rev,"explicit_deny",B+"other-02119/projects/prod/finance/update.csv")
                stages("sqlite-compacted")
            finally:proc.terminate();proc.wait(timeout=15)
