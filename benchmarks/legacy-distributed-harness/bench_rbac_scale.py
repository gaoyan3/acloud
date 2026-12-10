#!/usr/bin/env python3
"""Scale experiment: genuine MySQL -> two complete SQLite Policy copies."""
from pathlib import Path
import concurrent.futures, json, os, secrets, shutil, socket, subprocess, sys, time
from gateway_reference import call
binary=Path(sys.argv[1]).resolve()
out=Path(sys.argv[2]).resolve();out.mkdir(parents=True,exist_ok=True)
base=Path(os.environ["POLICY_CI_SOURCE_FIXTURE"]).resolve()
driver=binary.with_name("policy-rbac-load")
runner=Path(__file__).resolve().parents[1]/"edge/policy_edge.py"
check,admin,sync,local=[secrets.token_hex(24) for _ in range(4)]
acct="111111111111"; action="docs:GetReportExport"; cluster="rbac-bench-"+secrets.token_hex(4)
workers=6;n_users=50000;n_groups=5000;n_roles=500;n_policy=1_000_000
env={**os.environ,"POLICY_CLUSTER_ID":cluster,"POLICY_ADMIN_TOKEN":admin,"POLICY_SYNC_TOKEN":sync,
     "POLICY_TARGET_NODES":"scale-a,scale-b","IAM_CHECK_TOKEN":check,"IAM_ADMIN_TOKEN":local,
     "IAM_WORKERS":str(workers),"POLICY_ALLOW_INSECURE_LOOPBACK":"1","POLICY_AUTH_MODE":"async","IAM_BENCH_PHASES":"1"}
env.pop("IAM_REQUIRE_LOCAL_IDENTITY",None)  # same instance exposes trusted comparator
def emit(case,**kw):print(json.dumps(dict(case=case,**kw),separators=(",",":")),flush=True)
def addr():
    with socket.socket() as s:s.bind(("127.0.0.1",0));return f"127.0.0.1:{s.getsockname()[1]}"
ports=[addr() for _ in range(3)];control="http://"+ports[0]
src=out/"seed.jsonl"
with base.open("rb") as f,src.open("wb") as dst:
    n=0
    dst.write(f.readline())
    for row in f:dst.write(row);n+=1
    assert n==800194,n
    for i in range(n,n_policy):
        dst.write(json.dumps(dict(kind="identity",scope="rbac-archive",policy={
            "Version":"2012-10-17","Statement":{"Effect":"Allow","Action":action,
                "Resource":f"arn:jaco:docs:::bucket/archive/{i:07}","Sid":f"Cold{i:07}"}}),
            separators=(",",":")).encode()+b"\n")
def wait(f,predicate,seconds=240):
    until=time.monotonic()+seconds;last=None
    while time.monotonic()<until:
        try:
            last=f()
            if predicate(last):return last
        except (ValueError,OSError):pass
        time.sleep(.1)
    raise RuntimeError(("wait expired",last))
def put(kind,id,value):return dict(op="put",kind=kind,id=id,value=value)
def build_graph():
    for i in range(n_roles):yield put("role",f"r{i}",dict(policy_scopes=["exact"]))
    for i in range(n_groups):yield put("group",f"g{i}",dict(roles=[f"r{i%n_roles}","r0"] if i%n_roles else ["r0"]))
    for i in range(n_users):
        k=1 if i%2==0 else 8
        yield put("user",f"arn:aws:iam::{acct}:user/u{i:06}",dict(account=acct,
            groups=[f"g{(i*13+j)%n_groups}" for j in range(k)],roles=["r10"] if i%3==0 else []))
procs=[]
logs=[]
cpu=sorted(os.sched_getaffinity(0))
srv=["taskset","-c",",".join(map(str,cpu[:6]))] if len(cpu)>=9 else []
cli=["taskset","-c",",".join(map(str,cpu[6:9]))] if len(cpu)>=9 else []
fail=set()
def start(name,cmd,e):
    fd=(out/f"{name}.log").open("w");logs.append(fd)
    p=subprocess.Popen(cmd,env=e,stdout=fd,stderr=fd);procs.append(p);return p
def status(proc):
    # Some kernels omit /proc/PID/task/PID/children. An unavailable
    # optional process metric must not abort the authorization experiment.
    def stats(path):
        fields={s.split(":",1)[0]:s.split(":",1)[1].strip() for s in path.read_text().splitlines() if ":" in s}
        return fields
    for p in Path("/proc").glob("[0-9]*/status"):
        try:
            d=stats(p)
            if d.get("PPid")==str(proc.pid):
                return {k:int(d[k].split()[0]) for k in ("VmRSS","VmHWM") if k in d}
        except (OSError,ValueError):continue
    return {}

try:
    begin=time.monotonic()
    c=start("control",[binary,"policy-control",ports[0],src],env)
    code,head=wait(lambda:call(control,"/v1/head",sync),lambda r:r[0]==200)
    rev=head["revision"];assert rev==315
    emit("center_seed",seconds=round(time.monotonic()-begin,3),policies=n_policy,source_bytes=src.stat().st_size)
    start_w=time.monotonic()
    changes=list(build_graph())
    for n in range(0,len(changes),1500):
        code,r=call(control,"/v1/changes",admin,dict(operation_id=f"graph-{n}",expected_revision=rev,
            changes=[],identity_changes=changes[n:n+1500]),timeout=45)
        assert code==200 and r["revision"]==rev+1,(code,r)
        rev+=1
    emit("central_graph",seconds=round(time.monotonic()-start_w,3),revision=rev,users=n_users,groups=n_groups,roles=n_roles)
    edge_start=time.monotonic()
    edges=[]
    for label,port in zip(("scale-a","scale-b"),ports[1:]):
        ee={**env,"POLICY_NODE_ID":label,"POLICY_CONTROL_URL":control}
        p=start(label,[*srv,sys.executable,runner,binary,out/f"{label}.sqlite",port],ee)
        edges.append((label,port,p))
    def active(row):
        label,port,p=row
        code,r=wait(lambda:call("http://"+port,"/ready",check),lambda v:v[0]==200 and v[1]["revision"]==rev)
        assert r["statements"]==n_policy and r["identity"]==dict(users=n_users,groups=n_groups,roles=n_roles),r
        elapsed=round(time.monotonic()-edge_start,3)
        emit("replica_full",node=label,seconds=elapsed,revision=rev,statement_count=r["statements"],identity=r["identity"],
            sqlite_bytes=(out/f"{label}.sqlite").stat().st_size,
            sqlite_wal_bytes=(out/f"{label}.sqlite-wal").stat().st_size if (out/f"{label}.sqlite-wal").exists() else 0,**status(p))
    with concurrent.futures.ThreadPoolExecutor(2) as th:list(th.map(active,edges))
    def phase(label,port,local_mode,round,profile,n=60000,rate=12000):
        benv={**env,"IAM_BENCH_IDENTITY_USERS":str(n_users),"IAM_BENCH_LOCAL_IDENTITY":"1" if local_mode else "0",
              "IAM_QA_PROFILE":"1" if profile else "0"}
        r=subprocess.run([*cli,driver,port.rsplit(":",1)[1],"exact",str(n),"64",str(rate)],env=benv,capture_output=True,text=True)
        assert r.returncode==0,(r.stderr,r.stdout)
        data=json.loads(r.stdout)
        assert data["overall"]["wrong"]==data["overall"]["http_503"]==0,data
        emit("authorization",node=label,local_resolution=local_mode,round=round,**data)
    # A/B then B/A on distinct full replicas, identical resources and users.
    for i,(label,port,p) in enumerate(edges,1):
        phase(label,port,True,i,False,n=12000)
        for local_mode in ((False,True) if i==1 else (True,False)):
            phase(label,port,local_mode,i,True)
    done=wait(lambda:call(control,f"/v1/releases/{rev}",admin),lambda v:v[0]==200 and v[1]["applied_count"]==2)
    emit("all_activated",revision=rev,ack_count=done[1]["applied_count"])
finally:
    for p in reversed(procs):
        if p.poll() is None:
            p.terminate()
            try:p.wait(timeout=15)
            except subprocess.TimeoutExpired:p.kill();p.wait()
    for f in logs:f.close()
