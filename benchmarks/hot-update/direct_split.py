"""Layer removal experiment: SQLite updates, no MySQL or edge synchronizer."""
import concurrent.futures as cf,contextlib,http.client,json,math,os,random,secrets,socket,subprocess,sys,time
from pathlib import Path
lib=Path(__file__).resolve().parent
db=Path(sys.argv[1]).resolve()
output=Path(sys.argv[2]).resolve()
output.mkdir(parents=True,exist_ok=True)
threads=sorted(os.sched_getaffinity(0));front=threads[:5];back=threads[5:7];driver=threads[7:9]
def aff(ids):return ["taskset","-c",",".join(map(str,ids))]
with socket.socket() as s:s.bind(("127.0.0.1",0));port=s.getsockname()[1]
check,admin=secrets.token_hex(24),secrets.token_hex(24)
env={**os.environ,"IAM_WORKERS":"5","IAM_BENCH_PHASES":"1","IAM_REQUIRE_LOCAL_IDENTITY":"1","IAM_CHECK_TOKEN":check,"IAM_ADMIN_TOKEN":admin}
def emit(**v): print(json.dumps(v,separators=(",",":")),flush=True)
def call(path,token,body=None,connection=None):
    def inner(h):
        headers={"Authorization":"Bearer "+token}
        if body is not None:headers["Content-Type"]="application/json"
        h.request("GET" if body is None else "POST",path,None if body is None else json.dumps(body,separators=(",",":")),headers)
        r=h.getresponse();return r.status,json.loads(r.read())
    if connection is None:
        with contextlib.closing(http.client.HTTPConnection("127.0.0.1",port,timeout=10)) as h:return inner(h)
    return inner(connection)
def update(i,rev,c=None):
    rule=dict(op="put",id=f"churn-{i%2048:04}",kind="identity",scope="team00",
        policy={"Version":"2012-10-17","Statement":{"Effect":"Deny" if i%2 else "Allow","Sid":f"L{rev}",
        "Action":"docs:GetReportExport","Resource":f"arn:jaco:docs:::bucket/churn/item-{i%2048:04}"}})
    code,v=call("/admin/update",admin,dict(operation_id=f"direct-lab-{rev}",expected_revision=rev,changes=[rule]),c)
    assert code==200 and v["active_revision"]==rev+1,v
    return v
with (output/"edge.log").open("w") as log:
    p=subprocess.Popen([*aff(front),lib/"bin/iam-gateway","iam-serve-async-sqlite",db,f"127.0.0.1:{port}"],env=env,stdout=log,stderr=log)
    try:
        for _ in range(600):
            try:
                code,v=call("/ready",check)
                assert code==200 and v["identity"]["users"]==50_000 and v["statements"]>=1_002_048,v
                rev=v["revision"];break
            except OSError:
                assert p.poll() is None
                time.sleep(.1)
        else:raise RuntimeError("edge not ready")
        rev=update(0,rev)["revision"]
        def pin(mode):
            out={}
            for f in Path(f"/proc/{p.pid}/task").iterdir():
                name=(f/"comm").read_text().strip()
                move={"shared":set(),"publisher":{"iam-publisher"},"reclaim":{"iam-retire"},
                      "isolated":{"iam-publisher","iam-retire"}}[mode]
                mask=back if name in move else front
                os.sched_setaffinity(int(f.name),mask);out[name]=sorted(os.sched_getaffinity(int(f.name)))
            assert "iam-publisher" in out,out
            return out
        def sched():
            out={}
            for f in Path(f"/proc/{p.pid}/task").iterdir():
                try:
                    out[int(f.name)]=((f/"comm").read_text().strip(),*[int(i) for i in (f/"schedstat").read_text().split()])
                except FileNotFoundError:pass
            return out
        def sched_summary(before,after):
            out={}
            for tid in before.keys() & after.keys():
                n,*v=after[tid]
                row=out.setdefault(n,[0,0,0])
                for i in range(3):row[i]+=v[i]-before[tid][i+1]
            return {k:dict(cpu_ms=v[0]/1e6,runqueue_ms=v[1]/1e6,slices=v[2]) for k,v in out.items()}
        bench=[*aff(driver),lib/"bin/tail_load",str(port),"normal"]
        args=[str(x) for x in bench]
        os.sched_setaffinity(0,back)
        subprocess.run([*args,"12000","256","30000",str(rev),"1"],env=env,check=True,capture_output=True)
        for label,rate,mode in [
            ("split-shared-1",240,"shared"),("split-publisher-1",240,"publisher"),
            ("split-reclaim-1",240,"reclaim"),("split-reclaim-2",240,"reclaim"),
            ("split-publisher-2",240,"publisher"),("split-shared-2",240,"shared")]:
            pinned=pin(mode);time.sleep(.25)
            emit(event="start",label=label,masks=pinned)
            before=sched()
            proc=subprocess.Popen([*args,"160000","256","30000",str(rev),"1"],
                env=env,stdout=subprocess.PIPE,stderr=subprocess.PIPE,text=True)
            start=time.monotonic()+.65
            writes=[]
            end_writes=start
            with cf.ThreadPoolExecutor(1) as pool:
                response=pool.submit(proc.communicate,timeout=90)
                if rate:
                    with contextlib.closing(http.client.HTTPConnection("127.0.0.1",port,timeout=10)) as h:
                        for i in range(round(rate*4.5)):
                            due=start+i/rate
                            time.sleep(max(0,due-time.monotonic()))
                            t=time.monotonic_ns()
                            row=update(i,rev,h);rev=row["active_revision"]
                            writes.append({**row,"wall_us":(time.monotonic_ns()-t)//1000})
                    end_writes=time.monotonic()
                stdout,stderr=response.result()
            assert proc.returncode==0,stderr
            auth=json.loads(stdout)
            assert auth["overall"]["wrong"]==0,auth["overall"]["examples"]
            def p99(k):
                vals=sorted(x[k] for x in writes)
                return vals[math.ceil(len(vals)*.99)-1]/1000 if vals else None
            emit(event="phase",label=label,rate=rate,writes=len(writes),
                 effective_update_rps=round(len(writes)/max(end_writes-start,1e-9),2),
                 edge_sched=sched_summary(before,sched()), 
                 p99_update_ms={k:p99(k) for k in ["wall_us","compile_us","transaction_us","publish_us"]},
                 authorization=auth)
    finally:
        p.terminate()
        p.wait(timeout=5)
