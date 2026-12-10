#!/usr/bin/env python3
"""Real two-control/two-edge storm experiment, against a disposable MySQL database."""
from pathlib import Path
import argparse,bisect,collections,concurrent.futures,contextlib,http.client,json,math,os,re,secrets,socket,subprocess,sys,threading,time
p=argparse.ArgumentParser(description=__doc__)
p.add_argument("--engine",type=Path,required=True,help="engine source directory")
p.add_argument("--binary",type=Path,required=True)
p.add_argument("--driver",type=Path,required=True)
p.add_argument("--seed",type=Path,required=True,help="selective million-rule dataset from verify_scale.py")
p.add_argument("--out",type=Path,required=True)
p.add_argument("--requests",type=int,default=100000)
p.add_argument("--auth-rps",type=int,default=12000)
p.add_argument("--auth-connections",type=int,default=64)
p.add_argument("--quick-high",action="store_true",help="quiet plus 240 single-writer and bounded micro-batch A/B")
p.add_argument("--only-contention",action="store_true")
a=p.parse_args()
out=a.out.resolve();out.mkdir(parents=True,exist_ok=True)
runner=a.engine.resolve()/"edge/policy_edge.py";probe=Path(__file__).resolve().with_name("edge_probe.py")
auth,check,sync,local=(secrets.token_hex(24) for _ in range(4))
e={**os.environ,"POLICY_CLUSTER_ID":"churn-"+secrets.token_hex(8),"POLICY_ADMIN_TOKEN":auth,
   "POLICY_SYNC_TOKEN":sync,"IAM_CHECK_TOKEN":check,"IAM_ADMIN_TOKEN":local,"IAM_EXPLAIN_TOKEN":secrets.token_hex(24),
   "IAM_WORKERS":"5","IAM_BENCH_PHASES":"1","IAM_REQUIRE_LOCAL_IDENTITY":"1","POLICY_AUTH_MODE":"async","POLICY_CONTROL_NOTIFY":"binlog",
   "POLICY_TARGET_NODES":"edge-a,edge-b","POLICY_ALLOW_INSECURE_LOOPBACK":"1"}
cpu=sorted(os.sched_getaffinity(0))
assert len(cpu)>=9
front,back,driver=cpu[:5],cpu[5:7],cpu[7:9]
def process_table():
    rows={}
    for p in Path("/proc").iterdir():
        if not p.name.isdecimal():continue
        try:
            status=dict(line.split(":",1) for line in (p/"status").read_text().splitlines() if ":" in line)
            rows[int(p.name)]=(int(status["PPid"]),status["Name"].strip())
        except (OSError,KeyError):pass
    return rows
def place_tree(pid, mask, table=None):
    if table is None:table=process_table()
    for t in Path(f"/proc/{pid}/task").iterdir():
        try:os.sched_setaffinity(int(t.name),mask)
        except ProcessLookupError:pass
    for child,(parent,_) in table.items():
        if parent==pid:place_tree(child,mask,table)
def pid_threads(pid):
    return [(int(t.name),(t/"comm").read_text().strip()) for t in Path(f"/proc/{pid}/task").iterdir()]

def affinity(ids):return ["taskset","-c",",".join(map(str,ids))]
def port():
    with socket.socket() as s:s.bind(("127.0.0.1",0));return s.getsockname()[1]
ca,cb,ea,eb=[port() for _ in range(4)]
acc="111111111111";act="docs:GetReportExport";base="arn:jaco:docs:::bucket/"
def arn(i):return f"arn:aws:iam::{acc}:user/{i}"
def ns():return time.monotonic_ns()
def emit(event,**kw):print(json.dumps(dict(event=event,**kw),separators=(",",":")),flush=True)
def call(port,path,token,body=None):
    with contextlib.closing(http.client.HTTPConnection("127.0.0.1",port,timeout=12)) as c:
        h={"Authorization":"Bearer "+token}
        data=None
        if body is not None:h["Content-Type"]="application/json";data=json.dumps(body,separators=(",",":"))
        c.request("GET" if data is None else "POST",path,data,h)
        r=c.getresponse();b=r.read()
        return r.status,json.loads(b) if b else {}
def poll(fn,what,seconds=240,interval=.03):
    end=time.monotonic()+seconds;last=None
    while time.monotonic()<end:
        try:
            v=fn()
            if v:return v
        except (OSError,http.client.HTTPException,ValueError) as err:last=err
        time.sleep(interval)
    raise AssertionError((what,last))
def start(stack,name,cmd,**options):
    with (out/f"{name}.log").open("w") as f:t=subprocess.Popen([str(x) for x in cmd],env={**e,**options},stdout=f,stderr=f)
    def close():
        if t.poll() is None:
            t.terminate()
            try:t.wait(timeout=6)
            except subprocess.TimeoutExpired:t.kill();t.wait()
    stack.callback(close)
    return t
def head(port=ca):
    c,v=call(port,"/v1/head",sync)
    assert c==200,(c,v)
    return v["revision"]
def change(revision,id,rules,ident=None):
    return call(ca,"/v1/changes",auth,dict(expected_revision=revision,operation_id=id,changes=rules,identity_changes=ident or []))
def assignment(kind,id,value):return dict(op="put",kind=kind,id=id,value=value)
def current(port,target):
    c,v=call(port,"/ready",check)
    return v if c==200 and v["revision"]>=target else None
def applied(rev):
    c,v=call(ca,f"/v1/releases/{rev}",auth)
    return v if c==200 and v["applied_count"]==2 else None
def rule(i,offset=0,flip=0):
    return dict(op="put",id=f"churn-{i%2048:04}",kind="identity",scope="team00",
               policy={"Version":"2012-10-17","Statement":{"Effect":"Deny" if (i+flip)%2 else "Allow",
               "Sid":f"R{i+offset}","Action":act,"Resource":base+f"churn/item-{i%2048:04}"}})
def probe_decision(port,rev,i):
    code,v=call(port,"/v1/iam/check-user",check,dict(action=act,revision_floor=rev,
        caller=dict(kind="user",account=acc,id=arn("u000000")),
        checks=[dict(action=act,resource=base+f"churn/item-{i%2048:04}",resource_type="object",resource_account=acc)]))
    assert code==200 and v["revision"]>=rev,(code,v,rev)
    return v["revision"],v["decision"]
def oracle(port,rev,i,want):
    got=probe_decision(port,rev,i)
    assert got==(rev,want),(got,rev,want)
def profile_probe(port,rev):
    body=dict(action=act,revision_floor=rev,caller=dict(kind="user",account=acc,id=arn("u000001")),
        checks=[dict(action=act,resource=base+"exact/0000001",resource_type="object",resource_account=acc)])
    with contextlib.closing(http.client.HTTPConnection("127.0.0.1",port,timeout=12)) as c:
        t=ns()
        c.request("POST","/v1/iam/single-profile-user",json.dumps(body),
                  {"Authorization":"Bearer "+check,"Content-Type":"application/json"})
        r=c.getresponse();data=json.loads(r.read());took=(ns()-t)/1000
        assert r.status==200 and data["decision"]=="allow",(r.status,data)
        q=[int(n)/1000 for n in r.getheader("x-bench-single-ns").split(",")]
        assert len(q)==8,q
        return took,q
def metrics(values):
    v=sorted(x for x in values if x is not None)
    if not v:return None
    return {k:round(v[math.ceil(q*len(v))-1],3) for k,q in [("p50",.5),("p95",.95),("p99",.99),("max",1)]}
def mysql_counters():
    # Optional observational metrics from the same isolated MySQL instance.
    if not a.only_contention:return {}
    import pymysql
    names=("Innodb_row_lock_waits","Innodb_row_lock_time","Innodb_os_log_fsyncs","Innodb_log_writes","Com_commit")
    c=pymysql.connect(host=os.environ.get("POLICY_MYSQL_HOST","127.0.0.1"),port=int(os.environ.get("POLICY_MYSQL_PORT",3306)),
        user=os.environ["POLICY_MYSQL_USER"],password=os.environ.get("POLICY_MYSQL_PASSWORD",""),
        database=os.environ["POLICY_MYSQL_DB"],connect_timeout=3,read_timeout=4)
    try:
        with c.cursor() as q:
            q.execute("SHOW GLOBAL STATUS WHERE Variable_name IN %s",(names,))
            return {key:int(value) for key,value in q.fetchall()}
    finally:c.close()
def timing(node):
    return list(map(json.loads,(out/(node+".timing.jsonl")).read_text().splitlines()))
def writers(origin,epochs,target,size,concurrency,label,initial,flip):
    # Input rate is expressed in changed policy documents, not transactions.
    # Only different binding IDs may be transparently retried in this lab.
    w0=origin+400_000_000
    count=math.floor(epochs*target/size)
    rev=initial
    mu=threading.Lock()
    accepted=[]; failures=[]; codes=collections.Counter()
    def write(j):
        nonlocal rev
        due=w0+round((j*size+size-1)*1e9/target)
        time.sleep(max(0,(due-ns())/1e9))
        at=ns();i=j*size
        rules=[rule(k,initial*10000,flip) for k in range(i,i+size)]
        op=f"{label}-{initial}-{j}"
        for _ in range(12 if a.only_contention else 256):
            with mu:r=rev
            code,v=change(r,op,rules)
            with mu:
                codes[code]+=1
                if code==200:
                    rev=max(rev,v["revision"]);accepted.append(dict(slot=j,revision=v["revision"],due_ns=due,start_ns=at,commit_response_ns=ns()))
                    return
                if code==409:
                    expected=re.fullmatch(r"expected_revision differs from committed revision (\d+)",v.get("error",""))
                    if expected:
                        rev=max(rev,int(expected[1]))
                    else:
                        failures.append((j,code,v));return
                else:
                    failures.append((j,code,v));return
            time.sleep(.001*((j%5)+1))
        with mu:failures.append((j,"retry exhaustion"))
    with concurrent.futures.ThreadPoolExecutor(concurrency) as pool:
        list(pool.map(write,range(count)))
    return rev,accepted,dict(codes),failures,w0

with contextlib.ExitStack() as stack:
    control_a=start(stack,"control-a",[a.binary.resolve(),"policy-control",f"127.0.0.1:{ca}",a.seed.resolve()],POLICY_BINLOG_SERVER_ID="12411")
    rev=poll(lambda:head(),"primary")
    control_b=start(stack,"control-b",[a.binary.resolve(),"policy-control",f"127.0.0.1:{cb}"],POLICY_BINLOG_SERVER_ID="12412")
    poll(lambda:call(cb,"/v1/sync-status",sync)[1].get("stream_connected"),"B binlog")
    graph=[assignment("role","churn-all-teams",dict(policy_scopes=[f"team{i:02}" for i in range(100)])),
           assignment("group","churn-group",dict(roles=["churn-all-teams"]))]
    # Ordinary request origin/per-user graph from the prior benchmark. All
    # users keep their team-only scopes to exercise expected miss decisions.
    graph=[assignment("role",f"r{i:03}",dict(policy_scopes=[f"team{i%100:02}"])) for i in range(500)]+[
      assignment("group",f"g{i:04}",dict(roles=[f"r{i%500:03}"]+([f"r{(i+17)%500:03}"] if i%2 else []))) for i in range(5000)]+[
      assignment("user",arn(f"u{i:06}"),dict(account=acc,groups=[f"g{i%5000:04}"])) for i in range(50_000)]
    for i in range(0,len(graph),1500):
        code,v=change(rev,f"graph-{i}",[],graph[i:i+1500]);assert code==200,(code,v);rev=v["revision"]
    # Warm all changed binding IDs as pages, so every comparison replaces
    # existing documents with equal-size shapes rather than changing RSS.
    for i in range(0,2048,256):
        code,v=change(rev,f"heat-{i}",[rule(k) for k in range(i,i+256)]);assert code==200,(code,v);rev=v["revision"]
    edges={}
    for node,portn in (("edge-a",ea),("edge-b",eb)):
        edges[node]=start(stack,node,[*affinity(front),sys.executable,probe,runner,a.binary.resolve(),out/f"{node}.sqlite",f"127.0.0.1:{portn}"],
          POLICY_NODE_ID=node,POLICY_CONTROL_URL=f"http://127.0.0.1:{cb}",CHURN_EDGE_TIMINGS=str(out/f"{node}.timing.jsonl"))
    for portn in (ea,eb):
        got=poll(lambda:current(portn,rev),"edge ready");assert got["statements"]==1_002_048,got
    poll(lambda:applied(rev),"both ACKs")
    emit("setup",revision=rev,base_rules=1000000,worker_rules=2048,users=50000,groups=5000,roles=500,
         auth_cpu=front,background_cpu=back,client_cpu=driver)

    # Real concurrent submissions sharing a single expected_revision; do not
    # auto-merge policy changes. Explicit conflicts must not become overwrites.
    with concurrent.futures.ThreadPoolExecutor(24) as pool:
        barrier=threading.Barrier(24)
        def one(i):
            barrier.wait()
            return change(rev,f"same-head-{i}",[rule(2000+i,123)])
        r=list(pool.map(one,range(24)))
    codes=collections.Counter(code for code,v in r)
    assert codes[200]==1 and codes[409]==23,r
    rev+=1
    poll(lambda:applied(rev),"conflict winner ACK")
    emit("same_revision_concurrency",clients=24,codes=dict(codes),revision=rev)

    procs=process_table()
    edge_pid=next(p for p,(parent,name) in procs.items() if parent==edges["edge-b"].pid and name=="iam-gateway")
    mysql_pid=next(p for p,(_,name) in procs.items() if name=="mysqld")
    def layout(mode):
        external=back if mode!="shared" else front
        for pid in [mysql_pid,control_a.pid,control_b.pid,edges["edge-a"].pid]:
            place_tree(pid,external)
        place_tree(edges["edge-b"].pid,external,{})
        for tid,name in pid_threads(edge_pid):
            os.sched_setaffinity(tid,back if mode=="isolated" and name in {"iam-publisher","iam-retire"} else front)
        ours=os.getpid()
        place_tree(ours,external,{})
        return {str(tid)+":"+name: sorted(os.sched_getaffinity(tid)) for tid,name in pid_threads(edge_pid)}
    # Guarantee the existing blocking publisher is labeled and warmed before pinning.
    code,v=change(rev,"warm-publisher",[rule(0,999)]);assert code==200,v;rev=v["revision"]
    poll(lambda:applied(rev),"warm publisher ACK")
    assert "iam-publisher" in {name for _,name in pid_threads(edge_pid)}
    rng_plan=[
       ("quiet-shared",0,4,1,"shared"),
       ("shared-1",240,4,1,"shared"),
       ("external-1",240,4,1,"external"),
       ("isolated-1",240,4,1,"isolated"),
       ("isolated-2",240,4,1,"isolated"),
       ("external-2",240,4,1,"external"),
       ("shared-2",240,4,1,"shared"),
       ("quiet-isolated",0,4,1,"isolated"),
       ("single-shared",120,1,1,"shared"),
       ("single-isolated",120,1,1,"isolated"),
    ]
    bench=[*affinity(driver),a.driver.resolve(),str(eb),"normal"]
    state={i:"explicit_deny" if i%2 else "allow" for i in range(2048)}
    # Pre-warm runtime before comparable phases.
    w=subprocess.run([*bench,"12000",str(a.auth_connections),str(a.auth_rps),str(rev),"0"],env=e,capture_output=True,text=True,check=True)
    assert json.loads(w.stdout)["overall"]["wrong"]==0,w.stdout
    for phase_no,(label,rate,size,concurrency,mode) in enumerate(rng_plan):
        thread_mask_before=layout(mode)
        time.sleep(.35)
        emit("start",label=label,layout=mode,masks=thread_mask_before)
        before=rev
        counters0=mysql_counters()
        origin=ns()
        t=subprocess.Popen([str(x) for x in [*bench,str(a.requests),str(a.auth_connections),str(a.auth_rps),str(before),"1"]],
          env=e,text=True,stdout=subprocess.PIPE,stderr=subprocess.PIPE)
        flip=phase_no%2 if rate else 0
        samples=[];phase_probes=[];stop_probes=threading.Event()
        def probe_task():
            if not rate:return
            j=0
            while not stop_probes.is_set():
                slot=[0,1,8,31,127,255,511,777][j%8];j+=1
                samples.append((slot,*probe_decision(eb,before,slot)))
                phase_probes.append(profile_probe(eb,before))
                stop_probes.wait(.045)
        def collect_driver():
            data=t.communicate(timeout=180)
            return data,ns()
        with concurrent.futures.ThreadPoolExecutor(2) as pool:
            r=pool.submit(probe_task)
            completion=pool.submit(collect_driver)
            try:
                if rate:
                    rev,entries,codes,failed,w0=writers(origin,max(1,a.requests/a.auth_rps-.7),rate,size,concurrency,label,before,flip)
                else:entries=[];codes={};failed=[];w0=origin
                (response,stderr),auth_finished_ns=completion.result()
            finally:
                stop_probes.set()
            r.result()
        thread_mask_after={str(tid)+":"+name:sorted(os.sched_getaffinity(tid)) for tid,name in pid_threads(edge_pid)}
        checked_updates=0
        new_trace={}
        for row in sorted(entries,key=lambda r:r["revision"]):
            for i in range(row["slot"]*size,(row["slot"]+1)*size):
                slot=i%2048
                val="explicit_deny" if (i+flip)%2 else "allow"
                new_trace.setdefault(slot,[]).append((row["revision"],val))
        for slot,observed,actual in samples:
            expected=state[slot]
            for ch,val in new_trace.get(slot,[]):
                if ch<=observed:expected=val
            assert actual==expected,(slot,observed,actual,expected)
            checked_updates+=1
        for slot,history in new_trace.items():state[slot]=history[-1][1]
        tail_start=max((x["commit_response_ns"] for x in entries),default=origin)
        # Capture both node active and eventual ACK. Do not mark a skipped
        # transaction active just because some later requests succeeded.
        if entries:
            poll(lambda:applied(rev),"complete publish ACK",seconds=120)
        assert t.returncode==0,stderr
        load=json.loads(response)
        assert load["overall"]["wrong"]==0,load["overall"]["examples"]
        if failed and not (concurrency>1 and all(len(r)==2 and r[1]=="retry exhaustion" for r in failed)):
            raise AssertionError(failed[:6])
        if rate:assert len(entries)+len(failed)==math.floor(max(1,a.requests/a.auth_rps-.7)*rate/size)
        assert rev==before+len(entries)
        if entries:
            # Every revision was separately confirmed on both nodes, and
            # final actual policies reflect each batch's independent writes.
            for portn in (ea,eb):
                accepted_slots=sorted(new_trace)
                for slot in {accepted_slots[0],accepted_slots[len(accepted_slots)//2],accepted_slots[-1]}:
                    oracle(portn,rev,slot,state[slot])
        seq={i["revision"]:i for i in entries}
        nd={}
        for labeln in ("edge-a","edge-b"):
            if entries:poll(lambda:sum(1 for r in timing(labeln) if r["stage"]=="ack" and r["revision"] in seq)==len(entries),"edge timing")
            rows=[x for x in timing(labeln) if x["revision"] in seq]
            by={k:{r["revision"]:r for r in rows if r["stage"]==k} for k in ("apply","ack","fetch")}
            assert all(len(m)==len(entries) for m in by.values()),(label,labeln,{k:len(v) for k,v in by.items()},len(entries))
            active=[r["done_ns"] for r in by["apply"].values()];active.sort()
            lag=[r["revision"]-before-bisect.bisect_right(active,r["commit_response_ns"]) for r in entries]
            nd[labeln]=dict(
                max_lag_at_commit_response=max([0]+lag),
                response_to_active_ms=metrics(max(0,(r["done_ns"]-seq[revn]["commit_response_ns"])/1e6) for revn,r in by["apply"].items()),
                offered_to_active_ms=metrics((r["done_ns"]-seq[revn]["due_ns"])/1e6 for revn,r in by["apply"].items()),
                response_to_ack_ms=metrics(max(0,(r["done_ns"]-seq[revn]["commit_response_ns"])/1e6) for revn,r in by["ack"].items()),
                apply_ms=metrics((r["done_ns"]-r["started_ns"])/1e6 for r in by["apply"].values()),
                sqlite_commit_ms=metrics(r["transaction_us"]/1000 for r in by["apply"].values() if r["transaction_us"] is not None),
                compile_ms=metrics(r["compile_us"]/1000 for r in by["apply"].values() if r["compile_us"] is not None),
                publish_ms=metrics(r["publish_us"]/1000 for r in by["apply"].values() if r["publish_us"] is not None),
                ack_http_ms=metrics((r["done_ns"]-r["started_ns"])/1e6 for r in by["ack"].values()),
                fetch_wait_ms=metrics((r["done_ns"]-r["started_ns"])/1e6 for r in by["fetch"].values()),
                final_ack_after_last_response_ms=round(max(0,(max((r["done_ns"] for r in by["ack"].values()),default=tail_start)-tail_start)/1e6),3))
        counters1=mysql_counters()
        counter_delta={k:counters1[k]-counters0[k] for k in counters0.keys() & counters1.keys()}
        emit("phase",label=label,layout=mode,mask_before=thread_mask_before,mask_after=thread_mask_after,mysql_counter_delta=counter_delta,revisions=[before,rev],target_change_per_s=rate,batch=size,publish_threads=concurrency,
             committed_revisions=len(entries),logical_changes=len(entries)*size,attempt_codes=codes,actual_changing_resource_probes=checked_updates,
             retry_exhausted=len(failed),commit_responses_during_auth=sum(r["commit_response_ns"]<=auth_finished_ns for r in entries),
             achieved_changes_per_s=round(len(entries)*size/max((tail_start-w0)/1e9,.000001),2),
             submit_to_commit_ms=metrics((r["commit_response_ns"]-r["start_ns"])/1e6 for r in entries),
             offered_to_commit_ms=metrics((r["commit_response_ns"]-r["due_ns"])/1e6 for r in entries),
             nodes=nd,edge_authorization_probe_us={"http":metrics(v[0] for v in phase_probes),"server_measured":metrics(sum(v[1]) for v in phase_probes),"prepare_index_eval":metrics(sum(v[1][4:7]) for v in phase_probes)},authorization=load)
        (out/f"{label}-writes.json").write_text(json.dumps(entries,separators=(",",":")))
