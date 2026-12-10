#!/usr/bin/env python3
"""Disposable MySQL + 2 controls + real BFF + 2 SQLite edges.
Use with a NEW database; produces large synthetic seed/SQLite files in --out."""
import argparse, contextlib, http.cookiejar, json, os, secrets, socket, subprocess, sys, time
from pathlib import Path
import urllib.error, urllib.request
p=argparse.ArgumentParser(description=__doc__)
p.add_argument("--binary",type=Path,required=True)
p.add_argument("--engine-source",type=Path,required=True)
p.add_argument("--backend",type=Path,required=True)
p.add_argument("--driver",type=Path,required=True)
p.add_argument("--out",type=Path,required=True)
p.add_argument("--requests",type=int,default=100_000)
p.add_argument("--unselective",action="store_true",help="unique negated arrays defeat shared-condition pruning")
p.add_argument("--tail-only",action="store_true")
args=p.parse_args()
out=args.out.resolve();out.mkdir(parents=True,exist_ok=True)
B=args.binary.resolve();SOURCE=args.engine_source.resolve();driver=args.driver.resolve()
act="docs:GetReportExport";base="arn:jaco:docs:::bucket/";account="111111111111"
def arn(name):return f"arn:aws:iam::{account}:user/{name}"
def emit(event,**kw):print(json.dumps(dict(event=event,**kw),separators=(",",":")),flush=True)
def encoded(data):return json.dumps(data,separators=(",",":")).encode()
def policy(effect,resource,sid,action=act,cond=None):
    rule=dict(Sid=sid,Effect=effect,Action=action,Resource=base+resource)
    if cond:rule["Condition"]=cond
    return dict(Version="2012-10-17",Statement=rule)
seed=out/"seed.jsonl"
start=time.monotonic()
with seed.open("wb",buffering=1024*1024) as f:
    def row(v):f.write(encoded(v)+b"\n")
    row({"revision":40,"actions":{act:{"resource_types":{"object":base+"*"},"required_types":["object"]}}})
    for i in range(900_000):
        row(dict(kind="identity",scope=f"team{i%100:02}",policy=policy("Deny" if i%7==0 else "Allow",f"exact/{i:07}",f"Exact{i:07}")))
    for i in range(100_000):
        pattern="*join*grp-*"+ "*".join(f"{i:08}")+"*-owner*prod??"
        cond={"NumericGreaterThan":{"score":0},"StringLike":{"tag":pattern},
              "StringNotEquals":{"mode":"${aws:PrincipalTag/"+("keep" if i==99999 else "skip")+"}"}}
        if args.unselective:
            # Same dynamic operand as the optimizable dataset but now each
            # negated value-array differs, removing the useful common gate.
            cond["StringNotEquals"]["mode"]=[cond["StringNotEquals"]["mode"],f"literal-{i}"]
            cond["StringLike"]["tag"]="*join*grp-*owner*prod??"
        row(dict(kind="identity",scope="wide",policy=policy("Deny","*projects*finance*/*.csv",f"Wide{i:08}",
            "docs:*Get*Report*Export*",cond)))
emit("synthetic_seed",statements=1_000_000,exact=900_000,wide=100_000,unselective=args.unselective,seconds=round(time.monotonic()-start,3))
def token():return secrets.token_hex(24)
admin,sync,check,local,pw=[token() for _ in range(5)]
env={**os.environ,"POLICY_CLUSTER_ID":"portal-scale-"+token()[:12],"POLICY_ADMIN_TOKEN":admin,"POLICY_SYNC_TOKEN":sync,
    "IAM_CHECK_TOKEN":check,"IAM_ADMIN_TOKEN":local,"IAM_EXPLAIN_TOKEN":token(),"IAM_WORKERS":"6",
    "IAM_REQUIRE_LOCAL_IDENTITY":"1","IAM_BENCH_PHASES":"1","POLICY_AUTH_MODE":"async",
    "POLICY_ALLOW_INSECURE_LOOPBACK":"1","POLICY_CONTROL_NOTIFY":"binlog","POLICY_TARGET_NODES":"scale-a,scale-b"}
cpus=sorted(os.sched_getaffinity(0))
cpu_srv=cpus[:6];cpu_client=cpus[6:9] or cpus[:]
def affinity(ids):return ["taskset","-c",",".join(map(str,ids))]
ports=[]
for _ in range(5):
    with socket.socket() as s:s.bind(("127.0.0.1",0));ports.append(s.getsockname()[1])
a,b,ap,e1,e2=ports
def url(port):return f"http://127.0.0.1:{port}"
opener=urllib.request.build_opener(urllib.request.ProxyHandler({}))
login_opener=urllib.request.build_opener(urllib.request.ProxyHandler({}),
    urllib.request.HTTPCookieProcessor(http.cookiejar.CookieJar()))
def call(port,path,auth=None,body=None,portal=False,timeout=12):
    headers={"Accept":"application/json"}
    if auth:headers["Authorization"]="Bearer "+auth
    if portal:headers["Origin"]=url(ap)
    if body is not None:headers["Content-Type"]="application/json"
    req=urllib.request.Request(url(port)+path,encoded(body) if body is not None else None,headers)
    try:r=(login_opener if portal else opener).open(req,timeout=timeout)
    except urllib.error.HTTPError as exc:r=exc
    with r:
        raw=r.read()
        try:v=json.loads(raw)
        except ValueError:v=raw[:300].decode(errors="replace")
        return r.code,v
def poll(fn,what,seconds=240):
    end=time.monotonic()+seconds
    last=None
    while time.monotonic()<end:
        try:
            got=fn()
            if got:return got
        except (OSError,ValueError) as e:last=e
        time.sleep(.06)
    raise AssertionError((what,last))
def start_proc(stack,name,cmd,**env2):
    with (out/(name+".log")).open("w") as f:
        process=subprocess.Popen([str(x) for x in cmd],env={**env,**env2},stdout=f,stderr=f)
    def stop():
        if process.poll() is not None:return
        process.terminate()
        try:process.wait(timeout=4)
        except subprocess.TimeoutExpired:process.kill();process.wait()
    stack.callback(stop)
    return process
def put(kind,id,value):return dict(op="put",kind=kind,id=id,value=value)
def graph():
    for i in range(500):yield put("role",f"r{i:03}",dict(policy_scopes=[f"team{i%100:02}"]))
    yield put("role","r-hot",dict(policy_scopes=[f"team{i:02}" for i in range(100)]+["wide"]))
    for i in range(5000):
        yield put("group",f"g{i:04}",dict(roles=[f"r{i%500:03}"]+([f"r{(i+17)%500:03}"] if i%2 else [])))
    yield put("group","g-hot",dict(roles=["r-hot"]))
    for i in range(50_000):yield put("user",arn(f"u{i:06}"),dict(account=account,groups=[f"g{i%5000:04}"]))
    yield put("user",arn("u-hot"),dict(account=account,groups=["g-hot"]))
def publish(rev,operations):
    code,v=call(ap,"/api/changes",body=dict(expected_revision=rev,operation_id=token(),identity_changes=operations),portal=True,timeout=90)
    assert code==200 and v["revision"]==rev+1,(code,v)
    return v["revision"]
def edge_ready(port,revision):
    code,v=call(port,"/ready",auth=check)
    return v if code==200 and v["revision"]==revision else None
def decision(port,rev,who,resource,wanted):
    code,v=call(port,"/v1/iam/check-user",auth=check,body=dict(action=act,revision_floor=rev,
       caller=dict(kind="user",account=account,id=arn(who)),
       checks=[dict(action=act,resource=base+resource,resource_type="object",resource_account=account)]))
    assert code==200 and (v["revision"],v["decision"])==(rev,wanted),(code,v,wanted)
    return v
def target_release(rev):
    code,v=call(ap,f"/api/releases/{rev}",portal=True)
    return v if code==200 and v["status"]=="applied" and v["applied_count"]==2 else None

with contextlib.ExitStack() as stack:
    emit("affinity",server=cpu_srv,client=cpu_client)
    ts=time.monotonic()
    start_proc(stack,"control-a",[B,"policy-control",f"127.0.0.1:{a}",seed],POLICY_BINLOG_SERVER_ID="84321")
    poll(lambda:call(a,"/v1/head",auth=sync)[0]==200,"A ready")
    emit("mysql_bootstrap",seconds=round(time.monotonic()-ts,3))
    start_proc(stack,"control-b",[B,"policy-control",f"127.0.0.1:{b}"],POLICY_BINLOG_SERVER_ID="84322")
    poll(lambda:call(b,"/v1/sync-status",auth=sync)[1].get("stream_connected"),"B binlog")
    start_proc(stack,"portal-api",["node",args.backend.resolve()],POLICY_CONTROL_URL=url(a),PORTAL_HOST="127.0.0.1",
        PORTAL_PORT=str(ap),PORTAL_ORIGIN=url(ap),PORTAL_PASSWORD=pw,PORTAL_UPSTREAM_TIMEOUT_MS="60000")
    poll(lambda:call(ap,"/api/session",portal=True)[0]==200,"portal ready")
    assert call(ap,"/api/login",body=dict(password=pw),portal=True)[0]==200
    rev=40;changes=list(graph());ts=time.monotonic()
    for i in range(0,len(changes),1000):rev=publish(rev,changes[i:i+1000])
    emit("graph_via_portal_bff",revision=rev,operations=len(changes),batches=(len(changes)+999)//1000,seconds=round(time.monotonic()-ts,3),
         users=50001,groups=5001,roles=501)
    ts=time.monotonic()
    ps=[]
    for label,endpoint in [("scale-a",e1),("scale-b",e2)]:
        # Both edges deliberately connect B; all setup and live writes came via A.
        ps.append(start_proc(stack,label,[*affinity(cpu_srv),sys.executable,SOURCE/"edge/policy_edge.py",B,
            out/(label+".sqlite"),f"127.0.0.1:{endpoint}"],POLICY_NODE_ID=label,POLICY_CONTROL_URL=url(b)))
    for label,endpoint in [("scale-a",e1),("scale-b",e2)]:
        ready=poll(lambda:edge_ready(endpoint,rev),label+" full snapshot")
        assert ready["statements"]==1_000_000 and ready["identity"]==dict(users=50001,groups=5001,roles=501),ready
        emit("replica_full",node=label,statements=ready["statements"],identity=ready["identity"],
            revision=rev,observed_seconds=round(time.monotonic()-ts,3),sqlite_bytes=(out/(label+".sqlite")).stat().st_size)
    assert poll(lambda:target_release(rev),"both edges ACK")
    for endpoint in (e1,e2):
        decision(endpoint,rev,"u-hot","exact/0000001","allow")
        decision(endpoint,rev,"u-hot","exact/0000007","explicit_deny")
        decision(endpoint,rev,"u000000","exact/0000001","implicit_deny")
    prev=rev
    rev=publish(rev,[put("user",arn("u-hot"),dict(account=account,groups=[]))])
    assert poll(lambda:target_release(rev),"large revoke")
    for endpoint in (e1,e2):
        decision(endpoint,rev,"u-hot","exact/0000001","implicit_deny")
        decision(endpoint,rev,"u000001","exact/0000001","allow")
    rev=publish(rev,[put("user",arn("u-hot"),dict(account=account,groups=["g-hot"]))])
    assert poll(lambda:target_release(rev),"large restore")
    decision(e2,rev,"u-hot","exact/0000001","allow")
    emit("scale_revocation",initial=prev,revoked=prev+1,restored=rev,unrelated_unchanged=True)
    # Test initial page vs known existing exact detail. Do not benchmark
    # browsing a million rows with an unbounded GET.
    for path in ("/api/policies?limit=50","/api/identities?kind=user&limit=50","/api/identities?kind=user&id="+arn("u-hot")):
        elapsed=[]
        for i in range(40):
            ts=time.monotonic();code,v=call(ap,path,portal=True);elapsed.append((time.monotonic()-ts)*1000)
            assert code==200 and (len(v["items"])==1 if "id=" in path else len(v["items"])==50), (code,v)
        elapsed.sort()
        emit("catalog_api",path=path.replace(arn("u-hot"),"<test-user>"),samples=len(elapsed),
             p50_ms=round(elapsed[19],3),max_ms=round(elapsed[-1],3))
    planned=[("warm","normal",4000,64,12000,0),
      ("many-64","normal",args.requests,64,12000,0),("many-256","normal",args.requests,256,30000,0),
      ("hot-exact","hot-exact",args.requests,64,12000,0),
      ("hot-wide-1","hot-scan",24,1,0,0),("hot-wide-8","hot-scan",48,8,0,0),
      ("hot-mixed","mixed",args.requests,64,12000,0),
      ("hot-wide-profile","hot-scan",12,1,0,1)]
    if args.tail_only:planned=[r for r in planned if r[0] in {"warm","hot-wide-1","hot-wide-8","hot-mixed","hot-wide-profile"}]
    failures=[]
    for label,mode,n,conn,rate,profile in planned:
        r=subprocess.run([*affinity(cpu_client),driver,str(e2),mode,str(n),str(conn),str(rate),str(rev),str(profile)],
            env=env,capture_output=True,text=True,timeout=240)
        if r.returncode:
            emit("driver_failed",label=label,stderr=r.stderr[-3500:]);failures.append(label);continue
        v=json.loads(r.stdout)
        emit("perf",label=label,**v)
        if v["overall"]["wrong"] or v["sent"]!=n:failures.append(label)
    assert not failures,failures
