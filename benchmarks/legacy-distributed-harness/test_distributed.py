#!/usr/bin/env python3
"""Genuine MySQL + two independent SQLite Policy caches. No mock database."""
import contextlib,errno,http.client,http.server,json,os,secrets,socket,subprocess,sys,tempfile,threading,time
from pathlib import Path
from concurrent.futures import ThreadPoolExecutor
from gateway_reference import call,check,check_async

BINARY=Path(sys.argv[1]).resolve()
EDGE=Path(__file__).resolve().parents[1]/"edge"/"policy_edge.py"
ROOT=Path(sys.argv[2]).resolve()
ROOT.mkdir(parents=True,exist_ok=True)
CLUSTER="policy-test-"+secrets.token_hex(4)
ASYNC=os.environ.get("POLICY_CI_MODE")=="async"
ADMIN,SYNC,CHECK,LOCAL,EXPLAIN,HEAD=(secrets.token_hex(24) for _ in range(6))
A="111111111111"; ACT="docs:Get"; RES="arn:jaco:docs:::bucket/"
BASE={**os.environ,"POLICY_CLUSTER_ID":CLUSTER,"POLICY_ADMIN_TOKEN":ADMIN,
      "POLICY_SYNC_TOKEN":SYNC,"POLICY_HEAD_TOKEN":HEAD,"IAM_CHECK_TOKEN":CHECK,"IAM_ADMIN_TOKEN":LOCAL,
      "IAM_EXPLAIN_TOKEN":EXPLAIN,"IAM_WORKERS":"2","POLICY_AUTH_MODE":"async" if ASYNC else "strict","POLICY_ALLOW_INSECURE_LOOPBACK":"1"}
if ASYNC:
    BASE["POLICY_TARGET_NODES"]="a,b"
    BASE["POLICY_NODE_STALE_SECONDS"]="4"
def emit(case,**values):
    print(json.dumps({"case":case,**values},separators=(",",":")),flush=True)
def address():
    with socket.socket() as s:
        s.bind(("127.0.0.1",0))
        return f"127.0.0.1:{s.getsockname()[1]}"
def url(a):return f"http://{a}"
def stmt(effect,resource,sid):
    return dict(Version="2012-10-17",Statement=dict(Sid=sid,Effect=effect,Action=ACT,Resource=resource))
def put(key,pol,scope="alice",kind="identity"):
    return dict(op="put",id=key,scope=scope,kind=kind,policy=pol)
def query(name="protected",user="alice"):
    return dict(action=ACT,caller=dict(kind="user",account=A,id=f"arn:aws:iam::{A}:user/{user}",identity_scopes=[user]),
        checks=[dict(action=ACT,resource=RES+name,resource_type="object",resource_account=A)])
def await_value(f,predicate,context,timeout=15):
    until=time.monotonic()+timeout
    last=None
    while time.monotonic()<until:
        try:
            last=f()
            if predicate(last):return last
        except (OSError,ValueError):pass
        time.sleep(.03)
    raise AssertionError((context,last))

seed=ROOT/"seed.jsonl"
seed.write_text("\n".join(map(json.dumps,[
    dict(revision=40,actions={ACT:dict(resource_types={"object":RES+"*"},required_types=["object"])}),
    dict(kind="identity",scope="alice",policy=stmt("Allow",RES+"protected","OriginalGrant")),
    dict(kind="identity",scope="alice",policy=stmt("Allow",RES+"health","HealthGrant")),
    dict(kind="identity",scope="bob",policy=stmt("Allow",RES+"protected","BobGrant")),
]))+"\n")
procs=[]
logs=[]
def launch(name,args,**env):
    f=(ROOT/f"{name}.log").open("ab")
    logs.append(f)
    p=subprocess.Popen(args,env={**BASE,**env},stdout=f,stderr=f)
    procs.append(p)
    return p
def stop(p):
    if p.poll() is None:
        p.terminate()
        try:p.wait(timeout=12)
        except subprocess.TimeoutExpired:p.kill();p.wait(timeout=3)
class Wire(http.server.ThreadingHTTPServer):
    daemon_threads=True
    def __init__(self,upstream):
        super().__init__(("127.0.0.1",0),WireHandler)
        self.upstream=upstream
        self.offline=threading.Event()
        self.events_offline=threading.Event()
        self.online_url=f"http://127.0.0.1:{self.server_port}"
        threading.Thread(target=self.serve_forever,daemon=True).start()
class WireHandler(http.server.BaseHTTPRequestHandler):
    def log_message(self,*args):pass
    def link_down(self):
        return self.server.offline.is_set() or (self.path.startswith("/v1/events") and self.server.events_offline.is_set())
    def forward(self):
        if self.link_down():
            self.send_error(503,"partitioned")
            return
        n=int(self.headers.get("Content-Length","0"))
        body=self.rfile.read(n) if n else None
        headers={k:self.headers[k] for k in ("Authorization","Content-Type") if k in self.headers}
        try:
            with contextlib.closing(http.client.HTTPConnection(self.server.upstream,timeout=27)) as c:
                c.request(self.command,self.path,body,headers)
                r=c.getresponse()
                data=r.read()
                if self.link_down():
                    self.send_error(503,"partitioned in flight")
                    return
                self.send_response(r.status)
                self.send_header("Content-Type",r.headers.get("Content-Type","application/json"))
                self.send_header("Content-Length",str(len(data)))
                for header in ("x-policy-cluster-id","x-policy-seed-revision","cache-control"):
                    if r.getheader(header) is not None:self.send_header(header,r.getheader(header))
                self.end_headers()
                self.wfile.write(data)
        except OSError:
            try:self.send_error(503,"upstream unavailable")
            except OSError:pass
    do_GET=do_POST=forward

cpaddr=address(); cp_url=url(cpaddr); cp2addr=address(); cp2url=url(cp2addr)
edge_a=address(); edge_b=address(); edge_c=address()
def cp_start(with_seed,name,addr=cpaddr,**env):
    env.setdefault("POLICY_BINLOG_SERVER_ID",str(100000+int(addr.split(":")[-1])))
    p=launch(name,[BINARY,"policy-control",addr]+([seed] if with_seed else []),**env)
    await_value(lambda:call(url(addr),"/v1/head",SYNC),lambda r:r[0]==200,name)
    return p
def start_edge(name,addr,control,db):
    return launch("edge-"+name,[sys.executable,EDGE,BINARY,db,addr],POLICY_NODE_ID=name,
        POLICY_CONTROL_URL=control)
def ready(a,r):
    t=await_value(lambda:call(url(a),"/ready",CHECK),
        lambda v:v[0]==200 and v[1].get("revision")==r, f"{a} ready revision {r}")
    assert t[1].get("requires_revision_floor") is (not ASYNC),t
    assert t[1].get("authorization_mode")==("async" if ASYNC else "strict"),t
    return t[1]
def post(rev,op,changes):
    return call(cp_url,"/v1/changes",ADMIN,dict(expected_revision=rev,operation_id=op,changes=changes))
def assert_query(addr,name,floor,wanted,status=200):
    q=dict(query(name),revision_floor=floor)
    r=call(url(addr),"/v1/iam/check",CHECK,q)
    assert r[0]==status and r[1].get("decision")==wanted,r
    return r
def guarded(targets,want,status=200,**kwargs):
    result=check(cp_url,CLUSTER,HEAD,[url(v) for v in targets],CHECK,query(),**kwargs)
    assert result[0]==status and (want is None or result[1].get("decision")==want),result
    return result

def async_suite(c,c2,wire):
    a=start_edge("a",edge_a,cp_url,ROOT/"a.sqlite")
    b=start_edge("b",edge_b,wire.online_url,ROOT/"b.sqlite")
    ready(edge_a,40);ready(edge_b,40)
    def release(rev,base=cp_url,token=ADMIN):
        return call(base,f"/v1/releases/{rev}",token)
    def vote(a,user,decision):
        code,body=check_async([url(a)],CHECK,query(user=user))
        assert code==200 and body.get("decision")==decision,(code,body,user)
        return body["revision"]
    def want_release(rev,status,n,base=cp_url):
        return await_value(lambda:release(rev,base),lambda r:r[0]==200 and r[1].get("status")==status
            and r[1].get("applied_count")==n,f"release {rev} {status} {n}")[1]
    def nodes():
        code,body=call(cp_url,"/v1/nodes",ADMIN)
        return code,{x["node_id"]:x for x in body.get("nodes",[])}
    def node_status(n,state,reported):
        return await_value(nodes,lambda r:r[0]==200 and r[1].get(n,{}).get("sync_status")==state
            and r[1][n].get("last_reported_revision")==reported,f"node {n} {state} at {reported}")[1][n]
    assert node_status("b","in_sync",40)["last_seen_at"]
    await_value(nodes,lambda z:z[0]==200 and z[1]["b"].get("last_ack_revision")==40,"initial b ACK")
    await_value(lambda:release(41),lambda r:r[0]==404,"release not committed")
    assert release(41,token=SYNC)[0] in (401,403)
    assert vote(edge_a,"alice","allow")==40
    assert vote(edge_b,"bob","allow")==40
    wire.offline.set()
    change=[put("seed-1",stmt("Deny",RES+"protected","RevokeAlice"))]
    code,r=post(40,"async-revoke",change)
    assert code==200 and r["revision"]==41,(code,r)
    ready(edge_a,41);ready(edge_b,40)
    pending=want_release(41,"pending",1)
    assert pending["target_count"]==2 and pending["operation_id"]=="async-revoke",pending
    assert {row["node_id"]:row["last_ack_revision"] for row in pending["targets"]}=={"a":41,"b":40},pending
    assert vote(edge_a,"alice","explicit_deny")==41
    assert vote(edge_b,"alice","allow")==40 # intentional eventual consistency, not completed revocation
    assert vote(edge_b,"bob","allow")==40
    assert_query(edge_b,"protected",41,"stale",503) # explicitly requested trusted strict read
    quiet=node_status("b","unknown",40)
    assert quiet["last_ack_revision"]==40
    emit("async_disconnected_node_pending_no_collateral_reject",pending=pending,offline_node=quiet)
    wire.offline.clear()
    done=want_release(41,"applied",2)
    assert vote(edge_b,"alice","explicit_deny")==41
    assert vote(edge_b,"bob","allow")==41
    emit("release_applied_after_both_activated",release=done)
    node_status("b","in_sync",41)
    # Replace b's disposable cache but retain deployment ID. The historical
    # ACK remains at 41, while its new runtime actually starts at 40.
    stop(b)
    wire.events_offline.set()
    b=start_edge("b",edge_b,wire.online_url,ROOT/"b-rebuilt.sqlite")
    ready(edge_b,40)
    report=node_status("b","behind",40)
    assert report["last_ack_revision"]==41,report
    historic=want_release(41,"applied",2)
    match=[x for x in historic["targets"] if x["node_id"]=="b"][0]
    assert match["last_reported_revision"]==40 and match["sync_status"]=="behind",match
    emit("cold_restart_current_revision_not_masked_by_old_ack",node=report)
    wire.events_offline.clear()
    ready(edge_b,41)
    node_status("b","in_sync",41)
    # Activity on the same and unrelated scopes: ordinary Bob traffic is
    # continuous and never hits the optional explicit freshness fence.
    gate=threading.Barrier(9)
    def read_during(i):
        gate.wait(timeout=5)
        n=0; revisions=set()
        for j in range(100):
            revisions.add(vote((edge_a,edge_b)[(i+j)%2],"bob","allow"))
            n+=1
        return n,revisions
    with ThreadPoolExecutor(8) as p:
        futures=[p.submit(read_during,i) for i in range(8)]
        gate.wait(timeout=5)
        for j in range(50):
            op=put("seed-1",stmt("Deny",RES+"protected",f"Revoke{j}"))
            code,r=post(41+j,f"unrelated-{j}",[op])
            assert code==200 and r["revision"]==42+j,(code,r)
        rows=[f.result() for f in futures]
    assert len(set.union(*(row[1] for row in rows)))>1,rows
    want_release(91,"applied",2)
    emit("unrelated_traffic_during_50_publications",
        auth_requests=sum(row[0] for row in rows),version_transition_503=0,
        observed_revisions=len(set.union(*(row[1] for row in rows))))
    stop(c2)
    c2=cp_start(False,"control-replacement",cp2addr,POLICY_TARGET_NODES="")
    r=want_release(41,"applied",2,base=cp2url)
    payload=dict(expected_revision=40,operation_id="async-revoke",changes=change)
    replay=call(cp2url,"/v1/changes",ADMIN,payload)
    assert replay[0]==200 and replay[1].get("replayed") is True,replay
    same=want_release(41,"applied",2,base=cp2url)
    assert same["operation_id"]==r["operation_id"] and [t["node_id"] for t in same["targets"]]==[t["node_id"] for t in r["targets"]]
    status,ret=call(cp2url,"/v1/changes",ADMIN,dict(expected_revision=91,operation_id="new-untracked",
        changes=[put("other",stmt("Deny",RES+"unrelated","Untracked"))]))
    assert status==200 and ret["revision"]==92
    untracked=want_release(92,"untracked",0,base=cp2url)
    assert untracked["target_count"]==0,untracked
    ready(edge_a,92);ready(edge_b,92)
    emit("targets_preserved_across_restarts_replay_and_config_change",untracked=untracked)
    stop(c);stop(c2)
    assert vote(edge_a,"bob","allow")==92
    assert vote(edge_b,"alice","explicit_deny")==92
    emit("center_unreachable_current_snapshots_keep_serving",active_revision=92)

def rbac_suite(c,c2,wire):
    global BASE
    BASE["POLICY_AUTH_MODE"]="async"
    BASE["IAM_REQUIRE_LOCAL_IDENTITY"]="1"
    users=lambda n:f"arn:aws:iam::{A}:user/{n}"
    jack=users("alice"); jill=users("bob")
    def add(kind,id,value):return dict(op="put",kind=kind,id=id,value=value)
    def drop(kind,id):return dict(op="delete",kind=kind,id=id)
    def send(rev,op,graph,pol=None):
        return call(cp_url,"/v1/changes",ADMIN,dict(expected_revision=rev,operation_id=op,
            changes=pol or [],identity_changes=graph))
    def graph_ready(addr,revision,counts):
        got=await_value(lambda:call(url(addr),"/ready",CHECK),lambda r:r[0]==200 and r[1]["revision"]==revision,
             f"graph on {addr} revision {revision}")[1]
        assert got.get("identity")==dict(zip(("users","groups","roles"),counts)),got
    def evaluate(addr,subject,want,revision,name="protected",extra=None,code=200,path="/v1/iam/check-user"):
        q=query(name,subject)
        del q["caller"]["identity_scopes"]
        if extra:q["caller"].update(extra)
        got,body=call(url(addr),path,CHECK,q)
        assert got==code and (code!=200 or (body.get("decision"),body.get("revision"))==(want,revision)),(got,body,q)
    initial=[add("user",jack,dict(account=A,groups=["support","second"],roles=["support-ro"])),
             add("user",jill,dict(account=A,groups=["ops"])),
             add("user",users("case"),dict(account=A,groups=["ephemeral"])),
             add("group","support",dict(roles=["support-ro"])),add("group","second",dict(roles=["support-ro"])),
             add("group","ops",dict(roles=["ops-ro"])),add("group","ephemeral",dict(roles=["temp-ro"])),
             add("role","support-ro",dict(policy_scopes=["alice"])),add("role","ops-ro",dict(policy_scopes=["bob"])),
             add("role","temp-ro",dict(policy_scopes=["alice"]))]
    assert send(40,"identity-bootstrap",initial)[0]==200
    a=start_edge("a",edge_a,cp_url,ROOT/"a.sqlite")
    b=start_edge("b",edge_b,wire.online_url,ROOT/"b.sqlite")
    graph_ready(edge_a,41,(3,4,3));graph_ready(edge_b,41,(3,4,3))
    for n in (edge_a,edge_b):
        evaluate(n,"alice","allow",41); evaluate(n,"bob","allow",41)
        evaluate(n,"unknown","implicit_deny",41)
        evaluate(n,"alice",None,41,extra={"identity_scopes":["bob"]},code=400)
        evaluate(n,"alice",None,41,extra={"identity_scopes":["bob"]},code=400,path="/v1/iam/check")
        evaluate(n,"alice","implicit_deny",41,extra={"account":"222222222222"})
    emit("full_graph_on_each_node_and_trusted_caller",revision=41,users=3,groups=4,roles=3,nodes=2)
    wire.offline.set()
    # Membership removal is a revoke even with zero policy changes. Existing
    # direct role is explicitly removed with the memberships on the same user.
    assert send(41,"leave-support",[add("user",jack,dict(account=A))])[0]==200
    graph_ready(edge_a,42,(3,4,3));graph_ready(edge_b,41,(3,4,3))
    evaluate(edge_a,"alice","implicit_deny",42);evaluate(edge_b,"alice","allow",41)
    evaluate(edge_a,"bob","allow",42);evaluate(edge_b,"bob","allow",41)
    wire.offline.clear()
    graph_ready(edge_b,42,(3,4,3));evaluate(edge_b,"alice","implicit_deny",42)
    assert send(42,"bad-ref",[add("group","new-bad",dict(roles=["missing"]))],
        [put("must-not-commit",stmt("Deny",RES+"protected","RejectedBatch"),scope="bob")])[0]==422
    assert call(cp_url,"/v1/head",SYNC)[1]["revision"]==42
    evaluate(edge_a,"bob","allow",42)
    emit("membership_revoke_and_failed_batch_Is_atomic",revision=42)
    # Deleting a role is fail-closed even if groups still reference its ID.
    assert send(42,"delete-temp",[drop("role","temp-ro")])[0]==200
    graph_ready(edge_a,43,(3,4,2));graph_ready(edge_b,43,(3,4,2))
    evaluate(edge_a,"case","implicit_deny",43)
    assert send(43,"forbidden-recycled-role",[add("role","temp-ro",dict(policy_scopes=["alice"]))])[0] in (409,422)
    # Graph-only mutation and rule in one revision. Neither could authorize
    # the new resource without the other.
    assert send(43,"atomic-graph-rule",[add("group","fresh",dict(roles=["fresh-ro"])),
        add("role","fresh-ro",dict(policy_scopes=["fresh"])),
        add("user",jack,dict(account=A,groups=["fresh"]))],
        [put("fresh-policy",stmt("Allow",RES+"fresh","FreshPolicy"),scope="fresh")])[0]==200
    for n in (edge_a,edge_b):
        graph_ready(n,44,(3,5,3));evaluate(n,"alice","allow",44,"fresh")
    status,r=call(url(edge_b),"/admin/compact",LOCAL,{})
    assert status==200 and r["revision"]==44,(status,r)
    graph_ready(edge_b,44,(3,5,3));evaluate(edge_b,"alice","allow",44,"fresh")
    stop(b)
    b=start_edge("b",edge_b,wire.online_url,ROOT/"b.sqlite")
    graph_ready(edge_b,44,(3,5,3));evaluate(edge_b,"alice","allow",44,"fresh")
    new=start_edge("c",edge_c,cp_url,ROOT/"new.sqlite")
    graph_ready(edge_c,44,(3,5,3));evaluate(edge_c,"alice","allow",44,"fresh")
    emit("graph_rules_atomic_compaction_restart_or_new_replica",revision=44)
    stop(c);stop(c2)
    evaluate(edge_a,"alice","allow",44,"fresh");evaluate(edge_b,"bob","allow",44)
    emit("no_center_access_on_authorization_path",revision=44)

wire=None
try:
    ca=os.environ.get("POLICY_CI_MYSQL_WRONG_CA")
    if ca:
        bad=launch("control-wrong-db-ca",[BINARY,"policy-control",address(),seed],POLICY_MYSQL_TLS_CA=ca, POLICY_BINLOG_SERVER_ID="991001")
        assert bad.wait(timeout=10)!=0
        assert "certificate" in (ROOT/"control-wrong-db-ca.log").read_text().lower()
        emit("mysql_wrong_ca_rejected")
    c=cp_start(True,"control-first")
    assert call(cp_url,"/v1/head",CHECK)[0] in (401,403)
    assert call(cp_url,"/v1/changes",SYNC,{"expected_revision":40})[0] in (401,403)
    assert call(cp_url,"/v1/head",SYNC)==(200,{"cluster_id":CLUSTER,"revision":40})
    assert call(cp_url,"/v1/head",HEAD)[0]==200
    assert call(cp_url,"/v1/events?after=40&wait_ms=0",HEAD)[0] in (401,403)
    assert call(cp_url,"/v1/bootstrap",HEAD)[0] in (401,403)
    assert call(cp_url,"/v1/ack",HEAD,dict(cluster_id=CLUSTER,node_id="bogus",revision=40))[0] in (401,403)
    c2=cp_start(False,"control-second",cp2addr)
    wire=Wire(cp2addr)
    if os.environ.get("POLICY_CI_RBAC")=="1":
        rbac_suite(c,c2,wire)
        raise SystemExit(0)
    if ASYNC:
        async_suite(c,c2,wire)
        raise SystemExit(0)
    p_a=start_edge("a",edge_a,cp_url,ROOT/"a.sqlite")
    p_b=start_edge("b",edge_b,wire.online_url,ROOT/"b.sqlite")
    ready(edge_a,40);ready(edge_b,40)
    assert_query(edge_a,"protected",40,"allow")
    code,body=call(url(edge_a),"/v1/iam/check",CHECK,query())
    assert code in (400,412,428,503) and body.get("decision")!="allow",(code,body)
    code,body=call(url(edge_a),"/v1/iam/check",CHECK,dict(query(),revision_floor=0))
    assert code in (400,412,428,503) and body.get("decision")!="allow",(code,body)
    assert guarded([edge_a],"allow")[1]["revision"]==40
    emit("bootstrap_and_required_floor",revision=40)
    wire.offline.set()
    grant=put("seed-1",stmt("Deny",RES+"protected","RevokeAlice"))
    start=time.monotonic()
    status,r=post(40,"revoke",[grant])
    assert status in (200,201) and r["revision"]==41,r
    submitted_ms=(time.monotonic()-start)*1000
    ready(edge_a,41)
    active_ms=(time.monotonic()-start)*1000
    ready(edge_b,40)
    assert_query(edge_a,"protected",41,"explicit_deny")
    assert_query(edge_b,"protected",41,"stale",503)
    guarded([edge_b],None,503)
    assert guarded([edge_b,edge_a],"explicit_deny")[1]["revision"]==41
    emit("offline_fails_closed_and_fallback",commit_ms=round(submitted_ms,2),
        local_activation_observed_ms=round(active_ms,2),db_revision=41,offline_revision=40)
    code,r=post(40,"revoke",[grant])
    assert code==200 and r.get("revision")==41 and r.get("replayed") is True,r
    assert post(40,"revoke",[put("seed-1",stmt("Allow",RES+"protected","Different"))])[0]==409
    assert post(40,"stale-write",[put("unused",stmt("Allow","*","Unused"))])[0]==409
    bad=stmt("Deny",RES+"protected","Bad")
    bad["Statement"]["Condition"]={"UnsupportedOperator":{"example:key":"x"}}
    code,_=post(41,"invalid",[put("bad",bad)])
    assert code in (400,422),code
    assert call(cp_url,"/v1/head",SYNC)[1]["revision"]==41
    assert post(41,"remove",[{ "op":"delete","id":"seed-1"}])[0] in (200,201)
    ready(edge_a,42)
    assert guarded([edge_a],"implicit_deny")[1]["revision"]==42
    wire.offline.clear()
    ready(edge_b,42)
    assert_query(edge_b,"protected",42,"implicit_deny")
    assert_query(edge_b,"health",42,"allow")
    emit("catchup_two_revisions_and_no_revived_allow",revision=42)
    # Same expected version from independent writers: precisely one succeeds.
    def concurrent(i):
        return post(42,f"concurrent-{i}",[put(f"new-{i}",stmt("Deny",RES+f"optional-{i}",f"Writer{i}"))])
    with ThreadPoolExecutor(2) as pool:
        results=list(pool.map(concurrent,(1,2)))
    assert sorted(code for code,_ in results) in ([200,409],[201,409]),results
    ready(edge_a,43);ready(edge_b,43)
    emit("locked_head_blocks_lost_updates",revision=43,status=[x[0] for x in results])
    # Check the origin will never accept requests for another policy stream.
    stopped=cpaddr
    stop(c)
    assert guarded([edge_a,edge_b],None,503)[1]["error"]=="trusted policy head unavailable"
    c=cp_start(False,"control-restart")
    assert call(cp_url,"/v1/head",SYNC)[1]["revision"]==43
    p_c=start_edge("c",edge_c,cp_url,ROOT/"c.sqlite")
    ready(edge_c,43)
    assert_query(edge_c,"protected",43,"implicit_deny")
    stop(p_b)
    p_b=start_edge("b",edge_b,wire.online_url,ROOT/"b.sqlite")
    ready(edge_b,43)
    assert guarded([edge_b,edge_c],"implicit_deny")[1]["revision"]==43
    emit("control_restart_edge_restart_and_new_replica",revision=43)
    # ACK metadata is observable, but deliberately not used for this proof.
    assert call(cp_url,"/v1/events?after=9999&wait_ms=0",SYNC)[0]==409
    assert call(cp_url,"/v1/events?after=40&wait_ms=0",SYNC)[1]["revision"]==41
    emit("cursor_ahead_refused_and_history_retained",revision=43)
    # Publish via one control replica and consume via the other; then reverse.
    def event_from_second():
        return call(cp2url,"/v1/events?after=43&wait_ms=3000",SYNC,timeout=4)
    with ThreadPoolExecutor(1) as pool:
        follow=pool.submit(event_from_second)
        time.sleep(.035)
        t0=time.monotonic()
        assert post(43,"cross-control",[put("sync-check",stmt("Deny",RES+"sync","Sync"))])[0]==200
        code,event=follow.result()
        remote_control_ms=(time.monotonic()-t0)*1000
    assert code==200 and event["revision"]==44,(code,event)
    ready(edge_a,44);ready(edge_b,44);ready(edge_c,44)
    assert_query(edge_b,"sync",44,"explicit_deny")
    emit("second_control_replica_converges",revision=44,observed_ms=round(remote_control_ms,2))

    mysql_client=os.environ.get("POLICY_CI_MYSQL_CLIENT")  # only disposable local integration
    if mysql_client:
        def mode(read_only):
            subprocess.run([mysql_client,"--no-defaults","--host=127.0.0.1",
                "--port="+os.environ["POLICY_MYSQL_PORT"],"-uroot","-e",
                "SET GLOBAL super_read_only="+("ON" if read_only else "OFF; SET GLOBAL read_only=OFF")],
                check=True,stdout=subprocess.DEVNULL)
        mode(True)
        try:
            assert call(cp_url,"/v1/head",SYNC)[0]==503
            assert call(cp2url,"/v1/head",SYNC)[0]==503
            guarded([edge_a,edge_b],None,503)
        finally:mode(False)
        assert call(cp_url,"/v1/head",SYNC)[1]["revision"]==44
        emit("read_only_authority_rejected",revision=44)

    # Burst of distinct ordered updates, alternate the accepting controller.
    t0=time.monotonic()
    n=100
    for i in range(n):
        target=(cp_url,cp2url)[i%2]
        r=call(target,"/v1/changes",ADMIN,dict(expected_revision=44+i,operation_id=f"burst-{i}",
            changes=[put(f"burst-{i}",stmt("Deny",RES+f"burst-{i}",f"Burst{i}"))]))
        assert r[0]==200 and r[1].get("revision")==45+i and r[1].get("replayed") is False,r
    submitted=time.monotonic()
    for addr in (edge_a,edge_b,edge_c):
        ready(addr,44+n)
        assert_query(addr,f"burst-{n-1}",44+n,"explicit_deny")
        assert_query(addr,"protected",44+n,"implicit_deny")
    def every_ack():
        code,body=call(cp_url,"/v1/nodes",ADMIN)
        return code,{x["node_id"]:x["last_ack_revision"] for x in body.get("nodes",[])}
    await_value(every_ack,lambda r:r[0]==200 and all(r[1].get(x)==44+n for x in "abc"),"all active ACKs")
    emit("ordered_update_burst_and_active_acks",updates=n,replicas=3,revision=44+n,
         all_commits_ms=round((submitted-t0)*1000,2),all_active_acks_ms=round((time.monotonic()-t0)*1000,2))
finally:
    for p in reversed(procs):stop(p)
    if wire is not None:wire.shutdown();wire.server_close()
    for f in logs:f.close()
