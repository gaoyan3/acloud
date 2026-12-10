#!/usr/bin/env python3
"""Two real controls + one real SQLite edge; A writes, edge connects only to B.
Requires an isolated MySQL 8.4 test database. Optional recovery fault injection
uses a disposable MySQL admin account and never runs unless --recovery is set.
"""
import argparse
import contextlib
import http.client
import http.server
import json
import math
import os
from pathlib import Path
import random
import re
import secrets
import socket
import subprocess
import sys
import threading
import time
from gateway_reference import call

arg = argparse.ArgumentParser(description=__doc__)
arg.add_argument("binary", type=Path)
arg.add_argument("out", type=Path)
arg.add_argument("--samples", type=int, default=60)
arg.add_argument("--seed-rules", type=int, default=0)
arg.add_argument("--recovery", action="store_true")
arg.add_argument("--burst",type=int,default=0,help="additional even count of updates at nominal 20/s")
arg.add_argument("--modes", nargs="+", choices=["poll","binlog"], default=["poll","binlog"])
args = arg.parse_args()
args.out.mkdir(parents=True, exist_ok=True)
BIN = args.binary.resolve()
EDGE = Path(__file__).resolve().parents[1] / "edge" / "policy_edge.py"
A = "111111111111"
ACTION = "docs:Get"
BASE = "arn:jaco:docs:::bucket/"
USER = "arn:aws:iam::" + A + ":user/alice"
admin, sync, check, local = [secrets.token_hex(24) for _ in range(4)]
cluster = "cdc-" + secrets.token_hex(5)
env = {**os.environ,"POLICY_CLUSTER_ID":cluster,"POLICY_ADMIN_TOKEN":admin,
       "POLICY_SYNC_TOKEN":sync,"IAM_CHECK_TOKEN":check,"IAM_ADMIN_TOKEN":local,
       "IAM_EXPLAIN_TOKEN":secrets.token_hex(24),"POLICY_AUTH_MODE":"async",
       "POLICY_ALLOW_INSECURE_LOOPBACK":"1","POLICY_HEARTBEAT_INTERVAL_S":"60","POLICY_TARGET_NODES":"edge-test","IAM_WORKERS":"2"}
buser=os.environ.get("TEST_BINLOG_B_USER",os.environ.get("POLICY_BINLOG_USER"))
bpassword=os.environ.get("TEST_BINLOG_B_PASSWORD",os.environ.get("POLICY_BINLOG_PASSWORD",""))
seed = args.out / "seed.jsonl"
def statement(effect, resource):
    return dict(Version="2012-10-17",Statement=dict(Effect=effect,Action=ACTION,Resource=BASE+resource))
with seed.open("w") as f:
    f.write(json.dumps(dict(revision=40,actions={ACTION:dict(resource_types={"object":BASE+"*"},required_types=["object"])}))+"\n")
    f.write(json.dumps(dict(kind="identity",scope="stable",policy=statement("Allow","object")))+"\n")
    for i in range(args.seed_rules):
        f.write(json.dumps(dict(kind="identity",scope="archive",policy=statement("Allow",f"other-{i}")),separators=(",",":"))+"\n")
def address():
    with socket.socket() as s:
        s.bind(("127.0.0.1",0))
        return f"127.0.0.1:{s.getsockname()[1]}"
def base(a): return "http://"+a
def wait(f, label, timeout=25):
    stop=time.monotonic()+timeout
    while time.monotonic()<stop:
        try:
            x=f()
            if x: return x
        except (OSError,ValueError):
            pass
        time.sleep(.005)
    raise AssertionError("timed out: "+label)
def show(**d): print(json.dumps(d,sort_keys=True),flush=True)
def q_stats(data):
    data=sorted(data)
    return {k:round(data[math.ceil(x*len(data))-1],3) for k,x in [("p50",.5),("p95",.95),("p99",.99),("max",1)]}
def request(body, address, path):
    return call(base(address),path,check,body)

class Wire(http.server.ThreadingHTTPServer):
    daemon_threads=True
    def __init__(self,b):
        super().__init__(("127.0.0.1",0),Handler)
        self.upstream=b
        self.mu=threading.Lock()
        self.polls=set()
        self.deliver={}
        self.acks={}
        self.offline=threading.Event()
        threading.Thread(target=self.serve_forever,daemon=True).start()
class Handler(http.server.BaseHTTPRequestHandler):
    def log_message(self,*a): pass
    def handle_wire(self):
        p=self.path
        payload=self.rfile.read(int(self.headers.get("Content-Length","0")))
        if self.server.offline.is_set(): self.send_error(503); return
        headers={h:self.headers[h] for h in ("Authorization","Content-Type") if h in self.headers}
        after=int(p.split("after=")[1].split("&")[0]) if p.startswith("/v1/events?") else None
        try:
            with contextlib.closing(http.client.HTTPConnection(self.server.upstream,timeout=23)) as h:
                h.request(self.command,p,payload if payload else None,headers)
                if after is not None:
                    with self.server.mu: self.server.polls.add(after)
                r=h.getresponse()
                body=r.read()
                if self.server.offline.is_set(): self.send_error(503); return
                t=time.monotonic_ns()
                with self.server.mu:
                    if p=="/v1/ack" and r.status in (200,204): self.server.acks.setdefault(json.loads(payload)["revision"],t)
                    if after is not None and r.status==200: self.server.deliver.setdefault(json.loads(body)["revision"],t)
                self.send_response(r.status)
                for name in ("Content-Type","X-Policy-Cluster-Id","X-Policy-Seed-Revision"):
                    if r.getheader(name) is not None:self.send_header(name,r.getheader(name))
                self.send_header("Content-Length",str(len(body)))
                self.end_headers()
                self.wfile.write(body)
        except OSError:
            pass
        finally:
            if after is not None:
                with self.server.mu: self.server.polls.discard(after)
    do_GET=do_POST=handle_wire

def identify(b):
    code, info=call(base(b),"/v1/sync-status",sync)
    assert code==200
    return info

def launch(stack,name,cmd,**settings):
    with (args.out/(name+".log")).open("wb") as log:
        proc=subprocess.Popen(cmd,env={**env,**settings},stdout=log,stderr=log)
    def stop():
        proc.terminate()
        try: proc.wait(timeout=4)
        except subprocess.TimeoutExpired: proc.kill();proc.wait()
    stack.callback(stop)
    return proc

def db_admin():
    import pymysql
    return pymysql.connect(host=os.environ.get("POLICY_MYSQL_HOST","127.0.0.1"),
        port=int(os.environ.get("POLICY_MYSQL_PORT","3306")),
        user=os.environ["TEST_MYSQL_ADMIN_USER"],password=os.environ.get("TEST_MYSQL_ADMIN_PASSWORD",""),
        autocommit=True, connect_timeout=3)

query=dict(action=ACTION,caller=dict(kind="user",account=A,id=USER),
           checks=[dict(action=ACTION,resource=BASE+"object",resource_type="object",resource_account=A)])
def assert_decision(edge,r,deny):
    code,result=request(query,edge,"/v1/iam/check-user")
    assert (code,result.get("revision"),result.get("decision"))==(200,r,"explicit_deny" if deny else "allow"),(code,result)

def control(stack,mode):
    a,b=address(),address()
    start=(not (args.out/"initialized").exists())
    ca=launch(stack,mode+"-a",[BIN,"policy-control",a]+([seed] if start else []),
           POLICY_CONTROL_NOTIFY=mode,POLICY_BINLOG_SERVER_ID=os.environ.get("TEST_BINLOG_A_ID","7431"))
    r=wait(lambda: (lambda x:x[1] if x[0]==200 else None)(call(base(a),"/v1/head",sync)),
           f"{mode} A start",timeout=150)
    (args.out/"initialized").touch()
    launch(stack,mode+"-b",[BIN,"policy-control",b],POLICY_CONTROL_NOTIFY=mode,
           POLICY_BINLOG_SERVER_ID=os.environ.get("TEST_BINLOG_B_ID","7432"),
           POLICY_BINLOG_USER=buser or "",POLICY_BINLOG_PASSWORD=bpassword)
    wait(lambda:call(base(b),"/v1/head",sync)[0]==200,mode+" B start")
    if mode=="binlog":
        wait(lambda:identify(b)["stream_connected"],"binlog B connected")
        wait(lambda:identify(a)["stream_connected"],"binlog A connected")
    assert call(base(b),"/v1/sync-status",check)[0]==401
    return a,b,ca,r["revision"]

def publish(a,r,deny,graph=False):
    changes=[dict(op="put",id="test-deny",kind="identity",scope="deny",policy=statement("Deny","object"))] if deny else []
    if not deny and not graph: changes=[dict(op="delete",id="test-deny")]
    body=dict(expected_revision=r,operation_id=secrets.token_hex(12),changes=changes)
    if graph:
        prior=[] if not deny else ["deny"]
        body["identity_changes"]=[
            dict(op="put",kind="role",id="reader",value=dict(policy_scopes=["stable"]+prior)),
            dict(op="put",kind="group",id="readers",value=dict(roles=["reader"])),
            dict(op="put",kind="user",id=USER,value=dict(account=A,groups=["readers"]))]
    t0=time.monotonic_ns()
    code,data=call(base(a),"/v1/changes",admin,body)
    t1=time.monotonic_ns()
    assert code==200 and data["revision"]==r+1,(code,data)
    return r+1,t0,t1

def run(mode):
    with contextlib.ExitStack() as stack:
        a,b,controller_a,rev=control(stack,mode)
        initial=(rev==40)
        # Set up shared graph only once. A deny policy switch on later writes is
        # independent of the stable role to make stale results observable.
        if initial:
            rev,_,_=publish(a,rev,True,graph=True)
            rev,_,_=publish(a,rev,False)
        edge=address()
        wire=Wire(b)
        stack.callback(wire.server_close)
        stack.callback(wire.shutdown)
        launch(stack,mode+"-edge",[sys.executable,EDGE,BIN,args.out/(mode+".sqlite"),edge],
               POLICY_NODE_ID="edge-test",POLICY_CONTROL_URL=f"http://127.0.0.1:{wire.server_port}")
        wait(lambda:rev in wire.acks,"edge initial ACK",timeout=150)
        assert_decision(edge,rev,False)
        rng=random.Random(4147)
        times=[]
        for i in range(args.samples):
            wait(lambda:rev in wire.polls,"edge waiting on B")
            time.sleep(rng.uniform(.005,.495))
            want=i%2==0
            rev,t0,t1=publish(a,rev,want)
            tack=wait(lambda:wire.acks.get(rev),"edge applied + B accepted ACK")
            tdeliver=wire.deliver[rev]
            assert_decision(edge,rev,want)
            times.append(dict(revision=rev, publish_ms=(t1-t0)/1e6, submit_to_delivery_ms=(tdeliver-t0)/1e6,
                              submit_to_ack_ms=(tack-t0)/1e6, response_to_ack_ms=(tack-t1)/1e6))
        (args.out/(mode+"-samples.json")).write_text(json.dumps(times,indent=2)+"\n")
        show(mode=mode, samples=len(times), seed_statements=args.seed_rules+1,
             metrics_ms={k:q_stats([row[k] for row in times]) for k in times[0] if k!="revision"},
             notifications=identify(b)["policy_commit_notifications"])
        if args.burst:
            assert args.burst%2==0 and args.burst>0
            sent=[]
            start=time.monotonic()
            for i in range(args.burst):
                time.sleep(max(0,start+i/20-time.monotonic()))
                rev,t0,t1=publish(a,rev,i%2==0)
                sent.append((rev,t0,t1))
            wait(lambda:rev in wire.acks,"burst drained")
            assert all(q in wire.deliver and q in wire.acks for q,_,_ in sent)
            assert_decision(edge,rev,False)
            rows=[dict(revision=q, submit_to_delivery_ms=(wire.deliver[q]-t0)/1e6,
                       submit_to_ack_ms=(wire.acks[q]-t0)/1e6,
                       response_to_ack_ms=(wire.acks[q]-t1)/1e6) for q,t0,t1 in sent]
            (args.out/(mode+"-burst.json")).write_text(json.dumps(rows,indent=2)+"\n")
            show(case="burst",mode=mode,all_revisions_delivered=True,samples=len(rows),target_writes_per_s=20,
                 achieved_writes_per_s=round((len(sent)-1)/((sent[-1][1]-sent[0][1])/1e9),2),
                 metrics_ms={k:q_stats([row[k] for row in rows]) for k in rows[0] if k!="revision"})
        if not args.recovery or mode!="binlog":return
        assert re.fullmatch(r"[A-Za-z0-9_]+", buser or "")
        assert buser!=env.get("POLICY_BINLOG_USER"),"recovery needs a dedicated B replication account"
        pattern=os.environ["TEST_MYSQL_ADMIN_HOST_PATTERN"]
        assert re.fullmatch(r"[A-Za-z0-9_.%:-]+",pattern)
        with db_admin() as d:
            with d.cursor() as c:
                # Heartbeats and ACK traffic must not trigger commit notifications.
                prior=identify(b)["policy_commit_notifications"]
                idle_session=identify(b)["stream_sessions"]
                time.sleep(5.3)
                assert identify(b)["policy_commit_notifications"]==prior
                assert identify(b)["stream_sessions"]==idle_session
                assert identify(b)["stream_connected"]
                c.execute("FLUSH BINARY LOGS")
                rev,_,_=publish(a,rev,True)
                wait(lambda:rev in wire.acks,"new revision after rotation")
                assert_decision(edge,rev,True)
                c.execute(f"ALTER USER '{buser}'@'{pattern}' ACCOUNT LOCK")
                try:
                    c.execute("SELECT ID FROM information_schema.PROCESSLIST WHERE USER=%s AND COMMAND='Binlog Dump'",(buser,))
                    ids=c.fetchall()
                    assert len(ids)==1,ids
                    c.execute(f"KILL CONNECTION {int(ids[0][0])}")
                    wait(lambda:not identify(b)["stream_connected"],"B detects feed loss")
                    rev,_,_=publish(a,rev,False,graph=True)
                    rev,_,_=publish(a,rev,False)  # after role reset, policy delete is also a distinct event
                    assert rev not in wire.acks
                    controller_a.kill()
                    controller_a.wait()
                finally:
                    c.execute(f"ALTER USER '{buser}'@'{pattern}' ACCOUNT UNLOCK")
                t0=time.monotonic_ns()
                wait(lambda:identify(b)["stream_sessions"]>idle_session,"B reconnects")
                tack=wait(lambda:wire.acks.get(rev),"B delivers missed transactions without A")
                assert (rev-1) in wire.deliver
                assert_decision(edge,rev,False)
                show(case="idle_heartbeat_rotation_disconnect_replay_publisher_dead",revision=rev,
                     unlock_to_ack_ms=round((tack-t0)/1e6,3),all_revisions_delivered=True)
                # Edge offline is independent of the control feed.
                launch(stack,mode+"-a-restart",[BIN,"policy-control",a],POLICY_CONTROL_NOTIFY="binlog",
                       POLICY_BINLOG_SERVER_ID=os.environ.get("TEST_BINLOG_A_ID","7431"))
                wait(lambda:identify(a)["stream_connected"],"A restarts")
                wire.offline.set()
                rev,_,_=publish(a,rev,True,graph=True)
                rev,_,_=publish(a,rev,False)
                assert_decision(edge,rev-2,False)
                wire.offline.clear()
                wait(lambda:wire.acks.get(rev),"edge replays both after reconnect")
                assert rev-1 in wire.deliver
                assert_decision(edge,rev,False)
                show(case="edge_disconnect_replay",revision=rev,all_revisions_delivered=True)

assert args.samples>=2 and args.samples%2==0, "use a positive, even sample count"
for mode in args.modes:run(mode)
