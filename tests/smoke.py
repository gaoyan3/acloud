#!/usr/bin/env python3
"""Test the real Policy edge against a disposable mock control service."""
import contextlib, http.client, http.server, json, os, secrets, socket, subprocess, sys, tempfile, threading, time
from pathlib import Path
root=Path(__file__).resolve().parents[1]
bin_dir=Path(sys.argv[1]).resolve()
fixtures=root/"server/acloud-iam/core/examples"
seed=(fixtures/"initial.jsonl").read_bytes()
rbac=json.loads((fixtures/"rbac-update.json").read_bytes())
synctoken,local,check=[secrets.token_hex(28) for _ in range(3)]
state={"events":[], "ack":0, "online":True}
class Fake(http.server.BaseHTTPRequestHandler):
    protocol_version="HTTP/1.1"
    def log_message(self,*a): pass
    def send(self,code,data=b"",*headers):
        self.send_response(code)
        self.send_header("Content-Length",str(len(data)))
        self.send_header("Content-Type","application/json")
        for k,v in headers:self.send_header(k,v)
        self.end_headers()
        if data:
            try:self.wfile.write(data)
            except BrokenPipeError:pass
    def do_GET(self):
        if not state["online"]:return self.send(503)
        if self.path=="/v1/head":
            return self.send(200,json.dumps(dict(cluster_id="smoke",revision=42+len(state["events"]))).encode())
        if self.path=="/v1/bootstrap":
            return self.send(200,seed,("X-Policy-Cluster-ID","smoke"),("X-Policy-Seed-Revision","42"))
        if self.path.startswith("/v1/events?after="):
            after=int(self.path.split("=",1)[1].split("&")[0])
            if after>=42 and after<42+len(state["events"]):
                return self.send(200,json.dumps(dict(cluster_id="smoke",revision=after+1,update=state["events"][after-42])).encode())
            time.sleep(.06)
            return self.send(204)
        self.send(404)
    def do_POST(self):
        b=self.rfile.read(int(self.headers.get('Content-Length','0')))
        if self.path=="/v1/ack":
            state["ack"]=json.loads(b)["revision"]
            return self.send(204)
        if self.path=="/v1/node-status":return self.send(204)
        self.send(404)
def free():
    with socket.socket() as s:s.bind(("127.0.0.1",0));return s.getsockname()[1]
def call(port,path,body=None,headers=None):
    h=http.client.HTTPConnection("127.0.0.1",port,timeout=3)
    try:
        heads=dict(headers or {})
        if body is not None:heads["Content-Type"]="application/json"
        h.request("GET" if body is None else "POST",path,body,heads)
        r=h.getresponse()
        return r.status,r.getheader("Set-Cookie"),r.read()
    finally:h.close()
def await_(fn,seconds=10):
    end=time.monotonic()+seconds
    while time.monotonic()<end:
        try:
            v=fn()
            if v:return v
        except (OSError,http.client.HTTPException):pass
        time.sleep(.05)
    raise AssertionError("startup or apply deadline")
def stop(p):
    if p.poll() is None:
        p.terminate()
        try:p.wait(timeout=4)
        except subprocess.TimeoutExpired:p.kill();p.wait()
with tempfile.TemporaryDirectory() as d, contextlib.ExitStack() as stack:
    mock=http.server.ThreadingHTTPServer(("127.0.0.1",0),Fake)
    stack.callback(mock.server_close)
    threading.Thread(target=mock.serve_forever,daemon=True).start()
    stack.callback(mock.shutdown)
    remote=f"http://127.0.0.1:{mock.server_port}"
    port=free()
    def start(args,settings,cwd=None):
        p=subprocess.Popen([str(x) for x in args],env={**os.environ,**settings},cwd=cwd)
        stack.callback(stop,p);return p
    edge_env=dict(POLICY_CLUSTER_ID="smoke",POLICY_NODE_ID="node-0",POLICY_CONTROL_URL=remote,POLICY_AUTH_MODE="async",
        IAM_ADMIN_TOKEN=local,IAM_CHECK_TOKEN=check,POLICY_SYNC_TOKEN=synctoken,IAM_REQUIRE_LOCAL_IDENTITY="1",IAM_WORKERS="2")
    edge_cmd=[bin_dir/"acloud-iam-policy","sync",Path(d)/"p.sqlite",f"127.0.0.1:{port}"]
    from sqlite3 import connect
    cache=Path(d)/"p.sqlite"
    state["online"]=False
    edge=start(edge_cmd,edge_env)
    time.sleep(.4)
    assert edge.poll() is None and not cache.exists(), "a fresh offline edge must not create an empty cache"
    state["online"]=True
    def verdict(rev,want):
        c,_,b=call(port,"/v1/iam/check-user",(fixtures/"check-local-user.json").read_bytes(),{"Authorization":"Bearer "+check})
        if c!=200:return False
        v=json.loads(b)
        if v["revision"]!=rev:return False
        assert v["decision"]==want,v
        return True
    await_(lambda:verdict(42,"implicit_deny"))
    state["events"].append(rbac)
    await_(lambda:verdict(43,"allow"))
    state["events"].append({"expected_revision":43,"operation_id":"smoke-deny","changes":[
        {"op":"put","id":"deny","kind":"identity","scope":"alice","policy":{"Version":"2012-10-17",
             "Statement":{"Effect":"Deny","Action":"docs:Get","Resource":"arn:jaco:docs:::bucket/report"}}}]})
    await_(lambda:verdict(44,"explicit_deny"))
    await_(lambda:state["ack"]==44)
    # A second fresh local volume must catch up from the original seed
    # before accepting requests, not expose the first allow-only snapshot.
    catchup=Path(d)/"fresh-after-revoke.sqlite"
    p2=free()
    later=start([bin_dir/"acloud-iam-policy","sync",catchup,f"127.0.0.1:{p2}"],{**edge_env,"POLICY_NODE_ID":"node-fresh"})
    def first_on_new():
        code,_,raw=call(p2,"/v1/iam/check-user",(fixtures/"check-local-user.json").read_bytes(),{"Authorization":"Bearer "+check})
        if code!=200:return False
        decision=json.loads(raw)
        assert decision["revision"]==44 and decision["decision"]=="explicit_deny",decision
        return True
    await_(first_on_new)
    stop(later)
    with connect(catchup) as db:
        assert db.execute("select v from meta where k='revision'").fetchone()==("44",)
        assert db.execute("select cluster_id from policy_sync_lineage").fetchone()==("smoke",)
    corrupt=Path(d)/"existing.sqlite"
    corrupt.write_bytes(b"not an initialized cache")
    refused=start([bin_dir/"acloud-iam-policy","sync",corrupt,f"127.0.0.1:{free()}"],edge_env)
    assert refused.wait(timeout=6)!=0 and corrupt.read_bytes()==b"not an initialized cache"
    wrong_cluster=start([bin_dir/"acloud-iam-policy","sync",catchup,f"127.0.0.1:{free()}"],{**edge_env,"POLICY_CLUSTER_ID":"wrong"})
    assert wrong_cluster.wait(timeout=6)!=0
    stop(edge)
    state["online"]=False
    start(edge_cmd,edge_env)
    await_(lambda:verdict(44,"explicit_deny"))
    state["online"]=True
    print("edge: offline cold start waits, validated bootstrap and catch-up before readiness, all decisions, corrupted/wrong cluster cache rejected, cached offline restart")
