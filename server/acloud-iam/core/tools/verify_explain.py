#!/usr/bin/env python3
"""Real HTTP, all three decisions and untruncated, independently authorized trace."""
import http.client
import json
import os
import secrets
import socket
import subprocess
from pathlib import Path
from tempfile import TemporaryDirectory
import time

ROOT=Path(__file__).resolve().parent.parent
N=5001
ACCOUNT="111111111111"
ACTION="docs:Get"
PUBLIC="arn:jaco:docs:::bucket/public/file"
PRIVATE="arn:jaco:docs:::bucket/private/file"
BULK="arn:jaco:docs:::bucket/bulk/file"
ordinary,diagnostic=secrets.token_hex(24),secrets.token_hex(24)
with TemporaryDirectory() as wd:
    path=Path(wd)/"policies.jsonl"
    hdr={"revision":77,"actions":{ACTION:{"resource_types":{"object":"arn:jaco:docs:::bucket/*"}}}}
    statements=[
        {"Sid":"GrantOps","Effect":"Allow","Action":ACTION,"Resource":"arn:jaco:docs:::bucket/public/*",
         "Condition":{"StringEquals":{"team":"ops"}}},
        {"Sid":"BroadGrant","Effect":"Allow","Action":ACTION,"Resource":"arn:jaco:docs:::bucket/private/*",
         "Condition":{"StringEquals":{"team":"ops"}}},
        {"Sid":"ExplicitBoundary","Effect":"Deny","Action":ACTION,"Resource":"arn:jaco:docs:::bucket/private/*",
         "Condition":{"StringLike":{"label":"*secret?"}}},
    ]
    statements.extend({"Sid":f"Bulk{i}","Effect":"Allow","Action":ACTION,"Resource":BULK} for i in range(N))
    doc={"kind":"identity","scope":"alice","policy":{"Version":"2012-10-17","Statement":statements}}
    path.write_text(json.dumps(hdr)+"\n"+json.dumps(doc)+"\n")
    def req(resource=PUBLIC,team="ops",label="run-1-secret!"):
        return {"revision_floor":77,"action":ACTION,
                "caller":{"account":ACCOUNT,"kind":"user","id":f"arn:aws:iam::{ACCOUNT}:user/alice",
                          "identity_scopes":["alice"],"attributes":{"team":team,"label":label}},
                "checks":[{"action":ACTION,"resource":resource,"resource_type":"object","resource_account":ACCOUNT}]}
    def response(port,route,q=None,token=None):
        conn=http.client.HTTPConnection("127.0.0.1",port,timeout=15)
        headers={"Authorization":"Bearer "+token} if token else {}
        conn.request("POST" if q is not None else "GET",route,None if q is None else json.dumps(q),headers)
        return conn,conn.getresponse()
    with socket.socket() as ss:
        ss.bind(("127.0.0.1",0))
        port=ss.getsockname()[1]
    proc=subprocess.Popen([ROOT/"target/release/iam-gateway","iam-serve",path,f"127.0.0.1:{port}"],
         env={**os.environ,"IAM_CHECK_TOKEN":ordinary,"IAM_EXPLAIN_TOKEN":diagnostic},stderr=subprocess.PIPE)
    try:
        for _ in range(100):
            try:
                conn,r=response(port,"/ready")
                assert r.status==200 and json.loads(r.read())["statements"]==len(statements)
                conn.close()
                break
            except OSError:
                if proc.poll() is not None:raise RuntimeError(proc.stderr.read().decode())
                time.sleep(.05)
        else:raise RuntimeError("server failed to start")
        conn,r=response(port,"/v1/iam/explain",req(),ordinary)
        r.read();assert r.status==401;conn.close()
        for q,expected in [(req(),"allow"),(req(PRIVATE),"explicit_deny"),(req(team="none"),"implicit_deny")]:
            conn,r=response(port,"/v1/iam/check",q,ordinary)
            v=json.loads(r.read())
            assert r.status==200 and v["decision"]==expected and "statement" not in v,(r.status,v)
            conn.close()
        def explain(q):
            conn,r=response(port,"/v1/iam/explain",q,diagnostic)
            assert r.status==200 and r.getheader("Cache-Control")=="no-store"
            out=[]
            for line in r:out.append(json.loads(line))
            conn.close()
            assert out[0]["record"]=="decision" and out[-1]["record"]=="complete"
            return out
        v=explain(req(PRIVATE))
        assert v[0]["verdict"]["decision"]=="explicit_deny"
        assert {x["statement"]["Sid"] for x in v[1:-1]}=={"ExplicitBoundary","BroadGrant"}
        denied=next(x for x in v[1:-1] if x["statement"]["Effect"]=="Deny")
        assert denied["statement"]["Condition"]=={"StringLike":{"label":["*secret?"]}},denied
        assert denied["scope"]=="alice" and denied["policy_kind"]=="identity"
        assert v[-1]["matching_rules"]==2
        w=explain(req(team="none"))
        assert w[0]["verdict"]["decision"]=="implicit_deny" and w[-1]["matching_rules"]==0
        many=explain(req(BULK))
        assert many[0]["verdict"]["decision"]=="allow"
        assert many[-1]["matching_rules"]==N and len(many)==N+2
        assert {x["statement"]["Sid"] for x in many[1:-1]}=={f"Bulk{i}" for i in range(N)}
        # Deliberately do not drain a long explanation on a small receive window.
        blocked=http.client.HTTPConnection("127.0.0.1",port,timeout=15)
        blocked.sock=socket.socket()
        blocked.sock.setsockopt(socket.SOL_SOCKET,socket.SO_RCVBUF,1024)
        blocked.sock.settimeout(15)
        blocked.sock.connect(("127.0.0.1",port))
        blocked.request("POST","/v1/iam/explain",json.dumps(req(BULK)),
                        {"Authorization":"Bearer "+diagnostic})
        stream=blocked.getresponse()
        assert stream.status==200
        try:
            conn,r=response(port,"/v1/iam/explain",req(),diagnostic)
            assert r.status==409 and json.loads(r.read())["error"]=="explanation already running"
            conn.close()
            conn,r=response(port,"/v1/iam/check",req(),ordinary)
            assert r.status==200 and json.loads(r.read())["decision"]=="allow"
            conn.close()
        finally:
            stream.close()
            blocked.close()
        print(json.dumps({"ordinary_three_decisions":True,"separate_explain_token":True,
            "concurrent_diagnostic_returns_409":True,"ordinary_check_while_explain_stalls":True,
            "matches_even_after_explicit_deny":2,"large_stream_matches":N,"implicit_deny_matching_rules":0}))
    finally:
        proc.terminate()
        try:proc.wait(timeout=2)
        except subprocess.TimeoutExpired:proc.kill();proc.wait()

