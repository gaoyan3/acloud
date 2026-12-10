#!/usr/bin/env python3
"""Black-box integration: actual HTTP handlers, reload and previous revision."""
import http.client
import json
from pathlib import Path
import os
import secrets
import socket
import subprocess
from tempfile import TemporaryDirectory
import time

ROOT=Path(__file__).resolve().parent.parent
with TemporaryDirectory() as tmp:
    target=Path(tmp)/"policy.jsonl"
    original=(ROOT/"examples"/"policy.jsonl").read_text()
    def publish(body):
        uploading=target.with_suffix(".new")
        uploading.write_text(body)
        uploading.replace(target)
    publish(original)
    read_token,admin=secrets.token_hex(24),secrets.token_hex(24)
    env=dict(os.environ,IAM_CHECK_TOKEN=read_token,IAM_ADMIN_TOKEN=admin,IAM_DEADLINE_MS="100")
    with socket.socket() as sock:
        sock.bind(("127.0.0.1",0))
        port=sock.getsockname()[1]
    p=subprocess.Popen([ROOT/"target"/"release"/"iam-gateway","serve",target,f"127.0.0.1:{port}"],
                        env=env,stdout=subprocess.DEVNULL,stderr=subprocess.PIPE)
    def call(method,path,data=None,token=None):
        conn=http.client.HTTPConnection("127.0.0.1",port,timeout=2)
        try:
            body=None if data is None else json.dumps(data)
            h={"Authorization":f"Bearer {token}","Content-Type":"application/json"} if token else {}
            conn.request(method,path,body,h)
            res=conn.getresponse()
            return res.status,json.loads(res.read())
        finally:
            conn.close()
    try:
        for i in range(100):
            try:
                assert call("GET","/ready")[1]["revision"]==1
                break
            except OSError:
                if p.poll() is not None: raise RuntimeError(p.stderr.read().decode())
                time.sleep(.05)
        else: raise RuntimeError("service did not start")
        q=json.loads((ROOT/"examples"/"request.json").read_text())
        status,value=call("POST","/v1/check",q)
        assert status==401
        check=lambda data:call("POST","/v1/check",data,read_token)
        assert check(q)[1]["decision"]=="allow"
        status,value=check({**q,"revision_floor":2})
        assert (status,value["decision"])==(503,"stale")
        assert call("POST","/admin/reload",token=read_token)[0]==401
        publish(original+"\nnot-json\n")
        assert call("POST","/admin/reload",token=admin)[0]==422
        assert check(q)[1]["decision"]=="allow"
        publish(json.dumps({"revision":2,"attributes":{"team":{"kind":"text"}}})+"\n")
        assert call("POST","/admin/reload",token=admin)[0]==200
        s,v=check({**q,"revision_floor":2})
        assert (s,v["decision"],v["revision"])==(200,"deny",2)
        publish(original)
        assert call("POST","/admin/reload",token=admin)[0]==409
        assert call("GET","/ready")[1]["revision"]==2
        print("HTTP integration passed: auth required; stale blocks; invalid reload is atomic; valid revoke visible; rollback rejected")
    finally:
        p.terminate()
        try:
            p.wait(timeout=2)
        except subprocess.TimeoutExpired:
            p.kill(); p.wait()

