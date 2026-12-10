#!/usr/bin/env python3
"""Black-box tests for new V3 endpoint, revoke and atomic bundle reload."""
from pathlib import Path
from tempfile import TemporaryDirectory
import http.client
import json
import os
import secrets
import socket
import subprocess
import time

root=Path(__file__).resolve().parent.parent
read_token,admin=secrets.token_hex(32),secrets.token_hex(32)
with TemporaryDirectory() as tmp:
    bundle=Path(tmp)/"bundle.jsonl"
    original=(root/"examples"/"iam-bundle.jsonl").read_text()
    request=json.loads((root/"examples"/"iam-request.json").read_text())
    def publish(txt):
        staged=bundle.with_suffix(".new")
        staged.write_text(txt)
        staged.replace(bundle)
    publish(original)
    with socket.socket() as s:
        s.bind(("127.0.0.1",0))
        port=s.getsockname()[1]
    p=subprocess.Popen([root/"target"/"release"/"iam-gateway","iam-serve",bundle,f"127.0.0.1:{port}"],
         env={**os.environ,"IAM_CHECK_TOKEN":read_token,"IAM_ADMIN_TOKEN":admin,"IAM_DEADLINE_MS":"100"},
         stdout=subprocess.DEVNULL,stderr=subprocess.PIPE)
    def call(route,token=None,obj=None):
        h={"Authorization":"Bearer "+token} if token else {}
        con=http.client.HTTPConnection("127.0.0.1",port,timeout=3)
        try:
            con.request("GET" if route=="/ready" else "POST",route,json.dumps(obj) if obj is not None else None,h)
            r=con.getresponse()
            return r.status,json.loads(r.read())
        finally:
            con.close()
    try:
        for i in range(100):
            try:
                assert call("/ready")[1]["mode"]=="aws"
                break
            except OSError:
                assert p.poll() is None,p.stderr.read().decode()
                time.sleep(.05)
        else: raise RuntimeError("endpoint never became ready")
        def check(q):
            code,value=call("/v1/iam/check",read_token,q)
            return (code,value.get("decision") or value.get("error"))
        assert call("/v1/iam/check",None,request)[0]==401
        assert check(request)==(200,"allow")
        bad=json.loads(json.dumps(request))
        bad["checks"][0]["resource"]="arn:jaco:docs:::bucket/home/alice/private/a"
        assert check(bad)==(200,"explicit_deny")
        assert check({**request,"revision_floor":8})==(503,"stale")
        assert call("/admin/reload",read_token)[0]==401
        publish(original+"\n{")
        assert call("/admin/reload",admin)[0]==422
        assert check(request)==(200,"allow")
        rows=[json.loads(line) for line in original.splitlines()]
        rows[0]["revision"]=8
        rows[1]["policy"]={"Version":"2012-10-17","Statement":{"Effect":"Deny","Action":"docs:Get","Resource":"*"}}
        publish("\n".join(json.dumps(x) for x in rows)+"\n")
        assert call("/admin/reload",admin)[0]==200
        assert check({**request,"revision_floor":8})==(200,"explicit_deny")
        publish(original)
        assert call("/admin/reload",admin)[0]==409
        assert call("/ready")[1]["revision"]==8
        print("V3 HTTP checks passed: trusted auth, allow/deny, stale, invalid reload retention, revoke, rollback fencing")
    finally:
        p.terminate()
        try:p.wait(timeout=2)
        except subprocess.TimeoutExpired:p.kill();p.wait()

