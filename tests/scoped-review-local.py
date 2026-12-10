#!/usr/bin/env python3
"""Run with an unpacked MySQL 8.x installation and Playwright Chromium. Uses a fresh DB."""
import contextlib
import json
import os
from pathlib import Path
import secrets
import shutil
import socket
import subprocess
import sys
import tempfile
import time
import urllib.request
import urllib.error

import pymysql
from console_split_fixture import setup, product_env, service_tokens

repo=Path(__file__).resolve().parents[1]
api=Path(sys.argv[1]).resolve()
out=Path(sys.argv[2]).resolve()
out.mkdir(parents=True,exist_ok=True)

def port():
    with socket.socket() as s:
        s.bind(("127.0.0.1",0))
        return s.getsockname()[1]

def wait(check):
    for _ in range(180):
        try: return check()
        except (OSError,pymysql.MySQLError): time.sleep(.07)
    raise RuntimeError("local fixture failed to become ready")

with tempfile.TemporaryDirectory(prefix="acloud-scope-review-") as d, contextlib.ExitStack() as stack:
    temp=Path(d)
    def spawn(args, env, cwd=None, name="run"):
        f=stack.enter_context((temp/(name+".log")).open("w+"))
        p=subprocess.Popen(args,env=env,stdout=f,stderr=f,cwd=cwd)
        def stop():
            if p.poll() is None:
                p.terminate()
                try: p.wait(timeout=8)
                except subprocess.TimeoutExpired: p.kill();p.wait()
        stack.callback(stop)
        return p, f
    mysql_port,api_port,web_port,edge_port=[port() for _ in range(4)]
    data=temp/"mysql"
    data.mkdir()
    mysqld=os.environ.get("ACLOUD_REVIEW_MYSQLD") or shutil.which("mysqld")
    if not mysqld: raise RuntimeError("set ACLOUD_REVIEW_MYSQLD")
    mysql=[mysqld,"--no-defaults",f"--datadir={data}"]
    if os.environ.get("ACLOUD_REVIEW_MYSQL_BASE"):
        mysql.append("--basedir="+os.environ["ACLOUD_REVIEW_MYSQL_BASE"])
    if os.environ.get("ACLOUD_REVIEW_MYSQL_MESSAGES"):
        mysql.append("--lc-messages-dir="+os.environ["ACLOUD_REVIEW_MYSQL_MESSAGES"])
    mysql_env={**os.environ}
    if os.environ.get("ACLOUD_REVIEW_MYSQL_LIBS"):
        mysql_env["LD_LIBRARY_PATH"]=os.environ["ACLOUD_REVIEW_MYSQL_LIBS"]
    with (temp/"init.log").open("w+") as f:
        r=subprocess.run(mysql+["--initialize-insecure"],env=mysql_env,stdout=f,stderr=f)
        if r.returncode!=0:
            f.seek(0);raise RuntimeError(f.read())
    _,mysql_log=spawn(mysql+["--bind-address=127.0.0.1",f"--port={mysql_port}","--socket=",
          "--secure-file-priv=NULL","--mysqlx=OFF",f"--pid-file={temp/'mysql.pid'}"],mysql_env,name="mysql")
    admin_pw=secrets.token_urlsafe(24)
    account_port=port()
    def connect(db=None):
        return pymysql.connect(host="127.0.0.1",port=mysql_port,user="root",database=db,ssl_disabled=True,autocommit=True)
    try:
        with wait(connect) as db,db.cursor() as sql:
            passwords=setup(sql,"review-admin",admin_pw)
            sql.execute("SELECT VERSION()")
            version=sql.fetchone()[0]
    except RuntimeError:
        mysql_log.seek(0);raise RuntimeError(mysql_log.read())
    api_env=product_env({**os.environ,"POLICY_MYSQL_PORT":str(mysql_port),"POLICY_MYSQL_HOST":"127.0.0.1"},passwords,"iam")
    api_env.pop("POLICY_MYSQL_SOCKET",None)
    keys=service_tokens()
    sync_key=keys["ACLOUD_SCOPED_SYNC_TOKEN"];check_key=keys["ACLOUD_SCOPED_CHECK_TOKEN"]
    api_env.update(keys, ACLOUD_ACCOUNT_ORIGIN=f"http://127.0.0.1:{account_port}",
                   ACLOUD_DNS_ORIGIN=f"http://127.0.0.1:{port()}",ACLOUD_KUBE_ORIGIN=f"http://127.0.0.1:{port()}")
    spawn([str(api),"account-console",f"127.0.0.1:{account_port}",f"http://127.0.0.1:{api_port}"],
          product_env(api_env,passwords,"account"),name="account")
    pdp_port=port()
    pdp_upstream=f"http://127.0.0.1:{api_port}"
    pdp_env=dict(os.environ,ACLOUD_SCOPED_SYNC_TOKEN=sync_key,ACLOUD_SCOPED_CHECK_TOKEN=check_key)
    api_env.update(ACLOUD_SCOPED_SYNC_TOKEN=sync_key,ACLOUD_SCOPED_CHECK_TOKEN=check_key,ACLOUD_SCOPED_POLICY_URL=f"http://127.0.0.1:{pdp_port}")
    spawn([str(api.with_name("acloud-iam-policy")),"scoped-policy",f"127.0.0.1:{pdp_port}",pdp_upstream,str(temp/"pdp.sqlite")],pdp_env,name="pdp")
    base=f"http://127.0.0.1:{web_port}"
    args=[str(api),"scoped-review",f"127.0.0.1:{api_port}",base,str(repo/"server/acloud-iam/core/examples/initial.jsonl")]
    web_env={**os.environ,"PORTAL_WEB_PORT":str(web_port),"PORTAL_BACKEND_URL":f"http://127.0.0.1:{api_port}","PORTAL_IAM_DIST":str(repo/"web/acloud-iam/dist")}
    spawn(["node","serve.mjs"],web_env,repo/"web/acloud-home",name="web")
    server,api_log=spawn(args,api_env,name="api")
    import sqlite3
    with sqlite3.connect(temp/"edge.sqlite") as local_db:
        local_db.executescript((repo/"tools/sqlite/30-scoped-review.sql").read_text())
    edge_base=f"http://127.0.0.1:{edge_port}"
    edge_args=[str(api),"scoped-edge-review",f"127.0.0.1:{edge_port}",f"http://127.0.0.1:{api_port}",str(temp/"edge.sqlite")]
    # Intentionally do not provide MySQL credentials to the edge.
    edge_env={k:v for k,v in os.environ.items() if not k.startswith("POLICY_MYSQL_")}
    edge_env.update(ACLOUD_SCOPED_SYNC_TOKEN=sync_key,ACLOUD_SCOPED_CHECK_TOKEN=check_key)
    edge,edge_log=spawn(edge_args,edge_env,name="edge")
    def edge_call(path,body=None,expect=200,key=check_key):
        req=urllib.request.Request(edge_base+path,
            headers={"Authorization":"Bearer "+key,"Content-Type":"application/json"},
            data=json.dumps(body).encode() if body is not None else None)
        try: r=urllib.request.urlopen(req,timeout=2)
        except urllib.error.HTTPError as e: r=e
        with r:
            assert r.status==expect
            return json.load(r)

    def healthy():
        with urllib.request.urlopen(base+"/api/health",timeout=2) as r: return r.status
    try:
        wait(healthy)
        wait(lambda:edge_call("/v1/scoped/status"))
        test_env={**os.environ,"ACLOUD_SCOPE_WEB":base,"ACLOUD_SCOPE_ADMIN":admin_pw,"ACLOUD_SCOPE_SCREENSHOTS":str(out),
                  "ACLOUD_SCOPE_EDGE":edge_base,"ACLOUD_SCOPE_EDGE_TOKEN":check_key}
        subprocess.run(["node",str(repo/"tests/scoped-review-browser.cjs")],env=test_env,check=True)
        with connect("acloud-iam") as db,db.cursor() as sql:
            sql.execute("SELECT revision FROM scoped_revision")
            rev=sql.fetchone()[0]
            sql.execute("SELECT COUNT(*) FROM scoped_audit")
            audit=sql.fetchone()[0]
            assert rev==audit+1 and audit>=20
            sql.execute("SELECT COUNT(*) FROM scoped_scope WHERE kind='account'")
            assert sql.fetchone()[0]==2
        server.terminate();server.wait(timeout=8)
        edge.terminate();edge.wait(timeout=8)
        spawn(edge_args,edge_env,name="edge-offline")
        assert wait(lambda:edge_call("/v1/scoped/status"))["active_revision"]==rev
        q={"action":"docs:Get","user":"review-reader","resources":["arn:jaco:docs:::bucket/monitoring/dashboards"],"revision_floor":rev}
        assert edge_call("/v1/scoped/check",q)["checks"][0]["decision"]=="implicit_deny"
        assert edge_call("/v1/scoped/check",{**q,"revision_floor":rev+1},expect=503)["decision"]=="stale"
        edge_call("/v1/scoped/check",q,expect=401,key=sync_key)
        print("SQLite edge: offline restart, latest published revision and stale revision fence confirmed.")
        spawn(args,api_env,name="api-restart")
        wait(healthy)
        subprocess.run(["node",str(repo/"tests/scoped-review-browser.cjs"),"--restart"],env=test_env,check=True)
        print(f"MySQL {version}: revision {rev}; {audit} audited changes; persisted scopes and policies after restart.")
    except Exception:
        api_log.seek(0);sys.stderr.write(api_log.read());edge_log.seek(0);sys.stderr.write(edge_log.read());raise
