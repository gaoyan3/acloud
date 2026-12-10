#!/usr/bin/env python3
"""End-to-end using two localhost domains, real MySQL, Rust IAM, Chromium and both Vite builds."""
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
    for _ in range(200):
        try:
            return check()
        except (OSError,pymysql.MySQLError): time.sleep(.06)
    raise RuntimeError("local fixture failed to become ready")

with tempfile.TemporaryDirectory(prefix="acloud-products-") as d,contextlib.ExitStack() as stack:
    tmp=Path(d)
    logs=[]
    def spawn(cmd,env,cwd=None,label="run"):
        log=stack.enter_context((tmp/(label+".log")).open("w+"))
        logs.append((label,log))
        child=subprocess.Popen(cmd,env=env,stdout=log,stderr=log,cwd=cwd)
        def stop():
            if child.poll() is None:
                child.terminate()
                try: child.wait(timeout=8)
                except subprocess.TimeoutExpired: child.kill();child.wait()
        stack.callback(stop)
        return child
    mysql_port,api_port,iam_port,kube_port=[port() for _ in range(4)]
    datadir=tmp/"mysql";datadir.mkdir()
    mysql_exe=os.environ.get("ACLOUD_REVIEW_MYSQLD") or shutil.which("mysqld")
    if not mysql_exe: raise RuntimeError("set ACLOUD_REVIEW_MYSQLD")
    m=[mysql_exe,"--no-defaults",f"--datadir={datadir}"]
    for suffix,flag in (("BASE","basedir"),("MESSAGES","lc-messages-dir")):
        if os.environ.get("ACLOUD_REVIEW_MYSQL_"+suffix):
            m.append("--"+flag+"="+os.environ["ACLOUD_REVIEW_MYSQL_"+suffix])
    m_env=dict(os.environ)
    if os.environ.get("ACLOUD_REVIEW_MYSQL_LIBS"):m_env["LD_LIBRARY_PATH"]=os.environ["ACLOUD_REVIEW_MYSQL_LIBS"]
    data=subprocess.run(m+["--initialize-insecure"],env=m_env,stdout=subprocess.DEVNULL,stderr=subprocess.PIPE)
    if data.returncode:raise RuntimeError(data.stderr.decode())
    spawn(m+["--bind-address=127.0.0.1",f"--port={mysql_port}","--socket=","--secure-file-priv=NULL",
        "--mysqlx=OFF",f"--pid-file={tmp/'mysql.pid'}"],m_env,label="mysql")
    pw=secrets.token_urlsafe(24)
    account_port=port()
    try:
        with wait(lambda:pymysql.connect(host="127.0.0.1",port=mysql_port,user="root",ssl_disabled=True,autocommit=True)) as db,db.cursor() as sql:
            passwords=setup(sql,"review-owner",pw)
        iam=f"http://iam.localhost:{iam_port}";kube=f"http://kube.localhost:{kube_port}"
        backend=f"http://127.0.0.1:{api_port}"
        env=product_env({**os.environ,"POLICY_MYSQL_PORT":str(mysql_port),"POLICY_MYSQL_HOST":"127.0.0.1"},passwords,"iam")
        env.pop("POLICY_MYSQL_SOCKET",None)
        keys=service_tokens()
        env.update(keys, ACLOUD_ACCOUNT_ORIGIN=f"http://127.0.0.1:{account_port}",
                   ACLOUD_DNS_ORIGIN=f"http://127.0.0.1:{port()}",ACLOUD_KUBE_ORIGIN=f"http://127.0.0.1:{port()}")
        spawn([str(api),"account-console",f"127.0.0.1:{account_port}",backend],
              product_env(env,passwords,"account"),label="account")
        registry=tmp/"actions.jsonl"
        registry_data=json.loads((repo/"server/acloud-iam/core/examples/initial.jsonl").read_text().splitlines()[0])
        registry_data["actions"]["kubernetes:ListClusters"]={"resource_types":{"cluster":"arn:acloud:kubernetes:::cluster/*"},"required_types":["cluster"]}
        registry.write_text(json.dumps(registry_data)+"\n")
        secret=secrets.token_urlsafe(32)
        pdp=port()
        env.update(keys,ACLOUD_SCOPED_POLICY_URL=f"http://127.0.0.1:{pdp}")
        spawn([str(api.with_name("acloud-iam-policy")),"scoped-policy",f"127.0.0.1:{pdp}",backend,str(tmp/"pdp.sqlite")],
            {**os.environ,**keys},label="scoped-policy")
        spawn([str(api),"scoped-review",f"127.0.0.1:{api_port}",iam,str(registry)],
              {**env,"ACLOUD_CONSOLE_KUBE_ORIGIN":kube,"ACLOUD_CONSOLE_BRIDGE_TOKEN":secret},label="iam-api")
        spawn(["node","serve.mjs"],{**os.environ,"PORTAL_WEB_PORT":str(iam_port),"PORTAL_BACKEND_URL":backend,"PORTAL_IAM_DIST":str(repo/"web/acloud-iam/dist")},
              repo/"web/acloud-home",label="iam-web")
        spawn(["node","review/console-gateway/kubernetes.mjs"],{**os.environ,"ACLOUD_KUBE_ORIGIN":kube,"ACLOUD_IAM_ORIGIN":iam,
            "ACLOUD_IAM_BACKEND":backend,"ACLOUD_CONSOLE_BRIDGE_TOKEN":secret},repo,label="kube")
        for url,p in ((iam,iam_port),(kube,kube_port)):
            def health():
                q=urllib.request.Request(f"http://127.0.0.1:{p}/api/health",headers={"Host":url.removeprefix("http://")})
                with urllib.request.urlopen(q,timeout=1) as r:return r.status
            assert wait(health)==200
        subprocess.run(["node",str(repo/"tests/console-products-browser.cjs")],env={**os.environ,
            "ACLOUD_IAM_TEST":iam,"ACLOUD_KUBE_TEST":kube,"ACLOUD_CONSOLE_BROWSER_PASSWORD":pw,"ACLOUD_CONSOLE_OUT":str(out)},check=True)
    except Exception:
        for label,log in logs:
            log.seek(0);sys.stderr.write(f"\n{label}:\n"+log.read())
        raise
