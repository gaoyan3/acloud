#!/usr/bin/env python3
"""Console account isolation with a real Rust portal and two isolated stub authorities."""
import base64
import contextlib
import hashlib
import http.client
import http.cookiejar
import http.server
import json
import os
from pathlib import Path
import secrets
import socket
import ssl
import subprocess
import sys
import tempfile
import threading
import time
import urllib.error
import urllib.request

BIN = Path(sys.argv[1]).resolve()
PASSWORD = sys.argv[2:] == ["--password"]

def password_hash(secret):
    return subprocess.run([str(BIN),"hash-password"],input=secret+"\n",text=True,check=True,capture_output=True).stdout.strip()

class TestIngress(http.server.BaseHTTPRequestHandler):
    """Loopback test TLS terminator, preserving the browser Host and Origin."""
    def log_message(self, *_): pass
    def do_GET(self): self.proxy()
    def do_POST(self): self.proxy()
    def proxy(self):
        conn=http.client.HTTPConnection("127.0.0.1",self.server.upstream,timeout=12)
        try:
            body=self.rfile.read(int(self.headers.get("Content-Length","0"))) if self.command=="POST" else None
            conn.request(self.command,self.path,body=body,headers={k:v for k,v in self.headers.items()
                         if k.lower() in {"host","origin","cookie","content-type","authorization"}})
            res=conn.getresponse()
            body=res.read()
            self.send_response(res.status)
            for k,v in res.getheaders():
                if k.lower() in {"content-type","set-cookie","cache-control","location"}: self.send_header(k,v)
            self.send_header("Content-Length",str(len(body)))
            self.end_headers()
            self.wfile.write(body)
        finally: conn.close()

def secret():
    return base64.urlsafe_b64encode(secrets.token_bytes(32)).decode().rstrip("=")

class Authority(http.server.BaseHTTPRequestHandler):
    def log_message(self, *_): pass
    def do_GET(self): self.reply()
    def do_POST(self): self.reply()
    def reply(self):
        s = self.server
        s.requests.append((self.command,self.path))
        got=self.headers.get("x-acloud-expected-authority")
        if self.headers.get("Authorization") != "Bearer "+s.token:
            code, value = 401, {"error":"invalid authority credential"}
        elif got!=s.cluster:
            code, value = 409, {"error":"authority mismatch"}
        elif self.path=="/v1/head":
            code,value=200,{"cluster_id":s.cluster,"revision":s.revision}
        elif self.path.startswith("/v1/identities?"):
            code,value=200,{"revision":s.revision,"items":[{"id":s.cluster}]}
        elif self.command=="POST" and self.path=="/v1/changes":
            data=json.loads(self.rfile.read(int(self.headers["Content-Length"])))
            assert data["expected_revision"]==s.revision
            s.revision+=1
            code,value=200,{"revision":s.revision}
        else:
            code,value=404,{"error":"unknown"}
        body=json.dumps(value).encode()
        self.send_response(code)
        self.send_header("Content-Type","application/json")
        self.send_header("Content-Length",len(body))
        if got==s.cluster and code!=401:self.send_header("x-acloud-authority",s.cluster)
        self.end_headers()
        self.wfile.write(body)

with tempfile.TemporaryDirectory() as directory, contextlib.ExitStack() as stack:
    env=dict(os.environ)
    accounts=[]
    authorities=[]
    for i,(account,name) in enumerate([("lab-west","研究环境"),("payment-ledger","资金台账"),("archive","档案中心")]):
        stub=http.server.ThreadingHTTPServer(("127.0.0.1",0),Authority)
        stub.cluster="authority-"+str(i)
        stub.token=secret()
        stub.revision=43
        stub.requests=[]
        worker=threading.Thread(target=stub.serve_forever,daemon=True);worker.start()
        stack.callback(stub.server_close)
        stack.callback(stub.shutdown)
        key="ACLOUD_TEST_ACCOUNT_"+str(i)
        env[key]=stub.token
        accounts.append(dict(id=account,name=name,control_url="http://127.0.0.1:"+str(stub.server_port),
                             cluster_id=stub.cluster,control_token_env=key))
        authorities.append(stub)
    accounts[0]["projects"]=[dict(id="monitoring",name="监控平台"),dict(id="network",name="网络服务")]
    accounts[1]["projects"]=[dict(id="monitoring",name="账务监控"),dict(id="private",name="内部项目")]
    accounts[2]["projects"]=[dict(id="monitoring",name="归档监控")]
    lab_key=secret(); project_key=secret(); broker_key=secret()
    with socket.socket() as so:
        so.bind(("127.0.0.1",0)); port=so.getsockname()[1]
    backend="http://127.0.0.1:"+str(port)
    web_dir=os.environ.get("ACLOUD_ACCOUNT_WEB_DIR")
    if web_dir:
        with socket.socket() as so:
            so.bind(("127.0.0.1",0)); web_port=so.getsockname()[1]
        base="http://127.0.0.1:"+str(web_port)
        web=subprocess.Popen(["node","serve.mjs"],cwd=web_dir,stdout=subprocess.DEVNULL,
                             env={**env,"PORTAL_WEB_PORT":str(web_port),"PORTAL_BACKEND_URL":backend})
        stack.callback(lambda:(web.terminate(),web.wait(timeout=4)) if web.poll() is None else None)
    else:
        base=backend
    if PASSWORD:
        tls = http.server.ThreadingHTTPServer(("127.0.0.1",0),TestIngress)
        tls.upstream = web_port if web_dir else port
        pem=Path(directory)/"tls.pem"; pemkey=Path(directory)/"tls-key.pem"
        subprocess.run(["openssl","req","-x509","-newkey","rsa:2048","-nodes","-days","1","-subj","/CN=127.0.0.1",
                        "-keyout",str(pemkey),"-out",str(pem)],check=True,capture_output=True)
        ctx=ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        ctx.load_cert_chain(pem,pemkey)
        tls.socket=ctx.wrap_socket(tls.socket,server_side=True)
        threading.Thread(target=tls.serve_forever,daemon=True).start()
        stack.callback(tls.server_close)
        stack.callback(tls.shutdown)
        base="https://127.0.0.1:"+str(tls.server_port)
    doc=dict(public_origin=base,accounts=accounts,
             people=[dict(id="gaoyan",display_name="高岩",login_key_sha256=hashlib.sha256(lab_key.encode()).hexdigest(),
                          sso_subject="broker-subject-person",accounts={"lab-west":"admin","payment-ledger":"read_only"},
                          projects={"payment-ledger":["monitoring"]}),
                     dict(id="project-guest",display_name="项目成员",login_key_sha256=hashlib.sha256(project_key.encode()).hexdigest(),
                          projects={"archive":["monitoring"]})],
             broker=dict(issuer="https://idp.example.test",token_env="ACLOUD_TEST_BROKER",login_path="/auth/login"))
    if PASSWORD:
        doc.pop("broker")
        for person,pwd in zip(doc["people"],(lab_key,project_key)):
            person.pop("login_key_sha256")
            person.pop("sso_subject",None)
            person["password_hash"] = password_hash(pwd)
    cfg=Path(directory)/"directory.json"; cfg.write_text(json.dumps(doc))
    env.update(PORTAL_DIRECTORY_FILE=str(cfg),PORTAL_DIRECTORY_HTTP_LAB="1",PORTAL_PORT=str(port),
               PORTAL_HOST="127.0.0.1",ACLOUD_TEST_BROKER=broker_key,PORTAL_PASSWORD="legacy-must-not-work")
    if PASSWORD: env.pop("PORTAL_DIRECTORY_HTTP_LAB")
    login_field="password" if PASSWORD else "access_code"
    logs=stack.enter_context((Path(directory)/"portal.log").open("w+"))
    child=subprocess.Popen([str(BIN)],env=env,stdout=logs,stderr=logs)
    def shutdown():
        child.terminate()
        try:child.wait(timeout=4)
        except subprocess.TimeoutExpired:child.kill();child.wait()
    stack.callback(shutdown)
    def client(jar=None):
        if jar is None: jar=http.cookiejar.CookieJar()
        return urllib.request.build_opener(urllib.request.ProxyHandler({}),urllib.request.HTTPCookieProcessor(jar),
                                          urllib.request.HTTPSHandler(context=ssl._create_unverified_context()))
    jar=http.cookiejar.CookieJar()
    browser=client(jar)
    def call(path, expect=200, body=None, origin=base, auth=None, opener=browser):
        headers={}
        if body is not None:
            headers.update({"Origin":origin,"Content-Type":"application/json"})
        if auth:headers["Authorization"]="Bearer "+auth
        endpoint=backend if path.startswith("/internal/") else base
        req=urllib.request.Request(endpoint+path,data=json.dumps(body).encode() if body is not None else None,headers=headers)
        try:r=opener.open(req,timeout=12)
        except urllib.error.HTTPError as err:r=err
        with r:
            raw=r.read()
            value=json.loads(raw) if raw else None
            assert r.code==expect,(path,r.code,value,expect)
            return value
    for _ in range(80):
        try:call("/api/health");break
        except (OSError,urllib.error.URLError): time.sleep(.05)
    else:
        logs.flush();logs.seek(0);raise AssertionError(logs.read())
    flags=call("/api/session")
    assert flags["local_login"] == (not PASSWORD) and flags["password_login"] == PASSWORD
    if PASSWORD: assert flags["login_path"] is None
    call("/api/accounts/lab-west/head",401)
    call("/api/login",401,{"password":"legacy-must-not-work"})
    call("/api/login",403,{"username":"gaoyan",login_field:lab_key},origin="http://untrusted.example")
    if PASSWORD:
        wrong=call("/api/login",401,{"username":"gaoyan","password":"this-is-an-incorrect-password"})
        unknown=call("/api/login",401,{"username":"not-registered","password":lab_key})
        assert wrong==unknown and not list(jar)
    result=call("/api/login",body={"username":"gaoyan",login_field:lab_key})
    assert result["mode"]=="directory"
    if PASSWORD: assert len(list(jar))==1 and next(iter(jar)).secure
    assert result["user"]["id"]=="gaoyan" and [(a["id"],a["role"]) for a in result["accounts"]]==[("lab-west","admin"),("payment-ledger","read_only")]
    assert call("/api/me")["user"]["display_name"]=="高岩"
    assert len(call("/api/me/accounts")["accounts"])==2
    call("/api/head",403);call("/api/accounts/archive/head",403)
    a="/api/accounts/lab-west"; b="/api/accounts/payment-ledger"
    assert [p["id"] for p in result["accounts"][0]["projects"]]==["monitoring","network"]
    assert [p["id"] for p in result["accounts"][1]["projects"]]==["monitoring"]
    assert call(a+"/projects/monitoring/overview")["name"]=="监控平台"
    assert call(b+"/projects/monitoring/overview")["name"]=="账务监控"
    call(b+"/projects/private/overview",403)
    call("/api/accounts/archive/projects/monitoring/overview",403)
    call(b+"/projects/monitoring/overview?project=private",404)
    call(b+"/projects/monitoring/overview",405,body={})
    call(a+"/projects/monitoring/changes",404,body={})
    guest=client()
    g="/api/accounts/archive"
    assert call("/api/login",body={"username":"project-guest",login_field:project_key},opener=guest)["accounts"][0]["role"] is None
    assert call(g+"/projects/monitoring/overview",opener=guest)["name"]=="归档监控"
    call(g+"/head",403,opener=guest)
    call(g+"/identities?kind=user",403,opener=guest)
    call(g+"/changes",403,body={},opener=guest)
    call(a+"/projects/monitoring/overview",403,opener=guest)
    assert call(a+"/identities?kind=user")["items"][0]["id"]=="authority-0"
    assert call(b+"/identities?kind=user")["items"][0]["id"]=="authority-1"
    update={"operation_id":"test-op","expected_revision":43}
    call(b+"/changes",403,body=update)
    assert authorities[1].revision==43 and not any(m=="POST" for m,_ in authorities[1].requests)
    assert call(a+"/changes",body=update)["revision"]==44
    assert call(b+"/head")["revision"]==43
    # A recently remapped authority must not receive mutations.
    authorities[0].cluster="wrong-authority"
    call(a+"/changes",502,body={"operation_id":"mismatch","expected_revision":44})
    assert authorities[0].revision==44
    assert call(b+"/head")["revision"]==43
    assert not authorities[2].requests
    if PASSWORD:
        call("/internal/sso/exchange",404,body={},auth=broker_key)
    else:
        broker_client=client()
        exchange={"issuer":"https://idp.example.test","subject":"broker-subject-person"}
        call("/internal/sso/exchange",401,body=exchange,opener=broker_client)
        call("/internal/sso/exchange",403,body={**exchange,"subject":"other"},auth=broker_key,opener=broker_client)
        assert call("/internal/sso/exchange",body=exchange,auth=broker_key,opener=broker_client)["user"]["id"]=="gaoyan"
        assert call(b+"/head",opener=broker_client)["revision"]==43
    call("/api/logout",204,body={})
    call(b+"/head",401)
    call(b+"/projects/monitoring/overview",401)
    if web_dir:
        # Restore after deliberately simulating a wrong lineage above.
        authorities[0].cluster="authority-0"
        subprocess.run(["node",str(Path(__file__).with_name("account-switch-browser.cjs"))],
            env={**os.environ,"PORTAL_ACCOUNT_TEST_URL":base,"PORTAL_ACCOUNT_TEST_KEY":lab_key},check=True)
    print("OK: "+("personal password with no SSO and secure HTTPS cookie" if PASSWORD else "SSO exchange and lab key")+"; account/project switching, no fallback, read-only, wrong authority, logout")
