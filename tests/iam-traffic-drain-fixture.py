"""Readiness-gated application ingress and independent authenticated publisher.

This localhost-only fixture models two separate paths, not a production
proxy or a Kubernetes EndpointSlice controller.
"""
from contextlib import contextmanager
from http.client import HTTPConnection, HTTPException
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
from pathlib import Path
import runpy
from threading import Lock, Thread

KIT = runpy.run_path(str(Path(__file__).with_name("iam-replica-baseline-fixture.py")))
request = KIT["request"]
wait_policy_revision = KIT["wait_policy_revision"]
DNS = KIT["dns"]
BINDINGS = "/api/scoped/restricted-grants-page"
SYNC = "/internal/policy/bundle/0"


@contextmanager
def application_gateway(iam):
    # Exact routes and one fixed loopback upstream. Requests to /internal
    # are never sent to IAM, with or without an Authorization header.
    allowed = {("POST", "/api/login"), ("GET", "/api/session"), ("POST", BINDINGS)}
    counters = {"forwarded":0,"drained":0,"blocked_routes":0}
    lock = Lock()

    def count(key):
        with lock:
            counters[key]+=1

    def stats():
        with lock:
            return dict(counters)

    class Gate(BaseHTTPRequestHandler):
        def log_message(self,*_):
            pass

        def reply(self,status,body,headers=()):
            self.send_response(status)
            for key,value in headers:
                self.send_header(key,value)
            self.send_header("Content-Length",str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def dispatch(self):
            if (self.command,self.path) not in allowed:
                count("blocked_routes")
                return self.reply(404,b"{}")
            try:
                status,doc,_=request(iam,"/api/ready")
            except (OSError,HTTPException):
                status,doc=503,None
            if not (status==200 and doc=={"status":"ready"}):
                count("drained")
                return self.reply(503,b'{"status":"drained"}',[("Content-Type","application/json")])
            # Forward only fixture authentication/content headers, never the
            # Policy credential or the caller's chosen host.
            size=int(self.headers.get("Content-Length","0"))
            if not 0<=size<=8192:
                return self.reply(400,b"{}")
            body=self.rfile.read(size)
            headers={k:self.headers[k] for k in ("Cookie","Content-Type") if k in self.headers}
            connection=HTTPConnection("127.0.0.1",iam,timeout=5)
            try:
                count("forwarded")
                connection.request(self.command,self.path,body=body,headers=headers)
                reply=connection.getresponse()
                output=reply.read()
                self.reply(reply.status,output,[(k,v) for k,v in reply.getheaders()
                    if k.lower() in ("content-type","set-cookie","cache-control")])
            finally:
                connection.close()

        do_GET=do_POST=dispatch

    with ThreadingHTTPServer(("127.0.0.1",0),Gate) as gateway:
        worker=Thread(target=gateway.serve_forever,daemon=True)
        worker.start()
        try:
            yield gateway.server_address[1],stats
        finally:
            gateway.shutdown()
            worker.join()


def private_bundle(iam,token=None):
    """Verify the committed version without recording the bundle or secret."""
    headers={"Authorization":"Bearer "+token} if token else {}
    connection=HTTPConnection("127.0.0.1",iam,timeout=3)
    try:
        connection.request("GET",SYNC,headers=headers)
        response=connection.getresponse()
        raw=response.read()
        return response.status,json.loads(raw)["revision"] if response.status==200 else None
    finally:
        connection.close()


def verify(a,b,policy_a,policy_b,password,token,stop_policy,start_cold_policy):
    with application_gateway(a) as (public,stats):
        status,login,headers=request(public,"/api/login",method="POST",
            payload={"username":"gaoyan","password":password})
        assert status==200 and login["authenticated"] is True
        session=headers["set-cookie"].split(";",1)[0]
        before=login["revision"]
        wait_policy_revision(policy_a,before)
        wait_policy_revision(policy_b,before)
        body={"scope":DNS["PROJECT"],"limit":15,"filter":{"kind":"inherited_user","id":DNS["ACTOR"]}}
        def app_read():
            return request(public,BINDINGS,method="POST",cookie=session,payload=body)[:2]

        status,old=app_read()
        assert status==200 and old["revision"]==before
        assert {row["subject"] for row in old["items"]}=={DNS["GROUP"],DNS["SECOND_GROUP"]}
        sent=stats()["forwarded"]
        assert request(public,SYNC)[0]==404
        assert private_bundle(a)==(401,None)
        stop_policy()
        assert request(a,"/api/health")[:2]==(200,{"status":"ok"})
        assert request(a,"/api/ready")[:2]==(503,{"status":"not_ready"})
        assert app_read()==(503,{"status":"drained"})
        assert private_bundle(a,token)==(200,before)
        assert stats()=={"forwarded":sent,"drained":1,"blocked_routes":1}

        # The still-ready peer commits the normal revocation. A's publisher
        # can pick up the committed revision despite being drained for apps.
        status,changed,_=request(b,"/api/scoped/changes",method="POST",cookie=session,
            payload={"expected_revision":before,
                     "change":{"kind":"remove_group_member","group":DNS["GROUP"],"user":DNS["ACTOR"]}})
        assert status==201,(status,changed)
        latest=changed["revision"]
        assert latest==before+1
        assert private_bundle(a,token)==(200,latest)
        assert request(public,SYNC)[0]==404
        assert app_read()==(503,{"status":"drained"})
        assert stats()=={"forwarded":sent,"drained":2,"blocked_routes":2}

        # Cold Policy fetches the new bundle through the independent path.
        # It cannot depend on application readiness for its first sync.
        start_cold_policy()
        wait_policy_revision(policy_a,latest)
        wait_policy_revision(policy_b,latest)
        assert request(a,"/api/ready")[:2]==(200,{"status":"ready"})
        status,current=app_read()
        assert status==200 and current["revision"]==latest
        assert {row["subject"] for row in current["items"]}=={DNS["SECOND_GROUP"]}
        assert stats()=={"forwarded":sent+1,"drained":2,"blocked_routes":2}
        return {"before_revision":before,"revoked_revision":latest,"drained_business_requests":2,
                "drained_requests_forwarded":0,"public_sync_status":404,"private_no_credential_status":401,
                "private_sync_while_drained":200,"cold_policy_recovered":True,
                "original_session_survived":True,"revoked_group_visible":False}
