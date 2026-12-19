"""Global sign-in suspension versus tenant-only access suspension."""
from concurrent.futures import ThreadPoolExecutor
from contextlib import contextmanager
from http.client import HTTPConnection
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
from pathlib import Path
import runpy
from threading import Event, Thread
from urllib.parse import urlencode

KIT = runpy.run_path(str(Path(__file__).with_name("iam-replica-baseline-fixture.py")))
request = KIT["request"]
wait_policy_revision = KIT["wait_policy_revision"]
DNS = KIT["dns"]


@contextmanager
def verification_gate(listen_port, upstream):
    """Delay one normal verification request on the isolated local fixture."""
    pause, entered, resume = Event(), Event(), Event()
    held_status = []

    class Gate(BaseHTTPRequestHandler):
        def log_message(self, *_args):
            pass

        def do_POST(self):
            if self.path != "/internal/account/verify-password":
                self.send_error(404)
                return
            held = pause.is_set()
            if held:
                pause.clear()
                entered.set()
                if not resume.wait(3):
                    self.send_error(503)
                    return
            conn = HTTPConnection("127.0.0.1", upstream, timeout=2)
            try:
                conn.request("POST", self.path,
                             self.rfile.read(int(self.headers["Content-Length"])),
                             {"Authorization": self.headers["Authorization"],
                              "Content-Type": self.headers["Content-Type"]})
                response = conn.getresponse()
                body = response.read()
                if held:
                    held_status.append(response.status)
                self.send_response(response.status)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)
            finally:
                conn.close()

    with ThreadingHTTPServer(("127.0.0.1", listen_port), Gate) as server:
        worker = Thread(target=server.serve_forever, daemon=True)
        worker.start()
        try:
            yield pause, entered, resume, held_status
        finally:
            resume.set()
            server.shutdown()
            worker.join()


def verify(a,b,edge_a,edge_b,account,dns_port,password,evidence,gate,stage_reset_fixture,restart_peer):
    def read(port,path,status=200,**kwargs):
        actual,data,headers=request(port,path,**kwargs)
        assert actual==status,(path,actual,status,data)
        return data,headers

    def login(port,user,expected=200):
        data,headers=read(port,"/api/login",expected,method="POST",
                          payload={"username":user,"password":password})
        if expected!=200:
            assert "set-cookie" not in headers and "user" not in data
            return None
        return headers["set-cookie"].split(";",1)[0]

    admin=login(a,"gaoyan")
    target=DNS["ACTOR"]
    def session(port,cookie):
        return read(port,"/api/session",cookie=cookie)[0]

    def current():
        return session(a,admin)["revision"]

    def converge(rev):
        wait_policy_revision(edge_a,rev)
        wait_policy_revision(edge_b,rev)

    converge(current())
    tokens=[login(a,target),login(b,target)]
    unrelated=login(a,DNS["FULL"])
    observer=login(b,DNS["RELATION_READER"])

    def iam_change(change,expected=201):
        doc,_=read(a,"/api/scoped/changes",expected,method="POST",cookie=admin,
            payload={"expected_revision":current(),"change":change})
        if expected==201:
            converge(doc["revision"])
        return doc

    def account_change(change,cookie=admin,expected=201):
        doc,_=read(account,"/api/account/changes",expected,method="POST",cookie=cookie,intent="account-admin",
            payload={"expected_revision":current(),"change":change})
        if expected==201:
            converge(doc["revision"])
        return doc

    def assert_signed_in(cookies,expected):
        for port in (a,b):
            for cookie in cookies:
                data=session(port,cookie)
                assert data["authenticated"] is expected,(port,data)
                if not expected:
                    assert "user" not in data

    dns_path="/api/dns/zones?"+urlencode({"scope":DNS["PROJECT"],"role":DNS["READER"]})
    assert_signed_in(tokens,True)
    assert read(dns_port,dns_path,cookie=tokens[0])[0]["items"]
    suspension={"kind":"set_account_access","user":target,"account":DNS["ACCOUNT"],"disabled":True}
    iam_change(suspension)
    assert_signed_in(tokens,True)
    read(dns_port,dns_path,403,cookie=tokens[0])
    iam_change({**suspension,"disabled":False})
    assert read(dns_port,dns_path,cookie=tokens[0])[0]["items"]

    # A normal sign-in whose IAM version changes during Account verification
    # must be retried. It may neither mint a session nor rotate an old cookie.
    pause, entered, resume, held_status = gate
    pause.set()
    with ThreadPoolExecutor(max_workers=1) as pool:
        pending = pool.submit(request,b,"/api/login",method="POST",cookie=tokens[0],
                              payload={"username":target,"password":password})
        try:
            assert entered.wait(2)
            revised=read(a,"/api/scoped/changes",201,method="POST",cookie=admin,
                         payload={"expected_revision":current(),"change":suspension})[0]["revision"]
            assert session(b,tokens[0])["revision"]==revised
        finally:
            resume.set()
        status,data,headers=pending.result(timeout=5)
        assert held_status==[200],held_status
        assert status==503 and "set-cookie" not in headers and "user" not in data,(status,data)
    assert_signed_in(tokens,True)
    assert evidence(target)==(False,2,[])
    iam_change({**suspension,"disabled":False})

    disabled={"kind":"set_personal_sign_in","user":target,"disabled":True}
    # Only the account-admin channel may request this identity-wide change.
    iam_change(disabled,403)
    # Test explicit Deny even if the exact action is otherwise granted.
    policy=iam_change({"kind":"policy","scope":"system","name":"Identity lifecycle deny fixture",
        "document_json":json.dumps({"Version":"2012-10-17","Statement":[
            {"Effect":"Allow","Action":["iam:DisablePersonalSignIn","iam:EnablePersonalSignIn"],"Resource":"*"},
            {"Effect":"Deny","Action":"iam:DisablePersonalSignIn","Resource":"arn:acloud:iam:::user/"+target}]})})["id"]
    role=iam_change({"kind":"role","scope":"system","name":"Identity lifecycle reviewer","policies":[policy]})["id"]
    iam_change({"kind":"grant","scope":"system","role":role,"subject_kind":"user","subject":DNS["RELATION_READER"]})
    before=current()
    account_change(disabled,cookie=observer,expected=403)
    account_change({**disabled,"user":"nonexistent-person"},expected=403)
    assert current()==before
    assert_signed_in(tokens,True)
    assert evidence(target)==(False,2,[])

    # Invalidating every cookie is part of the same audited transaction.
    blocked=account_change(disabled)["revision"]
    assert evidence(target)==(True,0,[(blocked,"disable_person_signin")])
    assert_signed_in(tokens,False)
    assert_signed_in([unrelated],True)
    for port in (a,b):
        for token in tokens:
            read(port,"/api/scoped/restricted-grants-page",401,cookie=token,method="POST",
                 payload={"scope":DNS["PROJECT"],"limit":15})
        login(port,target,401)

    restored=account_change({**disabled,"disabled":False})["revision"]
    assert evidence(target)==(False,0,[(blocked,"disable_person_signin"),(restored,"enable_person_signin")])
    assert_signed_in(tokens,False)
    fresh=login(b,target)
    assert_signed_in([fresh,unrelated],True)
    assert read(dns_port,dns_path,cookie=fresh)[0]["items"]
    operation="1"*32
    held_revision=stage_reset_fixture(target,operation,True)
    assert current()==held_revision
    converge(held_revision)
    assert evidence(target)[1]==1
    assert_signed_in([fresh],False)
    assert_signed_in([unrelated],True)
    restart_peer()
    login(a,target,401)
    login(b,target,401)

    # Administrator-driven enable changes only the manual block, not the
    # outstanding reset. Conversely, ending a reset never lifts a manual block.
    account_change(disabled)
    account_change({**disabled,"disabled":False})
    login(b,target,401)
    account_change(disabled)
    completed_revision=stage_reset_fixture(target,operation,False)
    assert current()==completed_revision
    converge(completed_revision)
    login(a,target,401)
    assert evidence(target)[:2]==(True,0)
    account_change({**disabled,"disabled":False})
    assert_signed_in([*tokens,fresh],False)
    assert_signed_in([login(b,target),unrelated],True)

    return {"replicas":2,"tenant_suspend_preserves_login":True,"direct_iam_mutation_status":403,
        "explicit_deny_status":403,"global_disable_revision":blocked,"restore_revision":restored,
        "invalidated_sessions":2,"unrelated_session_survived":True,"old_login_status":401,
        "restore_keeps_old_sessions_revoked":True,"fresh_login_restored":True,
        "audit_and_session_deletion_verified":True,
        "in_flight_login_new_revision_status":503,"existing_cookie_preserved":True,
        "reset_hold_blocks_existing_session_row":True,"reset_hold_survives_restart":True,
        "manual_signin_change_independent_of_reset_hold":True}
