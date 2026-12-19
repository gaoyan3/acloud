"""Global sign-in suspension versus tenant-only access suspension."""
import json
from pathlib import Path
import runpy
from urllib.parse import urlencode

KIT = runpy.run_path(str(Path(__file__).with_name("iam-replica-baseline-fixture.py")))
request = KIT["request"]
wait_policy_revision = KIT["wait_policy_revision"]
DNS = KIT["dns"]


def verify(a,b,edge_a,edge_b,account,dns_port,password,evidence):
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
    return {"replicas":2,"tenant_suspend_preserves_login":True,"direct_iam_mutation_status":403,
        "explicit_deny_status":403,"global_disable_revision":blocked,"restore_revision":restored,
        "invalidated_sessions":2,"unrelated_session_survived":True,"old_login_status":401,
        "restore_keeps_old_sessions_revoked":True,"fresh_login_restored":True,
        "audit_and_session_deletion_verified":True}
