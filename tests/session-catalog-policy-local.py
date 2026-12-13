#!/usr/bin/env python3
"""Verify session directory failure handling against a real local Policy."""
import argparse
from concurrent.futures import ThreadPoolExecutor
from importlib.util import module_from_spec, spec_from_file_location
import json
from pathlib import Path
import secrets
import shutil

spec = spec_from_file_location("role_fixture", Path(__file__).with_name("workspace-role-version-local.py"))
fixture = module_from_spec(spec)
spec.loader.exec_module(fixture)
console, f, Relay = fixture.console, fixture.f, fixture.Relay
request, expect, actor = fixture.request, fixture.expect, fixture.ACTOR


def verify(ports, unavailable, pw, relay, *, baseline=False):
    iam = ports["iam"]
    login = "/api/login"
    session = "/api/session"

    def login_response(username, cookie=None):
        return request(iam, login, method="POST", cookie=cookie,
                       payload={"username": username, "password": pw})

    admin = expect(login_response("admin"), {200}, "admin login")[1]["set-cookie"].split(";", 1)[0]
    revision = expect(request(iam, session, cookie=admin), {200}, "initial revision")[0]["revision"]

    def change(value, identity=False):
        nonlocal revision
        port, path = (ports["account"], "/api/account/changes") if identity else (iam, "/api/scoped/changes")
        result = expect(request(port, path, method="POST", cookie=admin, intent="account-admin" if identity else None,
                                payload={"expected_revision": revision, "change": value}), {201}, value["kind"])[0]
        revision = result["revision"]
        console.wait_policy_revision(ports["policy"], revision)
        return result.get("id")

    account = "a/session-policy-fixture"
    project = account + "/work"
    change({"kind":"account", "code":"session-policy-fixture", "name":"Session Policy fixture", "owner_user":"admin"})
    change({"kind":"project", "account":account, "code":"work", "name":"Work"})
    change({"kind":"user", "username":actor, "password":pw}, True)
    change({"kind":"grant", "scope":"system", "role":"system/personal-self-service", "subject_kind":"user", "subject":actor})
    change({"kind":"add_member", "scope":account, "username":actor})
    policy = change({"kind":"policy", "scope":account, "name":"Session directory reader",
                     "document_json":json.dumps({"Version":"2012-10-17","Statement":[
                         {"Effect":"Allow","Action":["iam:GetAccount","iam:GetProject","iam:GetRole"],"Resource":"*"}]})})
    role = change({"kind":"role","scope":account,"name":"Session directory reader","policies":[policy]})
    change({"kind":"grant","scope":account,"subject_kind":"user","subject":actor,"role":role})
    _, headers = expect(login_response(actor), {200}, "actor login")
    cookie = headers["set-cookie"].split(";", 1)[0]
    mark = len(relay.trace)
    before = expect(request(iam, session, cookie=cookie), {200}, "complete session directory")[0]
    assert any(row["id"] == project for row in before["scopes"]), before
    assert any(row["id"] == role for row in before["roles_by_account"][account]), before
    actions = [a.lower() for _, action_list, _, _ in relay.trace[mark:] for a in action_list]
    account_checks = actions.count("iam:getaccount")
    project_checks = actions.count("iam:getproject")
    assert account_checks == (3 if baseline else 2), actions
    assert project_checks == (5 if baseline else 3), actions

    def stop_during_role_read(call):
        gate = relay.arm(skip=0)
        with ThreadPoolExecutor(max_workers=1) as worker:
            pending = worker.submit(call)
            try:
                assert gate["arrived"].wait(4), "session did not reach the late role check"
                with unavailable("policy"):
                    gate["release"].set()
                    status, doc, headers = pending.result(timeout=5)
                    if baseline:
                        assert status == 200 and doc.get("scopes") and not doc.get("roles_by_account"), (status, doc)
                    else:
                        assert status == 503 and not {"scopes","roles_by_account","default_scope"}.intersection(doc), (status, doc)
                        assert "set-cookie" not in headers, "a failed session read replaced the cookie"
                    return status
            finally:
                gate["release"].set()

    read = stop_during_role_read(lambda: request(iam, session, cookie=cookie))
    log = stop_during_role_read(lambda: login_response(actor, None if baseline else cookie))
    restored = expect(request(iam, session, cookie=cookie), {200}, "same session after Policy restart")[0]
    assert restored==before, (restored,before)
    return {"baseline":baseline,"late_role_check_session_status":read,
            "late_role_check_login_status":log,"account_checks":account_checks,
            "project_checks":project_checks,"same_session_full_recovery":True}


def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--bin-dir", type=Path, required=True)
    parser.add_argument("--out", type=Path, required=True)
    parser.add_argument("--baseline", action="store_true")
    args=parser.parse_args()
    args.out.mkdir(parents=True, exist_ok=True)
    pw=secrets.token_urlsafe(24)
    relay=Relay()
    with f.servers(mysqld=shutil.which("mysqld"),mysql=shutil.which("mysql")) as nodes:
        users=f.bootstrap(nodes,admin_hash=f.fixture_argon2id(pw))
        with console.serve(args.bin_dir.resolve(),nodes,users,args.out,fixture_password=pw,
                           policy_proxy=relay.listen) as (ports,unavailable):
            summary=verify(ports,unavailable,pw,relay,baseline=args.baseline)
    (args.out/"result.json").write_text(json.dumps(summary,indent=2)+"\n")
    print(json.dumps(summary))

if __name__=="__main__":
    main()
