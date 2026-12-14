#!/usr/bin/env python3
"""Verify identity-only sessions against a real local Policy."""
import argparse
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


def verify(ports, unavailable, pw, relay):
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
    own_policy = change({"kind":"policy","scope":"system","name":"Session fixture identity",
                         "document_json":json.dumps({"Version":"2012-10-17","Statement":[{
                             "Effect":"Allow","Action":["iam:GetOwnSession","iam:ListOwnWorkspaces"],
                             "Resource":"arn:acloud:iam:::user/*",
                         }]})})
    own_role = change({"kind":"role","scope":"system","name":"Session fixture identity","policies":[own_policy]})
    change({"kind":"grant","scope":"system","role":own_role,"subject_kind":"user","subject":actor})
    change({"kind":"add_member", "scope":account, "username":actor})
    policy = change({"kind":"policy", "scope":account, "name":"Session directory reader",
                     "document_json":json.dumps({"Version":"2012-10-17","Statement":[
                         {"Effect":"Allow","Action":["iam:GetAccount","iam:GetProject","iam:GetRole"],"Resource":"*"}]})})
    role = change({"kind":"role","scope":account,"name":"Session directory reader","policies":[policy]})
    change({"kind":"grant","scope":account,"subject_kind":"user","subject":actor,"role":role})
    collections = {"scopes", "roles_by_account", "default_scope"}

    def session_only(call, description):
        mark = len(relay.trace)
        doc, headers = expect(call(), {200}, description)
        assert doc["session_view"] == "home-v1" and not collections.intersection(doc), doc
        actions = [a.lower() for _, batch, _, _ in relay.trace[mark:] for a in batch]
        assert actions == ["iam:getownsession"], actions
        return doc, headers

    before, headers = session_only(lambda: login_response(actor), "identity-only login")
    cookie = headers["set-cookie"].split(";", 1)[0]
    read, _ = session_only(lambda: request(iam, session, cookie=cookie), "identity-only session")
    assert before == read
    for retired_header in ("home-v1", "legacy"):
        equivalent, _ = session_only(lambda: request(iam, session, cookie=cookie, session_view=retired_header),
                                     "obsolete view header no longer selects a directory")
        assert equivalent == before

    selected, _ = expect(request(iam, "/api/scoped/workspace-context", method="POST", cookie=cookie,
                                 payload={"product":"iam","scope":project}), {200}, "separate explicit workspace")
    assert selected["selected"]["id"] == project, selected
    page, _ = expect(request(iam, "/api/scoped/workspace-roles-page", method="POST", cookie=cookie,
                              payload={"account":account,"scope":project,"limit":10}), {200}, "separate role options")
    assert role in {item["id"] for item in page["items"]}, page

    with unavailable("policy"):
        for call in (lambda: request(iam, session, cookie=cookie), lambda: login_response(actor, cookie)):
            status, doc, headers = call()
            assert status == 503 and not collections.intersection(doc), (status, doc)
            assert "set-cookie" not in headers, "a failed session request replaced the cookie"
    restored, _ = session_only(lambda: request(iam, session, cookie=cookie), "same session after Policy restart")
    assert restored == before, (restored,before)
    return {"login_checks":1,"session_checks":1,"action":"iam:GetOwnSession",
            "separate_workspace_and_roles":True,"policy_outage":503,"same_session_recovered":True}


def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--bin-dir", type=Path, required=True)
    parser.add_argument("--out", type=Path, required=True)
    args=parser.parse_args()
    args.out.mkdir(parents=True, exist_ok=True)
    pw=secrets.token_urlsafe(24)
    relay=Relay()
    with f.servers(mysqld=shutil.which("mysqld"),mysql=shutil.which("mysql")) as nodes:
        users=f.bootstrap(nodes,admin_hash=f.fixture_argon2id(pw))
        with console.serve(args.bin_dir.resolve(),nodes,users,args.out,fixture_password=pw,
                           policy_proxy=relay.listen) as (ports,unavailable):
            summary=verify(ports,unavailable,pw,relay)
    (args.out/"result.json").write_text(json.dumps(summary,indent=2)+"\n")
    print(json.dumps(summary))

if __name__=="__main__":
    main()
