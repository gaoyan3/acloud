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

    start=len(relay.trace)
    context="/api/scoped/workspace-context"
    for product in ("home","iam","kubernetes"):
        signed_out,_=expect(request(iam,context,method="POST",
                                    payload={"product":product,"scope":"system"}),{200 if product=="home" else 401},
                            "anonymous product entry")
        if product=="home":
            assert signed_out=={"authenticated":False,"mode":"scoped-db","password_login":True}, signed_out
        else:
            assert set(signed_out)=={"error"},signed_out
    assert len(relay.trace)==start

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
        for call in (lambda: request(iam, session, cookie=cookie), lambda: login_response(actor, cookie),
                     lambda: request(iam, "/api/scoped/workspace-context", method="POST", cookie=cookie,
                                     payload={"product":"iam","scope":project})):
            status, doc, headers = call()
            assert status == 503 and not (collections|{"selected","user"}).intersection(doc), (status, doc)
            assert "set-cookie" not in headers, "a failed session request replaced the cookie"
    restored, _ = session_only(lambda: request(iam, session, cookie=cookie), "same session after Policy restart")
    assert restored == before, (restored,before)
    def system_binding(name,effect,action,resource):
        doc=json.dumps({"Version":"2012-10-17","Statement":[
            {"Effect":effect,"Action":action,"Resource":resource}]})
        policy=change({"kind":"policy","scope":"system","name":name,"document_json":doc})
        role=change({"kind":"role","scope":"system","name":name,"policies":[policy]})
        return {"scope":"system","role":role,"subject_kind":"user","subject":actor}

    requested_actions=["iam:GetOwnSession","iam:ListOwnWorkspaces","iam:ListWorkspace"]

    def system_entry(wanted, *, available, selected_scope):
        mark=len(relay.trace)
        doc,_=expect(request(iam,"/api/scoped/workspace-context",method="POST",cookie=cookie,
                             payload={"product":"iam","scope":"system"}),{wanted},"system workspace entry")
        assert relay.trace[mark:]==[(revision,requested_actions,200,None)], relay.trace[mark:]
        if wanted==200:
            assert doc.get("system_available",False)==available, doc
            assert (doc.get("selected") or {}).get("id")==selected_scope, doc
            assert doc.get("scope_unavailable",False)==(selected_scope is None), doc
        else:
            assert not {"selected","system_available","user"}.intersection(doc), doc
        return doc

    allow_system=system_binding("Session system workspace","Allow","iam:ListWorkspace",
                                "arn:acloud:iam:::workspace/system")
    change(dict(allow_system,kind="grant"))
    system_entry(200,available=True,selected_scope="system")
    for action,resource in (
        ("iam:ListWorkspace","arn:acloud:iam:::workspace/system"),
        ("iam:ListOwnWorkspaces","arn:acloud:iam:::user/*"),
        ("iam:GetOwnSession","arn:acloud:iam:::user/*"),
    ):
        deny=system_binding("Session deny "+action.replace("iam:",""),"Deny",action,resource)
        change(dict(deny,kind="grant"))
        system_entry(403 if action=="iam:GetOwnSession" else 200,available=False,selected_scope=None)
        if action=="iam:ListWorkspace":
            explicit,_=expect(request(iam,"/api/scoped/workspace-context",method="POST",cookie=cookie,
                                      payload={"product":"iam","scope":project}),{200},"system denial is not project denial")
            assert explicit["selected"]["id"]==project and not explicit.get("system_available"), explicit
        change(dict(deny,kind="revoke"))
    system_entry(200,available=True,selected_scope="system")
    return {"login_checks":1,"session_checks":1,"action":"iam:GetOwnSession",
            "separate_workspace_and_roles":True,"policy_outage":503,"same_session_recovered":True,
            "system_workspace_rpc":1,"system_workspace_distinct_denies":3}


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
