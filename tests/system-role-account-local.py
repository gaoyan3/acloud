#!/usr/bin/env python3
"""Real Account/IAM/Policy fixture for delegated system RBAC."""
import argparse
from importlib.util import module_from_spec, spec_from_file_location
import json
from pathlib import Path
import secrets
import shutil

spec = spec_from_file_location("console", Path(__file__).with_name("four-service-console-local.py"))
console = module_from_spec(spec)
spec.loader.exec_module(console)
fixture = console.fixture

def verify(bin_dir, output):
    password = secrets.token_urlsafe(24)
    with fixture.servers(mysqld=shutil.which("mysqld"), mysql=shutil.which("mysql")) as nodes:
        credentials = fixture.bootstrap(nodes, admin_hash=fixture.fixture_argon2id(password))
        seed = ",".join(f"('system/rbac-fixture-{i:03}','system','RBAC option {i:03}',0)" for i in range(17))
        nodes["iam"].root("INSERT INTO `acloud-iam`.scoped_role (id,owner,name,reusable) VALUES "+seed+";")
        with console.serve(bin_dir, nodes, credentials, output, fixture_password=password) as (ports, offline):
            iam, account, policy = (ports[x] for x in ("iam", "account", "policy"))
            def login(name):
                _, h = console.expect(console.request(iam, "/api/login", method="POST", payload={
                    "username":name,"password":password,
                }), {200}, "test login")
                return h["set-cookie"].split(";",1)[0]

            admin = login("admin")
            rev = console.expect(console.request(iam, "/api/session", cookie=admin), {200}, "session")[0]["revision"]
            console.wait_policy_revision(policy, rev)

            def request(port, path, data, cookie=admin, expect=200):
                return console.expect(console.request(port, path, method="POST", cookie=cookie, payload=data,
                    intent="account-admin" if port == account else None), {expect}, path)[0]

            def mutation(change, *, port=account, cookie=admin, expect=201, at=None):
                nonlocal rev
                path="/api/account/changes" if port==account else "/api/scoped/changes"
                result = request(port,path,{"expected_revision":rev if at is None else at,"change":change},cookie,expect)
                if expect==201:
                    assert result["revision"]==rev+1
                    rev=result["revision"]
                    console.wait_policy_revision(policy,rev)
                else:
                    assert console.expect(console.request(policy,"/ready"),{200},"policy revision")[0]["revision"]==rev
                return result

            def add(name):
                user = mutation({"kind":"user","username":name,"name":name,"password":password})["id"]
                mutation({"kind":"grant","scope":"system","role":"system/personal-self-service",
                          "subject_kind":"user","subject":user})
                return user

            def grants(subject, cookie=admin, expect=200):
                return request(account,"/api/account/user-relations-page",{
                    "user":subject,"tab":"roles","page":{"limit":30},
                },cookie,expect)

            def preview(subject, selected, cookie=admin, expect=200, at=None):
                return request(account,"/api/account/user-role-revoke-preview",{
                    "user":subject,"role":selected,"expected_revision":rev if at is None else at,
                },cookie,expect)

            def options(subject, cookie=admin, expect=200, query="", cursor=None):
                p={"limit":15,"query":query}
                if cursor is not None:p["cursor"]=cursor
                return request(account,"/api/account/system-role-options-page",{"user":subject,"page":p},cookie,expect)

            role="system/platform-admin"
            self_role="system/personal-self-service"
            recipient=add("rbac-recipient")
            account_only=add("rbac-local-admin")
            mutation({"kind":"add_member","scope":"a/default","username":"rbac-local-admin"},port=iam)
            mutation({"kind":"grant","scope":"a/default","role":"system/builtin-account-admin",
                      "subject_kind":"user","subject":account_only},port=iam)
            local=login("rbac-local-admin")
            peer=login("rbac-recipient")
            assert any(row["id"]==role and row["scope"]=="system" for row in grants("admin")["items"])
            assert preview("admin",role)["revision"]==rev
            assert [r["id"] for r in options(recipient,query="全局管理员")["items"]]==[role]
            assert any(row["id"]=="system/builtin-account-admin" for row in options(recipient)["items"])
            first=options(recipient,query="RBAC option")
            assert len(first["items"])==15 and first["next_cursor"]
            second=options(recipient,query="RBAC option",cursor=first["next_cursor"])
            assert len(second["items"])==2 and second["next_cursor"] is None
            assert len({row["id"] for row in first["items"]+second["items"]})==17
            options(recipient,query="not the same filter",cursor=first["next_cursor"],expect=400)
            options(recipient,cookie=local,expect=403)
            options(recipient,cookie=None,expect=401)
            change={"kind":"grant","scope":"system","role":role,"subject_kind":"user","subject":recipient}
            mutation(change,cookie=local,expect=403)
            mutation(dict(change,scope="a/default"),expect=400)
            mutation(dict(change,subject_kind="group"),expect=400)
            request(account,"/api/account/user-relations-page",{"user":recipient,"tab":"roles","page":{"limit":30}},peer,403)

            old=rev
            mutation(change)
            assert any(row["id"]==role and row["scope"]=="system" for row in grants(recipient)["items"])
            assert options(recipient,query="全局管理员")["items"]==[]
            # Existing session gains and loses the Policy decisions; no username check.
            grants("admin",cookie=peer)
            mutation(change,expect=409,at=old)
            mutation(dict(change,kind="revoke"),cookie=local,expect=403)

            # Even a principal holding the wildcard role is bound by explicit Deny.
            deny=mutation({"kind":"policy","scope":"system","name":"Deny system role revoke test",
                           "document_json":json.dumps({"Version":"2012-10-17","Statement":[{
                               "Effect":"Deny","Action":"iam:RevokeRole","Resource":"*"}]})},port=iam)["id"]
            restricted=mutation({"kind":"role","scope":"system","name":"Revoke denied test","policies":[deny]},port=iam)["id"]
            mutation(dict(change,role=restricted))
            for selected in (role,self_role):
                preview("admin",selected,cookie=peer,expect=403)
                preview("admin",selected)
            # Compare the paginated IAM binding view against the Account
            # relation view; neither role names nor hidden admin flags matter.
            def iam_binding_hints(cookie):
                page=request(iam,"/api/scoped/grants-page",{"scope":"system","user":recipient,"limit":30},cookie)
                assert page["next_cursor"] is None
                return {r["role"]:request(iam,"/api/scoped/grant-revoke-capability",{
                            "scope":r["scope"],"role":r["role"],"all_projects":r["all_projects"],
                        },cookie)["allowed"] for r in page["items"]
                        if r["scope"]=="system" and r["kind"]=="user" and r["subject"]==recipient}
            for cookie,can_revoke in ((admin,True),(peer,False)):
                expected={self_role:can_revoke,role:can_revoke,restricted:can_revoke}
                assert iam_binding_hints(cookie)==expected
                account_rows=grants(recipient,cookie=cookie)["items"]
                assert {r["id"] for r in account_rows if r["scope"]=="system" and r["source"]=="user"}==set(expected)
                assert all("can_revoke" not in row for row in account_rows)
                for selected,allowed in expected.items():
                    preview(recipient,selected,cookie=cookie,expect=200 if allowed else 403)
            mutation(dict(change,kind="revoke",role=self_role),cookie=peer,expect=403)
            mutation(dict(change,kind="revoke"),cookie=peer,expect=403)
            mutation(dict(change,kind="revoke",role=restricted))
            mutation(dict(change,kind="revoke"))
            assert [row["id"] for row in grants(recipient)["items"]]==[self_role]
            grants("admin",cookie=peer,expect=403)

            # The API accepts other system-owned roles with the same checks.
            arbitrary=mutation({"kind":"role","scope":"system","name":"Test system role"},port=iam)["id"]
            options_now=options(recipient,query="Test system role")["items"]
            assert [r["id"] for r in options_now]==[arbitrary]
            mutation(dict(change,role=arbitrary))
            assert any(row["id"]==arbitrary for row in grants(recipient)["items"])
            mutation(dict(change,role=arbitrary,kind="revoke"))
            assert [row["id"] for row in grants(recipient)["items"]]==[self_role]
            # The role-centric page is generic and lists bindings by exact
            # system role. Ordinary account admins cannot read or replace them.
            def members(*, cookie=admin, expect=200, available=False, query="", cursor=None, selected=role):
                return request(account, "/api/account/system-role-members-page",
                               {"role": selected, "limit": 15, "query": query, "available": available,
                                **({"cursor": cursor} if cursor else {})}, cookie, expect)
            [initial_admin] = members()["items"]
            assert initial_admin["username"]=="admin" and initial_admin["id"].startswith("u_")
            admin_id=initial_admin["id"]
            assert members(query="not on the list")["items"]==[]
            assert [r["id"] for r in members(available=True,query="rbac-recipient")["items"]]==[recipient]
            assert members(available=True,query="admin")["items"]!=members(query="admin")["items"]
            def directory(query="", cursor=None, cookie=admin, expect=200):
                return request(account,"/api/account/system-role-directory-page",
                               {"query":query,"limit":15,**({"cursor":cursor} if cursor else {})},
                               cookie,expect)
            assert [r["id"] for r in directory("Test system role")["items"]]==[arbitrary]
            assert [r["id"] for r in directory("账号管理员")["items"]]==["system/builtin-account-admin"]
            assert directory(cookie=local)["items"]==[], "account scope cannot expose system role metadata"
            directory(cookie=None,expect=401)
            directory_first=directory("RBAC option")
            assert len(directory_first["items"])==15
            directory_next=directory("RBAC option",directory_first["next_cursor"])
            assert len(directory_next["items"])==2 and directory_next["next_cursor"] is None
            directory("unmatched",directory_first["next_cursor"],expect=400)
            directory("RBAC option","invalid",expect=400)
            assert members(selected=arbitrary)["can_grant"] and members(selected=arbitrary)["can_revoke"]
            members(cookie=local,expect=403)
            members(cookie=local,expect=403,available=True)
            assert members(selected="system/builtin-account-admin")["items"]==[]
            members(cursor="not a cursor",expect=400)
            assert members(selected=arbitrary)["items"]==[]
            mutation(change)
            replacement=add("rbac-replacement")
            replace={"kind":"replace_system_role_member","role":role,"previous":recipient,"next":replacement}
            mutation(replace,cookie=local,expect=403)
            mutation(replace,port=iam,expect=403)
            mutation(dict(replace,next="admin"),expect=409)
            mutation(replace,at=rev-1,expect=409)
            mutation(dict(change,role=restricted))
            mutation(replace,cookie=peer,expect=403)
            assert {r["id"] for r in members()["items"]}=={admin_id,recipient}
            mutation(dict(change,kind="revoke",role=restricted))
            recipient_roles_before=grants(recipient)["items"]
            assert any(row["id"]==role for row in recipient_roles_before)
            mutation(replace)
            assert {r["id"] for r in members()["items"]}=={admin_id,replacement}
            assert not any(row["id"]==role for row in grants(recipient)["items"])
            audit=nodes["iam"].root("SELECT operation FROM `acloud-iam`.scoped_audit WHERE revision="+str(rev))
            assert audit==[("replace_system_role_member",)]
            mutation(dict(change,kind="revoke",subject=replacement))
            assert [r["username"] for r in members()["items"]]==["admin"]
            for n in range(17):
                username=f"fixture-role-page-{n:02}"
                candidate=add(username)
                mutation(dict(change,role=arbitrary,subject=candidate))
            front=members(selected=arbitrary,query="fixture-role-page")
            back=members(selected=arbitrary,query="fixture-role-page",cursor=front["next_cursor"])
            assert len(front["items"])==15 and len(back["items"])==2 and back["next_cursor"] is None
            assert len({r["id"] for r in front["items"]+back["items"]})==17
            members(selected=arbitrary,query="other filter",cursor=front["next_cursor"],expect=400)
            members(selected=arbitrary,query="fixture-role-page",cursor=front["next_cursor"],available=True,expect=400)
            mutation(dict(change,role=arbitrary,subject=back["items"][0]["id"],kind="revoke"))
            members(selected=arbitrary,query="fixture-role-page",cursor=front["next_cursor"],expect=409)
            with offline("policy"):
                preview("admin",role,expect=503)
                options(recipient,expect=503)
                members(expect=503)
                directory(expect=503)
        print(json.dumps({"system-role-options":True,"ordinary-account-admin-denied":True,
                          "grant-revoke-same-session":True,"arbitrary-system-role":True,"explicit-deny-blocks-admin":True,
                          "generic-role-member-page-and-atomic-replace":True,"system-role-directory":True,"authority-outage-closed":True},sort_keys=True))

if __name__=="__main__":
    cli=argparse.ArgumentParser(description=__doc__)
    cli.add_argument("--bin-dir",type=Path,required=True)
    cli.add_argument("--out",type=Path,required=True)
    args=cli.parse_args()
    args.out.mkdir(parents=True,exist_ok=True)
    verify(args.bin_dir.resolve(),args.out.resolve())
