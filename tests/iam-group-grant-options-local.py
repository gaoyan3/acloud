"""Measure the group/role chooser's fixed reads using the real loopback Policy service."""
import argparse
from collections import Counter
import json
import os
from pathlib import Path
import runpy
import secrets

h = runpy.run_path(str(Path(__file__).with_name("workspace-role-version-local.py")))
console, fixture, Relay = (h[k] for k in ("console", "f", "Relay"))
ACCOUNT = "a/default"
CHOOSER = "/api/scoped/grant-options-page"
USERS = "/api/scoped/grant-user-options-page"


def run(args):
    relay = Relay(trace_actor="admin")
    password = secrets.token_urlsafe(24)
    stats = []
    args.out.mkdir(parents=True, exist_ok=True)
    with fixture.servers(mysqld=os.environ["ACLOUD_REVIEW_MYSQLD"], mysql=os.environ["ACLOUD_REVIEW_MYSQL"]) as nodes:
        credentials = fixture.bootstrap(nodes, admin_hash=fixture.fixture_argon2id(password))
        projects = [f"{ACCOUNT}/group-option-p{i:02}" for i in range(66)]
        numbers = [f"10000000000055{i:02}" for i in range(66)]
        nodes["iam"].root("USE `acloud-iam`; INSERT INTO scoped_scope VALUES " + ",".join(
            f"('{p}','{ACCOUNT}','project','group-option-p{i:02}','Fixture project {i:02}')"
            for i, p in enumerate(projects)) + "; INSERT INTO scoped_workspace_number VALUES " + ",".join(
            f"('{n}','{p}')" for n, p in zip(numbers, projects)) + ";")
        # Seed a group with an older internal ID and a distinct canonical code.
        legacy = ACCOUNT + "/group-picker-legacy"
        nodes["iam"].root("USE `acloud-iam`; "
            f"INSERT INTO scoped_group VALUES ('{legacy}','{ACCOUNT}','GroupPickerProbe group 0'); "
            f"INSERT INTO scoped_group_code VALUES ('{legacy}','{ACCOUNT}','group-picker-probe-0');")
        with console.serve(args.bin_dir.resolve(), nodes, credentials, args.out.resolve(),
                           fixture_password=password, policy_proxy=relay.listen) as (ports, unavailable):
            iam = ports["iam"]
            _, headers = console.expect(console.request(iam, "/api/login", method="POST",
                payload={"username":"admin","password":password}), {200}, "fixture login")
            cookie = headers["set-cookie"].split(";", 1)[0]
            selected = {"account":ACCOUNT,"role":ACCOUNT+"/account-admin"}

            def change(**change):
                session, _ = console.expect(console.request(iam, "/api/session", cookie=cookie), {200}, "read revision")
                data, _ = console.expect(console.request(iam, "/api/scoped/changes", method="POST", cookie=cookie,
                    payload={"expected_revision":session["revision"],"change":change}), {201}, change["kind"])
                console.wait_policy_revision(ports["policy"], data["revision"])
                return data.get("id")

            roles = [change(kind="role",scope=ACCOUNT,name=f"GroupPickerProbe role {i}",policies=[],reusable=True)
                     for i in range(4)]
            groups = [legacy] + [change(kind="group",scope=ACCOUNT,code=f"group-picker-probe-{i}",name=f"GroupPickerProbe group {i}")
                                 for i in range(1,4)]
            change(kind="grant", scope=projects[34], role=roles[0], subject_kind="group", subject=groups[0])
            change(kind="grant", scope=projects[34], role=roles[0], subject_kind="user", subject="admin")

            def page(kind, scope, active=None, *, limit=15, cursor=None, expected_status=200, trace=False,
                     query=None):
                target = {"kind":"projects","ids":scope}
                payload = {"account":ACCOUNT,"target":target,"active_role":active,"limit":limit,"cursor":cursor}
                if kind=="ordinary":
                    payload.update(kind="role",query="GroupPickerProbe")
                    actions={"iam:ListGrantOptions":1}
                elif kind=="roles":
                    payload.update(kind="role",group=groups[0],for_group=True,query="GroupPickerProbe")
                    actions = {"iam:ListGrantOptions":1,"iam:ListRoleGrants":1,"iam:GetGroup":2}
                elif kind=="groups":
                    payload.update(kind="group",fixed_role=roles[0],for_group=True,query="GroupPickerProbe")
                    actions = {"iam:ListGrantOptions":1,"iam:ListRoleSubjects":1}
                else:
                    payload.update(role=roles[0],query="admin")
                    actions = {"iam:ListUsers":1,"iam:ListRoleSubjects":1}
                if query is not None:
                    payload["query"]=query
                offset = len(relay.trace)
                data, _ = console.expect(console.request(iam, USERS if kind=="users" else CHOOSER, method="POST",
                    cookie=cookie,payload=payload), {expected_status}, f"{kind} chooser")
                if trace:
                    wire = relay.trace[offset:]
                    bases = 2 if active else 1
                    single_basis_group=kind=="roles" and not active and not args.group_batch_baseline
                    fixed_role_picker=kind in {"groups","users"} and not (args.fixed_role_baseline or args.baseline)
                    width=64 if kind=="ordinary" or single_basis_group or fixed_role_picker else 32
                    chunks=(len(scope)+width-1)//width
                    sequential=(args.baseline or (args.ordinary_baseline and kind=="ordinary")) and not (kind=="ordinary" and len(scope)==1)
                    counts = Counter(a for request in wire for a in request[1])
                    assert counts == {a:n*len(scope)*bases for a,n in actions.items()}, counts
                    assert all(r[0]==data["revision"] and r[2]==200 for r in wire), wire
                    assert len(wire) == chunks*(bases if sequential else 1), len(wire)
                    stats.append((kind,len(scope),bool(active),len(data["items"]),len(wire)))
                return data

            for width in (1,32,35):
                subset = projects[:width]
                for active in (None,selected):
                    for kind, objects in (("roles",roles),("groups",groups)):
                        expected = sorted(objects[1:] if width==35 else objects)
                        data = page(kind,subset,active,trace=True)
                        assert [item["id"] for item in data["items"]]==expected
                        data = page(kind,subset,active,limit=1,trace=True)
                        assert [item["id"] for item in data["items"]]==expected[:1] and data["next_cursor"]
                        data = page(kind,subset,active,cursor=data["next_cursor"],trace=True)
                        assert [item["id"] for item in data["items"]]==expected[1:] and not data["next_cursor"]
                    data = page("users",subset,active,trace=True)
                    assert [item["username"] for item in data["items"]]==([] if width==35 else ["admin"])

            # At 64 targets with a selected role, both checks and both bases
            # fill the wire envelope. A later project still requires its checks.
            for width in (50,64,65,66):
                subset=projects[:width]
                for active in (None,selected):
                    data=page("groups",subset,active,trace=True)
                    assert [item["id"] for item in data["items"]]==sorted(groups[1:])
                    first=page("groups",subset,active,limit=1,trace=True)
                    assert first["next_cursor"] and first["items"]==data["items"][:1]
                    assert page("groups",subset,active,cursor=first["next_cursor"],trace=True)["items"]==data["items"][1:]
                    assert page("users",subset,active,trace=True)["items"]==[]

            for width in (1,35,64,66):
                for active in (None,selected):
                    data=page("ordinary",projects[:width],active,trace=True)
                    assert [row["id"] for row in data["items"]]==sorted(roles)
                    first=page("ordinary",projects[:width],active,limit=1,trace=True)
                    assert first["next_cursor"] and first["items"]==data["items"][:1]
                    assert page("ordinary",projects[:width],active,cursor=first["next_cursor"],trace=True)["items"]==data["items"][1:]

            # Compare 40, 1 and 0 matching roles through real Policy
            # transport at the same revision. Only target count drives cost.
            dense = [change(kind="role",scope=ACCOUNT,name=f"DenseGrantFixture {i:02}",
                            policies=[],reusable=True) for i in range(40)]
            for width in (2,50):  # 50 is the group drawer limit.
                for active in (None,selected):
                    subset=projects[:width]
                    data=page("roles",subset,active,query="DenseGrantFixture",limit=40,trace=True)
                    assert sorted(item["id"] for item in data["items"])==sorted(dense)
                    first=page("roles",subset,active,query="DenseGrantFixture",limit=1,trace=True)
                    assert first["items"]==data["items"][:1] and first["next_cursor"]
                    rest=page("roles",subset,active,query="DenseGrantFixture",limit=40,
                              cursor=first["next_cursor"],trace=True)
                    assert rest["items"]==data["items"][1:] and not rest["next_cursor"]
                    absent=page("roles",subset,active,query="DenseGrantFixture absent",trace=True)
                    assert absent["items"]==[] and not absent["next_cursor"]

            def document(effect, action, **statement):
                return json.dumps({"Version":"2012-10-17","Statement":[{"Effect":effect,"Action":action,**statement}]})

            policy = change(kind="policy",scope=ACCOUNT,name="Picker guard",
                            document_json=document("Allow","iam:ListRoles",Resource="*"))
            role = change(kind="role",scope=ACCOUNT,name="Picker guard",policies=[policy])
            change(kind="grant",scope=ACCOUNT,role=role,subject_kind="user",subject="admin")

            def edit(doc):
                change(kind="edit_policy",policy=policy,name="Picker guard",description="",document_json=doc)

            edit(document("Deny","iam:GetGroup",Resource="*",
                          Condition={"StringEquals":{"acloud:workspaceproject":numbers[34]}}))
            for active in (None,selected):
                page("roles",projects[:35],active,expected_status=403)
                page("roles",projects[:34],active,trace=True)
            edit(document("Deny","iam:ListGrantOptions",Resource="*",
                          Condition={"StringEquals":{"acloud:workspaceproject":numbers[-1]}}))
            page("ordinary",projects,selected,expected_status=403)
            assert [row["id"] for row in page("ordinary",projects[:-1],selected,trace=True)["items"]]==sorted(roles)
            for active in (None,selected):
                assert set(page("groups",projects,active,expected_status=403))=={"error"}
                assert [item["id"] for item in page("groups",projects[:-1],active,trace=True)["items"]]==sorted(groups[1:])
            edit(document("Deny","iam:ListUsers",Resource="*",
                          Condition={"StringEquals":{"acloud:workspaceproject":numbers[-1]}}))
            for active in (None,selected):
                assert set(page("users",projects,active,expected_status=403))=={"error"}
                assert page("users",projects[:-1],active,trace=True)["items"]==[]
            edit(document("Deny","iam:ListRoleSubjects",Resource="*"))
            for active in (None,selected):
                assert [item["id"] for item in page("groups",projects[:64],active,trace=True)["items"]]==sorted(groups)
                assert [item["username"] for item in page("users",projects[:64],active,trace=True)["items"]]==["admin"]
            edit(document("Deny","iam:GrantRole",Resource="*"))
            page("roles",projects[:35],selected,trace=True)
            # Normal access still works when alias complement-proof fallback is needed.
            edit(document("Allow","iam:GetGroup",NotResource="arn:acloud:iam::100000000000:group/fixture-excluded"))
            for active in (None,selected):
                assert [item["id"] for item in page("roles",projects[:35],active)["items"]]==sorted(roles[1:])
            with unavailable("policy"):
                for active in (None,selected):
                    for kind in ("roles","groups","users"):
                        assert set(page(kind,projects[:50],active,expected_status=503))=={"error"}
            for active in (None,selected):
                assert [item["id"] for item in page("roles",projects[:50],active)["items"]]==sorted(roles[1:])
                assert [item["id"] for item in page("groups",projects[:64],active,trace=True)["items"]]==sorted(groups[1:])
                assert page("users",projects[:64],active,trace=True)["items"]==[]
    print(json.dumps(stats))


if __name__=="__main__":
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--bin-dir",type=Path,required=True)
    p.add_argument("--out",type=Path,required=True)
    p.add_argument("--baseline",action="store_true")
    p.add_argument("--ordinary-baseline",action="store_true")
    p.add_argument("--group-batch-baseline",action="store_true",help="expect the old unselected group target chunk size")
    p.add_argument("--fixed-role-baseline",action="store_true",help="expect the old fixed-role user and group target chunk size")
    run(p.parse_args())
