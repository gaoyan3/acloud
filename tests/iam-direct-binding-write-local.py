"""Direct role binding transport and scope authorization against disposable services."""
import json, os, runpy, secrets, sys, time
from pathlib import Path
repo=Path(__file__).resolve().parent.parent
h=runpy.run_path(str(repo/"tests/workspace-role-version-local.py"))
c,fixture,Relay=h["console"],h["f"],h["Relay"]
baseline=sys.argv[3:]==["--group-read-baseline"]
assert not sys.argv[3:] or baseline
binaries,out=map(lambda x:Path(x).resolve(),sys.argv[1:3])
out.mkdir(parents=True,exist_ok=True)
relay=Relay(trace_actor="admin")
password=secrets.token_urlsafe(24)
measurements=[]
with fixture.servers(mysqld=os.environ["ACLOUD_REVIEW_MYSQLD"],mysql=os.environ["ACLOUD_REVIEW_MYSQL"]) as nodes:
    credentials=fixture.bootstrap(nodes,admin_hash=fixture.fixture_argon2id(password))
    group="a/default/legacy-confirm-group"
    nodes["iam"].root("USE `acloud-iam`; "
        f"INSERT INTO scoped_group VALUES ('{group}','a/default','Binding fixture group'); "
        f"INSERT INTO scoped_group_code VALUES ('{group}','a/default','binding-fixture-group');")
    with c.serve(binaries,nodes,credentials,out,fixture_password=password,policy_proxy=relay.listen) as (ports,offline):
        iam=ports["iam"]
        _,headers=c.expect(c.request(iam,"/api/login",method="POST",payload={"username":"admin","password":password}),{200},"fixture login")
        cookie=headers["set-cookie"].split(";",1)[0]
        doc={"Version":"2012-10-17","Statement":[{"Effect":"Allow","Action":"iam:ListRoles","Resource":"*"}]}
        scope="a/default"
        selected={"account":scope,"role":scope+"/account-admin"}
        def change(change,role=None,measured=False,expected=201,*,group_checks=None,complement=False):
            sess,_=c.expect(c.request(iam,"/api/session",cookie=cookie),{200},"session revision")
            revision=sess["revision"]
            offset=len(relay.trace)
            start=time.perf_counter()
            result,_=c.expect(c.request(iam,"/api/scoped/changes",method="POST",cookie=cookie,
                payload={"expected_revision":revision,"change":change,**({"active_role":role} if role else {})}),{expected},change["kind"])
            elapsed_ms=(time.perf_counter()-start)*1000
            if measured:
                trace=relay.trace[offset:]
                assert all(item[0]==revision and item[2]==200 for item in trace),trace
                action="iam:RevokeRole" if change["kind"].startswith("revoke") else "iam:GrantRole"
                targets=len(change.get("target",{}).get("ids",[None]))
                assert len(trace)==1 and trace[0][1]==[action]*(targets*(2 if role else 1)),trace
                measurements.append({"operation":change["kind"],"selected":bool(role),"policy_rpcs":len(trace),
                    "actions":[item[1] for item in trace],"elapsed_ms":round(elapsed_ms,3)})
            if group_checks is not None:
                trace=relay.trace[offset:]
                wire=[item[1] for item in trace]
                targets=len(change["target"]["ids"])
                bases=2 if role else 1
                assert all(item[0]==revision and item[2]==200 for item in trace),trace
                assert wire[0]==["iam:GrantRole"]*(targets*bases),wire
                assert len(wire)==1+group_checks,wire
                assert all(action=="iam:GetGroup" for batch in wire[1:] for action in batch),wire
                if expected==201 and group_checks:
                    # The canonical ARN and legacy ID alias are both checked.
                    assert sum(map(len,wire[1:]))==targets*(bases+int(complement))*2,wire
                measurements.append({"operation":"grant_group_targets","selected":bool(role),"status":expected,
                                     "policy_rpcs":len(wire),"group_reads":sum(map(len,wire[1:]))})
            if expected==201:
                assert result["revision"]==revision+1
                c.wait_policy_revision(ports["policy"],result["revision"])
            return result

        created=change({"kind":"role","scope":scope,"name":"Fixture binding role","reusable":True,"policies":[]})["id"]
        scopes=[change({"kind":"project","account":scope,"code":f"direct-bind-{i}"})["id"] for i in range(20)]
        for role in (None,selected):
            target={"scope":scope,"role":created,"subject_kind":"user","subject":"admin"}
            change(dict(target,kind="grant"),role,True)
            change(dict(target,kind="revoke"),role,True)
            target.pop("scope"); target["account"]=scope
            change(dict(target,kind="grant_targets",target={"kind":"all_projects"}),role,True)
            change(dict(target,kind="revoke_all_projects"),role,True)
            change(dict(target,kind="grant_targets",target={"kind":"projects","ids":scopes}),role,True)
            for project in scopes:
                change({"kind":"revoke","scope":project,"role":created,"subject_kind":"user","subject":"admin"},role)
        # A selected account role may allow both projects, but a policy in
        # the caller's full role set can still deny one exact binding target.
        guard=change({"kind":"policy","scope":scope,"name":"Binding guard","document_json":json.dumps(doc)})["id"]
        guard_role=change({"kind":"role","scope":scope,"name":"Binding guard","policies":[guard]})["id"]
        binding={"kind":"grant","scope":scope,"role":guard_role,"subject_kind":"user","subject":"admin"}
        change(binding)
        [number]=nodes["iam"].root(f"SELECT public_id FROM `acloud-iam`.scoped_workspace_number WHERE scope_id='{scopes[-1]}';")[0]
        def set_guard(action,resource="*"):
            condition={"acloud:workspaceproject":number}
            if action in ("iam:GrantRole","iam:RevokeRole"):
                condition["acloud:bindingmode"]="direct"
            rules={"Version":"2012-10-17","Statement":[{"Effect":"Deny","Action":action,"Resource":resource,
                   "Condition":{"StringEquals":condition}}]}
            change({"kind":"edit_policy","policy":guard,"name":"Binding guard","description":"","document_json":json.dumps(rules)})
        batch={"kind":"grant_targets","account":scope,"role":created,"subject_kind":"user","subject":"admin",
               "target":{"kind":"projects","ids":[scopes[0],scopes[-1]]}}
        def state(role_id=created):
            return [nodes["iam"].root(statement) for statement in (
                "SELECT revision FROM `acloud-iam`.scoped_revision;",
                f"SELECT scope_id FROM `acloud-iam`.scoped_grant WHERE role_id='{role_id}' ORDER BY scope_id;",
                f"SELECT revision,scope_id FROM `acloud-iam`.scoped_role_grant_audit WHERE role_id='{role_id}' ORDER BY revision,scope_id;")]
        set_guard("iam:GrantRole")
        before=state()
        change(batch,selected,expected=403)
        assert state()==before
        set_guard("iam:RevokeRole")
        change(batch,selected,True)
        before=state()
        change({"kind":"revoke","scope":scopes[-1],"role":created,"subject_kind":"user","subject":"admin"},
               selected,expected=403)
        assert state()==before
        change({"kind":"revoke","scope":scopes[0],"role":created,"subject_kind":"user","subject":"admin"},selected,True)
        group_role=change({"kind":"role","scope":scope,"name":"Fixture group binding role","reusable":True,"policies":[]})["id"]
        group_write=dict(batch,role=group_role,subject_kind="group",subject=group)
        for active in (None,selected):
            set_guard("iam:GrantRole")
            before=state(group_role)
            change(group_write,active,expected=403,group_checks=0)
            assert state(group_role)==before
            set_guard("iam:GetGroup","arn:acloud:iam::100000000000:group/legacy-confirm-group")
            before=state(group_role)
            group_rpcs=2 if baseline and active else 1
            change(group_write,active,expected=403,group_checks=group_rpcs)
            assert state(group_role)==before
            set_guard("iam:RevokeRole")
            reply=change(group_write,active,group_checks=group_rpcs)
            _,bindings,audit=state(group_role)
            assert bindings==[(scopes[0],),(scopes[-1],)],bindings
            assert {(str(reply["revision"]),scope) for scope in [scopes[0],scopes[-1]]}<=set(audit),audit
            # Clear the unrelated test guard before revoking the successful fixture grants.
            set_guard("iam:GrantRole")
            for project in (scopes[0],scopes[-1]):
                change({"kind":"revoke","scope":project,"role":group_role,"subject_kind":"group","subject":group},active)
        complement={"Version":"2012-10-17","Statement":[{"Effect":"Allow","Action":"iam:GetGroup",
                    "NotResource":"arn:acloud:iam::100000000000:group/irrelevant"}]}
        change({"kind":"edit_policy","policy":guard,"name":"Binding guard","description":"",
                "document_json":json.dumps(complement)})
        change(group_write,selected,group_checks=3,complement=True)
        assert state(group_role)[1]==[(scopes[0],),(scopes[-1],)]
        change(dict(binding,kind="revoke"))
        change({"kind":"revoke","scope":scopes[-1],"role":created,"subject_kind":"user","subject":"admin"},selected,True)
print(json.dumps(measurements,ensure_ascii=False,sort_keys=True))
