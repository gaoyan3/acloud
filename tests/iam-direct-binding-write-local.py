"""Direct role binding transport and scope authorization against disposable services."""
import json, os, runpy, secrets, sys, time
from pathlib import Path
repo=Path(__file__).resolve().parent.parent
h=runpy.run_path(str(repo/"tests/workspace-role-version-local.py"))
c,fixture,Relay=h["console"],h["f"],h["Relay"]
binaries,out=map(lambda x:Path(x).resolve(),sys.argv[1:])
out.mkdir(parents=True,exist_ok=True)
relay=Relay(trace_actor="admin")
password=secrets.token_urlsafe(24)
measurements=[]
with fixture.servers(mysqld=os.environ["ACLOUD_REVIEW_MYSQLD"],mysql=os.environ["ACLOUD_REVIEW_MYSQL"]) as nodes:
    credentials=fixture.bootstrap(nodes,admin_hash=fixture.fixture_argon2id(password))
    with c.serve(binaries,nodes,credentials,out,fixture_password=password,policy_proxy=relay.listen) as (ports,offline):
        iam=ports["iam"]
        _,headers=c.expect(c.request(iam,"/api/login",method="POST",payload={"username":"admin","password":password}),{200},"fixture login")
        cookie=headers["set-cookie"].split(";",1)[0]
        doc={"Version":"2012-10-17","Statement":[{"Effect":"Allow","Action":"iam:ListRoles","Resource":"*"}]}
        scope="a/default"
        selected={"account":scope,"role":scope+"/account-admin"}
        def change(change,role=None,measured=False,expected=201):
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
        def set_guard(action):
            rules={"Version":"2012-10-17","Statement":[{"Effect":"Deny","Action":action,"Resource":"*",
                   "Condition":{"StringEquals":{"acloud:workspaceproject":number,"acloud:bindingmode":"direct"}}}]}
            change({"kind":"edit_policy","policy":guard,"name":"Binding guard","description":"","document_json":json.dumps(rules)})
        batch={"kind":"grant_targets","account":scope,"role":created,"subject_kind":"user","subject":"admin",
               "target":{"kind":"projects","ids":[scopes[0],scopes[-1]]}}
        def state():
            return [nodes["iam"].root(statement) for statement in (
                "SELECT revision FROM `acloud-iam`.scoped_revision;",
                f"SELECT scope_id FROM `acloud-iam`.scoped_grant WHERE role_id='{created}' ORDER BY scope_id;",
                f"SELECT revision,scope_id FROM `acloud-iam`.scoped_role_grant_audit WHERE role_id='{created}' ORDER BY revision,scope_id;")]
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
        change(dict(binding,kind="revoke"))
        change({"kind":"revoke","scope":scopes[-1],"role":created,"subject_kind":"user","subject":"admin"},selected,True)
print(json.dumps(measurements,ensure_ascii=False,sort_keys=True))
