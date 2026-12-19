"""Role creation and policy replacement transport and authorization regression."""
import json, os, runpy, secrets, sys, time
from collections import Counter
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
        def change(change,role=None,measured=False,expected=201,actions=()):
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
                assert len(trace)==1 and Counter(trace[0][1])==Counter(actions*(2 if role else 1)),trace
                measurements.append({"operation":change["kind"],"selected":bool(role),"policy_rpcs":len(trace),
                    "actions":[item[1] for item in trace],"elapsed_ms":round(elapsed_ms,3)})
            if expected==201:
                assert result["revision"]==revision+1
                c.wait_policy_revision(ports["policy"],result["revision"])
            return result

        policies=[change({"kind":"policy","scope":scope,"name":f"Fixture link {i}","document_json":json.dumps(doc)})["id"] for i in range(15)]
        for p in ([],policies[:1],policies):
            body={"kind":"role","scope":scope,"name":"Role links fixture","policies":p}
            for role in (None,selected):
                actions=["iam:CreateRole"]+(["iam:AttachRolePolicy"]+["iam:AttachPolicy"]*len(p) if p else [])
                created=change(body,role,True,actions=actions)["id"]
                assert nodes["iam"].root(f"SELECT policy_id FROM `acloud-iam`.scoped_role_policy WHERE role_id='{created}' ORDER BY policy_id;")==[(v,) for v in sorted(p)]
                change({"kind":"role_policies","role":created,"policies":[]},role,True,
                       actions=["iam:AttachRolePolicy"]+["iam:DetachPolicy"]*len(p))
                assert not nodes["iam"].root(f"SELECT policy_id FROM `acloud-iam`.scoped_role_policy WHERE role_id='{created}';")
        # Independently deny role creation, its link action, or one named
        # policy attachment: none may persist a partial role.
        exact,_=c.expect(c.request(iam,"/api/scoped/catalog-item",method="POST",cookie=cookie,payload={
            "workspace":{"scope":scope},"kind":"policy","id":policies[0]}),{200},"policy ARN")
        guard=change({"kind":"policy","scope":scope,"name":"Role creation guard","document_json":json.dumps(doc)})["id"]
        holder=change({"kind":"role","scope":scope,"name":"Role creation guard","policies":[guard]})["id"]
        binding={"kind":"grant","scope":scope,"role":holder,"subject_kind":"user","subject":"admin"}
        change(binding)
        def deny(action,resource):
            rule={"Version":"2012-10-17","Statement":[{"Effect":"Deny","Action":action,"Resource":resource}]}
            change({"kind":"edit_policy","policy":guard,"name":"Role creation guard","description":"",
                    "document_json":json.dumps(rule)})
        def revision():
            return nodes["iam"].root("SELECT revision FROM `acloud-iam`.scoped_revision;")
        for action,resource in (("iam:CreateRole","*"),("iam:AttachRolePolicy","*"),
                                ("iam:AttachPolicy",exact["item"]["arn"])):
            deny(action,resource)
            before=revision()
            change({"kind":"role","scope":scope,"name":"Denied fixture role","policies":policies[:2]},selected,expected=403)
            assert revision()==before
            assert not nodes["iam"].root("SELECT id FROM `acloud-iam`.scoped_role WHERE name='Denied fixture role';")
        existing=change({"kind":"role","scope":scope,"name":"Detach fixture role","policies":[policies[1]]},selected)["id"]
        change({"kind":"role_policies","role":existing,"policies":policies[:1]},selected,expected=403)
        deny("iam:DetachPolicy","*")
        before=revision()
        change({"kind":"role_policies","role":existing,"policies":[]},selected,expected=403)
        assert revision()==before
        assert nodes["iam"].root(f"SELECT policy_id FROM `acloud-iam`.scoped_role_policy WHERE role_id='{existing}';")==[(policies[1],)]
        change(dict(binding,kind="revoke"))
        change({"kind":"role_policies","role":existing,"policies":policies[:1]},selected,True,
               actions=["iam:AttachRolePolicy","iam:AttachPolicy","iam:DetachPolicy"])
print(json.dumps(measurements,ensure_ascii=False,sort_keys=True))
