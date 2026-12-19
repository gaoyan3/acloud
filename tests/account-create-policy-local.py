"""Account provisioning and exact owner delegation on disposable MySQL and Policy."""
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
        def change(change,role=None,measured=False,expected=201,account_api=False):
            sess,_=c.expect(c.request(iam,"/api/session",cookie=cookie),{200},"session revision")
            revision=sess["revision"]
            offset=len(relay.trace)
            start=time.perf_counter()
            result,_=c.expect(c.request(ports["account"] if account_api else iam,"/api/account/changes" if account_api else "/api/scoped/changes",method="POST",cookie=cookie,intent="account-admin" if account_api else None,
                payload={"expected_revision":revision,"change":change,**({"active_role":role} if role else {})}),{expected},change["kind"])
            elapsed_ms=(time.perf_counter()-start)*1000
            if measured:
                trace=relay.trace[offset:]
                assert all(item[0]==revision and item[2]==200 for item in trace),trace
                required=[["iam:CreateAccount","iam:DelegateWorkspaceAdmin"]]
                if account_api: required.insert(0,["iam:ViewAccountConsole"])
                assert [item[1] for item in trace]==required, trace
                measurements.append({"operation":change["kind"],"selected":bool(role),"policy_rpcs":len(trace),
                    "actions":[item[1] for item in trace],"elapsed_ms":round(elapsed_ms,3)})
            if expected==201:
                assert result["revision"]==revision+1
                c.wait_policy_revision(ports["policy"],result["revision"])
            return result


        secondary=change({"kind":"user","username":"fixture-owner","password":password},account_api=True)["id"]
        def create(code,owner="admin",account_api=True,expected=201,measured=False):
            return change({"kind":"account","code":code,"name":"Account owner fixture","owner_user":owner},
                          account_api=account_api,expected=expected,measured=measured)
        create("batch-direct",account_api=False,measured=True)
        create("batch-account",owner=secondary,measured=True)
        # Positive account owner assignment creates membership, not a role.
        assert nodes["iam"].root("SELECT user_id FROM `acloud-iam`.scoped_account_owner WHERE account_id='a/batch-account';")==[(secondary,)]
        assert not nodes["iam"].root("SELECT role_id FROM `acloud-iam`.scoped_grant WHERE scope_id='a/batch-account' OR scope_id LIKE 'a/batch-account/%';")
        admin=nodes["account"].root("SELECT user_id FROM `acloud-account`.scoped_user_login WHERE username='admin';")[0][0]
        def denial(action,resource):
            return json.dumps({"Version":"2012-10-17","Statement":[{"Effect":"Deny","Action":"iam:"+action,"Resource":resource}]})
        guard=change({"kind":"policy","scope":"system","name":"Account creation guard",
                      "document_json":denial("CreateAccount","*")})["id"]
        role=change({"kind":"role","scope":"system","name":"Account creation guard","policies":[guard]})["id"]
        binding={"kind":"grant","scope":"system","role":role,"subject_kind":"user","subject":"admin"}
        change(binding)
        def denied(code,owner="admin",expected=403):
            before=nodes["iam"].root("SELECT revision FROM `acloud-iam`.scoped_revision;")
            create(code,owner=owner,expected=expected)
            assert nodes["iam"].root("SELECT revision FROM `acloud-iam`.scoped_revision;")==before
            assert not nodes["iam"].root(f"SELECT id FROM `acloud-iam`.scoped_scope WHERE id='a/{code}';")
            assert not nodes["iam"].root(f"SELECT target FROM `acloud-iam`.scoped_audit WHERE operation='account' AND target='a/{code}';")
        denied("deny-create")
        change({"kind":"edit_policy","policy":guard,"name":"Account creation guard","description":"",
                "document_json":denial("DelegateWorkspaceAdmin","arn:acloud:iam:::user/"+admin)})
        denied("deny-named-owner")
        create("batch-other-owner",owner=secondary,measured=True)
        change(dict(binding,kind="revoke"))
        denied("missing-owner","absent-fixture-owner",400)
        create("batch-restored",measured=True)
print(json.dumps(measurements,ensure_ascii=False,sort_keys=True))
