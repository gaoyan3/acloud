"""Exact IAM metadata write batching against disposable MySQL and real Policy."""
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
        def change(change,role=None,measured=False,expected=201):
            sess,_=c.expect(c.request(iam,"/api/session",cookie=cookie),{200},"session revision")
            revision=sess["revision"]
            offset=len(relay.trace)
            start=time.perf_counter()
            result,_=c.expect(c.request(iam,"/api/scoped/changes",method="POST",cookie=cookie,
                payload={"expected_revision":revision,"change":change,**({"active_role":role} if role else {})}),{expected},change["kind"])
            elapsed_ms=(time.perf_counter()-start)*1000
            if measured and expected==201:
                trace=relay.trace[offset:]
                assert all(item[0]==revision and item[2]==200 for item in trace),trace
                expected_actions=[{"edit":"Update","delete":"Delete"}[change["kind"].split("_")[0]]+change["kind"].split("_")[1].capitalize(), "Get"+change["kind"].split("_")[1].capitalize()]
                assert len(trace)==1 and Counter(trace[0][1])=={"iam:"+a:(2 if role else 1) for a in expected_actions}, trace
                measurements.append({"operation":change["kind"],"selected":bool(role),"policy_rpcs":len(trace),
                    "actions":[item[1] for item in trace],"elapsed_ms":round(elapsed_ms,3)})
            if expected==201:
                assert result["revision"]==revision+1
                c.wait_policy_revision(ports["policy"],result["revision"])
            return result
        for index,role in enumerate((None,selected)):
            for kind in ("role","policy"):
                draft={"kind":kind,"scope":scope,"name":f"Metadata fixture {kind} {index}"}
                if kind=="policy": draft["document_json"]=json.dumps(doc)
                id=change(draft)["id"]
                body={"kind":"edit_"+kind,kind:id,"name":f"Metadata edited {kind} {index}","description":"fixture"}
                if kind=="policy": body["document_json"]=json.dumps(doc)
                change(body,role,True)
                change({"kind":"delete_"+kind,kind:id},role,True)
        # Both halves must authorize independently. An account policy may
        # deny one action even when the selected role allows both.
        for kind in ("role","policy"):
            body={"kind":kind,"scope":scope,"name":"guarded metadata"}
            if kind=="policy": body["document_json"]=json.dumps(doc)
            id=change(body)["id"]
            path="/api/scoped/catalog-item"
            item,_=c.expect(c.request(iam,path,method="POST",cookie=cookie,payload={
                "workspace":{"scope":scope},"kind":kind,"id":id}),{200},"target ARN")
            guard=change({"kind":"policy","scope":scope,"name":"exact guard","document_json":json.dumps(doc)})["id"]
            guard_role=change({"kind":"role","scope":scope,"name":"guard role","policies":[guard]})["id"]
            binding={"kind":"grant","scope":scope,"role":guard_role,"subject_kind":"user","subject":"admin"}
            change(binding)
            table="scoped_role" if kind=="role" else "scoped_policy"
            before=lambda: nodes["iam"].root(
                f"SELECT name FROM `acloud-iam`.{table} WHERE id='{id}';"
                "SELECT revision FROM `acloud-iam`.scoped_revision;"
                f"SELECT COUNT(*) FROM `acloud-iam`.scoped_audit WHERE target='{id}';")
            for prefix in ("Get","Update","Delete"):
                action="iam:"+prefix+kind.capitalize()
                deny={"Version":"2012-10-17","Statement":[{"Effect":"Deny","Action":action,"Resource":item["item"]["arn"]}]}
                change({"kind":"edit_policy","policy":guard,"name":"exact guard","description":"","document_json":json.dumps(deny)})
                attempt={"kind":("delete_" if prefix=="Delete" else "edit_")+kind,kind:id}
                if prefix!="Delete":
                    attempt.update(name="denied edit",description="")
                    if kind=="policy": attempt["document_json"]=json.dumps(doc)
                snapshot=before()
                change(attempt,selected,expected=403)
                assert before()==snapshot
            change(dict(binding,kind="revoke"))
            snapshot=before()
            sess,_=c.expect(c.request(iam,"/api/session",cookie=cookie),{200},"current revision")
            remove={"kind":"delete_"+kind,kind:id}
            def expect_delete(status,revision):
                c.expect(c.request(iam,"/api/scoped/changes",method="POST",cookie=cookie,
                    payload={"expected_revision":revision,"change":remove,"active_role":selected}),{status},"guarded delete")
            expect_delete(409,sess["revision"]-1)
            with offline("policy"):
                expect_delete(503,sess["revision"])
            assert before()==snapshot
            change(remove,selected)
            change({"kind":"role_policy_delta","role":guard_role,"attach":[],"detach":[guard]})
            change({"kind":"delete_role","role":guard_role})
            change({"kind":"delete_policy","policy":guard})
print(json.dumps(measurements,ensure_ascii=False,sort_keys=True))
