"""Bounded Policy transport for bulk group role grants against real loopback services."""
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
                measurements.append({"operation":change["kind"],"selected":bool(role),"policy_rpcs":len(trace),
                    "actions":[item[1] for item in trace],"elapsed_ms":round(elapsed_ms,3)})
            if expected==201:
                assert result["revision"]==revision+1
                c.wait_policy_revision(ports["policy"],result["revision"])
            return result

        roles=[change({"kind":"role","scope":scope,"name":f"Bulk fixture {i}","reusable":True,"policies":[]})["id"] for i in range(20)]
        scopes=[change({"kind":"project","account":scope,"code":f"batch-probe-{i}"})["id"] for i in range(50)]
        for i,(width,count) in enumerate(((2,2),(9,9),(50,20))):
            for role in (None,selected):
                group=change({"kind":"group","scope":scope,"code":f"bind-fixture-{i}-{int(role is not None)}","name":"Batch group fixture"})["id"]
                change({"kind":"group_role_grants","account":scope,"group":group,"roles":roles[:count],
                        "target":{"kind":"projects","ids":scopes[:width]}},role,True)
                stats=measurements[-1]
                decisions=Counter(action for batch in stats.pop("actions") for action in batch)
                factor=2 if role else 1
                assert decisions=={"iam:GetGroup":width*factor,"iam:GrantRole":width*count*factor},stats
                expected_limit=1 if width<=9 else 2*((width*(count+1)+127)//128)
                assert 0<stats["policy_rpcs"]<=expected_limit,stats
                expected={(r,s) for r in roles[:count] for s in scopes[:width]}
                group_literal="0x"+group.encode("ascii").hex()
                for table in ("scoped_grant","scoped_role_grant_audit"):
                    rows=nodes["iam"].root(f"SELECT role_id,scope_id FROM `acloud-iam`.{table} WHERE subject_kind='group' AND subject_id={group_literal};")
                    assert set(rows)==expected and len(rows)==len(expected)
                stats.update(projects=width,roles=count,checks=sum(decisions.values()))
print(json.dumps(measurements,ensure_ascii=False,sort_keys=True))
