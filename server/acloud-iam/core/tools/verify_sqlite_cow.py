#!/usr/bin/env python3
"""Focused route and page tests. Every non-503 verdict is checked at its own revision."""
from pathlib import Path
import concurrent.futures,http.client,json,os,secrets,socket,subprocess,sys,tempfile,threading,time
exe=Path(sys.argv[1]).resolve()
A="111111111111"; ACT="docs:Get"; R="arn:jaco:docs:::bucket/"
check,admin,explain=(secrets.token_hex(24) for _ in range(3))
def policy(*statements):return dict(Version="2012-10-17",Statement=list(statements))
def stmt(effect="Deny",**kwargs):return dict(Effect=effect,Action=ACT,**kwargs)
def put(i,p,scope="s"):return dict(op="put",id=i,kind="identity",scope=scope,policy=p)
def delete(i):return dict(op="delete",id=i)

with tempfile.TemporaryDirectory() as tmp:
    seed=Path(tmp)/"seed"; db=Path(tmp)/"local.sqlite"
    seed.write_text("\n".join(map(json.dumps,[
        dict(revision=100,actions={ACT:dict(resource_types={"object":R+"*"},required_types=["object"])}),
        dict(kind="identity",scope="s",policy=policy(stmt("Allow",Resource="*",Sid="Base")))
    ]))+"\n")
    with socket.socket() as s:s.bind(("127.0.0.1",0));port=s.getsockname()[1]
    env={**os.environ,"IAM_CHECK_TOKEN":check,"IAM_ADMIN_TOKEN":admin,"IAM_EXPLAIN_TOKEN":explain,"IAM_WORKERS":"4"}
    p=subprocess.Popen([exe,"iam-serve-sqlite",db,f"127.0.0.1:{port}",seed],env=env)
    def ask(path,body=None,secret=check):
        c=http.client.HTTPConnection("127.0.0.1",port,timeout=15)
        try:
            c.request("GET" if body is None else "POST",path,None if body is None else json.dumps(body),
                      {"Authorization":"Bearer "+secret,"Content-Type":"application/json"})
            r=c.getresponse();b=r.read()
            return r.status,([json.loads(x) for x in b.splitlines()] if path.endswith("explain") else json.loads(b))
        finally:c.close()
    def read(keys,attrs=None,floor=None):
        return dict(action=ACT,revision_floor=floor,caller=dict(kind="user",account=A,id=f"arn:aws:iam::{A}:user/alice",
                    identity_scopes=["s"],attributes=attrs or {}),
                    checks=[dict(action=ACT,resource=R+k,resource_type="object",resource_account=A) for k in keys])
    def update(label,rev,changes):
        return ask("/admin/update",dict(operation_id=label,expected_revision=rev,changes=changes),admin)
    def ok(res,rev,want,attrs=None,status=200):
        a,b=ask("/v1/iam/check",read(res,attrs,rev))
        assert (a,b.get("revision"),b.get("decision"))==(status,rev,want),(a,b,res,rev,want)
    try:
        for _ in range(500):
            try:
                if ask("/ready")[0]==200:break
            except OSError:
                if p.poll() is not None:raise
                time.sleep(.02)
        else:raise RuntimeError("not ready")
        changes=[
            put("unicode",policy(stmt(Resource=R+"文档/甲*",Sid="Utf8"))),
            put("variable",policy(stmt(Resource=R+"vars/${aws:PrincipalTag/owner}",Sid="Var"))),
            put("multi",policy(stmt(Resource=[R+"multi/one",R+"multi/second"],Sid="Shared"),
                               stmt(Resource=R+"multi/third",Sid="Third"))),
            put("not",policy(stmt(NotResource=R+"*",Sid="Negative"))),
            put("move",policy(stmt(Resource=R+"from",Sid="OldKey"))),
        ]
        st,v=update("patterns",100,changes);assert st==200,(st,v)
        ok(["文档/甲abc"],101,"explicit_deny")
        ok(["文档/乙abc"],101,"allow")
        ok(["vars/alice"],101,"explicit_deny",{"aws:PrincipalTag/owner":"alice"})
        ok(["vars/alice"],101,"indeterminate",status=503)
        ok(["unrelated"],101,"allow")
        ok(["multi/one"],101,"explicit_deny")
        ok(["multi/third"],101,"explicit_deny")
        ok(["multi/four"],101,"allow")
        st,v=update("change-key",101,[put("move",policy(stmt(Resource=R+"to",Sid="NewKey")))])
        assert st==200 and v["pages_touched"]==2 and v["bindings_compiled"]==1,v
        ok(["from"],102,"allow");ok(["to"],102,"explicit_deny")
        for rs in [["from","to"],["to","from"]]:ok(rs,102,"explicit_deny")
        st,records=ask("/v1/iam/explain",read(["to"]),explain)
        assert st==200 and sorted(x["statement"]["Sid"] for x in records if x.get("record")=="match")==["Base","NewKey"],records
        # Two concurrent writes from the same revision cannot both commit.
        def contend(i):return update(f"race-{i}",102,[put(f"race-{i}",policy(stmt(Resource=R+"race")))])
        with concurrent.futures.ThreadPoolExecutor(2) as pool: writes=list(pool.map(contend,range(2)))
        assert sorted(c for c,_ in writes)==[200,409],writes
        ok(["race"],103,"explicit_deny")
        # Revoke the moved dynamic binding and prove the previous key stays absent.
        st,v=update("revoke-key",103,[delete("move")]);assert st==200,(st,v)
        ok(["from","to"],104,"allow")
        st,v=ask("/admin/compact",{},admin);assert st==200 and v["revision"]==104,(st,v)
        ok(["from","to"],104,"allow");ok(["multi/one"],104,"explicit_deny")
        # A partial publication of a cross-page swap would make the guard resource
        # accessible between removing one Deny and adding the other.
        guarded=R+"protected/p0"
        one=lambda p,i:put(f"guard{i}",policy(stmt(Resource=p,Sid=f"Guard{i}")))
        st,v=update("guard-setup",104,[one(guarded,0),one(R+"off0",1)])
        assert st==200,v
        go=threading.Barrier(9)
        def read_many(_):
            go.wait()
            transitions=0
            for _ in range(180):
                code,row=ask("/v1/iam/check",read(["protected/p0"]))
                if code==503:
                    assert row.get("error")=="policy changed during evaluation",row
                    transitions+=1
                else:
                    assert (code,row.get("decision"))==(200,"explicit_deny"),row
            return transitions
        with concurrent.futures.ThreadPoolExecutor(8) as pool:
            workers=[pool.submit(read_many,i) for i in range(8)]
            go.wait()
            for i in range(70):
                j=i%2
                st,v=update(f"swap-{i}",105+i,[one(R+f"off{i+1}",j),one(guarded,1-j)])
                assert st==200 and v["active_revision"]==106+i,v
            races=sum(w.result() for w in workers)
        ok(["protected/p0"],175,"explicit_deny")
        print(json.dumps(dict(passed=True,concurrent_reads=1440,updates=70,
            transition_503=races,wrong_decisions=0,checks="exact, UTF-8 prefix, variable missing/hit, multiple Resource/Statement, NotResource, two-page move, Explain, conflicting writers, revoke, compact")))
    finally:p.terminate();p.wait(timeout=15)
