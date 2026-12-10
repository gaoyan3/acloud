#!/usr/bin/env python3
"""SQLite publication, scope union, version fence and crash recovery."""
import concurrent.futures,http.client,json,os,secrets,socket,sqlite3,subprocess,sys,tempfile,time
from pathlib import Path
bin=Path(sys.argv[1]).resolve()
A="111111111111"; ACT="docs:Get"; R="arn:jaco:docs:::bucket/"
check,admin,diag=[secrets.token_hex(24) for _ in range(3)]
def pol(effect,resources="*",sid=None):
    s=dict(Effect=effect,Action=ACT,Resource=resources)
    if sid:s["Sid"]=sid
    return dict(Version="2012-10-17",Statement=s)
def entry(kind,scope,p):return dict(kind=kind,scope=scope,policy=p)
def put(x,scope,p,kind="identity"):return dict(op="put",id=x,kind=kind,scope=scope,policy=p)
def delete(x):return dict(op="delete",id=x)
def query(scope="alice",resource="obj",boundary=None,minrev=None):
    q=dict(action=ACT,caller=dict(kind="user",id=f"arn:aws:iam::{A}:user/{scope}",account=A,identity_scopes=[scope]),
        checks=[dict(action=ACT,resource=R+resource,resource_type="object",resource_account=A)])
    if boundary:q["caller"]["boundary_scope"]=boundary
    if minrev is not None:q["revision_floor"]=minrev
    return q
with tempfile.TemporaryDirectory() as tmp:
    db=Path(tmp)/"policy.sqlite"; seed=Path(tmp)/"bootstrap.jsonl"
    seed.write_text("\n".join(json.dumps(v) for v in [
        dict(revision=40,actions={ACT:dict(resource_types={"object":R+"*"},required_types=["object"])}),
        entry("identity","alice",pol("Allow","*","AliceBase")),
        entry("identity","bob",pol("Allow","*","BobShared")),
        entry("identity","switch",pol("Allow","*","OldA")),
        entry("identity","switch",pol("Deny","*","OldD")),
        entry("boundary","bound",pol("Allow",R+"obj","Original")),
        entry("endpoint","endpoint-1",pol("Allow","*","Endpoint1") | {"Statement":pol("Allow","*","Endpoint1")["Statement"] | {"Principal":"*"}}),
    ])+"\n")
    def start(initial=False,crash=False):
        with socket.socket() as sock:sock.bind(("127.0.0.1",0));port=sock.getsockname()[1]
        env={**os.environ,"IAM_CHECK_TOKEN":check,"IAM_ADMIN_TOKEN":admin,"IAM_EXPLAIN_TOKEN":diag,"IAM_WORKERS":"6"}
        if crash:env["IAM_TEST_CRASH_AFTER_SQLITE_COMMIT"]="1"
        proc=subprocess.Popen([bin,"iam-serve-sqlite",db,f"127.0.0.1:{port}"]+([seed] if initial else []),env=env,stdout=subprocess.DEVNULL)
        def ask(path, q=None, token=check):
            c=http.client.HTTPConnection("127.0.0.1",port,timeout=30)
            try:
                c.request("GET" if q is None else "POST",path,None if q is None else json.dumps(q,indent=2),
                    {"Authorization":"Bearer "+token,"Content-Type":"application/json"})
                r=c.getresponse();b=r.read()
                return r.status,([json.loads(l) for l in b.splitlines()] if path.endswith("explain") else json.loads(b))
            finally:c.close()
        for _ in range(600):
            try:
                status,v=ask("/ready")
                if status==200:return proc,ask,v
            except OSError:
                if proc.poll() is not None:raise RuntimeError(f"gateway exited: {proc.returncode}")
                time.sleep(.025)
        proc.terminate();proc.wait(timeout=5);raise RuntimeError("ready timeout")
    def stop(proc):proc.terminate();proc.wait(timeout=10)
    def check_result(ask,label,q,status,decision,rev):
        code,v=ask("/v1/iam/check",q)
        assert (code,v["decision"],v["revision"])==(status,decision,rev),(label,code,v)
        print(json.dumps(dict(case=label,status=code,verdict=v)),flush=True)
    def update(ask,rev,op,changes,status=200):
        code,v=ask("/admin/update",dict(operation_id=op,expected_revision=rev,changes=changes),admin)
        assert code==status,(op,code,v,status)
        print(json.dumps(dict(case=op,status=code,update=v)),flush=True)
        return v
    proc,ask,ready=start(initial=True)
    try:
        assert ready["revision"]==40 and ready["mode"]=="sqlite" and ready["statements"]==6,ready
        check_result(ask,"bootstrap from SQLite",query(),200,"allow",40)
        disallowed=ask("/admin/update",dict(operation_id="no-auth",expected_revision=40,changes=[delete("seed-1")]))
        assert disallowed[0]==401,disallowed
        data=[put("alice-deny","alice",pol("Deny",R+"obj","AddedDeny"))]
        assert update(ask,40,"append-deny",data)["active_revision"]==41
        check_result(ask,"new Deny overrides old Allow",query(),200,"explicit_deny",41)
        check_result(ask,"unrelated binding preserved",query("bob"),200,"allow",41)
        assert update(ask,40,"append-deny",data)["replayed"]
        update(ask,40,"append-deny",[delete("seed-1")],409)
        update(ask,40,"old-expected",[delete("seed-1")],409)
        # Incomplete or invalid conditions must not become active.
        update(ask,41,"invalid-condition",[put("bad","alice",{"Version":"2012-10-17","Statement":{
            "Effect":"Allow","Action":ACT,"Resource":"*","Condition":{"Typo":{"test":"x"}}}})],422)
        # endpoint and gateway_endpoint share a logical layer and cannot both populate one slot.
        a=pol("Allow");a["Statement"]["Principal"]="*"
        update(ask,41,"invalid-endpoint-overlap",[put("duplicate","endpoint-1",a,"gateway_endpoint")],422)
        update(ask,41,"append-boundary",[put("new-bound","bound",pol("Allow",R+"extra","NewBoundary"),"boundary")])
        check_result(ask,"allow union within one boundary logical scope",query("bob","extra","bound"),200,"allow",42)
        check_result(ask,"existing boundary still works",query("bob","obj","bound"),200,"allow",42)
        # Remove old Deny and Allow together: both generations must refuse.
        def observer():
            for _ in range(160):
                status,v=ask("/v1/iam/check",query("switch"))
                assert (status,v.get("decision")) in {(200,"explicit_deny"),(200,"implicit_deny"),(503,"stale")} or (status==503 and v.get("error")=="policy changed during evaluation"),v
        with concurrent.futures.ThreadPoolExecutor(max_workers=1) as pool:
            test=pool.submit(observer)
            update(ask,42,"remove-both",[delete("seed-3"),delete("seed-4")])
            test.result()
        check_result(ask,"known emptied scope is implicit deny",query("switch"),200,"implicit_deny",43)
        update(ask,43,"detach-alice",[delete("alice-deny"),delete("seed-1")])
        check_result(ask,"revocation keeps Bob",query("bob"),200,"allow",44)
        check_result(ask,"revocation removes Alice",query(),200,"implicit_deny",44)
        update(ask,44,"new-scope",[put("c","carol",pol("Allow","*","CarolDelta"))])
        check_result(ask,"new scope from delta",query("carol"),200,"allow",45)
        st,rows=ask("/v1/iam/explain",query("carol"),diag)
        assert st==200 and any(x.get("storage")=="delta" and x["statement"].get("Sid")=="CarolDelta" for x in rows if x.get("record")=="match"),rows
        with concurrent.futures.ThreadPoolExecutor(max_workers=1) as pool:
            build=pool.submit(ask,"/admin/compact",{},admin)
            update(ask,45,"remove-carol",[delete("c")])
            st,out=build.result()
            assert st==200 and out["revision"] in (45,46),out
        check_result(ask,"compaction never rolls back acknowledged revoke",query("carol"),200,"implicit_deny",46)
        check_result(ask,"minimum revision fence",query("bob",minrev=47),503,"stale",46)
        assert ask("/admin/reload",{},admin)[0]==405
    finally:stop(proc)
    proc,ask,ready=start(crash=True)
    assert ready["revision"]==46,ready
    try:
        check_result(ask,"empty scope persists after restart",query("carol"),200,"implicit_deny",46)
        try:
            update(ask,46,"crash-revoke",[delete("seed-2")])
            raise AssertionError("failpoint did not terminate the writer")
        except (http.client.RemoteDisconnected,ConnectionResetError):pass
        assert proc.wait(timeout=10)==66
    finally:
        if proc.poll() is None:stop(proc)
    proc,ask,ready=start()
    try:
        assert ready["revision"]==47,ready
        check_result(ask,"durable revoke is active before restart readiness",query("bob"),200,"implicit_deny",47)
        assert update(ask,46,"crash-revoke",[delete("seed-2")])["replayed"]
    finally:stop(proc)
    with sqlite3.connect(db) as sql:
        assert sql.execute("PRAGMA integrity_check").fetchone()[0]=="ok"
        assert sql.execute("PRAGMA journal_mode").fetchone()[0]=="wal"
        assert sql.execute("SELECT count(*) FROM operations").fetchone()[0]==7
    print(json.dumps({"case":"database integrity and replay history","status":200}),flush=True)
