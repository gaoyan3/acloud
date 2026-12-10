#!/usr/bin/env python3
"""Same SQLite revision, overlay evaluation vs complete compacted index."""
import collections,http.client,json,os,random,secrets,socket,subprocess,sys,tempfile,time
from pathlib import Path
exe=Path(sys.argv[1]).resolve(); cp=secrets.token_hex(24);ap=secrets.token_hex(24);xp=secrets.token_hex(24)
A="111111111111";ACT="docs:Get";B="arn:jaco:docs:::bucket/"; pairs=[("identity","users"),("boundary","boundary"),("scp","scp"),("resource","res")]
conditions=[{},{"StringEqualsIgnoreCase":{"mode":"ops"}},{"ForAllValues:StringNotLike":{"tags":["*deny*"]}},
            {"NumericGreaterThanEquals":{"score":"9007199254740993.125"}},{"IpAddress":{"source":"192.0.2.0/24"}},
            {"StringNotEqualsIfExists":{"mode":["disabled","retired"]}},{"Null":{"mode":False}},
            {"BoolIfExists":{"secure":True}},{"BinaryEquals":{"blob":"YQ=="}},
            {"DateLessThan":{"when":"2026-12-05T12:00:00Z"}}]
def record(rng,i):
    k,scope=rng.choice(pairs)
    res=B+f"{rng.choice(('object','case','other'))}/{rng.randrange(35)}"
    if i%13==0:res=B+f"{rng.choice(('object','case','other'))}/{rng.randrange(10)}*"
    if i%113==0:res="*"
    s=dict(Sid=f"V{i:04}",Effect="Deny" if rng.random()<0.12 else "Allow",Action=ACT,Resource=res)
    cond=rng.choice(conditions)
    if cond:s["Condition"]=cond
    if k=="resource":s["Principal"]={"AWS":f"arn:aws:iam::{A}:user/alice"}
    return dict(kind=k,scope=scope,policy=dict(Version="2012-10-17",Statement=s))
def requests(rng):
    for i in range(1100):
        attrs={}
        for key,values in {
            "mode":["OPS","blocked","retired",True,[]],"source":["192.0.2.11","198.51.100.9","invalid"],
            "score":["9007199254740993.125","9007199254740993.124","oops",0],
            "secure":[True,False,"false",33],"tags":[["dev","read"],["please-deny"],[],71],
            "blob":["YQ==","Yg==","!"],"when":["2026-12-05T11:00:00Z","2026-12-05T12:01:00Z","bad"],
        }.items():
            if rng.random()>.3:attrs[key]=rng.choice(values)
        caller=dict(kind="user",id=f"arn:aws:iam::{A}:user/alice",account=A,identity_scopes=["users"],attributes=attrs)
        if rng.random()<.65:caller["boundary_scope"]="boundary"
        if rng.random()<.50:caller["scp_path"]=["scp"]
        t=[]
        for j in range(2 if i%10==0 else 1):
            resource=B+f"{rng.choice(('object','case','other'))}/{rng.randrange(44)}"
            check=dict(action=ACT,resource=resource,resource_type="object",resource_account=A)
            if rng.random()<.55:check["resource_policy"]="res"
            t.append(check)
        yield dict(revision_floor=2,action=ACT,caller=caller,checks=t)
with tempfile.TemporaryDirectory() as td:
    db=Path(td)/"policy.sqlite"; seed=Path(td)/"seed.jsonl"
    rng=random.Random(220441)
    header=dict(revision=1,actions={ACT:dict(resource_types={"object":B+"*"},required_types=["object"])})
    records=[record(rng,i) for i in range(800)]
    seed.write_text("\n".join(json.dumps(v) for v in [header,*records])+"\n")
    with socket.socket() as sock:sock.bind(("127.0.0.1",0));port=sock.getsockname()[1]
    proc=subprocess.Popen([exe,"iam-serve-sqlite",db,f"127.0.0.1:{port}",seed],env={**os.environ,
        "IAM_CHECK_TOKEN":cp,"IAM_ADMIN_TOKEN":ap,"IAM_EXPLAIN_TOKEN":xp,"IAM_WORKERS":"4"})
    con=http.client.HTTPConnection("127.0.0.1",port,timeout=30)
    def ask(path,q=None,token=cp):
        con.request("GET" if q is None else "POST",path,None if q is None else json.dumps(q),{"Authorization":"Bearer "+token,"Content-Type":"application/json"})
        r=con.getresponse();b=r.read()
        return r.status,([json.loads(l) for l in b.splitlines()] if path.endswith("explain") else json.loads(b))
    def result(q):
        status,v=ask("/v1/iam/check",q)
        assert status in (200,503) and "decision" in v,(status,v,q)
        return status,v["decision"],v["revision"]
    def explain(q):
        status,v=ask("/v1/iam/explain",q,xp);assert status==200,(status,v)
        return sorted((r["record"],r["policy_kind"],r["scope"],r["statement"]["Sid"])
            for r in v if r.get("record") in ("match","uncertain_deny"))
    try:
        for _ in range(500):
            try:
                if ask("/ready")[0]==200:break
            except OSError:
                if proc.poll() is not None:raise RuntimeError("gateway stopped")
                con.close();time.sleep(.02)
        else:raise RuntimeError("not ready")
        changes=[dict(op="delete",id=f"seed-{i+1}") for i in range(75)]
        changes += [dict(op="put",id=f"seed-{i+1}",**record(rng,i+800)) for i in range(75,150)]
        changes += [dict(op="put",id=f"add-{i}",**record(rng,i+1200)) for i in range(100)]
        st,v=ask("/admin/update",dict(operation_id="mutations",expected_revision=1,changes=changes),ap)
        assert st==200 and v["revision"]==2,(st,v)
        inputs=list(requests(rng))
        overlay=[result(q) for q in inputs]
        detail={i:explain(inputs[i]) for i in range(0,len(inputs),73)}
        code,end=ask("/admin/compact",{},ap);assert code==200 and end["revision"]==2,(code,end)
        compacted=[result(q) for q in inputs]
        for i,(a,b) in enumerate(zip(overlay,compacted)):
            assert a==b,(i,a,b,inputs[i])
        for i,want in detail.items():assert explain(inputs[i])==want,(i,inputs[i])
        print(json.dumps(dict(requests=len(inputs),checked_explains=len(detail),revision=2,
            verdicts=collections.Counter(v[1] for v in overlay),mismatches=0)),flush=True)
    finally:con.close();proc.terminate();proc.wait(timeout=10)
