#!/usr/bin/env python3
"""Exercise unrelated operator families, then tee comparable closed-loop timings."""
import concurrent.futures, json, http.client, os, pathlib, secrets, socket, subprocess, sys, tempfile, time, math
baseline,new=map(lambda p:pathlib.Path(p).resolve(),sys.argv[1:])
A="111111111111";ACT="docs:GetReportExport";R="arn:jaco:docs:::bucket/projects/eu/finance/example.csv"
ROWS={
 "bool":("Bool","p",False,True,False),
 "binary":("BinaryEquals","p","aGVsbG8=","d29ybGQ=","aGVsbG8="),
 "null":("Null","p",True,"exists",None),
 "no_ip":("NotIpAddress","p","2001:db8::/32","2001:db8::1","2001:db9::1"),
 "no_number":("NumericNotEquals","p","9007199254740993.125","9007199254740993.125","9007199254740993.126"),
 "no_date":("DateNotEquals","p","2026-01-01T00:00:00Z","2026-01-01T00:00:00Z","2026-01-02T00:00:00Z"),
 "arn":("ArnLike","p","arn:aws:iam::*:role/Team-*","arn:aws:iam::111111111111:role/Other","arn:aws:iam::111111111111:role/Team-A"),
 "any":("ForAnyValue:StringEquals","p",["docs","code"],["news","app"],["docs","app"]),
 "all_neg":("ForAllValues:StringNotLike","p",["*blocked*","bad-?"],["not-blocked","other"],["good","other"]),
 "ignore":("StringNotEqualsIgnoreCase","p",["prod","ops"],"PROD","stg"),
 "exists":("BoolIfExists","p",True,False,None),
}
# Insert the literal IAM variable (not Python/bash interpolation).
ROWS["array"]=("StringNotEquals","p",["${aws:PrincipalTag/skip}","spare"],"late","other")
N=1000; BIG=100000; port=0; token=secrets.token_hex(24); explain=secrets.token_hex(24)
def q(scope,p):
    ctx={"score":100001,"aws:principaltag/skip":"late"}
    if scope=="mixed":
        for name,(_,_,_,fail,yes) in ROWS.items():
            ctx["p-"+name]=yes if p==name else fail
        if p=="invalid":ctx["p-no_ip"]="bad-ip"
    elif p is not None:ctx["p"]=p
    return json.dumps(dict(revision_floor=400,action=ACT,
        caller=dict(kind="user",id=f"arn:aws:iam::{A}:user/tester",account=A,identity_scopes=[scope],attributes=ctx),
        checks=[dict(action=ACT,resource=R,resource_type="object",resource_account=A)]))
def get(scope,p,route="check",con=None):
    own=con is None
    if own: con=http.client.HTTPConnection("127.0.0.1",port,timeout=30)
    try:
        con.request("POST","/v1/iam/"+route,q(scope,p),{"Authorization":"Bearer "+(explain if route=="explain" else token),"Content-Type":"application/json"})
        r=con.getresponse();out=r.read()
        return r.status,([json.loads(l) for l in out.splitlines()] if route=="explain" else json.loads(out))
    finally:
        if own:con.close()
with tempfile.TemporaryDirectory() as temp:
    data=pathlib.Path(temp)/"bundle.jsonl"
    with data.open("w") as f:
        def put(x):f.write(json.dumps(x,separators=(",",":"))+"\n")
        put(dict(revision=400,actions={ACT:dict(resource_types={"object":"arn:jaco:docs:::bucket/*"},required_types=["object"])}))
        def rows(scope,op,key,want,n,keep=False):
            for i in range(n):
                s=dict(Sid=f"Stmt{i:08}",Effect="Deny",Action="docs:*Get*Report*Export*",Resource="arn:jaco:docs:::bucket/*projects*finance*/*.csv",
                       Condition={"NumericGreaterThan":{"score":i},op:{key:want}})
                put(dict(kind="identity",scope=scope,policy=dict(Version="2012-10-17",Statement=s)))
            if keep:
                s.update(Sid="Independent",Condition={"StringEquals":{"p":"late"}})
                put(dict(kind="identity",scope=scope,policy=dict(Version="2012-10-17",Statement=s)))
        for scope,(op,key,want,_,_) in ROWS.items():
            rows(scope,op,key,want,N)
            rows("mixed",op,"p-"+scope,want,N)
        op,key,want,*_=ROWS["array"]
        rows("big",op,key,want,BIG,True)
    for version,binary in [("before",baseline),("after",new)]:
        with socket.socket() as sock:
            sock.bind(("127.0.0.1",0));port=sock.getsockname()[1]
        proc=subprocess.Popen([binary,"iam-serve",data,f"127.0.0.1:{port}"],
            env={**os.environ,"IAM_CHECK_TOKEN":token,"IAM_EXPLAIN_TOKEN":explain,"IAM_WORKERS":"6"},stderr=None)
        try:
            for _ in range(600):
                try:
                    c=http.client.HTTPConnection("127.0.0.1",port,timeout=1);c.request("GET","/ready")
                    r=c.getresponse();r.read();c.close()
                    if r.status==200: break
                except OSError:pass
                if proc.poll() is not None: raise RuntimeError("server stopped")
                time.sleep(.05)
            else:raise RuntimeError("not ready")
            cases=[(f"{scope}-false",scope,fail,"implicit_deny") for scope,(_,_,_,fail,_) in ROWS.items()]
            cases += [(f"{scope}-true",scope,yes,"explicit_deny") for scope,(_,_,_,_,yes) in ROWS.items()]
            cases += [("malformed-ip","no_ip","bad-ip","indeterminate"),("malformed-base64","binary","#","indeterminate"),
                      ("missing-negated-ip","no_ip",None,"explicit_deny"),("empty-set-any","any",[],"implicit_deny"),
                      ("empty-set-all","all_neg",[],"explicit_deny"),("wrong-member-type","any",["docs",False],"indeterminate"),
                      ("independent-final-deny","big","late","explicit_deny"),
                      ("mixed-all-false","mixed",None,"implicit_deny"),
                      ("mixed-one-family-true","mixed","no_number","explicit_deny"),
                      ("mixed-invalid-retained","mixed","invalid","indeterminate")]
            for name,scope,val,want in cases:
                status,out=get(scope,val)
                assert (status,out["decision"])==(503 if want=="indeterminate" else 200,want),(name,status,out)
                if version=="after" and name.endswith("-false") and not name.startswith("mixed-"):
                    assert (out["candidates"],out["evaluated"],out["gate_checks"])==(0,0,1),(name,out)
                if name=="mixed-all-false":
                    if version=="after": assert out["gate_checks"]==len(ROWS),out
                    assert out["evaluated"]==(len(ROWS)*N if version=="before" else 0),out
                if name=="independent-final-deny":
                    assert out["evaluated"]==(BIG+1 if version=="before" else 1),out
                    code,trace=get(scope,val,"explain");assert code==200 and [getrow["statement"]["Sid"] for getrow in trace[1:-1]]==["Independent"],trace[:3]
                print(json.dumps(dict(version=version,case=name,status=status,verdict=out)),flush=True)
            def work(count,scope,value,decision):
                c=http.client.HTTPConnection("127.0.0.1",port,timeout=30)
                try:
                    get(scope,value,con=c)
                    ret=[]
                    for _ in range(count):
                        start=time.monotonic_ns()
                        status,v=get(scope,value,con=c)
                        ret.append((time.monotonic_ns()-start)/1e6)
                        assert status==200 and v["decision"]==decision
                    return ret
                finally:c.close()
            for label,scope,value,want,count,workers in [("array-100k","big","late","explicit_deny",20,8),("all-values","all_neg",["bad-A","good"],"implicit_deny",100,8),("mixed-12-families","mixed",None,"implicit_deny",40,8)]:
                with concurrent.futures.ThreadPoolExecutor(max_workers=workers) as ex:
                    run=sorted(v for res in ex.map(lambda _:work(count,scope,value,want),range(workers)) for v in res)
                print(json.dumps(dict(version=version,bench=label,samples=len(run),connections=workers,
                    p50_ms=run[math.ceil(len(run)*.50)-1],p99_ms=run[math.ceil(len(run)*.99)-1])),flush=True)
        finally:
            proc.terminate();proc.wait(timeout=5)
