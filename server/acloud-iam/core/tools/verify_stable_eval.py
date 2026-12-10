#!/usr/bin/env python3
"""Runtime differential cases for per-resource 3-state merge and lazy telemetry."""
from pathlib import Path
import argparse,http.client,json,os,socket,subprocess,tempfile,time,secrets
p=argparse.ArgumentParser()
p.add_argument("binary")
p.add_argument("--legacy",action="store_true")
a=p.parse_args()
A="111111111111"; ACT="docs:GetItem"; B="arn:jaco:docs:::bucket/"
REV=314
def rule(sid,res="*",effect="Allow",cond=None):
    r={"Sid":sid,"Effect":effect,"Action":ACT,"Resource":res}
    if cond is not None:r["Condition"]=cond
    return r
bad={"NumericGreaterThan":{"score":5}}
bundles=[
 ("unknown-allow",[rule("Maybe",B+"unknown",cond=bad)]),
 ("unknown-deny",[rule("MaybeDeny",B+"unknown","Deny",bad),rule("Known",B+"unknown")]),
 ("explicit",[rule("Explicit",B+"explicit","Deny")]),
 ("deny-and-allow",[rule("DenyImmediately","*","Deny"),rule("AllowNeverQueried","*")]),
 ("only-allow",[rule("Ok","*")]),
 ("only-unknown-boundary",[rule("MaybeBound","*",cond=bad)]),
 ("blocked-boundary",[rule("OtherResource",B+"unrelated")]),
 ("res-dup",[rule("D"+str(i),B+"*project*reports*/*.csv","Deny",{"StringEqualsIgnoreCase":{"tag":[f"really-{i}",f"otherwise-{i}"]}}) for i in range(80)]+[rule("Final",B+"*project*reports*/*.csv","Deny",{"StringEqualsIgnoreCase":{"tag":["end","another-final"]}})]),
]
def q(scope, resources,tag=None):
    attrs={"label":"telemetry"}
    if tag is not None:attrs["tag"]=tag
    return {"revision_floor":REV,"action":ACT,"caller":{"kind":"user","id":f"arn:aws:iam::{A}:user/alice","account":A,"identity_scopes":[scope],"attributes":attrs},
       "checks":[{"action":ACT,"resource":B+r,"resource_type":"object","resource_account":A,"attributes":attrs} for r,attrs in resources]}
def j(v):return json.dumps(v,separators=(",",":"))
with tempfile.TemporaryDirectory() as tmp:
    fixture=Path(tmp)/"bundle.jsonl"
    hdr={"revision":REV,"actions":{ACT:{"resource_types":{"object":B+"*"},"required_types":["object"]}}}
    fixture.write_text("\n".join([j(hdr)]+[j(dict(kind=("boundary" if "boundary" in scope else "identity"),scope=scope,policy=dict(Version="2012-10-17",Statement=r))) for scope,r in bundles])+"\n")
    with socket.socket() as ss:ss.bind(("127.0.0.1",0));port=ss.getsockname()[1]
    token,diag=secrets.token_hex(32),secrets.token_hex(32)
    proc=subprocess.Popen([str(Path(a.binary).resolve()),"iam-serve",str(fixture),f"127.0.0.1:{port}"],env={**os.environ,"IAM_CHECK_TOKEN":token,"IAM_EXPLAIN_TOKEN":diag,"IAM_BENCH_PHASES":"1"},stderr=subprocess.PIPE)
    con=http.client.HTTPConnection("127.0.0.1",port,timeout=15)
    try:
        for _ in range(200):
            try:
                con.request("GET","/ready");resp=con.getresponse();resp.read()
                if resp.status==200:break
            except OSError:
                con.close()
                if proc.poll() is not None:raise RuntimeError(proc.stderr.read().decode())
            time.sleep(.05)
        else:raise RuntimeError("never ready")
        def request(body,route="check"):
            con.request("POST","/v1/iam/"+route,j(body),{"Authorization":"Bearer "+(diag if route=="explain" else token)})
            r=con.getresponse();buf=r.read()
            return (r.status,[json.loads(l) for l in buf.splitlines()] if route=="explain" else json.loads(buf))
        def case(n,body,want,stats=None,trace=None):
            status,v=request(body)
            assert (status,v.get("decision"))==(503 if want=="indeterminate" else 200,want),(n,status,v)
            if stats:
                assert all(v.get(k)==val for k,val in stats.items()),(n,stats,v)
            if trace:
                code,rows=request(body,"explain")
                assert code==200 and sorted(x["statement"]["Sid"] for x in rows[1:-1])==sorted(trace),(n,rows[:6],trace)
            print(j({"case":n,"status":status,"verdict":v}))
        u=("unknown",{"score":"not-a-number"}); f=("absent",{}); e=("explicit",{})
        if a.legacy:
            case("unknown-then-definite",q("unknown-allow",[u,f]),"indeterminate")
            case("definite-then-unknown",q("unknown-allow",[f,u]),"implicit_deny")
        else:
            for seq in ([u,f],[f,u]):
                case("unknown permit plus impossible resource",q("unknown-allow",seq),"implicit_deny")
                case("unknown Deny plus impossible resource",q("unknown-deny",seq),"implicit_deny")
            case("unknown without a definitive refusal",q("unknown-allow",[u]),"indeterminate")
            case("unresolved Deny cannot grant",q("unknown-deny",[u]),"indeterminate")
            for seq in ([f,e],[e,f]):
                case("known Deny outranks definite implicit",q("explicit",seq),"explicit_deny",{"allow_lookups":0},["Explicit"])
            same=q("deny-and-allow",[f])
            case("Deny queries zero Allow buckets",same,"explicit_deny",{"deny_lookups":1,"allow_lookups":0,"candidates":1,"evaluated":1,"resource_checks":1,"condition_checks":0},["DenyImmediately","AllowNeverQueried"])
            b=q("only-allow",[u]); b["caller"]["boundary_scope"]="only-unknown-boundary"
            case("boundary unresolved when it could change access",b,"indeterminate")
            b=q("unknown-allow",[u]);b["caller"]["boundary_scope"]="blocked-boundary"
            case("boundary definitively denies an unknown grant",b,"implicit_deny")
            p=q("res-dup",[("x-project/xreports/a.csv",{})],tag="end")
            case("shared Resource matcher uses one real check",p,"explicit_deny",{"evaluated":81,"resource_checks":1,"condition_checks":81,"allow_lookups":0},["Final"])
            for seq in ([("absent",{}),("other",{})],[("other",{}),("absent",{})]):
                case("all required resources allowed",q("only-allow",seq),"allow")
    finally:
        con.close()
        proc.terminate();proc.wait(timeout=7)
