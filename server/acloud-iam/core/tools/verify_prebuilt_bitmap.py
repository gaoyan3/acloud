#!/usr/bin/env python3
"""Runtime differential cases for per-resource 3-state merge and lazy telemetry."""
from pathlib import Path
import argparse,http.client,json,os,socket,subprocess,tempfile,time,secrets
p=argparse.ArgumentParser()
p.add_argument("binary")
p.add_argument("fixture")
p.add_argument("--legacy",action="store_true")
a=p.parse_args()
A="111111111111"; ACT="docs:GetReportExport"; B="arn:jaco:docs:::bucket/"
TAG="join/grp-"+"0123456789"*8+"-owner-prodzz"
def q(scope,more=None):
    attrs={"tag":TAG,"mode":"late","score":"0.125","when":"2026-01-01T00:00:00Z","ip":"198.51.100.9",
        "aws:principaltag/skip":"late","aws:principaltag/keep":"other"}
    if more:attrs.update(more)
    return {"revision_floor":315,"action":ACT,"caller":{"kind":"user","id":f"arn:aws:iam::{A}:user/alice","account":A,"identity_scopes":[scope],"attributes":attrs},
        "checks":[{"action":ACT,"resource":B+"tenant-00000001/projects/us-east/prod/finance/report.csv","resource_type":"object","resource_account":A}]}
def j(v):return json.dumps(v,separators=(",",":"))
if True:
    fixture=Path(a.fixture).resolve()
    with socket.socket() as ss:ss.bind(("127.0.0.1",0));port=ss.getsockname()[1]
    token,diag=secrets.token_hex(32),secrets.token_hex(32)
    proc=subprocess.Popen([str(Path(a.binary).resolve()),"iam-serve",str(fixture),f"127.0.0.1:{port}"],env={**os.environ,"IAM_CHECK_TOKEN":token,"IAM_EXPLAIN_TOKEN":diag,"IAM_BENCH_PHASES":"1"},stderr=subprocess.PIPE)
    con=http.client.HTTPConnection("127.0.0.1",port,timeout=15)
    try:
        for _ in range(500):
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
        d=q("dynamic",{"aws:principaltag/gate":"late"})
        case("dynamic false",d,"implicit_deny",None if a.legacy else {"gate_checks":1,"evaluated":0})
        case("dynamic literal star is not a wildcard",q("dynamic",{"aws:principaltag/gate":"*"}),"explicit_deny")
        case("unresolved variable stays unknown",q("dynamic"),"indeterminate")
        missing=q("dynamic"); del missing["caller"]["attributes"]["mode"]
        case("missing negated context is true",missing,"explicit_deny")
        two=d;del two["caller"]["attributes"]["mode"]
        first=dict(two["checks"][0],attributes={"mode":"late"})
        second=dict(first,resource=B+"tenant-00000002/projects/us-east/prod/finance/report.csv",attributes={"mode":"other"})
        for order in ([first,second],[second,first]):
            two["checks"]=order
            case("resolved variable context is per resource tuple",two,"explicit_deny")
        case("variable gate selects the actual final Deny",q("slow"),"explicit_deny",
             None if a.legacy else {"candidates":1,"evaluated":1,"gate_checks":1},["Stmt00099999"])
        case("Date and IP sparse overlap",q("combo"),"explicit_deny",
             None if a.legacy else {"candidates":1,"evaluated":1,"bitmap_words":1563},["Stmt00099999"])
        case("identical dense sets take fallback",q("overlap"),"explicit_deny",
             None if a.legacy else {"bitmap_words":0,"evaluated":1})
        case("IP disproves a rule even with unknown Date",q("combo",{"ip":"192.0.2.10","when":"invalid"}),"implicit_deny")
        case("unknown Date not pruned if IP fits",q("combo",{"when":"invalid"}),"indeterminate")
        case("unindexed rule outside the intersection still denies",q("uncovered"),"explicit_deny",
             None if a.legacy else {"evaluated":1},["WithoutIndexedConditions"])
        case("unsupported array operands still fully evaluated",q("unselective"),"explicit_deny",
             None if a.legacy else {"candidates":100000,"evaluated":100000},["Stmt00099999"])
        case("50,004 unique inclusive-side thresholds plus CIDR",q("range"),"explicit_deny",
             {"candidates":1,"evaluated":1,"bitmap_words":1563},["Stmt00099999"])
        case("threshold equality is excluded for DateGreaterThan",
             q("range",{"when":"2025-12-31T10:06:36Z"}),"implicit_deny")
        case("range branch false without matching IP",q("range",{"ip":"192.0.2.9"}),"implicit_deny")
    finally:
        con.close()
        proc.terminate();proc.wait(timeout=7)
