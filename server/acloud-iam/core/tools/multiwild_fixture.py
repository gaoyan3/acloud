#!/usr/bin/env python3
"""Synthetic IAM bundle with several wildcards per selector, plus independent functional oracle."""
from pathlib import Path
import argparse, http.client, json, os, random, sys
p=argparse.ArgumentParser()
p.add_argument("mode",choices=["generate","verify","requests"])
p.add_argument("argument")
p.add_argument("--mixed",type=int,default=1_000_000)
p.add_argument("--per-group",type=int,default=100_000)
a=p.parse_args()
A="111111111111"
B="arn:jaco:docs:::bucket/"
D="docs:GetReportExport"
rev=312
def line(obj): return json.dumps(obj,ensure_ascii=False,separators=(",",":"))
def write(fp,scope,rules):
    if isinstance(rules,list) and not rules: return
    fp.write(line({"kind":"identity","scope":scope,"policy":{"Version":"2012-10-17","Statement":rules}})+"\n")
def mk(i,mode):
    sid=f"Stmt{i:08d}"
    effect="Deny" if i%7==0 else "Allow"
    j=f"{i:08d}"
    sel="docs:*Get*Report*Export*"
    exact=B+f"tenant-{j}/projects/us-east/prod/finance/report.csv"
    tag=f"join/grp-{j}-owner-prod"
    common=B+"*projects*finance*/*.csv"
    if mode=="mixed":
        mode=["all"]*6+["condition"]*3+["exact"]
        mode=mode[i%10]
    if mode=="exact":
        return dict(Sid=sid,Effect=effect,Action=D,Resource=exact,Condition={"StringEquals":{"tag":tag}})
    if mode=="resource":
        return dict(Sid=sid,Effect=effect,Action=sel,Resource=B+f"*tenant-{j}*/*finance*/*.csv",Condition={"StringLike":{"tag":"*join*owner*prod*"}})
    if mode=="shared":
        pattern="*join*grp-*"+"*".join(j)+"*-owner*prod*"
        return dict(Sid=sid,Effect=effect,Action=sel,Resource=common,Condition={"StringLike":{"tag":pattern}})
    return dict(Sid=sid,Effect=effect,Action=sel,Resource=B+f"*tenant-{j}*/*finance*/*.csv" if mode=="all" else common,
                Condition={"StringLike":{"tag":f"*grp-{j}*-owner*prod*"}})

def rule(sid,act=D,res="*",effect="Allow",condition=None):
    r={"Sid":sid,"Effect":effect,"Action":act,"Resource":res}
    if condition is not None: r["Condition"]=condition
    return r

def path(i):
    return f"tenant-{i:08}/projects/us-east/prod/finance/report.csv"
def tag(i):
    return f"join/grp-{i:08}-owner-prod"
def q(scope,r=None,t=None,action=D,scopes=None,extra=None,nonce=0):
    attrs={"probe":str(nonce)}
    if t is not None: attrs["tag"]=t
    if extra: attrs.update(extra)
    return {"revision_floor":rev,"action":action,
        "caller":{"kind":"user","id":f"arn:aws:iam::{A}:user/alice","account":A,"identity_scopes":scopes or [scope],"attributes":attrs},
        "checks":[{"action":action,"resource":B+(r if r is not None else path(1)),"resource_type":"object","resource_account":A}]}

def made():
    batches={
     "wrong-type":[rule("EarlierUnknown",condition={"StringLike":{"tag":"*required*00000011*end*"}}),
                   rule("LaterKnown",condition={"StringLike":{"second":"*begin*00000022*end*"}})],
     "unicode":[rule("Unicode","docs:*Get*Report*Export*",B+"*tenant*finance*/*.csv",condition={"StringLike":{"tag":"*海外生产?owner*prod*"}})],
     "disjunction":[rule("OrList",condition={"StringLike":{"tag":["*team*00000011*prod*","*team*00000022*prod*"]}})],
     "dynamic":[rule("Variable",condition={"StringLike":{"tag":"*north*${aws:PrincipalTag/group}*after*"}})],
     "denyoverride":[rule("WideAllow","docs:*Get*Report*","*"),
         rule("GuardDeny","docs:*Get*Report*",B+"*tenant-*/*finance*/*.csv","Deny",{"StringLike":{"tag":"*team*00000011*prod*"}})],
     "order-overlap":[rule("First",condition={"StringLike":{"tag":"*00000011*owner*prod*"}}),
             rule("Second",condition={"StringLike":{"tag":"*00000022*owner*prod*"}}),
             rule("Third",condition={"StringLike":{"tag":"*00000033*owner*prod*"}})],
     "short-literals":[rule("Short","docs:*G*t*Rep*Exp*",B+"*/*fin*n*/*.csv",condition={"StringLike":{"tag":"*x*y*z*"}})],
     "ifs":[rule("Exists",condition={"StringLikeIfExists":{"tag":"*north*00000044*after*"}})],
     "negated":[rule("Negative",condition={"StringNotLike":{"tag":"*north*00000044*after*"}})],
     "set":[rule("Set",condition={"ForAnyValue:StringLike":{"tag":"*north*00000044*after*"}})],
     "action-only":[rule("Action1","docs:*AccessKey*Export*"),rule("Action2","docs:*SecretToken*Export*")],
    }
    h={"revision":rev,"actions":{action:{"resource_types":{"object":B+"*"},"required_types":["object"]} for action in [D,"docs:GetAccessKeyExport","docs:GetSecretTokenExport","docs:GetOther"]}}
    return batches,h
def generate(fp,include):
    batches,h=made()
    fp.write(line(h)+"\n")
    for k,v in batches.items(): write(fp,k,v)
    # Other policy layers ensure a known Allow in one group can still be
    # rejected by the full authorization, with preceding indeterminacy retained.
    fp.write(line({"kind":"boundary","scope":"emptygate","policy":{"Version":"2012-10-17","Statement":rule("UnrelatedGate","docs:GetOther","*")}})+"\n")
    if not include:return
    for s in ["exact","all","resource","condition","shared","mixed"]:
        n=a.mixed if s=="mixed" else a.per_group
        for i in range(n): write(fp,s,mk(i,s))

def expect(i,n):
    return "implicit_deny" if i>=n else ("explicit_deny" if i%7==0 else "allow")
def verify():
    port=int(a.argument)
    secret=os.environ["IAM_CHECK_TOKEN"]
    diag=os.environ["IAM_EXPLAIN_TOKEN"]
    con=http.client.HTTPConnection("127.0.0.1",port,timeout=20)
    def request(body,route,tok):
        con.request("POST",route,line(body).encode(),{"Authorization":"Bearer "+tok,"Content-Type":"application/json"})
        resp=con.getresponse()
        return resp.status,resp.read()
    def case(name,body,want,matches=None):
        code,raw=request(body,"/v1/iam/check",secret)
        v=json.loads(raw)
        assert (code,v.get("decision") or v.get("error"))==(503 if want=="indeterminate" else 200,want),(name,code,v)
        if matches is not None:
            code,raw=request(body,"/v1/iam/explain",diag)
            rows=list(map(json.loads,raw.splitlines()))
            assert code==200 and rows[0]["verdict"]["decision"]==want and [r["statement"]["Sid"] for r in rows[1:-1]]==matches,(name,matches,rows)
        print(line({"name":name,"decision":want,"sids":matches,"candidates":v.get("candidates"),"evaluated":v.get("evaluated")}))
    case("literal repeats are not duplicate statements",q("order-overlap",t="00000022-00000011-00000011-owner-prod"),"allow",["First","Second"])
    case("distinct surviving grams preserve order",q("order-overlap",t="00000033-00000022-00000011-owner-prod"),"allow",["First","Second","Third"])
    case("order shared wrong type with later allow",q("wrong-type",t=37,extra={"second":"begin-00000022-end"}),"allow")
    w=q("wrong-type",t=37,extra={"second":"begin-00000022-end"})
    w["caller"]["boundary_scope"]="emptygate"
    case("earlier unknown survives under rejecting boundary",w,"indeterminate")
    case("missing scalar does not match",q("wrong-type"),"implicit_deny",[])
    case("empty scalar set is false",q("wrong-type",t=[]),"implicit_deny",[])
    case("nonempty list in scalar op remains unknown",q("wrong-type",t=["00000011"]),"indeterminate")
    case("Unicode question counts one code point",q("unicode",t="x海外生产🙂owner-prod"),"allow",["Unicode"])
    case("Unicode question does not match two code points",q("unicode",t="x海外生产🙂🙂owner-prod"),"implicit_deny",[])
    case("OR operands not pruned",q("disjunction",t="team-00000022-prod"),"allow",["OrList"])
    case("variable substituted star is literal",q("dynamic",t="northZZa*bZZafter",extra={"aws:principaltag/group":"a*b"}),"allow",["Variable"])
    case("variable cannot introduce wildcard",q("dynamic",t="northZZaxbZZafter",extra={"aws:principaltag/group":"a*b"}),"implicit_deny",[])
    case("explicit denies still override",q("denyoverride",t="team-00000011-prod"),"explicit_deny",["GuardDeny","WideAllow"])
    case("width is an optimization not a syntax restriction",q("short-literals",t="x---y---z"),"allow",["Short"])
    case("missing key under IfExists remains allowed",q("ifs"),"allow",["Exists"])
    case("missing key under negation remains allowed",q("negated"),"allow",["Negative"])
    case("quantified condition can match another element",q("set",t=["none","north-00000044-after"]),"allow",["Set"])
    case("action interior selectivity",q("action-only",action="docs:GetSecretTokenExport"),"allow",["Action2"])
    case("action interior miss",q("action-only",action="docs:GetOther"),"implicit_deny",[])
    rng=random.Random(28743)
    for s in ["exact","all","resource","condition","shared","mixed"]:
        n=a.mixed if s=="mixed" else a.per_group
        for j in range(45):
            i=rng.randrange(n)
            if j%3==0: i+=n
            case(f"{s}-{j}",q(s,path(i),tag(i),nonce=j),expect(i,n),
                  [f"Stmt{i:08d}"] if i<n and j<4 else ([] if i>=n and j<4 else None))
    con.close()
if a.mode=="generate":
    with Path(a.argument).open("w",buffering=1024*1024) as f: generate(f,True)
elif a.mode=="verify": verify()
else:
    rng=random.Random(5275)
    for n in range(150):
        i=rng.randrange(a.mixed)
        if n%2==0: i+=a.mixed
        print(line(q("mixed",path(i),tag(i),nonce=n)))
