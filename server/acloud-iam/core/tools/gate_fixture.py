#!/usr/bin/env python3
"""Previous 419 ms fixture plus dense false positive and late-Deny workloads."""
import argparse, http.client, json, os, random
from pathlib import Path
p=argparse.ArgumentParser()
p.add_argument("mode",choices=("generate","verify"))
p.add_argument("target")
p.add_argument("--count",type=int,default=100_000)
a=p.parse_args()
A="111111111111"
B="arn:jaco:docs:::bucket/"
D="docs:GetReportExport"
ACTION="docs:*Get*Report*Export*"
RESOURCE=B+"*projects*finance*/*.csv"
REV=313
N=a.count
def line(o): return json.dumps(o,ensure_ascii=False,separators=(",",":"))
def path(i): return f"tenant-{i:08}/projects/us-east/prod/finance/report.csv"
def tag(i): return f"join/grp-{i:08}-owner-prod"
WIDE="join/grp-"+("0123456789"*8)+"-owner-prodzz"
GAP="join/grp-"+("0123456789"*8)+"-owner----prodzz"
def rule(sid, act=ACTION, res=RESOURCE, effect="Allow", condition=None):
    r=dict(Sid=sid,Action=act,Resource=res,Effect=effect)
    if condition is not None: r["Condition"]=condition
    return r
def patterns(i,s):
    sid=f"Stmt{i:08}"
    effect="Deny" if i%7==0 else "Allow"
    if s=="exact":
        return rule(sid,D,B+path(i),effect,{"StringEquals":{"tag":tag(i)}})
    sig="*join*grp-*"+"*".join(f"{i:08}")+"*-owner*prod"
    if s=="dedup":
        return rule(sid,effect="Deny",condition={"Bool":{"gate":True}})
    if s=="typed":
        return rule(sid,effect="Deny",condition={"NumericGreaterThan":{"score":i},
                    "StringLike":{"tag":"*join*grp-*98765432*not-present*prod??"}})
    if s=="distinct":
        return rule(sid,effect="Deny",condition={"StringLike":{"tag":sig+"??"},
                    "StringNotEquals":{"mode":"ordinary"}})
    if s in {"partial","late-last"}:
        # A one-character gap is necessary for every rule except the last,
        # but the candidate Trie (correctly) cannot prove this on its own.
        if i != N-1: sig=sig.replace("-owner*prod","-owner?prod")
        conditions={"StringLike":{"tag":sig+"??"}}
        if s=="late-last" or i<N*9//10:
            conditions["StringNotEquals"]={"mode":"ordinary"}
        return rule(sid,effect="Deny",condition=conditions)

    if s=="shared":
        # Identical rule shape and effect distribution to the prior 419 ms case.
        return rule(sid,effect=effect,condition={"StringLike":{"tag":sig+"*"}})
    if i==N-1:
        return rule(sid,effect="Deny",condition={"StringLike":{"tag":sig+"??"},"StringEquals":{"mode":"late"}})
    return rule(sid,effect="Deny",condition={"StringLike":{"tag":sig+"?"}})
def make():
    q={
      "order":[rule("A",condition={"StringLike":{"tag":"*x*1*y*2*"}}),
               rule("B",condition={"StringLike":{"tag":"*x*2*y*1*"}})],
      "repeat":[rule("Repeat",condition={"StringLike":{"tag":"*x*x*x*x*"}})],
      "utf":[rule("Unicode",condition={"StringLike":{"tag":"*雪*Ω*梦?🎯*"}})],
      "unknown":[rule("EarlierUnknown",condition={"StringLike":{"tag":"*a*b*c*d*"}}),
                 rule("LaterAllow",condition={"StringLike":{"v":"*w*x*y*z*"}})],
      "plain-and-indexed":[rule("Ordinary",condition={"StringLikeIfExists":{"tag":"*x*1*y*2*"}}),
                           rule("Ordered",condition={"StringLike":{"tag":"*x*1*y*2*"}}),
                           rule("OrdinaryLater",condition={"StringLike":{"tag":["*q*r*s*t*","*x*1*y*2*"]}})],
      "negative":[rule("NotLike",condition={"StringNotLike":{"tag":"*x*1*y*2*"}})],
      "sets":[rule("Any",condition={"ForAnyValue:StringLike":{"tag":"*x*1*y*2*"}})],
      "tail-unicode":[rule("Tail",condition={"StringLike":{"tag":"*front*tail?"}})],
      "dups":[rule("FirstSid",condition={"Bool":{"gate":True}}),
              rule("SecondSid",condition={"Bool":{"gate":True}})],
      "typed-small":[rule("Typed",condition={"NumericGreaterThan":{"score":"9007199254740993.1"},
          "DateGreaterThanEquals":{"when":"2026-12-05T00:00:00Z"},
          "IpAddress":{"ip":"2001:db8::/32"},"BinaryEquals":{"bin":"aGk="}})],
      "typed-set":[rule("EveryValue",condition={"ForAnyValue:NumericGreaterThan":{"score":1}})],
      "var":[rule("Dynamic",condition={"StringLike":{"tag":"*x*1*${aws:PrincipalTag/ref}*y*2*"}})],
    }
    for op,name in [("StringEquals","positive"),("StringEqualsIfExists","positive-optional"),
                    ("StringNotEqualsIfExists","negative-optional")]:
        q[name]=[rule(f"C{i:03}",effect="Deny",condition={op:{"mode":"wanted"},
            "StringLike":{"tag":"*fixed*matches*prod??"}}) for i in range(80)]
    return q
def generate():
    with Path(a.target).open("w",buffering=1024*1024) as fp:
        actions={act:{"resource_types":{"object":B+"*"},"required_types":["object"]} for act in (D,"docs:GetOther")}
        fp.write(line({"revision":REV,"actions":actions})+"\n")
        def binding(scope,stmt,kind="identity"):
            fp.write(line({"kind":kind,"scope":scope,"policy":{"Version":"2012-10-17","Statement":stmt}})+"\n")
        for scope,stmts in make().items(): binding(scope,stmts)
        binding("reject-gate",rule("Other","docs:GetOther","*"),"boundary")
        for scope in ("exact","shared","dense","dedup","typed","distinct","partial","late-last"):
            for i in range(N): binding(scope,patterns(i,scope))
def verify():
    c=http.client.HTTPConnection("127.0.0.1",int(a.target),timeout=30)
    def request(q,route,token):
        c.request("POST",route,line(q).encode(),{"Authorization":"Bearer "+os.environ[token],"Content-Type":"application/json"})
        r=c.getresponse()
        return r.status,r.read()
    def case(name, s, value, expect, ids=None, i=1, more=None,boundary=False):
        attributes={}
        if value is not None: attributes["tag"]=value
        attributes.update(more or {})
        caller={"kind":"user","id":f"arn:aws:iam::{A}:user/alice","account":A,"identity_scopes":[s],"attributes":attributes}
        if boundary:caller["boundary_scope"]="reject-gate"
        q={"revision_floor":REV,"action":D,"caller":caller,
           "checks":[{"action":D,"resource":B+path(i),"resource_type":"object","resource_account":A}]}
        status,b=request(q,"/v1/iam/check","IAM_CHECK_TOKEN")
        v=json.loads(b)
        assert (status,v.get("decision") or v.get("error"))==(503 if expect=="indeterminate" else 200,expect),(name,status,v)
        if ids is not None:
            status,b=request(q,"/v1/iam/explain","IAM_EXPLAIN_TOKEN")
            rows=[json.loads(x) for x in b.splitlines()]
            assert status==200 and rows[0]["verdict"]["decision"]==expect and [r["statement"]["Sid"] for r in rows[1:-1]]==ids,(name,rows[:5],ids)
        print(line(dict(name=name,want=expect,sids=ids,candidates=v.get("candidates"),evaluated=v.get("evaluated"))))
    case("positive order","order","--x--1--y--2","allow",["A"])
    case("opposite order","order","x2y1","allow",["B"])
    case("same characters, wrong order","order","12xy","implicit_deny",[])
    case("both match, keep ordered Sids","order","x2y1+x1y2","allow",["A","B"])
    case("do not reuse position","repeat","xx-x","implicit_deny",[])
    case("repeated characters","repeat","xx-x-x","allow",["Repeat"])
    case("one unicode codepoint for question","utf","雪--Ω--梦🙂🎯","allow",["Unicode"])
    case("two codepoints fail exact verification","utf","雪--Ω--梦🙂🙂🎯","implicit_deny",[])
    case("missing is false","unknown",None,"implicit_deny",[])
    case("empty list is false","unknown",[],"implicit_deny",[])
    case("nonempty list keeps unknown","unknown",["abcd"],"indeterminate")
    case("earlier unknown retained if boundary rejects grant","unknown",True,"indeterminate",more={"v":"wxyz"},boundary=True)
    case("IfExists and OR fallback keep old statement order","plain-and-indexed","x1y2","allow",["Ordinary","Ordered","OrdinaryLater"])
    case("missing IfExists unaffected","plain-and-indexed",None,"allow",["Ordinary"])
    case("negation can allow","negative","z","allow",["NotLike"])
    case("set operand can allow","sets",["z","x1y2"],"allow",["Any"])
    case("substituted star already literal","var","x1-a*b-y2","allow",["Dynamic"],more={"aws:principaltag/ref":"a*b"})
    case("substituted star not new wildcard","var","x1-aZb-y2","implicit_deny",[],more={"aws:principaltag/ref":"a*b"})
    case("dense candidates still require original glob","dense",WIDE,"implicit_deny")
    case("dense late Deny still reached","dense",WIDE,"explicit_deny",more={"mode":"late"})
    case("anchored Unicode tail uses characters not bytes","tail-unicode","frontendtail🙂","allow",["Tail"])
    case("anchored Unicode tail rejects extra character","tail-unicode","frontendtail🙂a","implicit_deny",[])
    case("anchored suffix wrong type remains indeterminate","tail-unicode",7,"indeterminate")
    case("duplicate body still emits two independent Sids","dups",None,"allow",["FirstSid","SecondSid"],more={"gate":True})
    case("duplicate body negative retains verdict","dups",None,"implicit_deny",[],more={"gate":False})
    common={"score":"9007199254740993.2","when":"2026-12-05T08:00:00+08:00","ip":"2001:db8::7","bin":"aGk="}
    case("typed exact decimal/offset date/CIDR/binary","typed-small",None,"allow",["Typed"],more=common)
    case("high-precision comparison stays exact","typed-small",None,"implicit_deny",[],more={**common,"score":"9007199254740993.0"})
    case("bad second list item not masked by first hit","typed-set",None,"indeterminate",more={"score":[2,"bad"]})
    case("typed empty list is not a match","typed-set",None,"implicit_deny",[],more={"score":[]})
    case("dedup wide miss","dedup",WIDE,"implicit_deny",more={"gate":False})
    case("typed wide miss","typed",WIDE,"implicit_deny",more={"score":"1000000.51"})
    case("distinct wide miss","distinct",WIDE,"implicit_deny",more={"mode":"ordinary"})
    case("gate true and first explicit Deny","distinct",WIDE,"explicit_deny",more={"mode":"late"})
    case("missing negated key must not prune","distinct",WIDE,"explicit_deny")
    case("empty list under negation must not prune","distinct",WIDE,"explicit_deny",more={"mode":[]})
    case("mistyped key retains potential Deny","distinct",WIDE,"indeterminate",more={"mode":7})
    case("nonempty list under scalar gate stays unknown","distinct",WIDE,"indeterminate",more={"mode":["ordinary"]})
    case("outside group Deny survives 90k pruned rules","partial",GAP,"explicit_deny",[f"Stmt{N-1:08}"],more={"mode":"ordinary"})
    case("gate true and last explicit Deny","late-last",GAP,"explicit_deny",[f"Stmt{N-1:08}"],more={"mode":"late"})
    case("positive plain missing must be false","positive","fixedmatchesprodzz","implicit_deny",[])
    case("positive IfExists missing must be true","positive-optional","fixedmatchesprodzz","explicit_deny")
    case("negative IfExists still false for matching text","negative-optional","fixedmatchesprodzz","implicit_deny",[],more={"mode":"wanted"})
    rng=random.Random(78294)
    for s in ("exact","shared"):
        for j in range(70):
            i=rng.randrange(N)+(N if j%4==0 else 0)
            decision="implicit_deny" if i>=N else ("explicit_deny" if i%7==0 else "allow")
            match=([] if i>=N else [f"Stmt{i:08}"]) if j<20 else None
            case(f"{s}-{j}",s,tag(i),decision,match,i)
    c.close()
if a.mode=="generate": generate()
else: verify()
