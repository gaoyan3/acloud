#!/usr/bin/env python3
"""Independent seeded input: indexed vs reference same exact evaluator.
No production actions; local test only."""
import copy,http.client,json,os,random,secrets,socket,subprocess,sys,tempfile,time
from pathlib import Path
binary=Path(sys.argv[1]).resolve()
A="111111111111"; B="arn:jaco:docs:::bucket/"; ACT="docs:Get"; REV=481
check=secrets.token_hex(24); scopes=12
# Each family has requests that hit, miss, are malformed, or are absent.
P=[
 ("StringEqualsIgnoreCase","s",["Ops","plat","Óps","雪"]),
 ("StringNotEqualsIgnoreCase","s",[["prod","OPS"],["雪","Dev"]]),
 ("StringLike","s",["*a*b*","team-?","雪*台?","*","a?*b*c*"]),
 ("StringNotLikeIfExists","s",["__?*",["*prod*","*test*"],"雪?*"]),
 ("ForAnyValue:StringEquals","tags",["ops",["ops","plat"],["plat","雪"]]),
 ("ForAllValues:StringNotLike","tags",[["*prod*","bad-?"],"*fail*"]),
 ("NumericGreaterThanEquals","num",["9007199254740993.125",0,-5,42]),
 ("NumericNotEquals","num",[0,[1,"1.00"],"9007199254740993.125"]),
 ("ForAllValues:NumericLessThanEquals","nn",[-1,0,42]),
 ("DateLessThan","when",["2026-01-01T00:00:00Z","2026-01-01T00:00:01.001Z"]),
 ("DateNotEqualsIfExists","when",["2026-01-01T00:00:00Z","2025-01-01T00:00:00Z"]),
 ("IpAddress","ip",["192.0.2.0/24","2001:db8:12::/48"]),
 ("NotIpAddressIfExists","ip",["198.51.100.0/24","2001:db8::/32"]),
 ("Bool","secure",[True,False,"true"]),
 ("BinaryEquals","bin",["YQ==","Yg=="]),
 ("ArnEquals","arn",[f"arn:aws:iam::{A}:role/Team-A","arn:aws:iam::*:role/Team-?"]),
 ("ArnLike","arn",["arn:aws:iam::*:role/Team-*","arn:aws:iam::*:role/Part/*/Leaf?"]),
 ("Null","presence",[True,False]),
 ("StringEqualsIfExists","variable",["${aws:PrincipalTag/environment}","literal"]),
 ("StringNotEquals","variable",[["${aws:PrincipalTag/environment}","spare"],["${aws:PrincipalTag/other}","unknown"]]),
]
SHAPES={
 "s":["ops","cloud", "team-雪", "雪万台北","a--bc", "TEST-prod", True, [], ["ops"]],
 "tags":[["ops"],["ops","prod"],["bad-A","dev"],["雪","plat"],["plat",1],[],"ops"],
 "num":[0,"42","-5","9.007199254740993125e15","9007199254740993.124",False,["0"],"bad"],
 "nn":[[0,-2],[43,42],[1,"bad"],[],[-1,42],42],
 "when":["2026-01-01T08:00:00+08:00","2026-01-01T00:00:01.001Z",1767225600,"bad",[]],
 "ip":["198.51.100.7","192.0.2.87","2001:db8:12::3","2001:db8:13::1","bad"],
 "secure":[True,"false","TRUE",0,[],[True]],
 "bin":["YQ==","Yg==","!!","",[]],
 "arn":[f"arn:aws:iam::{A}:role/Team-A",f"arn:aws:iam::{A}:role/Part/x/y/Leaf2", f"arn:aws:iam::{A}:role/Other","bogus",[]],
 "presence":[[],[True,7],"",True,3],
 "variable":["literal","prod","*",1,[],["prod"]],
 "aws:principaltag/environment":["prod","*","雪",[],True],
 "aws:principaltag/other":["sandbox",None,[]],
}
header=dict(revision=REV,actions={ACT:dict(resource_types={"object":B+"*"},required_types=["object"])})
def make(seed,bundle):
    rng=random.Random(seed)
    with bundle.open("w") as f:
        f.write(json.dumps(header)+"\n")
        rules=[]
        for scope in range(scopes):
            for j in range(192):
                condition={}
                if j%13:
                    used=set()
                    for _ in range(rng.randrange(1,5)):
                        op,k,opts=rng.choice(P)
                        if k in used:continue
                        used.add(k);condition.setdefault(op,{})[k]=rng.choice(opts)
                if not condition:
                    k="s";condition={"StringEqualsIgnoreCase":{k:f"safe-{j:03}"}}
                # Partition distinct and overlapped resources; keep broad/wildcard arms.
                r=rng.choice([B+"site/*",B+"site/alpha/*",B+"*alpha*/*.csv",B+"other/*",
                              B+"site/alpha/report.csv",B+"site/beta/report.csv","*"])
                if scope%4==2:r=B+f"unique/{j}"
                elif scope%3==0:r=B+("*site*/*report*" if j%2 else "site/*")
                effect="Allow" if scope%4==0 else "Deny" if scope%4==1 else ("Deny" if rng.random()<.33 else "Allow")
                rules.append(dict(kind="identity",scope=f"scope-{scope}",policy=dict(Version="2012-10-17",Statement=dict(
                    Sid=f"S{scope:02}{j:04}",Effect=effect,Action="docs:*Get*" if j%2 else ACT,Resource=r,Condition=condition))))
        rng.shuffle(rules)
        print(*[json.dumps(r,ensure_ascii=False,separators=(",",":")) for r in rules],sep="\n",file=f)
def trials(seed,n):
    rng=random.Random(seed+9649)
    for i in range(n):
        attrs={}
        for key,candidates in SHAPES.items():
            if rng.random()<.34:continue
            val=rng.choice(candidates)
            if val is not None:attrs[key]=val
        caller=dict(kind="user",id=f"arn:aws:iam::{A}:user/seed",account=A,
            identity_scopes=[f"scope-{k}" for k in rng.sample(range(scopes),rng.choices([1,2,3,4],[9,4,2,1])[0])],attributes=attrs)
        options=["site/alpha/report.csv","site/beta/report.csv","other/x","site/alpha/data","site/gamma/cold","none"]
        if rng.random()<.45: options=[f"unique/{i}" for i in rng.sample(range(192),5)]
        checks=[dict(action=ACT,resource=B+r,resource_type="object",resource_account=A) for r in
            rng.sample(options,rng.choices([1,2,3],[8,4,1])[0])]
        if rng.random()<.38:
            for key in ("num","s"): attrs.pop(key,None)
            for check_ in checks: check_["attributes"]={"num":rng.choice(SHAPES["num"]),"s":rng.choice(SHAPES["s"])}
        original=dict(revision_floor=REV,action=ACT,caller=caller,checks=checks)
        yield original
        if i%7==0 and len(checks)>1:
            r=copy.deepcopy(original);r["checks"].reverse()
            yield r
with tempfile.TemporaryDirectory() as tmp:
    data=Path(tmp)/"seeded.jsonl"
    for seed in (17,593,14791):
        make(seed,data)
        with socket.socket() as sock:sock.bind(("127.0.0.1",0));port=sock.getsockname()[1]
        proc=subprocess.Popen([binary,"iam-serve",data,f"127.0.0.1:{port}"],
            env={**os.environ,"IAM_CHECK_TOKEN":check,"IAM_BENCH_PHASES":"1"})
        c=http.client.HTTPConnection("127.0.0.1",port,timeout=5)
        def one(path,q):
            c.request("POST","/v1/iam/"+path,q,{"Authorization":"Bearer "+check,"Content-Type":"application/json"})
            r=c.getresponse(); v=json.loads(r.read())
            return (r.status,v.get("decision"),v.get("revision"))
        try:
            for _ in range(400):
                try:c.request("GET","/ready");r=c.getresponse();r.read()
                except OSError:
                    if proc.poll() is not None:raise RuntimeError("server stopped")
                    c.close();time.sleep(.025);continue
                if r.status==200:break
            else:raise RuntimeError("never ready")
            from collections import Counter
            totals=Counter(); bad=[]
            for q in trials(seed,1200):
                s=json.dumps(q,ensure_ascii=True)
                a=one("check",s); b=one("check-reference",s)
                assert a[1] in ("allow","explicit_deny","implicit_deny","indeterminate") and a[2]==REV,(q,a)
                totals[a[1]]+=1
                if a!=b:
                    bad.append(dict(indexed=a,reference=b,request=q))
            print(json.dumps(dict(seed=seed,rules=192*scopes,results=totals,mismatch=len(bad),examples=bad[:5])),flush=True)
            assert not bad,(seed,len(bad))
        finally:c.close();proc.terminate();proc.wait(timeout=5)
