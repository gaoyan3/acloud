"""Real Account user pages whose visible project-only users are sparse."""
import argparse
from concurrent.futures import ThreadPoolExecutor
import json
import os
from pathlib import Path
import runpy
import secrets
from statistics import median
from time import perf_counter, sleep

helpers=runpy.run_path(str(Path(__file__).with_name("product-policy-rollover-local.py")))
c,f=helpers["console"],helpers["fixture"]
ACCOUNT="a/default"
ACCOUNT_ARN="arn:acloud:iam::100000000000:account/100000000000"
ROUTE="/api/account/details-page"
NEEDLE="Sparse Account users fixture"


def run(args):
    password=secrets.token_urlsafe(24)
    actor="sparse-account-user-reader"
    projects=[f"{ACCOUNT}/detail-sparse-p{i:03}" for i in range(170)]
    numbers=[f"1000000000007{i:03}" for i in range(len(projects))]
    people=[f"zz-sparse-detail-{i:03}" for i in range(len(projects)*2)]
    arns=[f"arn:acloud:iam::100000000000:project/{n}" for n in numbers]
    allowed=set(range(150,170))
    traces=[]
    results=[]
    args.out.mkdir(parents=True,exist_ok=True)
    with f.servers(mysqld=os.environ["ACLOUD_REVIEW_MYSQLD"],mysql=os.environ["ACLOUD_REVIEW_MYSQL"]) as db:
        creds=f.bootstrap(db,admin_hash=f.fixture_argon2id(password))
        if args.policies:
            helpers["BENCH"]["seed"](db["iam"],"sparse",args.policies,128,"unbound")
        def sql(table, rows):
            return f"INSERT INTO {table} VALUES "+",".join(rows)+";"
        db["iam"].root("USE `acloud-iam`;" +
            sql("scoped_scope",(f"('{p}','{ACCOUNT}','project','detail-sparse-p{i:03}','Fixture {i:03}')" for i,p in enumerate(projects))) +
            sql("scoped_workspace_number",(f"('{n}','{p}')" for n,p in zip(numbers,projects))) +
            sql("scoped_user",(f"('{u}','{NEEDLE} {u}')" for u in people)) +
            sql("scoped_user_login",(f"('{u}','{u}')" for u in people)) +
            sql("scoped_member",(f"('{u}','{projects[i//2]}')" for i,u in enumerate(people))))
        with c.serve(args.bin_dir.resolve(),db,creds,args.out.resolve(),fixture_password=password,
                     policy_proxy=lambda upstream:c.trace_policy_http(upstream,traces,version_proof=True,
                         listen_backlog=32 if args.concurrent_updates or args.mixed_load else None)) as (ports,unavailable):
            iam,account,pdp=(ports[k] for k in ("iam","account","policy"))
            def login(user):
                _,header=c.expect(c.request(iam,"/api/login",method="POST",
                    payload={"username":user,"password":password}),{200},"fixture login")
                return header["set-cookie"].split(";",1)[0]
            admin=login("admin")
            def change(kind,*,account_api=False,wait=True,**payload):
                session,_=c.expect(c.request(iam,"/api/session",cookie=admin),{200},"current revision")
                result,_=c.expect(c.request(account if account_api else iam,
                    "/api/account/changes" if account_api else "/api/scoped/changes",method="POST",
                    cookie=admin,intent="account-admin" if account_api else None,
                    payload={"expected_revision":session["revision"],"change":{"kind":kind,**payload}}),{201},kind)
                if wait:c.wait_policy_revision(pdp,result["revision"])
                return result
            def doc(projects,denied=()):
                statements=[
                    {"Effect":"Allow","Action":["iam:GetAccount","iam:ViewAccountConsole","iam:ListUsers"],"Resource":ACCOUNT_ARN},
                    {"Effect":"Allow","Action":"iam:ListUsers","Resource":[arns[i] for i in sorted(projects)]},
                ]
                if denied:
                    statements.append({"Effect":"Deny","Action":"iam:ListUsers","Resource":[arns[i] for i in sorted(denied)]})
                return json.dumps({"Version":"2012-10-17","Statement":statements})
            uid=change("user",account_api=True,username=actor,password=password)["id"]
            change("add_member",scope=ACCOUNT,username=actor)
            change("grant",scope="system",role="system/personal-self-service",subject_kind="user",subject=uid)
            name="Sparse project list policy"
            policy=change("policy",scope=ACCOUNT,name=name,document_json=doc(allowed))["id"]
            role=change("role",scope=ACCOUNT,name=name,policies=[policy])["id"]
            revision=change("grant",scope=ACCOUNT,role=role,subject_kind="user",subject=uid)["revision"]
            if args.local_variants:
                # More local families than the reusable proof supports.
                # These unrelated list actions do not alter user visibility.
                for i,project in enumerate(projects[:5]):
                    variant=change("policy",scope=project,name=f"Local family {i}",document_json=json.dumps({
                        "Version":"2012-10-17","Statement":[
                            {"Effect":"Allow","Action":"iam:ListGroups","Resource":arns[i]}]}))["id"]
                    local_role=change("role",scope=project,name=f"Local family {i}",policies=[variant])["id"]
                    revision=change("grant",scope=project,role=local_role,subject_kind="user",subject=uid)["revision"]
            cookie=login(actor)

            def read(current,limit,cursor=None,status=200):
                start=len(traces)
                now=perf_counter()
                result,_=c.expect(c.request(account,ROUTE,method="POST",cookie=cookie,intent="account-admin",
                    payload={"account":ACCOUNT,"tab":"users","query":NEEDLE,"limit":limit,"cursor":cursor}),{status},"account user page")
                elapsed=(perf_counter()-now)*1000
                wire=traces[start:]
                assert wire and set(wire[0][1])=={"iam:ViewAccountConsole","iam:ListUsers","iam:GetAccount"},wire
                assert all(row[1] and set(row[1])=={"iam:ListUsers"} for row in wire[1:]),wire
                if not args.local_variants:assert all(len(row[1])==1 for row in wire[1:]),wire
                if status!=200:
                    assert set(result)=={"error"} and len(wire)==1 and wire[0][0]==502,wire
                    return None,None,len(wire),elapsed
                assert all(code==200 and asked==used==current and exact for code,_,_,asked,used,exact in wire),wire
                assert result["revision"]==current
                return [row["id"] for row in result["items"]],result["next_cursor"],len(wire),elapsed

            expected=[user for i,user in enumerate(people) if i//2 in allowed]
            old=None
            for count in (15,50):
                ms=[]; calls=set()
                for i in range(18):
                    wanted=expected[:count]
                    got,cursor,count_rpcs,elapsed=read(revision,count)
                    assert got==wanted and bool(cursor)==(len(expected)>count)
                    if count==15:old=cursor
                    if i>=3:ms.append(elapsed); calls.add(count_rpcs)
                assert len(calls)==1,calls
                if args.max_requests is not None:assert max(calls)<=args.max_requests,calls
                if args.local_variants:assert min(calls)>3,calls
                results.append({"limit":count,"requests":max(calls),"p50_ms":round(median(ms),3)})
            if args.mixed_load:
                rate=48
                count=144
                def probe(term,ids):
                    result,_=c.expect(c.request(account,ROUTE,method="POST",cookie=cookie,intent="account-admin",
                        payload={"account":ACCOUNT,"tab":"users","query":term,"limit":15}),{200},"mixed Account user page")
                    assert result["revision"]==revision
                    assert [row["id"] for row in result["items"]]==ids
                def batch(mixed):
                    start=perf_counter()+.15
                    offset=len(traces)
                    def timed(idx,term,ids,shift):
                        planned=start+idx/rate+shift
                        sleep(max(0,planned-perf_counter()))
                        probe(term,ids)
                        return (perf_counter()-planned)*1000
                    def summarize(times):
                        times=sorted(task.result() for task in times)
                        return {"p50_ms":round(median(times),3),"p95_ms":round(times[(len(times)*95+99)//100-1],3)}
                    with ThreadPoolExecutor(max_workers=6) as long,ThreadPoolExecutor(max_workers=6) as short:
                        sparse=[long.submit(timed,i,NEEDLE,expected[:15],0) for i in range(count)] if mixed else []
                        direct=[short.submit(timed,i,actor,[uid],.005) for i in range(count)]
                        direct_ms=summarize(direct)
                        sparse_ms=summarize(sparse) if sparse else None
                    wire=traces[offset:]
                    admission={"iam:GetAccount","iam:ViewAccountConsole","iam:ListUsers"}
                    assert sum(set(acts)==admission for _,acts,*_ in wire)==count*(2 if mixed else 1)
                    assert all(code==200 and asked==used==revision and exact and set(acts) in (admission,{"iam:ListUsers"})
                               for code,acts,_,asked,used,exact in wire),wire
                    if not mixed:assert len(wire)==count,wire
                    if mixed and args.max_requests is not None:
                        assert len(wire)<=count*(1+args.max_requests),wire
                    return {"direct":direct_ms,"sparse":sparse_ms,"policy_requests":len(wire)}
                for _ in range(8):probe(actor,[uid])
                results.append({"rate_per_path":rate,"pages_per_path":count,"independent":batch(False),"mixed":batch(True)})
            assert old
            denied={160,166}
            remaining=allowed-denied
            changed=change("edit_policy",policy=policy,name=name,description="",
                           document_json=doc(allowed,denied),wait=False)["revision"]
            wanted=[user for i,user in enumerate(people) if i//2 in remaining and user>expected[14]]
            assert read(changed,50,old)[:2]==(wanted,None)
            with unavailable("policy"):
                read(changed,50,old,status=503)
            assert read(changed,50,old)[:2]==(wanted,None)
            if args.concurrent_updates:
                pages=0
                policy_calls=0
                jobs=[(limit,cursor) for _ in range(4) for limit in (15,50) for cursor in (None,old)]
                with ThreadPoolExecutor(max_workers=8) as workers:
                    for excluded in (set(),{155,160},set(),{160,166}):
                        current=change("edit_policy",policy=policy,name=name,description="",
                                       document_json=doc(allowed,excluded),wait=False)["revision"]
                        visible=[user for i,user in enumerate(people) if i//2 in allowed-excluded]
                        offset=len(traces)
                        def concurrent_page(job):
                            limit,cursor=job
                            wanted=[row for row in visible if cursor is None or row>expected[14]]
                            result,_=c.expect(c.request(account,ROUTE,method="POST",cookie=cookie,intent="account-admin",
                                payload={"account":ACCOUNT,"tab":"users","query":NEEDLE,"limit":limit,"cursor":cursor}),
                                {200},"concurrent same-session list after Policy change")
                            assert result["revision"]==current
                            assert [row["id"] for row in result["items"]]==wanted[:limit]
                            assert bool(result["next_cursor"])==(len(wanted)>limit)
                        list(workers.map(concurrent_page,jobs))
                        wire=traces[offset:]
                        admission={"iam:ViewAccountConsole","iam:ListUsers","iam:GetAccount"}
                        assert sum(set(actions)==admission for _,actions,*_ in wire)==len(jobs),wire
                        assert all(code==200 and asked==used==current and exact and
                                   set(actions) in (admission,{"iam:ListUsers"})
                                   for code,actions,_,asked,used,exact in wire),wire
                        if args.max_requests is not None:
                            assert len(wire)<=len(jobs)*args.max_requests,wire
                        pages+=len(jobs)
                        policy_calls+=len(wire)
                results.append({"concurrent_pages":pages,"published_versions":4,
                                "policy_requests":policy_calls,"synthetic_policies":args.policies})
    print(json.dumps(results,sort_keys=True))


if __name__=="__main__":
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument("--bin-dir",type=Path,required=True)
    p.add_argument("--out",type=Path,required=True)
    p.add_argument("--max-requests",type=int)
    p.add_argument("--policies",type=int,choices=(512,120000),help="seed a synthetic Policy snapshot")
    p.add_argument("--concurrent-updates",action="store_true",help="verify immediate same-session bursts after four changes")
    p.add_argument("--mixed-load",action="store_true",help="compare direct member list delay with and without concurrent sparse reads")
    p.add_argument("--local-variants",action="store_true",help="exercise the bounded proof fallback")
    run(p.parse_args())
