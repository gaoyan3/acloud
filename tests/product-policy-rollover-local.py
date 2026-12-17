#!/usr/bin/env python3
"""Check product lists against newly committed Policy versions on disposable data."""
import argparse
from concurrent.futures import ThreadPoolExecutor
import json
import os
from pathlib import Path
import runpy
import secrets
import shutil
from urllib.parse import urlencode

ROOT = Path(__file__).resolve().parents[1]
BENCH = runpy.run_path(str(ROOT / "benchmarks/console-policy/run.py"))
console, fixture = BENCH["console"], BENCH["fixture"]


def run(args):
    password = secrets.token_urlsafe(24)
    c, f = console, fixture
    if args.mysql_image:
        database = f.docker_servers(args.mysql_image)
    else:
        database = f.servers(mysqld=args.mysqld, mysql=args.mysql)
    with database as db:
        creds=f.bootstrap(db,admin_hash=f.fixture_argon2id(password))
        BENCH["seed"](db["iam"], "sparse", args.policies, 128, "unbound")
        traced=[]
        with c.serve(args.bin_dir,db,creds,args.out,fixture_password=password,
                     policy_proxy=lambda upstream:c.trace_policy_http(upstream,traced,version_proof=True)) as (ports,unavailable):
            iam,account,dns,kube,pdp=[ports[x] for x in ("iam","account","dns","kubernetes","policy")]
            def login(username,pw):
                d,h=c.expect(c.request(iam,"/api/login",method="POST",payload={"username":username,"password":pw}),{200},"fixture login")
                assert d["authenticated"]
                return h["set-cookie"].split(";",1)[0]
            admin=login("admin",password)
            def change(payload,*,account_api=False,wait=True):
                revision=c.expect(c.request(iam,"/api/session",cookie=admin),{200},"current revision")[0]["revision"]
                route="/api/account/changes" if account_api else "/api/scoped/changes"
                d,_=c.expect(c.request(account if account_api else iam,route,method="POST",cookie=admin,
                    intent="account-admin" if account_api else None,payload={"change":payload,"expected_revision":revision}),{201},payload["kind"])
                assert d["revision"]==revision+1
                if wait: c.wait_policy_revision(pdp,d["revision"])
                return d
            for code in ("release-rollover","release-neighbor"):
                change({"kind":"project","account":"a/default","code":code,"name":code})
            scope,peer="a/default/release-rollover","a/default/release-neighbor"
            user,pw="rollover-reader",secrets.token_urlsafe(24)
            identity=change({"kind":"user","username":user,"name":"Rollover Reader","password":pw},account_api=True)["id"]
            change({"kind":"add_member","scope":scope,"username":user})
            change({"kind":"grant","scope":"system","role":"system/personal-self-service","subject_kind":"user","subject":identity})
            sides={
                "dns":(dns,"/api/dns/zones","dns:ListZones","system/dns-reader","dns-mutation"),
                "kube":(kube,"/api/kubernetes/clusters","kubernetes:ListClusters","system/kubernetes-reader","cluster-mutation"),
            }
            rows=16
            expected={}
            for tag,(port,route,_,role,intent) in sides.items():
                change({"kind":"grant","scope":scope,"role":role,"subject_kind":"user","subject":identity})
                expected[tag]=set()
                for idx in range(rows):
                    name=f"rollover-{idx:02}.test" if tag=="dns" else f"Rollover cluster {idx:02}"
                    d,_=c.expect(c.request(port,route+"?"+urlencode({"scope":scope}),method="POST",cookie=admin,intent=intent,
                                          payload={"name":name}),{201},"fixture resource")
                    expected[tag].add(d["id"])
            def document(effect):
                return json.dumps({"Version":"2012-10-17","Statement":[{"Effect":effect,"Action":[
                    "dns:ListZones","kubernetes:ListClusters"],"Resource":"*"}]})
            n="Product revision gate"
            p=change({"kind":"policy","scope":scope,"name":n,"document_json":document("Allow")})["id"]
            role=change({"kind":"role","scope":scope,"name":n,"policies":[p]})["id"]
            change({"kind":"grant","scope":scope,"role":role,"subject_kind":"user","subject":identity})
            reader=login(user,pw)
            def read(tag,select,limit,target=scope):
                port,route,action,active,_=sides[tag]
                params={"scope":target,"limit":limit}
                if select: params["role"]=active
                return tag,select,limit,c.request(port,route+"?"+urlencode(params),cookie=reader)
            jobs=[(tag,role,limit) for tag in sides for role in (False,True) for limit in (1,16)]
            policy_requests=0
            with ThreadPoolExecutor(max_workers=8) as pool:
                for effect in ("Deny","Allow")*4:
                    # Acknowledge the mutation, then immediately hit both products
                    # with the same cookies: don't wait for /ready or retry reads.
                    result=change({"kind":"edit_policy","policy":p,"name":n,"description":"","document_json":document(effect)},wait=False)
                    start=len(traced)
                    batch=list(pool.map(lambda job:read(*job),jobs))
                    rpcs=traced[start:]
                    assert len(rpcs)==len(jobs),(effect,len(rpcs),rpcs)
                    kinds={"dns:ListZones":0,"kubernetes:ListClusters":0}
                    for status,actions,_,requested,evaluated,exact_fingerprint in rpcs:
                        assert status==200 and requested==evaluated==result["revision"] and exact_fingerprint, (effect,rpcs)
                        keys=kinds.keys() & set(actions)
                        assert len(keys)==1,actions
                        action,=keys
                        kinds[action]+=1
                    assert all(n==len(jobs)//2 for n in kinds.values()),kinds
                    for tag,select,limit,(status,body,_) in batch:
                        expected_status=403 if tag=="dns" and effect=="Deny" else 200
                        assert status==expected_status,(tag,select,limit,effect,status,body)
                        if effect=="Allow":
                            found=[x["id"] for x in body["items"]]
                            assert len(found)==len(set(found))==limit and set(found)<=expected[tag]
                            if tag=="kube": assert body["revision"]==result["revision"]
                        elif tag=="kube":
                            assert body["items"]==[] and body["next_cursor"] is None
                            assert body["revision"]==result["revision"]
                        else:
                            assert not isinstance(body,dict) or "items" not in body
                    policy_requests+=len(rpcs)
            for tag in sides:
                answer=read(tag,True,16,peer)[-1]
                assert answer[0]==403 and (not isinstance(answer[1],dict) or "items" not in answer[1]),answer[:2]
            with unavailable("policy"):
                for tag in sides:
                    status,data,_=read(tag,True,16)[-1]
                    assert status==503 and (not isinstance(data,dict) or "items" not in data),(tag,status,data)
            for tag in sides:
                status,data,_=read(tag,True,16)[-1]
                assert status==200 and {row["id"] for row in data["items"]}==expected[tag],(tag,status,data)
            print(json.dumps({"policies":args.policies,"product_lists_witnessed":64,"policy_requests_for_lists":policy_requests,
                "same_session_updates":8,"outage_fail_closed":True,"selected_and_unselected":True,"scope_isolation":True},sort_keys=True))


def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--bin-dir", type=Path, required=True)
    parser.add_argument("--out", type=Path, required=True, help="new output directory for local evidence")
    parser.add_argument("--policies", type=int, default=512, choices=(512, 120000))
    parser.add_argument("--mysql-image", help="use a disposable MySQL container instead of local binaries")
    parser.add_argument("--mysqld", default=os.environ.get("ACLOUD_REVIEW_MYSQLD") or shutil.which("mysqld"))
    parser.add_argument("--mysql", default=os.environ.get("ACLOUD_REVIEW_MYSQL") or shutil.which("mysql"))
    args=parser.parse_args()
    args.bin_dir, args.out=args.bin_dir.resolve(),args.out.resolve()
    for component in ("iam-api","iam-policy","dns-server"):
        if not os.access(args.bin_dir / ("acloud-"+component), os.X_OK):
            parser.error(f"build acloud-{component} first")
    if not (args.mysql_image or (args.mysql and args.mysqld)):
        parser.error("install MySQL 8.4 or pass --mysql-image=mysql:8.4")
    if args.out.exists():
        parser.error("--out must be a new directory")
    args.out.mkdir(parents=True)
    run(args)


if __name__ == "__main__":
    main()
