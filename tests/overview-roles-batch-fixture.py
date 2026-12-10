"""Measure Overview Roles and Policy → Roles using real MySQL and Policy."""
import concurrent.futures
import hashlib
import json
import os
from pathlib import Path
import runpy
import statistics
import time
import urllib.error
import urllib.request

base=runpy.run_path(str(Path(__file__).with_name("overview-batch-fixture.py")))
seed=base["seed"]
ACCOUNT,PROJECTS,USER,ROUTE=(base[k] for k in ("ACCOUNT","PROJECTS","USER","ROUTE"))
POLICY=ACCOUNT+"/shared-policy-0"


def verify(backend,password,log,wait):
    def call(route,payload,cookie=None,status=200):
        headers={"Content-Type":"application/json"}
        if cookie:
            headers["Cookie"]=cookie
        req=urllib.request.Request(backend+route,data=json.dumps(payload).encode(),headers=headers)
        try:
            with urllib.request.urlopen(req,timeout=12) as res:
                assert res.status==status
                return json.load(res), res.headers.get("Set-Cookie")
        except urllib.error.HTTPError as exc:
            assert exc.code==status,(route,payload,exc.code,exc.read())
            return None,None
    cookie=call("/api/login",{"username":USER,"password":password})[1].split(";",1)[0]
    expected=[(scope,scope+"/local-role") for scope,_ in PROJECTS[3:]]
    query={"scope":ACCOUNT,"limit":15,"query":"被授角色"}
    role_args=query|{"tab":"roles"}
    inverse_args=query|{"tab":"policy_roles","target":POLICY}
    baseline=os.getenv("ACLOUD_TEST_OVERVIEW_ROLES_BASELINE")=="1"
    def get(params,**kw):
        return call(ROUTE,params|kw,cookie)[0]
    def view(params,description):
        first=get(params)
        assert len(first["items"])==15 and first["next_cursor"]
        batches=[first]
        cursor=first["next_cursor"]
        while cursor:
            page=get(params,cursor=cursor)
            batches.append(page)
            cursor=page["next_cursor"]
            assert len(batches)<6
        flat=[row for page in batches for row in page["items"]]
        assert [(row["scope"]["id"],row["id"]) for row in flat]==expected
        if params["tab"]=="roles":
            assert all(row["link_view"]==row["scope"]["id"] and row["more_links"] and len(row["links"])==3
                       for row in flat)
        assert get(params,query="被授角色 35")["items"]==flat[-1:]
        print(description+" ordered SHA256:",hashlib.sha256(json.dumps(
            batches,sort_keys=True,separators=(",",":")).encode()).hexdigest(),flush=True)
        time.sleep(.15)
        offset=log.stat().st_size
        def one(_):
            start=time.perf_counter()
            assert get(params)==first
            return (time.perf_counter()-start)*1000
        serial=[one(i) for i in range(30)]
        time.sleep(.15)
        def count():
            with log.open() as stream:
                stream.seek(offset)
                events=[json.loads(line) for line in stream if line.startswith("{") and line.rstrip().endswith("}")]
            details=[r for r in events if r.get("event")=="policy_decision" and r.get("username")==USER]
            if sum(r["action"].lower()=="iam:viewentitlements" and
                   ":account/" in r["resource"] for r in details)<30:
                raise OSError("waiting for complete Policy request log")
            rpc=len({r["policy_request_id"] for r in details})
            if rpc%30:
                raise OSError("waiting for complete Policy request log")
            rpc//=30
            assert (rpc>=45 if baseline else 5<=rpc<=14),rpc
            return rpc
        def perf(ms):
            return f"P50 {statistics.median(ms):.2f} ms, P95 {sorted(ms)[(len(ms)*95+99)//100-1]:.2f} ms"
        print(f"{description}, 36 projects, 15 rows: 30/30 correct, {wait(count)} Policy RPCs/page, {perf(serial)}",flush=True)
        with concurrent.futures.ThreadPoolExecutor(max_workers=16) as pool:
            burst=list(pool.map(one,range(160)))
        print(f"{description} at 16 concurrent: {len(burst)}/160 correct, {perf(burst)}",flush=True)

    view(role_args,"Overview roles")
    view(inverse_args,"Overview Policy → Roles")
    print("Overview role scope gates, Role Deny, unchanged ordered pagination and deep search: passed",flush=True)
    def status(expected):
        call(ROUTE,role_args,cookie,expected)
        call(ROUTE,inverse_args,cookie,expected)
    return status
