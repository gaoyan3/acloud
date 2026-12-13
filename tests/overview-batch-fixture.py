"""Differential Policy RPC benchmark for authorization overview, with genuine MySQL."""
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

fixture = runpy.run_path(str(Path(__file__).with_name("grant-scope-batch-fixture.py")))
ACCOUNT, PROJECTS, USER, ADMIN_ROLE, TOO_FEW = (
    fixture[k] for k in ("ACCOUNT","PROJECTS","USER","ADMIN_ROLE","TOO_FEW")
)
ROUTE = "/api/scoped/entitlements-page"


def seed(cur):
    fixture["seed"](cur)
    cur.execute("SELECT doc FROM scoped_policy WHERE id=%s",(ADMIN_ROLE,))
    doc=json.loads(cur.fetchone()[0])
    doc["Statement"][0]["Action"]+=["iam:ViewEntitlements","iam:GetPolicy"]
    # No workspace management Allow: even an explicit denial of management
    # is independent of the read. Preserve two independent project read denies.
    doc["Statement"]=[s for s in doc["Statement"] if not (
        s["Effect"]=="Allow" and s["Action"]=="iam:ListScopeRoleGrants")]
    for stmt in doc["Statement"]:
        if stmt["Effect"]=="Deny" and (stmt["Action"]=="iam:ListRoleGrants"
                or stmt["Action"]=="iam:ListScopeRoleGrants" and ":project/" in stmt["Resource"]):
            stmt["Action"]="iam:ViewEntitlements"
    doc["Statement"].append({"Effect":"Deny","Action":"iam:ManageWorkspace",
        "Resource":f"arn:acloud:iam::{fixture['NUMBER']}:account/{fixture['NUMBER']}"})
    cur.execute("UPDATE scoped_policy SET doc=%s WHERE id=%s",(json.dumps(doc),ADMIN_ROLE))
    for i in range(4):
        policy=ACCOUNT+f"/shared-policy-{i}"
        cur.execute("INSERT INTO scoped_policy VALUES (%s,%s,%s,TRUE,%s)",(policy,ACCOUNT,f"共享关联 {i}",json.dumps({
            "Version":"2012-10-17","Statement":[{"Effect":"Allow","Action":"docs:Get","Resource":"*"}]
        })))
        cur.executemany("INSERT INTO scoped_role_policy VALUES (%s,%s)",
                        [(scope+"/local-role",policy) for scope,_ in PROJECTS])


def verify(backend,password,log,wait):
    def call(route,payload,cookie=None,status=200):
        headers={"Content-Type":"application/json"}
        if cookie:
            headers["Cookie"]=cookie
        req=urllib.request.Request(backend+route,data=json.dumps(payload).encode(),headers=headers)
        try:
            with urllib.request.urlopen(req,timeout=12) as res:
                assert res.status==status
                return json.load(res),res.headers.get("Set-Cookie")
        except urllib.error.HTTPError as exc:
            assert exc.code==status,(route,payload,exc.code,exc.read())
            return None,None
    cookie=call("/api/login",{"username":USER,"password":password})[1].split(";",1)[0]
    q={"scope":ACCOUNT,"tab":"grants","query":"被授角色","limit":15}
    def page(**kw):
        return call(ROUTE,q|kw,cookie)[0]
    def rows(result):
        assert all(r["link_view"]==r["scope"]["id"] and
                   r["more_links"] and len(r["links"])==3 for r in result["items"])
        return [(r["scope"]["id"],r["subject"]["kind"],r["subject"]["id"])
                for r in result["items"]]
    first=page()
    initial=rows(first)
    assert len(initial)==15 and first["next_cursor"]
    seen=list(initial)
    all_payloads=[first]
    cursor=first["next_cursor"]
    while cursor:
        data=page(cursor=cursor)
        all_payloads.append(data)
        seen+=rows(data)
        cursor=data["next_cursor"]
        assert len(seen)<=34
    expected=[(scope,"user","gaoyan") for scope,_ in PROJECTS[4:]]
    expected.extend([(PROJECTS[4][0],"group",fixture["GROUP"]),(PROJECTS[-1][0],"user",TOO_FEW)])
    assert seen==sorted(expected),seen
    print("Overview ordered full-response SHA256:",hashlib.sha256(
        json.dumps(all_payloads,sort_keys=True,separators=(",",":")).encode()
    ).hexdigest(),flush=True)
    assert rows(page(query="共享关联 3"))==initial  # Match only beyond preview.
    assert rows(page(filter_scope=PROJECTS[-1][0]))==sorted(expected)[-2:]
    call(ROUTE,q|{"cursor":first["next_cursor"],"filter_scope":PROJECTS[-1][0]},cookie,400)
    call(ROUTE,q|{"scope":"a/foreign"},cookie,403)
    reader=call("/api/login",{"username":TOO_FEW,"password":password})[1].split(";",1)[0]
    call(ROUTE,q|{"scope":PROJECTS[-1][0]},reader,403)
    time.sleep(.15)
    offset=log.stat().st_size

    def one(_):
        start=time.perf_counter()
        assert page()==first
        return (time.perf_counter()-start)*1000

    serial=[one(i) for i in range(30)]
    time.sleep(.15)
    baseline=os.getenv("ACLOUD_TEST_OVERVIEW_BASELINE")=="1"
    def rpc_count():
        with log.open() as f:
            f.seek(offset)
            events=[json.loads(line) for line in f if line.startswith("{") and line.rstrip().endswith("}")]
        details=[r for r in events if r.get("event")=="policy_decision" and r.get("username")==USER]
        if sum(r["action"].lower()=="iam:viewentitlements" and r["resource"].endswith(fixture["NUMBER"])
               for r in details)<30:
            raise OSError("waiting for complete Policy request log")
        jobs={r["policy_request_id"] for r in details}
        if len(jobs)%30:
            raise OSError("waiting for complete Policy request log")
        count=len(jobs)//30
        assert (count>65 if baseline else 5<=count<=14),count
        return count
    def perf(ms):
        return f"P50 {statistics.median(ms):.2f} ms, P95 {sorted(ms)[(len(ms)*95+99)//100-1]:.2f} ms"
    print(f"Overview grants across 36 projects, 15 rows: 30/30 correct, {wait(rpc_count)} Policy RPCs/page, {perf(serial)}",flush=True)
    with concurrent.futures.ThreadPoolExecutor(max_workers=16) as pool:
        burst=list(pool.map(one,range(160)))
    print(f"Overview grants at 16 concurrent: {len(burst)}/160 correct, {perf(burst)}",flush=True)
    print("Overview ViewEntitlements without ManageWorkspace, per-object explicit deny, bounded preview, deep search and typed cursor: passed",flush=True)
    return lambda status:call(ROUTE,q,cookie,status)
