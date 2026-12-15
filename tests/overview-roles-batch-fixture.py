"""Measure Overview Roles and Policy → Roles using real MySQL and Policy."""
import concurrent.futures
import hashlib
import json
from pathlib import Path
import runpy
import statistics
import time
import urllib.error
import urllib.request

base=runpy.run_path(str(Path(__file__).with_name("overview-batch-fixture.py")))
ACCOUNT,PROJECTS,USER,ROUTE=(base[k] for k in ("ACCOUNT","PROJECTS","USER","ROUTE"))
POLICY=ACCOUNT+"/shared-policy-0"
DENIED_POLICY=ACCOUNT+"/shared-policy-1"
LIST_DENIED=PROJECTS[4][0]
FALLBACK_ACTOR="overview-role-fallback"
FALLBACK_ROLE=ACCOUNT+"/overview-role-fallback"
FALLBACK_VIEW=PROJECTS[3][0]

def seed(cur):
    base["seed"](cur, grants_only=False)
    cur.execute("SELECT doc FROM scoped_policy WHERE id=%s",(base["ADMIN_ROLE"],))
    doc=json.loads(cur.fetchone()[0])
    doc["Statement"][0]["Action"]+=["iam:ListPolicies","iam:ListRoles"]
    doc["Statement"]+=[
        {"Effect":"Deny","Action":"iam:ListRoles",
         "Resource":f"arn:acloud:iam::{base['fixture']['NUMBER']}:project/{PROJECTS[4][1]}"},
        {"Effect":"Deny","Action":"iam:GetPolicy","Resource":f"arn:acloud:iam::{base['fixture']['NUMBER']}:policy/shared-policy-1"},
    ]
    cur.execute("UPDATE scoped_policy SET doc=%s WHERE id=%s",(json.dumps(doc),base["ADMIN_ROLE"]))

    # The viewer can inspect system and one descendant, not its parent
    # account. A reusable role needs a real in-scope reference in that case.
    base["fixture"]["add_identity_fixture"](cur,FALLBACK_ACTOR,FALLBACK_ACTOR)
    cur.execute("INSERT INTO scoped_user_login VALUES (%s,%s)",(FALLBACK_ACTOR,FALLBACK_ACTOR))
    role="system/overview-role-fallback"
    allowed=json.dumps({"Version":"2012-10-17","Statement":[
        {"Effect":"Allow","Action":"iam:ViewEntitlements","Resource":[
            "arn:acloud:iam:::workspace/system",
            f"arn:acloud:iam::{base['fixture']['NUMBER']}:project/{PROJECTS[3][1]}",
        ]},
        {"Effect":"Deny","Action":"iam:GetRole","Resource":"*"},
    ]})
    cur.execute("INSERT INTO scoped_role VALUES (%s,'system','Overview fallback reader',FALSE)",(role,))
    cur.execute("INSERT INTO scoped_policy VALUES (%s,'system','Overview fallback reader',FALSE,%s)",(role,allowed))
    cur.execute("INSERT INTO scoped_role_policy VALUES (%s,%s)",(role,role))
    cur.execute("INSERT INTO scoped_grant VALUES ('user',%s,'system/personal-self-service','system'),"
                "('user',%s,%s,'system')",(FALLBACK_ACTOR,FALLBACK_ACTOR,role))
    cur.execute("INSERT INTO scoped_member (user_id,scope_id) VALUES ('gaoyan',%s)",(FALLBACK_VIEW,))
    cur.execute("INSERT INTO scoped_role VALUES (%s,%s,'Overview collection fallback granted',TRUE),"
                "(%s,%s,'Overview collection fallback dormant',TRUE)",
                (FALLBACK_ROLE,ACCOUNT,FALLBACK_ROLE+"-dormant",ACCOUNT))
    cur.execute("INSERT INTO scoped_grant VALUES ('user','gaoyan',%s,%s)",(FALLBACK_ROLE,FALLBACK_VIEW))
    peer=FALLBACK_VIEW+"/peer-role"
    cur.execute("INSERT INTO scoped_role VALUES (%s,%s,'Peer within one project',FALSE)",(peer,FALLBACK_VIEW))
    cur.execute("INSERT INTO scoped_role_policy VALUES (%s,%s)",(peer,POLICY))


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
    expected_roles=[(scope,scope+"/local-role") for scope,_ in PROJECTS[2:]]
    expected_inverse=[(scope,role) for scope,role in expected_roles if scope!=LIST_DENIED]
    query={"scope":ACCOUNT,"limit":15,"query":"被授角色"}
    role_args=query|{"tab":"roles"}
    inverse_args=query|{"tab":"policy_roles","target":POLICY}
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
        expected=expected_roles if params["tab"]=="roles" else expected_inverse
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
            # Collection projection requests may have no per-target decision logs.
            rpc=sum(r.get("event")=="http_request" and r.get("method")=="POST"
                    and r.get("route")=="/v1/scoped/evaluate" for r in events)
            if rpc%30:
                raise OSError("waiting for complete Policy request log")
            rpc//=30
            if params["tab"]=="roles":
                assert rpc==2,rpc
                assert all(r["action"].lower()=="iam:viewentitlements" for r in details),details[:5]
            else:
                projections=[r for r in events if r.get("event")=="workspace_project_projection"
                             and r.get("username")==USER]
                if len(projections)<60:
                    raise OSError("waiting for collection projections")
                assert rpc==4 and len(projections)==60,(rpc,len(projections))
                assert {r["action"].lower() for r in details}=={
                    "iam:viewentitlements","iam:getpolicy"},details[:8]
                assert all(r["resource"].endswith("/shared-policy-0")
                           for r in details if r["action"].lower()=="iam:getpolicy"),details[:8]
            return rpc
        def perf(ms):
            return f"P50 {statistics.median(ms):.2f} ms, P95 {sorted(ms)[(len(ms)*95+99)//100-1]:.2f} ms"
        print(f"{description}, 36 projects, 15 rows: 30/30 correct, {wait(count)} Policy RPCs/page, {perf(serial)}",flush=True)
        with concurrent.futures.ThreadPoolExecutor(max_workers=16) as pool:
            burst=list(pool.map(one,range(160)))
        print(f"{description} at 16 concurrent: {len(burst)}/160 correct, {perf(burst)}",flush=True)

    hidden,target=PROJECTS[2][0],PROJECTS[3][0]
    q={"scope":ACCOUNT,"tab":"role_policies","limit":15}
    call(ROUTE,q|{"target":target+"/local-role"},cookie,400)
    call(ROUTE,q|{"link_view":"","target":target+"/local-role"},cookie,400)
    call(ROUTE,q|{"link_view":hidden,"target":hidden+"/local-role"},cookie,403)
    call(ROUTE,q|{"link_view":hidden,"target":target+"/local-role"},cookie,403)
    for size in (1,4):
        time.sleep(.15)
        offset=log.stat().st_size
        linked=call(ROUTE,q|{"scope":target,"link_view":target,"target":target+"/local-role","limit":size},cookie)[0]
        assert len(linked["items"])==size
        def trace_role_links():
            with log.open() as stream:
                stream.seek(offset)
                events=[json.loads(line) for line in stream if line.startswith("{") and line.rstrip().endswith("}")]
            details=[r for r in events if r.get("event")=="policy_decision" and r.get("username")==USER]
            if len(details)<3:
                raise OSError("waiting for complete role-link collection decision")
            assert len({r["policy_request_id"] for r in details})==1,details
            assert sorted(r["action"].lower() for r in details)==[
                "iam:getrole","iam:listpolicies","iam:viewentitlements"],details
            return True
        wait(trace_role_links)
    print("Single-project Role → Policies: 1 or 4 results; same one Policy RPC, no subject or per-policy reads.",flush=True)
    call(ROUTE,role_args|{"scope":PROJECTS[1][0]},cookie,403)
    call(ROUTE,inverse_args|{"target":DENIED_POLICY},cookie,403)
    call(ROUTE,inverse_args|{"scope":LIST_DENIED},cookie,403)
    # A row can be listed while its independent role details are denied.
    assert [row["id"] for row in get(inverse_args,scope=hidden)["items"]]==[hidden+"/local-role"]
    fallback_cookie=call("/api/login",{"username":FALLBACK_ACTOR,"password":password})[1].split(";",1)[0]
    fallback_query={"scope":"system","tab":"roles","query":"Overview collection fallback","limit":15}
    fallback=call(ROUTE,fallback_query,fallback_cookie)[0]["items"]
    assert [(r["id"],r["link_view"]) for r in fallback]==[(FALLBACK_ROLE,FALLBACK_VIEW)],fallback
    call(ROUTE,fallback_query|{"scope":ACCOUNT},fallback_cookie,403)
    call(ROUTE,fallback_query|{"tab":"role_policies","target":FALLBACK_ROLE,"link_view":FALLBACK_VIEW},fallback_cookie,403)
    assert get(role_args,query="共享关联 3")["items"]==get(role_args)["items"]
    time.sleep(.15)
    offset=log.stat().st_size
    project_rows=get(role_args,scope=target)["items"]
    assert [r["id"] for r in project_rows]==[target+"/local-role"]
    def check_project_rpcs():
        with log.open() as stream:
            stream.seek(offset)
            events=[json.loads(line) for line in stream if line.startswith("{") and line.rstrip().endswith("}")]
        details=[r for r in events if r.get("event")=="policy_decision" and r.get("username")==USER]
        if not details:
            raise OSError("waiting for project collection decision")
        assert [r["action"] for r in details]==["iam:ViewEntitlements"],details
        return True
    wait(check_project_rpcs)
    print("Single-project roles collection: one scope-only Policy RPC, no role or policy row decisions.",flush=True)
    for size in (1,2):
        time.sleep(.15)
        offset=log.stat().st_size
        assert len(get(inverse_args,scope=target,query="",limit=size)["items"])==size
        def inverse_project_trace():
            with log.open() as stream:
                stream.seek(offset)
                events=[json.loads(line) for line in stream if line.startswith("{") and line.rstrip().endswith("}")]
            details=[r for r in events if r.get("event")=="policy_decision" and r.get("username")==USER]
            if len(details)<3:
                raise OSError("waiting for complete selected-policy and collection trace")
            assert len({r["policy_request_id"] for r in details})==1,details
            assert sorted(r["action"].lower() for r in details)==[
                "iam:getpolicy","iam:listroles","iam:viewentitlements"],details
            return True
        wait(inverse_project_trace)
    print("Single-project Policy → Roles: 1 or 2 results; same one Policy RPC, no GetRole.",flush=True)
    view(role_args,"Overview roles")
    view(inverse_args,"Overview Policy → Roles")
    print("Overview role collection scope, independent selected-role denial, independent selected-policy and ListRoles denies and typed pagination: passed",flush=True)
    def status(expected):
        call(ROUTE,role_args,cookie,expected)
        call(ROUTE,inverse_args,cookie,expected)
    return status
