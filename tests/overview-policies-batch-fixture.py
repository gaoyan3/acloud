"""Measure Overview Policies using real MySQL and Policy."""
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
ACCOUNT,PROJECTS,USER,ROUTE,ADMIN_ROLE=(base[k] for k in ("ACCOUNT","PROJECTS","USER","ROUTE","ADMIN_ROLE"))
FALLBACK_ACTOR="overview-policy-fallback"
FALLBACK_VIEW=PROJECTS[3][0]
LIST_DENIED=PROJECTS[4][0]
LINKED_POLICY=ACCOUNT+"/shared-policy-0"
DORMANT_POLICY=ACCOUNT+"/shared-policy-dormant"
POLICY_SCALE=os.environ.get("ACLOUD_TEST_OVERVIEW_POLICY_SCALE")=="1"


def seed(cur):
    base["seed"](cur, grants_only=False)
    cur.execute("SELECT doc FROM scoped_policy WHERE id=%s",(ADMIN_ROLE,))
    doc=json.loads(cur.fetchone()[0])
    doc["Statement"][0]["Action"].append("iam:ListRoles")
    doc["Statement"].append({
        "Effect":"Deny","Action":"iam:GetPolicy","Resource":"*",
        "Condition":{"StringEquals":{"acloud:workspaceproject":PROJECTS[3][1]}}
    })
    doc["Statement"].append({
        "Effect":"Deny","Action":"iam:ListRoles",
        "Resource":f"arn:acloud:iam::{base['fixture']['NUMBER']}:project/{PROJECTS[4][1]}",
    })
    cur.execute("UPDATE scoped_policy SET doc=%s WHERE id=%s",(json.dumps(doc),ADMIN_ROLE))
    body=json.dumps({"Version":"2012-10-17","Statement":[
        {"Effect":"Allow","Action":"docs:Get","Resource":"*"}
    ]})
    for i,(scope,_) in enumerate(PROJECTS):
        policy=scope+"/local-policy"
        cur.execute("INSERT INTO scoped_policy VALUES (%s,%s,%s,FALSE,%s)",
                    (policy,scope,f"本地策略 {i:02}",body))
        cur.execute("INSERT INTO scoped_role_policy VALUES (%s,%s)",(scope+"/local-role",policy))
        if POLICY_SCALE:
            distinct=scope+"/distinct-overview"
            document=json.dumps({"Version":"2012-10-17","Statement":[{"Effect":"Allow","Action":"iam:GetProject",
                "Resource":f"arn:acloud:iam::{base['fixture']['NUMBER']}:project/{PROJECTS[i][1]}"}]})
            cur.execute("INSERT INTO scoped_policy VALUES (%s,%s,%s,FALSE,%s)",(distinct,scope,"Distinct overview",document))
            cur.execute("INSERT INTO scoped_role_policy VALUES (%s,%s)",(scope+"/local-role",distinct))
            cur.execute("INSERT INTO scoped_grant VALUES ('user',%s,%s,%s)",(USER,scope+"/local-role",scope))

    for i in range(int(os.environ.get("ACLOUD_OVERVIEW_UNLINKED_PROJECTS","0"))):
        scope=f"{ACCOUNT}/unlinked-{i:03}"
        public=f"76670123456{i:05}"
        cur.execute("INSERT INTO scoped_scope VALUES (%s,%s,'project',%s,%s)",
                    (scope,ACCOUNT,f"unlinked-{i:03}",f"Unlinked project {i:03}"))
        cur.execute("INSERT INTO scoped_workspace_number VALUES (%s,%s)",(public,scope))
        role=scope+"/local-inspector"
        document=json.dumps({"Version":"2012-10-17","Statement":[
            {"Effect":"Allow","Action":"iam:GetProject","Resource":f"arn:acloud:iam::{base['fixture']['NUMBER']}:project/{public}"},
        ]})
        cur.execute("INSERT INTO scoped_policy VALUES (%s,%s,%s,FALSE,%s)",(role,scope,"Separate policy",document))
        cur.execute("INSERT INTO scoped_role VALUES (%s,%s,%s,FALSE)",(role,scope,"Local inspector"))
        cur.execute("INSERT INTO scoped_role_policy VALUES (%s,%s)",(role,role))
        cur.execute("INSERT INTO scoped_grant VALUES ('user',%s,%s,%s)",(USER,role,scope))

    # The parent's collection is excluded. Only a structural link from an
    # authorized descendant should reveal an account-owned policy summary.
    base["fixture"]["add_identity_fixture"](cur,FALLBACK_ACTOR,FALLBACK_ACTOR)
    cur.execute("INSERT INTO scoped_user_login VALUES (%s,%s)",(FALLBACK_ACTOR,FALLBACK_ACTOR))
    reader="system/overview-policy-fallback"
    allowed=json.dumps({"Version":"2012-10-17","Statement":[
        {"Effect":"Allow","Action":"iam:ViewEntitlements","Resource":[
            "arn:acloud:iam:::workspace/system",
            f"arn:acloud:iam::{base['fixture']['NUMBER']}:project/{PROJECTS[3][1]}",
        ]},
        {"Effect":"Deny","Action":"iam:GetPolicy","Resource":"*"},
    ]})
    cur.execute("INSERT INTO scoped_role VALUES (%s,'system','Policy fallback reader',FALSE)",(reader,))
    cur.execute("INSERT INTO scoped_policy VALUES (%s,'system','Policy fallback reader',FALSE,%s)",(reader,allowed))
    cur.execute("INSERT INTO scoped_role_policy VALUES (%s,%s)",(reader,reader))
    cur.execute("INSERT INTO scoped_grant VALUES ('user',%s,'system/personal-self-service','system'),"
                "('user',%s,%s,'system')",(FALLBACK_ACTOR,FALLBACK_ACTOR,reader))
    cur.execute("INSERT INTO scoped_policy VALUES (%s,%s,'共享关联 dormant',TRUE,%s)",(DORMANT_POLICY,ACCOUNT,body))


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
    expected=[(scope,scope+"/local-policy") for i,(scope,_) in enumerate(PROJECTS) if i not in (0,1)]
    policy_args={"scope":ACCOUNT,"limit":15,"query":"本地策略","tab":"policies"}
    def get(params,**kw):
        return call(ROUTE,params|kw,cookie)[0]
    if POLICY_SCALE:
        def measure(query,**changes):
            offset=log.stat().st_size
            result=get(policy_args,query=query,**changes)
            time.sleep(.15)
            with log.open() as stream:
                stream.seek(offset)
                events=[json.loads(line) for line in stream if line.startswith("{") and line.rstrip().endswith("}")]
            calls=sum(e.get("event")=="http_request" and e.get("method")=="POST" and e.get("route")=="/v1/scoped/evaluate" for e in events)
            programs=sum(e["evaluation_programs"] for e in events if e.get("event")=="workspace_project_projection" and e.get("username")==USER)
            assert not any(e.get("event")=="policy_decision" and e.get("username")==USER and
                e.get("action") in {"iam:GetPolicy","iam:GetRole"} for e in events)
            bound=(9,340) if changes else (8,329)
            assert 0<calls<=bound[0] and programs<=bound[1],(query,calls,programs,bound)
            print(json.dumps({"query":query,"rows":len(result["items"]),"calls":calls,
                "programs":programs,"selected":bool(changes)},ensure_ascii=False),flush=True)
            return result

        first=measure("本地策略")
        assert first["next_cursor"] and len(first["items"])==15
        assert not measure("does-not-exist")["items"]
        assert not measure("被授角色 04")["items"]
        direct=measure("本地策略 04")
        assert [(r["id"],r["links"]) for r in direct["items"]]==[(LIST_DENIED+"/local-policy",[])]
        last=measure("被授角色 159")
        assert len(last["items"])==6 and PROJECTS[159][0]+"/local-policy" in {r["id"] for r in last["items"]}
        active={"account":ACCOUNT,"role":ADMIN_ROLE}
        assert measure("本地策略",active_role=active)["items"]==first["items"]
        for width in (15,30,50):
            params=policy_args|{"limit":width}
            keys=[]
            cursor=None
            while True:
                page=get(params,**({"cursor":cursor} if cursor else {}))
                keys.extend((row["scope"]["id"],row["id"]) for row in page["items"])
                assert len(keys)<=len(expected)
                cursor=page["next_cursor"]
                if not cursor:break
                assert page["items"]
            assert keys==expected,(width,len(keys))
        call(ROUTE,policy_args|{"cursor":first["next_cursor"],"query":"different"},cookie,400)
        call("/api/scoped/catalog-item",{"workspace":{"scope":FALLBACK_VIEW},"kind":"policy",
            "id":FALLBACK_VIEW+"/local-policy"},cookie,403)
        return lambda status:call(ROUTE,policy_args,cookie,status)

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
        assert all(not row["more_links"] for row in flat)
        assert all([r["id"] for r in row["links"]]==(
            [] if row["scope"]["id"]==LIST_DENIED else [row["scope"]["id"]+"/local-role"]) for row in flat)
        assert flat[0] in get(params,query="被授角色 02")["items"]
        assert flat[-1] in get(params,query="被授角色 35")["items"]
        selected={"account":ACCOUNT,"role":ADMIN_ROLE}
        assert get(params,active_role=selected)["items"]==first["items"]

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
            named_rpc=len({r["policy_request_id"] for r in details})
            rpc=sum(e.get("event")=="http_request" and e.get("method")=="POST"
                    and e.get("route")=="/v1/scoped/evaluate" for e in events)
            projects=[e["evaluation_programs"] for e in events
                      if e.get("event")=="workspace_project_projection" and e.get("username")==USER]
            if any(n%30 for n in (rpc,named_rpc,len(projects),sum(projects))) or not projects:
                raise OSError("waiting for complete Policy request log")
            assert 2<=named_rpc//30<=6,named_rpc
            cap=int(os.environ.get("ACLOUD_OVERVIEW_PREVIEW_WIRE_CAP","0"))
            if cap:
                assert rpc//30<=cap,(rpc//30,cap)
            program_cap=int(os.environ.get("ACLOUD_OVERVIEW_PREVIEW_PROGRAM_CAP","0"))
            if program_cap:
                assert sum(projects)//30<=program_cap,(sum(projects)//30,program_cap)
            print(f"Overview preview wire: {rpc//30} actual HTTP, {len(projects)//30} projection requests, "
                  f"{sum(projects)//30} compiled programs per page",flush=True)
            rpc//=30
            assert {r["action"].lower() for r in details}=={"iam:viewentitlements","iam:listroles"},details[:5]
            return rpc
        def perf(ms):
            return f"P50 {statistics.median(ms):.2f} ms, P95 {sorted(ms)[(len(ms)*95+99)//100-1]:.2f} ms"
        print(f"{description}, 36 projects, 15 rows: 30/30 correct, {wait(count)} Policy RPCs/page, {perf(serial)}",flush=True)
        with concurrent.futures.ThreadPoolExecutor(max_workers=16) as pool:
            burst=list(pool.map(one,range(160)))
        print(f"{description} at 16 concurrent: {len(burst)}/160 correct, {perf(burst)}",flush=True)

    # Both detail gates remain independent of the Policies overview.
    local={"workspace":{"scope":FALLBACK_VIEW},"kind":"policy","id":FALLBACK_VIEW+"/local-policy"}
    call("/api/scoped/catalog-item",local,cookie,403)
    call(ROUTE,{"scope":FALLBACK_VIEW,"tab":"policy_roles","target":FALLBACK_VIEW+"/local-policy",
                "link_view":FALLBACK_VIEW,"limit":15},cookie,403)
    call(ROUTE,policy_args|{"scope":PROJECTS[1][0]},cookie,403)
    hidden=LIST_DENIED+"/local-policy"
    for scope in (ACCOUNT,LIST_DENIED):
        items=get(policy_args,scope=scope,query="本地策略 04")["items"]
        assert [(r["id"],r["links"]) for r in items]==[(hidden,[])]
        assert not get(policy_args,scope=scope,query="被授角色 04")["items"]
    call(ROUTE,{"scope":LIST_DENIED,"tab":"policy_roles","target":hidden,"limit":15},cookie,403)
    fallback_cookie=call("/api/login",{"username":FALLBACK_ACTOR,"password":password})[1].split(";",1)[0]
    fallback_query={"scope":"system","tab":"policies","query":"共享关联","limit":15}
    fallback=call(ROUTE,fallback_query,fallback_cookie)[0]["items"]
    assert DORMANT_POLICY not in {r["id"] for r in fallback}
    linked=next(r for r in fallback if r["id"]==LINKED_POLICY)
    assert linked["links"]==[] and not linked["more_links"],linked
    assert not call(ROUTE,fallback_query|{"query":"被授角色 03"},fallback_cookie)[0]["items"]
    call(ROUTE,fallback_query|{"scope":ACCOUNT},fallback_cookie,403)
    project_without_role_list=call(ROUTE,policy_args|{"scope":FALLBACK_VIEW},fallback_cookie)[0]["items"]
    assert [r["id"] for r in project_without_role_list]==[FALLBACK_VIEW+"/local-policy"]
    assert not project_without_role_list[0]["links"],project_without_role_list
    time.sleep(.15)
    offset=log.stat().st_size
    project=get(policy_args,scope=FALLBACK_VIEW)
    assert [r["id"] for r in project["items"]]==[FALLBACK_VIEW+"/local-policy"]
    assert [r["id"] for r in project["items"][0]["links"]]==[FALLBACK_VIEW+"/local-role"]
    def project_trace():
        with log.open() as stream:
            stream.seek(offset)
            events=[json.loads(line) for line in stream if line.startswith("{") and line.rstrip().endswith("}")]
        details=[r for r in events if r.get("event")=="policy_decision" and r.get("username")==USER]
        if len(details)<2:
            raise OSError("waiting for both project collection decisions")
        assert [r["action"] for r in details]==["iam:ViewEntitlements","iam:ListRoles"],details
        assert len({r["policy_request_id"] for r in details})==1,details
        return True
    wait(project_trace)
    print("Single-project policies page: 1 Policy RPC combining ViewEntitlements and ListRoles.",flush=True)
    if os.environ.get("ACLOUD_OVERVIEW_INVERSE_BURST")!="1":
        view(policy_args,"Overview policies")
    inverse={"scope":ACCOUNT,"tab":"policy_roles","target":LINKED_POLICY,"limit":15}
    results=[]
    current=inverse
    first_inverse=None
    while True:
        time.sleep(.20)
        offset=log.stat().st_size
        response=get(current)
        if first_inverse is None:
            first_inverse=response
        time.sleep(.20)
        with log.open() as stream:
            stream.seek(offset)
            events=[json.loads(line) for line in stream if line.startswith("{") and line.rstrip().endswith("}")]
        rpc=sum(e.get("event")=="http_request" and e.get("method")=="POST"
                and e.get("route")=="/v1/scoped/evaluate" for e in events)
        exact=[e for e in events if e.get("event")=="policy_decision" and e.get("username")==USER]
        assert not any(e["action"].lower()=="iam:getrole" for e in exact), exact
        expected_http=int(os.environ.get("ACLOUD_OVERVIEW_EXPECT_WIRE","4"))
        assert rpc==expected_http,(rpc,expected_http)

        results.extend(r["id"] for r in response["items"])
        print(f"Overview reverse page: {len(response['items'])} rows, {rpc} actual Policy RPCs, "
              f"{len(exact)} exact checks, {sum(e.get('event')=='workspace_project_projection' for e in events)} projection logs",
              flush=True)
        if not response["next_cursor"]:
            break
        assert len(results)<36
        current=inverse|{"cursor":response["next_cursor"]}
    expected=[scope+"/local-role" for i,(scope,_) in enumerate(PROJECTS) if i not in (0,1,3,4)]
    assert results==expected,(results,expected)
    print("Overview reverse ordered SHA256:",hashlib.sha256(json.dumps(results).encode()).hexdigest(),flush=True)
    selected={"account":ACCOUNT,"role":ADMIN_ROLE}
    assert get(inverse,active_role=selected)["items"]==first_inverse["items"]
    if os.environ.get("ACLOUD_OVERVIEW_INVERSE_BURST")=="1":
        def inverse_once(_):
            started=time.perf_counter()
            assert get(inverse)==first_inverse
            return (time.perf_counter()-started)*1000
        serial=[inverse_once(i) for i in range(20)]
        with concurrent.futures.ThreadPoolExecutor(max_workers=16) as pool:
            concurrent_ms=sorted(pool.map(inverse_once,range(160)))
        print(f"Overview inverse load: 180/180 correct; serial P50 {statistics.median(serial):.2f} ms, "
              f"concurrent P95 {concurrent_ms[151]:.2f} ms",flush=True)


    print("Overview collection scope, stable pagination and inverse search, independently denied detail, and descendant link boundary: passed",flush=True)
    return lambda status:call(ROUTE,policy_args,cookie,status)
