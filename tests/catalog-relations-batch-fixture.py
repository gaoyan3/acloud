"""Defensive cross-project relation regression and workload against real Policy."""
from collections import Counter
from concurrent.futures import ThreadPoolExecutor
import hashlib
import json
import os
import statistics
import time
from urllib.error import HTTPError
from urllib.request import Request, urlopen

ACCOUNT = "a/relation-batch"
NUMBER = "778800000000"
PROJECTS = [(f"{ACCOUNT}/p{i:02}", f"77880000000000{i:02}") for i in range(36)]
GROUP_SEARCH_SCALE=os.getenv("ACLOUD_TEST_GROUP_SEARCH_SCALE")=="1"
if GROUP_SEARCH_SCALE:
    PROJECTS=[(f"{ACCOUNT}/p{i:03}",str(7788100000000000+i)) for i in range(160)]

VIEWER = "relation-auditor"
ROLE = ACCOUNT + "/shared-role"
POLICY = ACCOUNT + "/shared-policy"
ENDPOINT = "/api/scoped/catalog-relations-page"


from console_split_fixture import add_identity_fixture

def seed(cur):
    cur.execute("INSERT INTO scoped_scope VALUES (%s,'system','account','relation-batch','Relation account')", (ACCOUNT,))
    cur.execute("INSERT INTO scoped_workspace_number VALUES (%s,%s)", (NUMBER,ACCOUNT))
    cur.execute("INSERT INTO scoped_scope VALUES (%s,%s,'project','default','Default project')", (ACCOUNT+"/default",ACCOUNT))
    cur.execute("INSERT INTO scoped_workspace_number VALUES ('7788000000000099',%s)", (ACCOUNT+"/default",))
    add_identity_fixture(cur,VIEWER,VIEWER)
    cur.execute("INSERT INTO scoped_user_login VALUES (%s,%s)", (VIEWER,VIEWER))
    cur.execute("INSERT INTO scoped_member (user_id,scope_id) VALUES (%s,%s)", (VIEWER,ACCOUNT))
    def policy(id, statements):
        cur.execute("INSERT INTO scoped_policy VALUES (%s,%s,%s,TRUE,%s)", (id,ACCOUNT,id.rsplit("/",1)[1],
            json.dumps({"Version":"2012-10-17","Statement":statements})))
    policy(POLICY,[{"Effect":"Allow","Action":"docs:Get","Resource":"*"}])
    observer=ACCOUNT+"/auditor"
    narrow=ACCOUNT+"/narrow"
    allow=["iam:GetAccount","iam:GetProject","iam:GetRole","iam:GetPolicy","iam:GetUser","iam:GetGroup",
        "iam:ListWorkspace","iam:ListRoleSubjects","iam:ListRoleGrants","iam:ListUsers"]
    # The optional workload covers the reverse edge on Policy Details, not Overview.
    noise=int(os.getenv("ACLOUD_CATALOG_POLICY_ROLES_NOISE","0"))
    if noise:
        allow.append("iam:ListRoles")
    groups_mode=os.getenv("ACLOUD_TEST_GROUP_DIRECTORY_WINDOW")=="1"
    if groups_mode:
        allow.append("iam:ListGroups")
    catalog_mode=os.getenv("ACLOUD_TEST_CATALOG_DIRECTORY_WINDOW")=="1"
    if catalog_mode:
        allow.extend(["iam:ListRoles","iam:ListPolicies"])
    arn=lambda i: f"arn:acloud:iam::{NUMBER}:project/{PROJECTS[i][1]}"
    policy(observer,[
        {"Effect":"Allow","Action":allow,"Resource":"*"},
        {"Effect":"Deny","Action":"iam:ListUsers","Resource":arn(1)},
        *([{"Effect":"Deny","Action":"iam:ListGroups","Resource":arn(9)}] if groups_mode else []),
        *([{"Effect":"Deny","Action":"iam:ListGroups","Resource":f"arn:acloud:iam::{NUMBER}:account/{NUMBER}"}]
            if GROUP_SEARCH_SCALE and os.getenv("ACLOUD_GROUP_SEARCH_PARENT_DENIED")=="1" else []),
        *([{"Effect":"Deny","Action":["iam:ListRoles","iam:ListPolicies"],"Resource":arn(9)}] if catalog_mode else []),
        *([{"Effect":"Deny","Action":"iam:ListRoles","Resource":arn(9)}] if noise else []),
        {"Effect":"Deny","Action":"iam:ListRoleSubjects","Resource":f"arn:acloud:iam::{NUMBER}:role/shared-role",
             "Condition":{"StringEquals":{"acloud:workspaceproject":PROJECTS[5][1]}}},
        {"Effect":"Deny","Action":"iam:GetUser","Resource":"arn:acloud:iam:::user/gaoyan",
             "Condition":{"StringEquals":{"acloud:workspaceproject":PROJECTS[3][1]}}},
        {"Effect":"Deny","Action":"iam:GetProject","Resource":arn(2)},
        {"Effect":"Deny","Action":"iam:GetRole","Resource":arn(4)+"/role/local-role"},
    ])
    policy(narrow,[
        {"Effect":"Allow","Action":[a for a in allow if a not in {"iam:ListRoleSubjects","iam:GetProject","iam:ListWorkspace"}],"Resource":"*"},
        *[{"Effect":"Allow","Action":action,"Resource":"*",
           "Condition":{"StringNotEquals":{"acloud:workspaceproject":PROJECTS[i][1]}}}
          for action,i in [("iam:ListRoleSubjects",6),("iam:GetProject",7)]],
    ])
    for role in (ROLE,observer,narrow):
        cur.execute("INSERT INTO scoped_role VALUES (%s,%s,%s,TRUE)", (role,ACCOUNT,role.rsplit("/",1)[-1]))
    for role in (observer,narrow):
        cur.execute("INSERT INTO scoped_role_policy VALUES (%s,%s)", (role,role))
        cur.execute("INSERT INTO scoped_grant VALUES ('user',%s,%s,%s)", (VIEWER,role,ACCOUNT))
    cur.execute("INSERT INTO scoped_grant VALUES ('user',%s,'system/personal-self-service','system')", (VIEWER,))
    for i,(project,public_id) in enumerate(PROJECTS):
        role,group=project+"/local-role",project+f"/test-group-{i:02}"
        cur.execute("INSERT INTO scoped_scope VALUES (%s,%s,'project',%s,%s)", (project,ACCOUNT,f"p{i:02}",f"Project {i:02}"))
        cur.execute("INSERT INTO scoped_workspace_number VALUES (%s,%s)", (public_id,project))
        cur.execute("INSERT INTO scoped_role VALUES (%s,%s,%s,FALSE)", (role,project,f"Local role {i:02}"))
        if catalog_mode:
            cur.execute("INSERT INTO scoped_policy VALUES (%s,%s,%s,FALSE,%s)",(
                project+"/local-policy",project,f"Local policy {i:02}",
                json.dumps({"Version":"2012-10-17","Statement":[{"Effect":"Allow","Action":"docs:Get","Resource":"*"}]})))
        cur.execute("INSERT INTO scoped_group VALUES (%s,%s,%s)", (group,project,f"Group {i:02}"))
        cur.execute("INSERT INTO scoped_role_policy VALUES (%s,%s)", (role,POLICY))
        if GROUP_SEARCH_SCALE:
            distinct=project+"/distinct-group-projection"
            cur.execute("INSERT INTO scoped_policy VALUES (%s,%s,%s,FALSE,%s)",(distinct,project,"Distinct group fixture",
                json.dumps({"Version":"2012-10-17","Statement":[{"Effect":"Deny","Action":"iam:ListUsers",
                    "Resource":f"arn:acloud:iam::{NUMBER}:project/{public_id}"}]})))
            cur.execute("INSERT INTO scoped_role_policy VALUES (%s,%s)",(role,distinct))
            cur.execute("INSERT INTO scoped_grant VALUES ('user',%s,%s,%s)",(VIEWER,role,project))
        cur.execute("INSERT INTO scoped_grant VALUES ('user','gaoyan',%s,%s),('group',%s,%s,%s)", (ROLE,project,group,ROLE,project))

    if noise or catalog_mode:
        fallback=VIEWER+"-fallback"
        deny_role=ACCOUNT+"/deny-account-list-roles"
        add_identity_fixture(cur,fallback,fallback)
        cur.execute("INSERT INTO scoped_user_login VALUES (%s,%s)",(fallback,fallback))
        cur.execute("INSERT INTO scoped_member (user_id,scope_id) VALUES (%s,%s)",(fallback,ACCOUNT))
        policy(deny_role,[{"Effect":"Deny","Action":["iam:ListRoles","iam:ListPolicies"] if catalog_mode else "iam:ListRoles",
             "Resource":f"arn:acloud:iam::{NUMBER}:account/{NUMBER}"}])
        cur.execute("INSERT INTO scoped_role VALUES (%s,%s,%s,FALSE)",
                    (deny_role,ACCOUNT,"Account list denied"))
        cur.execute("INSERT INTO scoped_role_policy VALUES (%s,%s)",(deny_role,deny_role))
        cur.execute("INSERT INTO scoped_grant VALUES ('user',%s,%s,%s),('user',%s,%s,%s),"
                    "('user',%s,'system/personal-self-service','system')",
                    (fallback,observer,ACCOUNT,fallback,deny_role,ACCOUNT,fallback))
    for i in range(noise):
        project=ACCOUNT+f"/unlinked-{i:03}"
        public_id=f"778810000000{i:04}"
        cur.execute("INSERT INTO scoped_scope VALUES (%s,%s,'project',%s,%s)",
                    (project,ACCOUNT,project.rsplit("/",1)[1],f"Unlinked {i}"))
        cur.execute("INSERT INTO scoped_workspace_number VALUES (%s,%s)",(public_id,project))
        role=project+"/project-reader"
        cur.execute("INSERT INTO scoped_role VALUES (%s,%s,%s,FALSE)",(role,project,"Project reader"))
        policy(role,[{"Effect":"Allow","Action":"iam:ListGroups" if groups_mode else "iam:ListRoles",
                 "Resource":f"arn:acloud:iam::{NUMBER}:project/{public_id}"}])
        cur.execute("INSERT INTO scoped_role_policy VALUES (%s,%s)",(role,role))
        cur.execute("INSERT INTO scoped_grant VALUES ('user',%s,%s,%s)",(VIEWER,role,project))


def verify(backend,password,log,wait):
    def call(route, args, cookie=None, status=200):
        headers={"Content-Type":"application/json"}
        if cookie:
            headers["Cookie"]=cookie
        try:
            with urlopen(Request(backend+route,data=json.dumps(args).encode(),headers=headers),timeout=15) as resp:
                assert resp.status==status
                return json.load(resp),resp.headers.get("Set-Cookie")
        except HTTPError as exc:
            assert exc.code==status,(route,exc.code,status,exc.read())
            return None,None

    cookie=call("/api/login",{"username":VIEWER,"password":password})[1].split(";",1)[0]
    workspace={"scope":ACCOUNT,"all_projects":True}
    base={"workspace":workspace,"kind":"role","id":ROLE,"relation":"users","limit":15}

    def read(payload,status=200,**changes):
        return call(ENDPOINT,payload|changes,cookie,status)[0]

    def walk(payload, omitted):
        pages=[read(payload)]
        assert len(pages[0]["items"])==15
        while cursor:=pages[-1]["next_cursor"]:
            pages.append(read(payload,cursor=cursor))
            assert len(pages)<=3
        assert [row["scope"] for page in pages for row in page["items"]]==[
            p for i,(p,_) in enumerate(PROJECTS) if i not in omitted]
        return pages

    if os.getenv("ACLOUD_TEST_CATALOG_DIRECTORY_WINDOW")=="1":
        route="/api/scoped/catalog-page"
        fallback=call("/api/login",{"username":VIEWER+"-fallback","password":password})[1].split(";",1)[0]
        for kind in ("role","policy"):
            query={"workspace":workspace,"kind":kind,"limit":15,"search":"local-"+kind}
            def fetch(**kw):
                return call(route,query|kw,cookie)[0]
            pages=[fetch()]
            while cursor:=pages[-1]["next_cursor"]:
                pages.append(fetch(cursor=cursor))
                assert len(pages)<=3
            assert [len(p["items"]) for p in pages]==[15,15,5]
            assert [r["owner"] for p in pages for r in p["items"]]==[p for i,(p,_) in enumerate(PROJECTS) if i!=9]
            assert fetch(search=f"Local {kind} 09")["items"]==[]
            assert fetch(search=f"Local {kind} 35")["items"]==pages[-1]["items"][-1:]
            selected={"account":ACCOUNT,"role":ACCOUNT+"/auditor"}
            assert fetch(workspace=workspace|{"active_role":selected})["items"]==pages[0]["items"]
            assert fetch(limit=1)["items"]==pages[0]["items"][:1]
            assert fetch(limit=30)["items"]==pages[0]["items"]+pages[1]["items"]
            assert fetch(search="")["items"]
            assert fetch(search="no-matching-entry")["items"]==[]
            assert call(route,query,fallback)[0]["items"]==pages[0]["items"]
            assert call(route,query|{"search":"no-matching-entry"},fallback)[0]["items"]==[]
            call(route,query|{"workspace":workspace|{"all_projects":False}},fallback,403)
            print(kind+" selected-role, account-denied fallback, empty and unfiltered pages: passed",flush=True)
            print(kind+" directory ordered SHA256:",hashlib.sha256(
                json.dumps(pages,sort_keys=True,separators=(",",":")).encode()).hexdigest(),flush=True)
            for n,p in enumerate(pages):
                args={"cursor":pages[n-1]["next_cursor"]} if n else {}
                time.sleep(.15)
                offset=log.stat().st_size
                for _ in range(10):
                    assert fetch(**args)==p
                time.sleep(.2)
                with log.open() as stream:
                    stream.seek(offset)
                    events=[json.loads(line) for line in stream if line.startswith("{") and line.rstrip().endswith("}")]
                rpc=sum(e.get("event")=="http_request" and e.get("method")=="POST" and e.get("route")=="/v1/scoped/evaluate" for e in events)
                programs=sum(e["evaluation_programs"] for e in events if e.get("event")=="workspace_project_projection" and e.get("username")==VIEWER)
                want=int(os.getenv("ACLOUD_CATALOG_DIRECTORY_EXPECT_PROGRAMS","1"))
                assert rpc==20 and programs==want*10,(rpc,programs,want)
                assert not any(e.get("event")=="policy_decision" and e.get("username")==VIEWER and e.get("action","").lower() in {"iam:getrole","iam:getpolicy"} for e in events)
                print(f"{kind} directory page {n+1}: {rpc//10} Policy HTTP, {programs//10} compiled programs",flush=True)
            def one(_):
                start=time.perf_counter()
                assert fetch()==pages[0]
                return (time.perf_counter()-start)*1000
            with ThreadPoolExecutor(max_workers=16) as pool:
                burst=list(pool.map(one,range(160)))
            print(f"{kind} directory at 16 concurrent: {len(burst)}/160 correct, P95 {sorted(burst)[151]:.2f} ms",flush=True)
        def check_outage(status):
            for kind in ("role","policy"):
                call(route,{"workspace":workspace,"kind":kind,"limit":15,"search":"local-"+kind},cookie,status)
        return check_outage

    if GROUP_SEARCH_SCALE:
        route="/api/scoped/groups-page"
        query=workspace|{"limit":15}
        selected={"account":ACCOUNT,"role":ACCOUNT+"/auditor"}
        fallback=os.getenv("ACLOUD_GROUP_SEARCH_PARENT_DENIED")=="1"
        def group_page(**changes):
            return call(route,query|changes,cookie)[0]
        def measured(search,active=None):
            options={"query":search}
            if active:
                options["active_role"]=active
            offset=log.stat().st_size
            result=group_page(**options)
            time.sleep(.15)
            with log.open() as stream:
                stream.seek(offset)
                events=[json.loads(line) for line in stream if line.startswith("{") and line.rstrip().endswith("}")]
            rpc=sum(e.get("event")=="http_request" and e.get("method")=="POST" and e.get("route")=="/v1/scoped/evaluate" for e in events)
            programs=sum(e["evaluation_programs"] for e in events if e.get("event")=="workspace_project_projection" and e.get("username")==VIEWER)
            assert not any(e.get("event")=="policy_decision" and e.get("username")==VIEWER and e.get("action")=="iam:GetGroup" for e in events)
            return result,(rpc,programs)

        first,first_counts=measured("")
        assert len(first["items"])==15 and first["next_cursor"]
        empty,empty_counts=measured("does-not-exist")
        denied,denied_counts=measured("Group 09")
        last,last_counts=measured("Group 159")
        scoped_last,selected_counts=measured("Group 159",selected)
        assert not empty["items"] and not denied["items"] and empty["next_cursor"] is None
        assert [r["owner"] for r in last["items"]]==[PROJECTS[-1][0]] and last["next_cursor"] is None
        assert last["items"]==scoped_last["items"]
        assert empty_counts==denied_counts==last_counts,(empty_counts,denied_counts,last_counts)
        if not fallback:
            assert first_counts==(2,33) and last_counts==(4,163),(first_counts,last_counts)
        grouped_first=group_page(query="Group")
        assert grouped_first["items"]==first["items"] and grouped_first["next_cursor"]
        for size in (15,30,50):
            payload={"limit":size,"query":"Group"}
            page=group_page(**payload)
            owners=[r["owner"] for r in page["items"]]
            while cursor:=page["next_cursor"]:
                page=group_page(cursor=cursor,**payload)
                assert page["items"]
                owners.extend(r["owner"] for r in page["items"])
                assert len(owners)<=159
            assert owners==[project for i,(project,_) in enumerate(PROJECTS) if i!=9]
        call(route,query|{"query":"different","cursor":grouped_first["next_cursor"]},cookie,400)
        call(route,query|{"scope":"a/unrelated"},cookie,403)
        if fallback:
            call(route,query|{"all_projects":False},cookie,403)
        print(json.dumps({"group_directory":160,"first":first_counts,"empty":empty_counts,
            "denied":denied_counts,"last":last_counts,"selected":selected_counts,"fallback":fallback},sort_keys=True),flush=True)
        return lambda status:call(route,query|{"query":"Group 159"},cookie,status)

    if os.getenv("ACLOUD_TEST_GROUP_DIRECTORY_WINDOW")=="1":
        route="/api/scoped/groups-page"
        query=workspace|{"limit":15}
        def group_page(**kw):
            return call(route,query|kw,cookie)[0]
        pages=[group_page()]
        while cursor:=pages[-1]["next_cursor"]:
            pages.append(group_page(cursor=cursor))
            assert len(pages)<=3
        assert [len(p["items"]) for p in pages]==[15,15,5]
        assert [r["owner"] for p in pages for r in p["items"]]==[p for i,(p,_) in enumerate(PROJECTS) if i!=9]
        assert group_page(query="Group 09")["items"]==[]
        assert group_page(query="Group 35")["items"]==pages[-1]["items"][-1:]
        selected={"account":ACCOUNT,"role":ACCOUNT+"/auditor"}
        assert group_page(active_role=selected)["items"]==pages[0]["items"]
        call(route,query|{"active_role":selected,"cursor":pages[0]["next_cursor"]},cookie,400)
        assert group_page(limit=1)["items"]==pages[0]["items"][:1]
        assert group_page(limit=30)["items"]==pages[0]["items"]+pages[1]["items"]
        print("Group directory ordered SHA256:",hashlib.sha256(
            json.dumps(pages,sort_keys=True,separators=(",",":")).encode()).hexdigest(),flush=True)
        for n,p in enumerate(pages):
            args={"cursor":pages[n-1]["next_cursor"]} if n else {}
            time.sleep(.15)
            offset=log.stat().st_size
            for _ in range(10):
                assert group_page(**args)==p
            time.sleep(.2)
            with log.open() as stream:
                stream.seek(offset)
                events=[json.loads(line) for line in stream if line.startswith("{") and line.rstrip().endswith("}")]
            rpc=sum(e.get("event")=="http_request" and e.get("method")=="POST" and e.get("route")=="/v1/scoped/evaluate" for e in events)
            programs=sum(e["evaluation_programs"] for e in events if e.get("event")=="workspace_project_projection" and e.get("username")==VIEWER)
            want=int(os.getenv("ACLOUD_GROUP_DIRECTORY_EXPECT_PROGRAMS","1"))
            assert rpc==20 and programs==want*10,(rpc,programs,want)
            assert not any(e.get("event")=="policy_decision" and e.get("username")==VIEWER and e.get("action","").lower()=="iam:getgroup" for e in events)
            print(f"Group directory page {n+1}: {rpc//10} Policy HTTP, {programs//10} compiled programs",flush=True)
        def request(_):
            start=time.perf_counter()
            assert group_page()==pages[0]
            return (time.perf_counter()-start)*1000
        with ThreadPoolExecutor(max_workers=16) as pool:
            burst=list(pool.map(request,range(160)))
        print(f"Group directory at 16 concurrent: {len(burst)}/160 correct, P95 {sorted(burst)[151]:.2f} ms",flush=True)
        return lambda status:call(route,query,cookie,status)

    if int(os.getenv("ACLOUD_CATALOG_POLICY_ROLES_NOISE","0")):
        reverse=base|{"kind":"policy","id":POLICY,"relation":"roles"}
        pages=walk(reverse,{9})
        assert [len(p["items"]) for p in pages]==[15,15,5]
        selected=reverse|{"workspace":workspace|{"active_role":{"account":ACCOUNT,"role":ACCOUNT+"/auditor"}}}
        # The selected role intentionally changes the signed cursor, not the visible rows.
        assert [p['items'] for p in walk(selected,{9})]==[p['items'] for p in pages]
        assert read(reverse,query="Project 09")["items"]==[]
        assert read(reverse,query="Project 35")["items"]==pages[-1]["items"][-1:]
        fallback=call("/api/login",{"username":VIEWER+"-fallback","password":password})[1].split(";",1)[0]
        assert call(ENDPOINT,reverse,fallback)[0]["items"]==pages[0]["items"]
        call(ENDPOINT,reverse|{"workspace":workspace|{"all_projects":False}},fallback,403)
        isolated=reverse|{"workspace":{"scope":PROJECTS[4][0]}}
        assert read(isolated)["items"]==[x for p in pages for x in p["items"] if x["scope"]==PROJECTS[4][0]]
        print("Policy Details reverse account-denied fallback and exact project scope: passed",flush=True)
        print("Policy Details reverse ordered SHA256:",
              hashlib.sha256(json.dumps(pages,sort_keys=True,separators=(",",":")).encode()).hexdigest(),flush=True)
        time.sleep(.15)
        offset=log.stat().st_size
        def fetch_page(_):
            start=time.perf_counter()
            assert read(reverse)==pages[0]
            return (time.perf_counter()-start)*1000
        for i in range(20):
            fetch_page(i)
        def trace():
            with log.open() as stream:
                stream.seek(offset)
                events=[json.loads(line) for line in stream if line.startswith("{") and line.rstrip().endswith("}")]
            wire=sum(r.get("event")=="http_request" and r.get("method")=="POST"
                and r.get("route")=="/v1/scoped/evaluate" for r in events)
            projections=[e["evaluation_programs"] for e in events
                if e.get("event")=="workspace_project_projection" and e.get("username")==VIEWER]
            if wire<20 or any(x%20 for x in (wire,len(projections),sum(projections))) or not projections:
                raise OSError("waiting for complete Policy request trace")
            assert all(r.get("action","").lower()!="iam:getrole"
                for r in events if r.get("event")=="policy_decision" and r.get("username")==VIEWER)
            assert wire==80 and len(projections)==40,(wire,len(projections))
            expected=int(os.getenv("ACLOUD_CATALOG_POLICY_ROLES_EXPECT_PROGRAMS","2"))
            assert sum(projections)==20*expected,(sum(projections),expected)
            print(f"Policy Details reverse per page: {wire//20} HTTP, "
                  f"{len(projections)//20} projections, {sum(projections)//20} compiled programs",flush=True)
            return True
        wait(trace)
        with ThreadPoolExecutor(max_workers=16) as pool:
            burst=list(pool.map(fetch_page,range(160)))
        print(f"Policy Details reverse at 16 concurrent: {len(burst)}/160 correct, "
              f"P95 {sorted(burst)[151]:.2f} ms",flush=True)
        return lambda status:read(reverse,status)

    for relation,kind,id,omit,omit_selected in (
        ("users","role",ROLE,{5},{5,6}),
        ("groups","role",ROLE,{5},{5,6}),
    ):
        payload=base|{"kind":kind,"id":id,"relation":relation}
        pages=walk(payload,omit)
        walk(payload|{"workspace":workspace|{"active_role":{"account":ACCOUNT,"role":ACCOUNT+"/narrow"}}},omit_selected)
        assert read(payload,query="Project 35")["items"]==pages[-1]["items"][-1:]
        for i in omit:
            assert read(payload,query=f"Project {i:02}")["items"]==[]
        first=pages[0]
        assert read(payload,workspace=workspace|{"all_projects":False})["items"]==[]
        print(f"Catalogue {relation} ordered SHA256:",
            hashlib.sha256(json.dumps(pages,sort_keys=True,separators=(",",":")).encode()).hexdigest(),flush=True)
        time.sleep(.15)
        offset=log.stat().st_size

        def one(_):
            start=time.perf_counter()
            assert read(payload)==first
            return (time.perf_counter()-start)*1000

        n=20
        serial=[one(i) for i in range(n)]
        def count():
            with log.open() as stream:
                stream.seek(offset)
                events=[json.loads(line) for line in stream if line.startswith("{") and line.rstrip().endswith("}")]
            rows=[r for r in events if r.get("event")=="policy_decision" and r.get("username")==VIEWER]
            counts=Counter(r["action"].lower() for r in rows)
            requests=sum(r.get("event")=="http_request" and r.get("method")=="POST" and r.get("route")=="/v1/scoped/evaluate" for r in events)
            if counts["iam:listrolesubjects"]<n or requests%n or any(v%n for v in counts.values()):
                raise OSError("waiting for complete Policy log")
            return requests//n, {k:v//n for k,v in sorted(counts.items())}
        rpc,checks=wait(count)
        assert rpc==int(os.getenv("ACLOUD_ROLES_EXPECT_RPC","2")),(relation,rpc,checks)
        assert checks.get("iam:getuser",0)==0 and checks.get("iam:getgroup",0)==0,(relation,rpc,checks)
        time.sleep(.12)
        start_burst=log.stat().st_size
        burst_start=time.perf_counter()
        with ThreadPoolExecutor(max_workers=16) as pool:
            burst=list(pool.map(one,range(160)))
        elapsed=(time.perf_counter()-burst_start)*1000
        def policy_burst():
            with log.open() as stream:
                stream.seek(start_burst)
                events=[json.loads(line) for line in stream if line.startswith("{") and line.rstrip().endswith("}")]
            durations=sorted(e["duration_us"]/1000 for e in events
                if e.get("event")=="http_request" and e.get("method")=="POST" and e.get("route")=="/v1/scoped/evaluate")
            if len(durations)!=rpc*160:
                raise OSError("waiting for complete burst RPC logs")
            return durations
        durations=wait(policy_burst)
        print(f"{relation} diagnostics: burst {elapsed:.2f} ms, Policy RPC total {sum(durations):.2f} ms, "
              f"Policy RPC P95 {durations[(len(durations)*95+99)//100-1]:.2f} ms",flush=True)
        print(f"Catalogue {relation}: 36 projects, {rpc} RPCs, {sum(checks.values())} checks {checks}, "
              f"180/180 exact, serial P50 {statistics.median(serial):.2f} ms, "
              f"concurrent P95 {sorted(burst)[151]:.2f} ms",flush=True)

    return lambda status:read(base,status)
