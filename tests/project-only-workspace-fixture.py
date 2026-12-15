"""Guard the distinct project-only fallbacks through IAM API and real Policy."""
from collections import Counter
from concurrent.futures import ThreadPoolExecutor
import hashlib
import json
import os
import statistics
import time
from urllib.error import HTTPError
from urllib.request import Request, urlopen

ACCOUNT = "a/project-view"
NUMBER = "779900000000"
PROJECTS = [(f"{ACCOUNT}/p{i:02}", f"77990000000000{i:02}") for i in range(36)]
ROLE_PAGE = "/api/scoped/workspace-roles-page"
MEMBER_PAGE = "/api/scoped/workspace-members-page"


from console_split_fixture import add_identity_fixture

def seed(cur):
    cur.execute("INSERT INTO scoped_scope VALUES (%s,'system','account','project-view','Project view account')", (ACCOUNT,))
    cur.execute("INSERT INTO scoped_workspace_number VALUES (%s,%s)", (NUMBER,ACCOUNT))
    cur.execute("INSERT INTO scoped_scope VALUES (%s,%s,'project','default','Default project')", (ACCOUNT+"/default",ACCOUNT))
    cur.execute("INSERT INTO scoped_workspace_number VALUES ('7799000000000099',%s)", (ACCOUNT+"/default",))
    for i,(project,number) in enumerate(PROJECTS):
        cur.execute("INSERT INTO scoped_scope VALUES (%s,%s,'project',%s,%s)", (project,ACCOUNT,f"p{i:02}",f"Proof project {i:02}"))
        cur.execute("INSERT INTO scoped_workspace_number VALUES (%s,%s)", (number,project))

    old_id="old-project/parent-link"
    cur.execute("INSERT INTO scoped_scope VALUES (%s,%s,'project','legacy','Legacy child')", (old_id,ACCOUNT))
    cur.execute("INSERT INTO scoped_workspace_number VALUES ('7799000000000098',%s)", (old_id,))

    def role(code,statements=()):
        id=ACCOUNT+"/"+code
        cur.execute("INSERT INTO scoped_role VALUES (%s,%s,%s,TRUE)", (id,ACCOUNT,code))
        if statements:
            cur.execute("INSERT INTO scoped_policy VALUES (%s,%s,%s,TRUE,%s)", (id,ACCOUNT,code,
                json.dumps({"Version":"2012-10-17","Statement":statements})))
            cur.execute("INSERT INTO scoped_role_policy VALUES (%s,%s)", (id,id))
        return id

    def grant(person,id,scope):
        cur.execute("INSERT INTO scoped_grant VALUES ('user',%s,%s,%s)", (person,id,scope))

    def user(code,binding,scopes,account_member=False):
        person="proof-"+code
        add_identity_fixture(cur,person,person)
        cur.execute("INSERT INTO scoped_user_login VALUES (%s,%s)", (person,person))
        grant(person,"system/personal-self-service","system")
        for scope in scopes:
            cur.execute("INSERT INTO scoped_member (user_id,scope_id) VALUES (%s,%s)", (person,scope))
            grant(person,binding,scope)
        if account_member:
            cur.execute("INSERT INTO scoped_member (user_id,scope_id) VALUES (%s,%s)", (person,ACCOUNT))
            grant(person,binding,ACCOUNT)
        return person

    def rule(action,effect="Allow",resource="*",projects=()):
        stmt={"Effect":effect,"Action":action,"Resource":resource}
        if projects:
            stmt["Condition"]={"StringEquals":{"acloud:workspaceproject":[PROJECTS[i][1] for i in projects]}}
        return stmt

    def system_user(code, statements):
        person="proof-"+code
        role_id="system/"+person
        add_identity_fixture(cur,person,person)
        cur.execute("INSERT INTO scoped_user_login VALUES (%s,%s)", (person,person))
        cur.execute("INSERT INTO scoped_role VALUES (%s,'system',%s,FALSE)",(role_id,code))
        cur.execute("INSERT INTO scoped_policy VALUES (%s,'system',%s,FALSE,%s)",(role_id,code,
                    json.dumps({"Version":"2012-10-17","Statement":statements})))
        cur.execute("INSERT INTO scoped_role_policy VALUES (%s,%s)",(role_id,role_id))
        grant(person,role_id,"system")
        grant(person,"system/personal-self-service","system")

    account_arn=f"arn:acloud:iam::{NUMBER}:account/{NUMBER}"
    last_project_arn=f"arn:acloud:iam::{NUMBER}:project/{PROJECTS[-1][1]}"
    system_deny=rule("iam:ListWorkspace","Deny")
    system_user("system-exact-account",[rule("IAM:GetAccount",resource=account_arn),system_deny])
    system_user("system-wildcard",[rule("iam:GetAccoun?",resource=account_arn),system_deny])
    system_user("system-project-only",[
        {"Effect":"Allow","NotAction":"iam:ListWorkspace","Resource":last_project_arn},
        rule("iam:GetAccount","Deny"),system_deny,
    ])
    system_user("system-explicit-deny",[
        rule("iam:GetAccoun?",resource=account_arn),rule("iam:GetAccount","Deny",resource=account_arn),system_deny,
    ])
    system_user("system-session-only",[rule("iam:GetOwnSession",resource="arn:acloud:iam:::user/*")])

    scopes=[id for id,_ in PROJECTS]
    user("get-only",role("get-only",[rule("iam:GetProject",projects=(0,)),rule("iam:ListWorkspace","Deny")]),scopes)
    user("list-only",role("list-only",[rule("iam:ListWorkspace",projects=(0,)),rule("iam:GetProject","Deny")]),scopes)
    user("first",role("first",[rule(["iam:GetProject","iam:ListWorkspace"],projects=(0,))]),scopes)
    user("last",role("last",[rule(["iam:GetProject","iam:ListWorkspace"],projects=(35,))]),scopes)
    user("none",role("none",[rule(["iam:GetProject","iam:ListWorkspace"],"Deny")]),scopes)
    user("mixed-wide",role("mixed-wide",[rule("iam:GetProject"),rule("iam:GetAccount","Deny"),
        rule("iam:GetProject","Deny",projects=(7,))]),[],account_member=True)
    user("legacy",role("legacy",[rule(["iam:GetProject","iam:ListWorkspace"])]),[old_id])
    acct_arn=f"arn:acloud:iam::{NUMBER}:account/{NUMBER}"
    user("direct",role("direct",[
        rule(["iam:GetAccount","iam:ListWorkspace"]),
        rule(["iam:GetProject","iam:ListUsers"],projects=(0,)),
        rule("iam:ListWorkspace","Deny",projects=(0,)),
        rule(["iam:GetAccount","iam:ListWorkspace"],"Deny",resource=acct_arn)]),scopes[:1],account_member=True)

    metadata_reader=user("account-meta",role("account-meta",[
        rule("iam:GetAccount"),rule("iam:GetProject",projects=(0,)),
    ]),scopes[:1],account_member=True)

    user("inherited-project",role("inherited-project",[
        rule("iam:GetProject",projects=(0,)),
    ]),[],account_member=True)

    grant(metadata_reader,ACCOUNT+"/inherited-project",ACCOUNT)

    role_arn=lambda id: f"arn:acloud:iam::{NUMBER}:role/{id}"
    shared=role("shared-proof")
    same=role("same-proof")
    person=user("split",role("split",[
        rule("iam:GetProject",projects=(0,)),rule("iam:GetProject","Deny",projects=(1,)),
        rule("iam:GetRole",resource=role_arn("shared-proof"),projects=(1,)),
        rule("iam:GetRole","Deny",resource=role_arn("shared-proof"),projects=(0,)),
        rule("iam:GetRole",resource=role_arn("same-proof"),projects=(0,)),
        *[rule("iam:ListWorkspace",projects=(i,)) for i in range(2)],
    ]),scopes[:2])
    for scope in scopes[:2]:
        for id in (same,shared):
            grant(person,id,scope)


def verify(backend,password,log,*,navigation=False):
    def call(path,args,expected=200,cookie=None):
        headers={"Content-Type":"application/json"}
        if cookie:
            headers["Cookie"]=cookie
        try:
            with urlopen(Request(backend+path,data=None if args is None else json.dumps(args).encode(),headers=headers),timeout=12) as res:
                assert res.status==expected,(path,res.status,expected)
                return json.load(res),res.headers.get("Set-Cookie")
        except HTTPError as exc:
            body=exc.read()
            assert exc.code==expected,(path,args,exc.code,expected,body)
            return json.loads(body or b"null"),None

    def login(code):
        return call("/api/login",{"username":"proof-"+code,"password":password})[1].split(";",1)[0]

    if navigation:
        accounts="/api/scoped/workspace-accounts-page"
        context="/api/scoped/workspace-context"
        choices="/api/scoped/workspace-choices-page"
        projects="/api/scoped/projects-page"
        project=PROJECTS[0][0]
        display_name="Project view account"
        for code,expected in [("get-only",False),("direct",False),("inherited-project",False),("account-meta",True)]:
            cookie=login(code)
            session=call("/api/session",None,cookie=cookie)[0]
            assert session["session_view"]=="home-v1" and "scopes" not in session
            landing=ACCOUNT if expected else project
            acct=call(accounts,{"query":"project-view","limit":1},cookie=cookie)[0]["items"][0]
            mixed=call(choices,{"within":project,"include_ancestors":True,"limit":4},cookie=cookie)[0]["items"]
            rows=[next(row for row in mixed if row["id"]==ACCOUNT)]
            for product in ("iam","kubernetes"):
                implicit=call(context,{"product":product},cookie=cookie)[0]
                assert implicit["selected"]["id"]==landing,(code,product,implicit)
                entry=call(context,{"product":product,"scope":project},cookie=cookie)[0]
                assert entry["selected"]["id"]==project and entry["selected"]["access"]
                rows.append(entry["account"])
            for row in [acct,*rows]:
                assert row["id"]==ACCOUNT and row["slug"]=="project-view" and row["access"]==expected
                assert row["name"]==(display_name if expected else "project-view"),(code,row)
                assert row["public_id"]==(NUMBER if expected else None)
                assert row["arn"]==(f"arn:acloud:iam::{NUMBER}:account/{NUMBER}" if expected else None)
            assert next(row for row in mixed if row["id"]==project)["parent_name"]==acct["name"]
            for term in (display_name,NUMBER):
                page=call(accounts,{"query":term,"limit":1},cookie=cookie)[0]
                assert [row["id"] for row in page["items"]]==([ACCOUNT] if expected else [])
                assert page["next_cursor"] is None
            page=call(choices,{"query":display_name,"within":project,"include_ancestors":True,"limit":4},
                      cookie=cookie)[0]
            assert [row["id"] for row in page["items"]]==([ACCOUNT,project] if expected else [])
            if not expected:
                # An expressly denied own-account read does not change child navigation.
                page=call(choices,{"query":"project-view","within":project,"include_ancestors":True,"limit":4},
                          cookie=cookie)[0]
                assert [row["id"] for row in page["items"]]==[ACCOUNT,project]
            for query,match in [("Proof project 00",True),("project-view",True),(display_name,expected)]:
                results=call(projects,{"account":ACCOUNT,"query":query,"limit":4},cookie=cookie)[0]["items"]
                assert [row["id"] for row in results]==([project] if match else [])
                assert all(r["account_name"]==(display_name if expected else None) for r in results)
        wide_cookie=login("mixed-wide")
        baseline=os.environ.get("ACLOUD_TEST_MIXED_PICKER_BASELINE")=="1"
        pages=[]
        cursor=None
        for case,args,count in [
            ("one",{"within":ACCOUNT,"limit":1},1),
            ("first",{"within":ACCOUNT,"limit":15},15),
            ("second",{"within":ACCOUNT,"limit":15},15),
            ("slug",{"query":"project-view","limit":15},15),
            ("hidden-label",{"within":ACCOUNT,"query":display_name,"limit":15},0),
            ("denied-child",{"within":ACCOUNT,"query":"Proof project 07","limit":15},0),
        ]:
            if case=="second": args["cursor"]=cursor
            time.sleep(.15)
            offset=log.stat().st_size
            result=call(choices,args,cookie=wide_cookie)[0]
            time.sleep(.15)
            with log.open() as stream:
                stream.seek(offset)
                events=[json.loads(line) for line in stream if line.startswith("{") and line.rstrip().endswith("}")]
            events=[e for e in events if e.get("username")=="proof-mixed-wide"]
            exact=Counter(e["action"] for e in events if e.get("event")=="policy_decision")
            projs=Counter(e["event"] for e in events if e.get("event") in
                {"account_collection_projection","workspace_project_projection"})
            calls=len({e["policy_request_id"] for e in events if e.get("event")=="policy_decision"})+sum(projs.values())
            assert len(result["items"])==count,(case,result)
            assert all(r["id"]!=PROJECTS[7][0] for r in result["items"])
            assert all(r["parent_name"]=="project-view" for r in result["items"] if r["kind"]=="project")
            if case in ("one","first","slug"):
                account_row=result["items"][0]
                assert account_row["id"]==ACCOUNT and account_row["name"]=="project-view" and not account_row["access"]
                assert not account_row["public_id"] and not account_row["arn"]
            if case=="first": cursor=result["next_cursor"];assert cursor
            if case=="second": assert not {r["id"] for r in result["items"]}&set(pages)
            if case=="first": pages=[r["id"] for r in result["items"]]
            if not baseline:
                assert not exact["iam:GetProject"] and not exact["iam:GetAccount"],(case,exact,projs)
                if case in ("one","first","second","slug"): assert calls==3,(case,exact,projs)
                if case=="denied-child":
                    assert calls==2 and not projs["account_collection_projection"],(case,exact,projs)
            digest=hashlib.sha256(json.dumps(result,sort_keys=True,separators=(",",":")).encode()).hexdigest()
            print(f"Mixed chooser {case}: {count} rows, {calls} RPCs, exact {dict(exact)}, proofs {dict(projs)}, SHA256 {digest}",flush=True)
        context_baseline=os.environ.get("ACLOUD_TEST_CONTEXT_FALLBACK_BASELINE")=="1"
        for code in ("last","none"):
            actor_cookie=login(code)
            for mode in ("landing","account"):
                expected_scope=(PROJECTS[-1][0] if mode=="landing" else ACCOUNT) if code=="last" else None
                args={"product":"kubernetes"}
                if mode=="account": args["scope"]=ACCOUNT
                time.sleep(.15)
                offset=log.stat().st_size
                result=call(context,args,cookie=actor_cookie)[0]
                time.sleep(.15)
                with log.open() as stream:
                    stream.seek(offset)
                    events=[json.loads(line) for line in stream if line.startswith("{") and line.rstrip().endswith("}")]
                rows=[e for e in events if e.get("username")=="proof-"+code]
                exact=Counter(e["action"] for e in rows if e.get("event")=="policy_decision")
                plans=Counter(e["event"] for e in rows if e.get("event") in
                    {"account_collection_projection","workspace_project_projection"})
                requests=len({e["policy_request_id"] for e in rows if e.get("event")=="policy_decision"})+sum(plans.values())
                assert (result["selected"] or {}).get("id")==expected_scope,(code,mode,result)
                if code=="last": assert result["account"]["name"]=="project-view" and not result["account"]["access"]
                if not context_baseline:
                    # An explicit usable Kubernetes account also reads its
                    # one predetermined default project; this is not a scan.
                    assert exact["iam:GetProject"]==(1 if mode=="landing" or code=="last" else 0),(code,mode,exact)
                    assert plans["workspace_project_projection"]==1,(code,mode,plans)
                digest=hashlib.sha256(json.dumps(result,sort_keys=True,separators=(",",":")).encode()).hexdigest()
                print(f"Workspace context {code}/{mode}: {requests} RPCs, exact {dict(exact)}, "
                      f"plans {dict(plans)}, SHA256 {digest}",flush=True)
        cookie=login("account-meta")
        active={"account":ACCOUNT,"role":ACCOUNT+"/inherited-project"}
        args={"account":ACCOUNT,"query":"Proof project 00","active_role":active,"limit":4}
        selected=call(projects,args,cookie=cookie)[0]["items"]
        assert [(r["id"],r["account_name"]) for r in selected]==[(project,None)]
        assert call(projects,{**args,"query":display_name},cookie=cookie)[0]["items"]==[]
        # Wider input scopes and later witnesses must not make Policy work
        # simply proportional to DB result candidates. Preserve exact JSON.
        for code in ("first","last","none","account-meta","system-exact-account"):
            cookie=login(code)
            for purpose,path,args in [
                ("accounts",accounts,{"query":"project-view","limit":15}),
                ("projects",projects,{"account":ACCOUNT,"limit":15}),
            ]:
                if code=="system-exact-account" and purpose=="projects":
                    continue
                expected=call(path,args,cookie=cookie)[0]
                time.sleep(.12)
                offset=log.stat().st_size
                def apply(_):
                    start=time.perf_counter()
                    assert call(path,args,cookie=cookie)[0]==expected
                    return (time.perf_counter()-start)*1000
                for i in range(8):
                    apply(i)
                time.sleep(.12)
                with log.open() as stream:
                    stream.seek(offset)
                    events=[json.loads(line) for line in stream if line.startswith("{") and line.rstrip().endswith("}")]
                trips=sum(e.get("event")=="http_request" and e.get("route")=="/v1/scoped/evaluate" for e in events)
                exact=Counter(e["action"].lower() for e in events
                    if e.get("event")=="policy_decision" and e.get("username")=="proof-"+code)
                assert trips%8==0 and all(count%8==0 for count in exact.values())
                if purpose=="accounts":
                    assert exact["iam:getproject"]==0 and exact["iam:getaccount"]==0,(code,exact)
                    projections=[e for e in events if e.get("event") in
                        {"account_collection_projection","workspace_project_projection"}
                        and e.get("username")=="proof-"+code]
                    assert len(projections) in (8,16) and all(e["status"]==200 for e in projections), (code,projections)
                if purpose=="projects":
                    programs=[e for e in events if e.get("event")=="workspace_project_projection"
                        and e.get("username")=="proof-"+code]
                    assert len(programs)==8 and all(e["status"]==200 for e in programs),(code,programs)
                    assert exact["iam:getproject"]==0,(code,exact)
                    local_row_ids={e["policy_request_id"] for e in events if e.get("event")=="policy_decision"
                        and e.get("username")=="proof-"+code}
                    assert (len(local_row_ids)+len(programs)) in (16,24),(code,local_row_ids,programs)

                with ThreadPoolExecutor(max_workers=16) as pool:
                    sample=sorted(pool.map(apply,range(128)))
                digest=hashlib.sha256(json.dumps(expected,sort_keys=True,separators=(",",":")).encode()).hexdigest()
                print(f"Workspace picker {purpose}/{code}: {len(expected.get('items',[]))} rows, {trips//8} RPCs, "
                      f"exact {dict((action,count//8) for action,count in sorted(exact.items()))}, "
                      f"P95 {sample[121]:.2f} ms, SHA256 {digest}",flush=True)
        print("Project picker: exact project reads preserved; account labels/search follow GetAccount, including with a selected role.",flush=True)
        print("Parent navigation: IAM/Kubernetes entry and both workspace pickers agree; "
              "project-only and explicit account Deny get slug only, exact GetAccount restores fields and search.",flush=True)

        offset=log.stat().st_size
        for code,want in [("system-exact-account",ACCOUNT),("system-wildcard",ACCOUNT),("system-project-only",PROJECTS[-1][0]),
                          ("system-explicit-deny",None),("system-session-only",None)]:
            cookie=login(code)
            session=call("/api/session",None,cookie=cookie)[0]
            assert session["session_view"]=="home-v1" and "default_scope" not in session
            for product in ("iam","kubernetes"):
                entry=call(context,{"product":product},cookie=cookie)[0]
                assert (entry["selected"] or {}).get("id")==want,(code,product,entry)
                assert not entry.get("system_available"),(code,product)
                if want:
                    explicit=call(context,{"product":product,"scope":want},cookie=cookie)[0]
                    assert explicit["selected"]==entry["selected"],(code,product)
                denied=call(context,{"product":product,"scope":"a/default"},cookie=cookie)[0]
                assert denied["scope_unavailable"] and denied["selected"] is None,(code,product)
        self_cookie=login("system-session-only")
        assert call(context,{"product":"kubernetes"},cookie=self_cookie)[0]["selected"] is None
        time.sleep(.15)
        with log.open() as stream:
            stream.seek(offset)
            events=[json.loads(line) for line in stream if line.startswith("{") and line.rstrip().endswith("}")]
        self_events=[e for e in events if e.get("username")=="proof-system-session-only"]
        assert any(e.get("action")=="iam:GetOwnSession" for e in self_events)
        # Only explicit workspace entry may check workspace access; identity
        # never enumerates roles or scopes.
        last_id=max(e["policy_request_id"] for e in self_events if "policy_request_id" in e)
        assert {e.get("action") for e in self_events if e.get("policy_request_id")==last_id}=={"iam:ListOwnWorkspaces"}
        print("Exact system delegations: no ListWorkspace dependency, NotAction discovery, explicit Deny, "
              "and ungranted tenant unavailable.",flush=True)
        account_cookie=login("system-exact-account")
        cookie=login("get-only")
        def navigation_outage(expected):
            mixed=call(choices,{"within":ACCOUNT,"limit":15},expected,wide_cookie)[0]
            if expected==200: assert len(mixed["items"])==15,mixed
            else: assert "items" not in mixed,mixed
            call(context,{"product":"kubernetes"},expected,account_cookie)
            call(accounts,{"query":"project-view","limit":1},expected,cookie)
            call(context,{"product":"iam","scope":project},expected,cookie)
            call(choices,{"within":project,"include_ancestors":True,"limit":4},expected,cookie)
            result,_=call(projects,{"account":ACCOUNT,"query":"Proof project 00","limit":4},expected,cookie)
            if expected!=200: assert "items" not in result
        return navigation_outage

    def check(code,role_status,member_status):
        cookie=login(code)
        role=call(ROLE_PAGE,{"account":ACCOUNT,"scope":ACCOUNT,"limit":15},role_status,cookie)[0]
        member=call(MEMBER_PAGE,{"scope":ACCOUNT,"limit":15},member_status,cookie)[0]
        if role_status==200:
            assert {item["id"] for item in role["items"]}=={
                ACCOUNT+"/"+code,"system/personal-self-service"
            } and role["selected_role"] is None and role["next_cursor"] is None,role
        assert "items" not in member and "next_cursor" not in member
        return cookie

    cookies={}
    for code,roles,members in [
        ("get-only",200,403),("list-only",403,403),("first",200,403),
        ("last",200,403),("none",403,403),("direct",200,403),("legacy",200,403),
    ]:
        cookies[code]=check(code,roles,members)
    direct=cookies["direct"]
    direct_project=PROJECTS[0][0]
    call(ROLE_PAGE,{"account":ACCOUNT,"scope":direct_project,"limit":15},cookie=direct)
    child_members=call(MEMBER_PAGE,{"scope":direct_project,"limit":15},cookie=direct)[0]
    assert any(item["id"]=="proof-direct" for item in child_members["items"])

    cookie=login("split")
    q={"account":ACCOUNT,"scope":ACCOUNT,"limit":1}
    split=ACCOUNT+"/shared-proof"
    same=ACCOUNT+"/same-proof"
    page=call(ROLE_PAGE,q|{"query":"shared-proof","selected_role":split},cookie=cookie)[0]
    assert [item["id"] for item in page["items"]]==[split] and page["selected_role"]["id"]==split and page["next_cursor"] is None
    page=call(ROLE_PAGE,q|{"query":"same-proof","selected_role":same},cookie=cookie)[0]
    assert [item["id"] for item in page["items"]]==[same] and page["selected_role"]["id"]==same
    page=call(ROLE_PAGE,q|{"query":"no-match","selected_role":same},cookie=cookie)[0]
    assert page["items"]==[] and page["selected_role"]["id"]==same
    page=call(ROLE_PAGE,q|{"scope":PROJECTS[0][0],"selected_role":split},cookie=cookie)[0]
    assert [item["id"] for item in page["items"]]==[same] and page["selected_role"]["id"]==split
    call(ROLE_PAGE,q|{"scope":PROJECTS[1][0],"selected_role":split},403,cookie)
    call(ROLE_PAGE,q|{"scope":"a/default"},403,cookie)
    call(MEMBER_PAGE,{"scope":"a/default","limit":15},403,cookie)
    call(MEMBER_PAGE,{"scope":ACCOUNT,"limit":15},403,cookie)
    editor=call("/api/login",{"username":"gaoyan","password":password})[1].split(";",1)[0]
    call("/api/scoped/changes",{"expected_revision":page["revision"],"change":{
        "kind":"revoke","scope":PROJECTS[0][0],"subject_kind":"user","subject":"proof-split","role":same
    }},201,editor)
    revoked=call(ROLE_PAGE,q|{"query":"same-proof","selected_role":same},cookie=cookie)[0]
    assert revoked["items"]==[] and revoked["selected_role"] is None

    for code,expected in [("first",200),("last",200),("none",403)]:
        for path,args,status in [(ROLE_PAGE,q|{"query":"absent from fixture"},expected),
                                 (ROLE_PAGE,q|{"limit":15},expected),
                                 (MEMBER_PAGE,{"scope":ACCOUNT,"limit":15},403)]:
            cookie=cookies[code]
            reference=call(path,args,status,cookie)[0]
            time.sleep(.15)
            offset=log.stat().st_size
            def one(_):
                start=time.perf_counter()
                assert call(path,args,status,cookie)[0]==reference
                return 1_000*(time.perf_counter()-start)
            elapsed=[one(i) for i in range(8)]
            time.sleep(.15)
            with log.open() as stream:
                stream.seek(offset)
                events=[json.loads(line) for line in stream if line.startswith("{") and line.rstrip().endswith("}")]
            rows=[e for e in events if e.get("event")=="policy_decision" and e.get("username")=="proof-"+code]
            counts=Counter(e["action"].lower() for e in rows)
            requests={e["policy_request_id"] for e in rows}
            projections=[e for e in events if e.get("event") in
                {"account_collection_projection","workspace_project_projection"}
                and e.get("username")=="proof-"+code]
            trips=len(requests)+len(projections)
            if path==MEMBER_PAGE:
                assert trips==8 and counts=={"iam:listusers":8},(code,path,counts,trips)
            else:
                assert counts=={"iam:listownworkspaces":8,"iam:getaccount":8},(code,path,counts)
                assert trips in (24,32) and all(e["status"]==200 for e in projections),(code,path,trips)
                assert all(e.get("event")=="workspace_project_projection" for e in projections),(code,projections)
            with ThreadPoolExecutor(max_workers=16) as pool:
                burst=sorted(pool.map(one,range(128)))
            digest=hashlib.sha256(json.dumps(reference,sort_keys=True,separators=(",",":")).encode()).hexdigest()
            print(f"Project-only {code} {path.rsplit('/',1)[1]} {args.get('query') or 'unfiltered'}: status {status}, {trips//8} RPCs, "
                  f"checks {dict((k,v//8) for k,v in sorted(counts.items()))}, P50 {statistics.median(elapsed):.2f} ms, "
                  f"16-concurrent P95 {burst[121]:.2f} ms, 136/136 exact, SHA256 {digest}",flush=True)

    time.sleep(.15)
    offset=log.stat().st_size
    selected={"account":ACCOUNT,"role":ACCOUNT+"/direct"}
    for limit in (1,6):
        result=call(MEMBER_PAGE,{"scope":direct_project,"limit":limit,"active_role":selected},cookie=direct)[0]
        assert len(result["items"])==limit
    time.sleep(.15)
    with log.open() as stream:
        stream.seek(offset)
        events=[json.loads(line) for line in stream if line.startswith("{") and line.rstrip().endswith("}")]
    rows=[e for e in events if e.get("event")=="policy_decision" and e.get("username")=="proof-direct"]
    assert len({e["policy_request_id"] for e in rows})==2,rows
    assert all(e.get("action")=="iam:ListUsers" for e in rows),rows
    print("Project-only workspace: parent member directory checks only its own ListUsers regardless of child "
          "ListWorkspace; an authorized child uses ListUsers once for one or six rows. Role navigation unchanged.",flush=True)

    def outage(expected):
        call(ROLE_PAGE,q|{"query":"absent from fixture"},expected,cookies["last"])
        call(MEMBER_PAGE,{"scope":direct_project,"limit":15},expected,direct)
        call(MEMBER_PAGE,{"scope":ACCOUNT,"limit":15},403 if expected==200 else expected,cookies["last"])
    return outage
