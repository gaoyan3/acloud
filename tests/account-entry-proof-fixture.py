"""Differential guard for Account Management entry, row and field permissions."""
from collections import Counter
from concurrent.futures import ThreadPoolExecutor
import hashlib
import json
import os
import statistics
import time
from urllib.error import HTTPError
from urllib.request import Request, urlopen

ROUTE = "/api/account/"
TENANTS = [(f"a/entry-proof-{i:02}",str(779600000000+i)) for i in range(36)]
A, B = TENANTS[0][0], TENANTS[1][0]
OWNER = "arn:acloud:iam:::user/gaoyan"
LEGACY = "a/width-proof-legacy"
LEGACY_NUMBER = "7796000000016000"


from console_split_fixture import add_identity_fixture

def seed(cur):
    def rule(action, resource="*", effect="Allow"):
        return {"Effect":effect,"Action":action,"Resource":resource}

    def role(scope,code,rules):
        id=scope+"/"+code
        cur.execute("INSERT INTO scoped_role VALUES (%s,%s,%s,FALSE)", (id,scope,code))
        cur.execute("INSERT INTO scoped_policy VALUES (%s,%s,%s,FALSE,%s)", (id,scope,code,
          json.dumps({"Version":"2012-10-17","Statement":rules})))
        cur.execute("INSERT INTO scoped_role_policy VALUES (%s,%s)", (id,id))
        return id

    def grant(user,scope,role):
        cur.execute("INSERT INTO scoped_grant VALUES ('user',%s,%s,%s)", (user,role,scope))

    def member(user,scope):
        cur.execute("INSERT INTO scoped_member (user_id,scope_id) VALUES (%s,%s)", (user,scope))

    names=["split","mixed","project","system","first","last","none","nav-scale","project-labels","access-viewer","access-subject","access-split"]
    for code in names:
        id="entry-"+code
        add_identity_fixture(cur,id,id)
        cur.execute("INSERT INTO scoped_user_login VALUES (%s,%s)", (id,id))
        grant(id,"system","system/personal-self-service")
    for i,(account,number) in enumerate(TENANTS):
        project=account+"/default"
        cur.execute("INSERT INTO scoped_scope VALUES (%s,'system','account',%s,%s),(%s,%s,'project','default','Default project')",
                    (account,account.rsplit("/",1)[1],f"Entry proof {i:02}",project,account))
        cur.execute("INSERT INTO scoped_workspace_number VALUES (%s,%s),(%s,%s)", (number,account,number+"1000",project))
        member("gaoyan",account)
        group_scope=project if i%2 else account
        group=group_scope+"/inspect-group"
        cur.execute("INSERT INTO scoped_group VALUES (%s,%s,%s)",(group,group_scope,f"Inspect group {i:02}"))
        cur.execute("INSERT INTO scoped_group_member VALUES (%s,%s)",(group,"entry-access-subject"))
        subject="entry-access-subject"
        direct=role(group_scope,f"inspect-direct-{i:02}",[rule("iam:GetRole")])
        grant(subject,group_scope,direct)
        inherited=role(group_scope,f"inspect-inherited-{i:02}",[rule("iam:GetRole")])
        cur.execute("INSERT INTO scoped_grant VALUES ('group',%s,%s,%s)",(group,inherited,group_scope))
        if i in (0,2,4,6):
            reused=role(account,f"inspect-wildcard-{i:02}",[rule("iam:GetRole")])
            cur.execute("UPDATE scoped_role SET reusable=TRUE WHERE id=%s",(reused,))
            cur.execute("INSERT INTO scoped_project_wildcard_grant VALUES ('user',%s,%s,%s)",(subject,reused,account))
        if i%4==1:
            member(subject,project)
            grant(subject,project,role(project,"status-project",[rule("iam:GetProject")]))
        else:
            member(subject,account)
            if i%4!=2:
                grant(subject,account,role(account,"status-direct",[rule("iam:GetAccount")]))
            if i%4==3:
                cur.execute("INSERT INTO scoped_account_suspension VALUES (%s,%s)",(subject,account))
        cur.execute("INSERT INTO scoped_account_owner VALUES (%s,'gaoyan')", (account,))
        for subject in ("entry-first","entry-last","entry-none"):
            member(subject,account)
        reader=role(account,"reader",[rule("iam:GetAccount")])
        for subject in ("entry-first","entry-last","entry-none"):
            grant(subject,account,reader)
        if i in (0,35):
            both=role(account,"full",[rule(["iam:GetAccount","iam:ViewAccountConsole"])])
            grant("entry-first" if i==0 else "entry-last",account,both)
        if i<=2:
            member("entry-mixed",account)
        if i==1:
            grant("entry-mixed",account,reader)
        if i==2:
            grant("entry-mixed",account,role(account,"mixed-console-only",[rule("iam:ViewAccountConsole")]))
        if i==0:
            member("entry-split",account)
            grant("entry-split",account,reader)
            member("entry-project",project)
            grant("entry-project",project,role(project,"project-admin",
                [rule(["iam:GetProject","iam:GetAccount","iam:ViewAccountConsole","iam:ListWorkspace"])]))
        if i==1:
            member("entry-split",account)
            grant("entry-split",account,role(account,"console-only",[
                rule(["iam:ViewAccountConsole","iam:ListWorkspace","iam:GetUser"]),
                rule("iam:GetUser",OWNER,"Deny"),
            ]))
    # Synthetic 16-digit native account, not a cloud identity account.
    legacy_default=LEGACY+"/default"
    cur.execute("INSERT INTO scoped_scope VALUES (%s,'system','account',%s,%s),(%s,%s,'project','default','Default project')",
                (LEGACY,"width-proof-legacy","Legacy width fixture",legacy_default,LEGACY))
    cur.execute("INSERT INTO scoped_workspace_number VALUES (%s,%s),(%s,%s)",
                (LEGACY_NUMBER,LEGACY,LEGACY_NUMBER+"01",legacy_default))
    grant("entry-nav-scale","system",role("system","entry-nav-scale-allow",[rule("iam:GetAccount")]))
    deny={"Effect":"Deny","Action":"iam:ViewMemberPermissions","Resource":"arn:acloud:iam:::user/entry-access-subject",
          "Condition":{"StringEquals":{"acloud:workspaceaccount":TENANTS[4][1]}}}
    grant("entry-access-viewer","system",role("system","entry-access-viewer-allow",[
        rule(["iam:ListPersonalUsers","iam:GetUser","iam:GetAccount","iam:GetProject","iam:ListGroups","iam:ListRoles","iam:GetGroup","iam:ViewAccountConsole","iam:ViewMemberPermissions"]),
        deny,
        {"Effect":"Deny","Action":"iam:ListRoles","Resource":"*",
         "Condition":{"StringEquals":{"acloud:workspaceaccount":TENANTS[12][1]}}},
        {"Effect":"Deny","Action":"iam:GetGroup","Resource":"*",
         "Condition":{"StringEquals":{"acloud:workspaceaccount":TENANTS[8][1]}}},
    ]))
    grant("entry-access-split","system",role("system","entry-access-split-allow",[
        rule(["iam:ListPersonalUsers","iam:GetUser","iam:ViewAccountConsole"]),
        {"Effect":"Allow","Action":"iam:GetAccount","Resource":"*",
          "Condition":{"StringEquals":{"acloud:workspaceaccount":TENANTS[0][1]}}},
        {"Effect":"Allow","Action":"iam:ViewMemberPermissions","Resource":"arn:acloud:iam:::user/entry-access-subject",
          "Condition":{"StringEquals":{"acloud:workspaceaccount":TENANTS[1][1]}}},
    ]))
    grant("entry-project-labels","system",role("system","entry-project-labels-allow",[
        rule(["iam:GetAccount","iam:GetProject","iam:ListProjects"]),
        rule("iam:ListProjects",f"arn:acloud:iam::{TENANTS[12][1]}:account/{TENANTS[12][1]}","Deny"),
        rule("iam:GetAccount",f"arn:acloud:iam::{TENANTS[0][1]}:account/{TENANTS[0][1]}","Deny"),
    ]))
    grant("entry-system","system",role("system","entry-proof-console",[
        rule(["iam:ViewAccountConsole","iam:GetAccount"]),
        rule("iam:GetAccount",f"arn:acloud:iam::{TENANTS[0][1]}:account/{TENANTS[0][1]}","Deny"),
    ]))


def verify(backend,account_backend,password,log):
    def call(path,args=None,expected=200,cookie=None):
        headers={"Content-Type":"application/json"}
        if cookie:
            headers["Cookie"]=cookie
        product=path.startswith(ROUTE)
        if product and args is not None:
            headers["X-ACloud-Intent"]="account-admin"
        data=None if args is None else json.dumps(args).encode()
        try:
            with urlopen(Request((account_backend if product else backend)+path,data=data,headers=headers),timeout=12) as res:
                assert res.status==expected,(path,res.status,expected)
                return json.load(res),res.headers.get("Set-Cookie")
        except HTTPError as exc:
            body=exc.read()
            assert exc.code==expected,(path,args,exc.code,expected,body)
            return json.loads(body or b"null"),None

    def login(who):
        return call("/api/login",{"username":who,"password":password})[1].split(";",1)[0]

    # In the multi-account project switcher, one ordinary search spans
    # many account owners. The child remains visible on parent metadata Deny.
    projects="/api/scoped/projects-page"
    label_cookie=login("entry-project-labels")
    def pick(args,names_expected,named_accounts):
        time.sleep(.15)
        offset=log.stat().st_size
        result=call(projects,args,cookie=label_cookie)[0]
        time.sleep(.15)
        with log.open() as stream:
            stream.seek(offset)
            events=[json.loads(line) for line in stream if line.startswith("{") and line.rstrip().endswith("}")]
        rows=[e for e in events if e.get("username")=="entry-project-labels"]
        exact=Counter(e["action"] for e in rows if e.get("event")=="policy_decision")
        proofs=Counter(e["event"] for e in rows if e.get("event") in
            {"workspace_project_projection","account_collection_projection"})
        assert exact["iam:GetAccount"]==named_accounts and exact["iam:GetProject"]==0,(args,exact,proofs)
        if "account" not in args: assert proofs["account_collection_projection"]==1,(args,exact,proofs)
        assert [r["account_name"] for r in result["items"]]==names_expected,(args,result)
        print(f"Project picker parent labels (limit {args['limit']}): {len(names_expected)} rows, "
              f"exact {dict(exact)}, aggregate {dict(proofs)}, SHA256 "
              f"{hashlib.sha256(json.dumps(result,sort_keys=True).encode()).hexdigest()}",flush=True)
        return result
    def project_directory(query, expected_ids, cursor=None):
        args={"limit":15,"query":query}
        if cursor:
            args["cursor"]=cursor
        time.sleep(.12)
        offset=log.stat().st_size
        result,_=call("/api/scoped/project-directory-page",args,cookie=label_cookie)
        assert [r["parent"] for r in result["items"]]==expected_ids,(query,result)
        for row in result["items"]:
            index=next(i for i,tenant in enumerate(TENANTS) if tenant[0]==row["parent"])
            assert row["account_name"]==(None if index==0 else f"Entry proof {index:02}")
        time.sleep(.12)
        assert traffic_since_project(offset)==1
        return result

    def traffic_since_project(offset):
        events=[json.loads(line) for line in log.read_bytes()[offset:].splitlines()
                if line.startswith(b"{") and line.endswith(b"}")]
        assert not [e for e in events if e.get("event")=="policy_decision" and e.get("username")=="entry-project-labels"],events
        return sum(e.get("event")=="http_request" and e.get("route")=="/v1/scoped/evaluate" for e in events)

    visible_parents=[id for i,(id,_) in enumerate(TENANTS) if i!=12]
    first=project_directory("entry-proof",visible_parents[:15])
    second=project_directory("entry-proof",visible_parents[15:30],first["next_cursor"])
    third=project_directory("entry-proof",visible_parents[30:],second["next_cursor"])
    assert not third["next_cursor"]
    project_directory("entry-proof-01",[TENANTS[1][0]])
    project_directory("Entry proof 00",[])
    project_directory("entry-proof-12",[])
    print("Project management directory: three pages 15/15/5, 1 real Policy request each; hidden labels stay hidden and denied account projects stay excluded.",flush=True)
    pick({"query":"entry-proof-00","limit":15},[None],0)
    pick({"query":"Entry proof 00","limit":15},[],0)
    pick({"query":"Entry proof 01","limit":15},["Entry proof 01"],0)
    pick({"query":"entry-proof","limit":1},[None],0)
    wide=pick({"query":"entry-proof","limit":15},[None]+[f"Entry proof {i:02}" for i in range(1,15)],0)
    pick({"query":"entry-proof","limit":15,"cursor":wide["next_cursor"]},[f"Entry proof {i:02}" for i in range(15,30)],0)
    pick({"account":B,"query":"Entry proof 01","limit":1},["Entry proof 01"],1)

    status_cookie=login("entry-access-viewer")
    baseline=os.environ.get("ACLOUD_TEST_SUBJECT_ACCESS_BASELINE")=="1"
    viewer_baseline=baseline or os.environ.get("ACLOUD_TEST_VIEWER_RELATION_BASELINE")=="1"
    split_cookie=login("entry-access-split")
    split=call(ROUTE+"user-accounts-page",{"user":"entry-access-subject",
        "page":{"query":"entry-proof","limit":15}},cookie=split_cookie)[0]
    assert not split["accounts"],split
    allowed_ids=[i for i in range(len(TENANTS)) if i!=4]
    first=None
    for case,query,expected in [("one","entry-proof-00",[0]),("none","entry-proof-04",[]),
                                ("first","entry-proof",allowed_ids[:15]),("second","entry-proof",allowed_ids[15:30])]:
        page={"query":query,"limit":15}
        if case=="second": page.update(after=first["next_after"],revision=first["revision"])
        time.sleep(.15)
        offset=log.stat().st_size
        info=call(ROUTE+"user-accounts-page",{"user":"entry-access-subject","page":page},cookie=status_cookie)[0]
        time.sleep(.15)
        if case=="first": first=info
        if case=="second": assert info["next_after"]!=first["next_after"]
        labels=("account","projects","restricted","suspended")
        assert [(r["id"],r["status"]) for r in info["accounts"]]==[(TENANTS[i][0],labels[i%4]) for i in expected],info
        with log.open() as stream:
            stream.seek(offset)
            events=[json.loads(line) for line in stream if line.startswith("{") and line.rstrip().endswith("}")]
        events=[e for e in events if e.get("username")=="entry-access-viewer"]
        subject_rows=[e for e in events if e.get("event")=="policy_decision"
                      and (e.get("principal") or "").endswith("/entry-access-subject")]
        subject_counts=Counter(e["action"] for e in subject_rows)
        viewer_rows=[e for e in events if e.get("event")=="policy_decision"
                      and (e.get("principal") or "").endswith("/entry-access-viewer")]
        viewer_counts=Counter(e["action"] for e in viewer_rows)
        proofs=Counter(e["event"] for e in events if e.get("event") in
            {"account_collection_projection","workspace_project_projection"})
        if viewer_baseline:
            assert viewer_counts["iam:ViewMemberPermissions"]>=1,(case,viewer_counts)
        else:
            # Only the one system-level inspected-user gate is indivisible.
            assert viewer_counts=={"iam:ListPersonalUsers":1,"iam:GetUser":1},(case,viewer_counts)
            if case=="none": assert proofs=={"account_collection_projection":1},(case,proofs)
            if case=="one": assert proofs=={"account_collection_projection":2},(case,proofs)
        if not baseline:
            assert not subject_counts,(case,subject_counts)
            if case in ("first","second"):
                # A withheld row can require a second bounded lookahead batch.
                lo,hi=(2,4) if viewer_baseline else (3,6)
                assert lo<=sum(proofs.values())<=hi,(case,proofs)
            if viewer_baseline and case=="none": assert not proofs,(case,proofs)
        digest=hashlib.sha256(json.dumps(info,sort_keys=True,separators=(",",":")).encode()).hexdigest()
        print(f"Inspected account status {case}: {len(expected)} rows, viewer {dict(viewer_counts)}, "
              f"subject {dict(subject_counts)}, proofs {dict(proofs)}, SHA256 {digest}",flush=True)

    group_route=ROUTE+"user-relations-page"
    group_cursor=None
    for case,query,indices in [("one","Inspect group 00",[0]),("none","Inspect group 04",[]),
                               ("first","Inspect group",allowed_ids[:15]),("second","Inspect group",allowed_ids[15:30])]:
        page={"query":query,"limit":15,"cursor":group_cursor if case=="second" else None}
        time.sleep(.15)
        offset=log.stat().st_size
        data=call(group_route,{"user":"entry-access-subject","tab":"groups","page":page},cookie=status_cookie)[0]
        time.sleep(.15)
        if case=="first":
            group_cursor=data["next_cursor"]
            assert group_cursor
        expected=[(TENANTS[i][0]+("/default" if i%2 else "")+"/inspect-group",i%4==3) for i in indices]
        assert [(row["id"],row["suspended"]) for row in data["items"]]==expected,(case,data)
        with log.open() as stream:
            stream.seek(offset)
            events=[json.loads(line) for line in stream if line.startswith("{") and line.rstrip().endswith("}")]
        decisions=[e for e in events if e.get("event")=="policy_decision" and e.get("username")=="entry-access-viewer"]
        requests=len({e["policy_request_id"] for e in decisions})
        exact=Counter(e["action"] for e in decisions)
        projections=Counter(e["event"] for e in events if e.get("username")=="entry-access-viewer"
                            and e.get("event") in {"account_collection_projection","workspace_project_projection"})
        assert exact=={"iam:ListPersonalUsers":1,"iam:GetUser":1},(case,exact)
        if case in ("first","second"):
            assert set(projections)=={"account_collection_projection","workspace_project_projection"},(case,projections)
        assert 1<=sum(projections.values())<=6,(case,projections)
        digest=hashlib.sha256(json.dumps(data,sort_keys=True,separators=(",",":")).encode()).hexdigest()
        print(f"Inspected relations {case}: {len(expected)} rows, {requests} named Policy RPCs, "
              f"checks {dict(exact)}, projections {dict(projections)}, SHA256 {digest}",flush=True)

    if os.environ.get("ACLOUD_TEST_INSPECTED_ROLES")=="1":
        role_allowed=[i for i in allowed_ids if i!=12]
        inherited_allowed=[i for i in role_allowed if i!=8]
        expected_direct=role_allowed
        wanted=[
            ("direct-one","inspect-direct-00","direct",[0]),
            ("direct-denied","inspect-direct-12","direct",[]),
            ("direct-first","inspect-direct","direct",expected_direct[:15]),
            ("direct-second","inspect-direct","direct",expected_direct[15:30]),
            ("inherited-hidden","inspect-inherited-08","inherited",[]),
            ("inherited-first","inspect-inherited","inherited",inherited_allowed[:15]),
            ("inherited-second","inspect-inherited","inherited",inherited_allowed[15:30]),
            ("wildcard","inspect-wildcard","wildcard",[0,2,6]),
        ]
        cursors={}
        for case,search,kind,ids in wanted:
            page={"query":search,"limit":15,"cursor":cursors.get(kind) if case.endswith("second") else None}
            time.sleep(.15)
            offset=log.stat().st_size
            data=call(group_route,{"user":"entry-access-subject","tab":"roles","page":page},cookie=status_cookie)[0]
            time.sleep(.15)
            if case.endswith("first"):
                assert data["next_cursor"],(case,data)
                cursors[kind]=data["next_cursor"]
            expected=[]
            for i in ids:
                account=TENANTS[i][0]
                owner=account+("/default" if i%2 and kind!="wildcard" else "")
                expected.append((owner+f"/inspect-{kind}-{i:02}",owner,"group" if kind=="inherited" else "user",
                    kind=="wildcard",i%4==3))
            assert [(r["id"],r["scope"],r["source"],r["all_projects"],r["suspended"]) for r in data["items"]]==expected,(case,data)
            with log.open() as stream:
                stream.seek(offset)
                events=[json.loads(line) for line in stream if line.startswith("{") and line.rstrip().endswith("}")]
            events=[e for e in events if e.get("username")=="entry-access-viewer"]
            exact=Counter(e["action"] for e in events if e.get("event")=="policy_decision")
            assert exact=={"iam:ListPersonalUsers":1,"iam:GetUser":1},(case,exact)
            projections=Counter(e["event"] for e in events if e.get("event","").endswith("_projection"))
            if case.startswith("inherited"):
                assert projections["group_source_projection"]>=1,(case,projections)
            else:
                assert not projections["group_source_projection"],(case,projections)
            if case in ("direct-one","direct-denied","wildcard"):
                assert sum(projections.values())==1,(case,projections)
            rpc_count=len({e["policy_request_id"] for e in events if e.get("event")=="policy_decision"})
            print(f"Inspected role RPCs {case}: {rpc_count+sum(projections.values())} total, {rpc_count} named",flush=True)
            digest=hashlib.sha256(json.dumps(data,sort_keys=True,separators=(",",":")).encode()).hexdigest()
            print(f"Inspected roles {case}: {len(expected)} rows, checks {dict(exact)}, "
                  f"projections {dict(projections)}, SHA256 {digest}",flush=True)

    summary,accounts,detail,owners=[ROUTE+part for part in
        ("summary","accounts-page","details-page","owner-options-page")]
    q={"limit":15,"query":"entry-proof"}
    cookies={name:login("entry-"+name) for name in ("split","project","system","first","last","none")}
    split,project,system=[cookies[name] for name in ("split","project","system")]
    def decisions(offset,user):
        with log.open() as stream:
            stream.seek(offset)
            events=[json.loads(line) for line in stream if line.startswith("{") and line.rstrip().endswith("}")]
        return [e for e in events if e.get("event")=="policy_decision" and e.get("username")==user]

    def traffic_since(offset):
        with log.open() as stream:
            stream.seek(offset)
            events=[json.loads(line) for line in stream if line.startswith("{") and line.rstrip().endswith("}")]
        return sum(e.get("event")=="http_request" and e.get("route")=="/v1/scoped/evaluate" for e in events)

    # Own Account picker separately from the Account management product:
    # stable filter and pagination, no per-row metadata or child verdicts.
    chooser="/api/scoped/workspace-accounts-page"
    nav_scale=login("entry-nav-scale")
    for term,size in [("entry-proof-01",1),("entry-proof",15),("width-proof-legacy",1)]:
        time.sleep(.12)
        offset=log.stat().st_size
        page=call(chooser,{"query":term,"limit":15},cookie=nav_scale)[0]
        time.sleep(.12)
        assert len(page["items"])==size,term
        assert all(r["access"] for r in page["items"]),term
        if term=="width-proof-legacy":
            assert page["items"][0]["public_id"]==LEGACY_NUMBER,page
        assert traffic_since(offset)==2,(term,traffic_since(offset))
        assert {event["action"] for event in decisions(offset,"entry-nav-scale")}=={"iam:ListOwnWorkspaces"},term
    empty=call(chooser,{"query":"entry-proof-00","limit":15},cookie=system)[0]
    assert empty["items"]==[] and empty["next_cursor"] is None
    print("Own account collection: 1 and 15 accounts each use 2 Policy calls, no named GetAccount/GetProject; legacy width and Deny preserved.",flush=True)

    # The metadata Allow on account A and console Allow on B do not form
    # a witness. Only one exact system verdict is logged; the fallback
    # compiles matching account scope sets without evaluating account rows.
    time.sleep(.15)
    offset=log.stat().st_size
    call(summary,None,403,split)
    time.sleep(.15)
    trace=decisions(offset,"entry-split")
    observed={(e["action"].lower(),e["resource"],e["resource_type"],e["decision"]) for e in trace}
    assert observed=={
        ("iam:viewaccountconsole","arn:acloud:iam:::workspace/system","iam-target","implicit_deny")
    },observed
    assert traffic_since(offset)==2
    call(accounts,q,403,split)
    call(summary,None,403,project)
    call(accounts,q,403,project)
    # Account 0 has no attachments. B read-only and C console-only are in
    # the same growing batch; its verdict must not combine them.
    mixed=login("entry-mixed")
    call(summary,None,403,mixed)
    call(accounts,q,403,mixed)
    editor=login("gaoyan")
    revision=call(summary,cookie=editor)[0]["revision"]
    role=B+"/reader"
    change={"kind":"grant","scope":B,"role":role,"subject_kind":"user","subject":"entry-split"}
    call("/api/scoped/changes",{"expected_revision":revision,"change":change},201,editor)
    admitted=call(summary,cookie=split)[0]
    assert admitted["authenticated"]
    rows=call(accounts,q,cookie=split)[0]["accounts"]
    assert [row["id"] for row in rows]==[B] and all("owner" not in row for row in rows)
    identity=ROUTE+"account-identity"
    exact=call(identity,{"account":B},cookie=split)[0]["account"]
    assert exact["id"]==B and exact["owner"] is None
    call(identity,{"account":A},403,split)
    hidden=call(accounts,q|{"query":"entry-proof-00"},cookie=split)[0]
    assert hidden["accounts"]==[]
    call(detail,{"account":A,"tab":"projects","limit":15},403,split)
    call(detail,{"account":B,"tab":"projects","limit":15},403,split)  # No iam:ListProjects grant.
    call(owners,q,403,split)
    assert call(summary,cookie=system)[0]["authenticated"]
    assert call(accounts,q|{"query":"entry-proof-00"},cookie=system)[0]["accounts"]==[]
    assert len(call(accounts,q|{"query":"entry-proof-01"},cookie=system)[0]["accounts"])==1
    call(detail,{"account":A,"tab":"projects","limit":15},403,system)
    call(owners,q,403,system)
    call("/api/scoped/changes",{"expected_revision":admitted["revision"],"change":change|{"kind":"revoke"}},201,editor)
    call(summary,None,403,split)
    call(accounts,q,403,split)
    print("Account entry: split proof denied, matching account allowed, exact row/detail/owner isolation, "
          "system shortcut stays distinct, project-only denied, revoke takes effect in the same session.",flush=True)

    # Search and page size must not change the authorization call count.
    for query,size in [("entry-proof-01",1),("entry-proof",15)]:
        time.sleep(.15)
        offset=log.stat().st_size
        visible=call(accounts,{"query":query,"limit":15},cookie=system)[0]["accounts"]
        assert len(visible)==size
        time.sleep(.15)
        assert traffic_since(offset)==1,query
        assert not decisions(offset,"entry-system"),query
    print("Account collection: exactly one Policy RPC for 1 or 15 accounts, zero per-account raw verdicts.",flush=True)

    for name,expected in [("system",200),("first",200),("last",200),("none",403)]:
        cookie=cookies[name]
        for path,args in [(summary,None),(accounts,q)]:
            reference=call(path,args,expected,cookie)[0]
            if expected==200 and args and name!="system":
                assert [r["id"] for r in reference["accounts"]]==[TENANTS[0 if name=="first" else -1][0]]
            time.sleep(.12)
            offset=log.stat().st_size
            def once(_):
                start=time.perf_counter()
                assert call(path,args,expected,cookie)[0]==reference
                return (time.perf_counter()-start)*1000
            latency=[once(i) for i in range(8)]
            time.sleep(.12)
            rows=decisions(offset,"entry-"+name)
            counts=Counter(e["action"].lower() for e in rows)
            trips=traffic_since(offset)
            if args:
                assert trips==8 and not rows,(name,path,counts,trips)
            else:
                assert trips==(8 if name=="system" else 16),(name,path,counts,trips)
                assert counts=={"iam:viewaccountconsole":8},(name,path,counts,trips)
                assert all(e["resource"]=="arn:acloud:iam:::workspace/system" for e in rows)
            with ThreadPoolExecutor(max_workers=16) as pool:
                burst=sorted(pool.map(once,range(128)))
            digest=hashlib.sha256(json.dumps(reference,sort_keys=True,separators=(",",":")).encode()).hexdigest()
            print(f"Account entry {name} {path.rsplit('/',1)[1]}: {expected}, {trips//8} RPCs, "
                  f"checks {dict((k,v//8) for k,v in sorted(counts.items()))}, P50 {statistics.median(latency):.2f} ms, "
                  f"concurrent P95 {burst[121]:.2f} ms, 136/136 exact, SHA256 {digest}",flush=True)

    def outage(expected):
        managed=call("/api/scoped/project-directory-page",{"query":"entry-proof","limit":15},expected,label_cookie)[0]
        if expected==200:
            assert [r["parent"] for r in managed["items"]]==visible_parents[:15]
        else:
            assert "items" not in managed,managed
        result=call(projects,{"query":"entry-proof","limit":15},expected,label_cookie)[0]
        if expected==200:
            assert [r["account_name"] for r in result["items"]]==[None]+[f"Entry proof {i:02}" for i in range(1,15)]
        else:
            assert "items" not in result,result
        relations=call(group_route,{"user":"entry-access-subject","tab":"groups",
            "page":{"query":"Inspect group","limit":15}},expected,status_cookie)[0]
        if expected==200:
            assert [e["id"] for e in relations["items"]]==[
                TENANTS[i][0]+("/default" if i%2 else "")+"/inspect-group" for i in allowed_ids[:15]]
        else:
            assert "items" not in relations,relations
        if os.environ.get("ACLOUD_TEST_INSPECTED_ROLES")=="1":
            roles=call(group_route,{"user":"entry-access-subject","tab":"roles",
                "page":{"query":"inspect-inherited","limit":15}},expected,status_cookie)[0]
            if expected==200:
                assert len(roles["items"])==15 and roles["next_cursor"],roles
                assert all(row["source"]=="group" for row in roles["items"])
            else:
                assert "items" not in roles,roles
        for path,args in [(summary,None),(accounts,q)]:
            call(path,args,expected,cookies["last"])
    return outage
