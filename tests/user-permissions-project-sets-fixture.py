"""IAM user-detail project sets through disposable MySQL and real Policy."""
import hashlib
import json
import os
import time
from urllib.error import HTTPError
from urllib.request import Request, urlopen

ROUTE = "/api/scoped/user-permissions-page"
POLICY_SEARCH = os.environ.get("ACLOUD_TEST_USER_ROLE_POLICY_SEARCH") == "1"


def seed(cur, grant_fixture):
    account=grant_fixture["ACCOUNT"]
    viewer=grant_fixture["USER"]
    projects=grant_fixture["PROJECTS"]
    role=grant_fixture["ADMIN_ROLE"]
    cur.execute("INSERT INTO scoped_member (user_id,scope_id) VALUES ('gaoyan',%s)",(account,))
    cur.execute("SELECT doc FROM scoped_policy WHERE id=%s",(role,))
    document=json.loads(cur.fetchone()[0])
    document["Statement"] += [
        {"Effect":"Allow","Action":["iam:ViewMemberPermissions","iam:ListGroups","iam:ListRoles"],"Resource":"*"},
        {"Effect":"Deny","Action":"iam:GetProject","Resource":
         f'arn:acloud:iam::{grant_fixture["NUMBER"]}:project/{projects[1][1]}'},
    ]
    if POLICY_SEARCH:
        document["Statement"] += [
            {"Effect":"Allow","Action":"iam:ListPolicies","Resource":"*"},
            {"Effect":"Deny","Action":"iam:ListPolicies","Resource":
             f'arn:acloud:iam::{grant_fixture["NUMBER"]}:project/{projects[6][1]}'},
        ]
    if os.environ.get("ACLOUD_INSPECTION_WINDOW_LOCAL_DENIED")=="1":
        number=grant_fixture["NUMBER"]
        action="iam:ListRoles" if os.environ.get("ACLOUD_TEST_USER_ROLE_WINDOW")=="1" else "iam:ListGroups"
        document["Statement"].append({"Effect":"Deny","Action":action,
            "Resource":f"arn:acloud:iam::{number}:account/{number}"})
    cur.execute("UPDATE scoped_policy SET doc=%s WHERE id=%s",(json.dumps(document),role))
    for i,(scope,_) in enumerate(projects):
        group=scope+"/inspection-probe"
        cur.execute("INSERT INTO scoped_group VALUES (%s,%s,%s)",(group,scope,f"Inspection probe {i:02}"))
        cur.execute("INSERT INTO scoped_group_member VALUES (%s,'gaoyan'),(%s,%s)",(group,group,viewer))
        cur.execute("INSERT INTO scoped_grant VALUES ('user',%s,%s,%s)",(viewer,scope+"/local-role",scope))
        if os.environ.get("ACLOUD_INSPECTION_DISTINCT")=="1":
            policy=scope+"/distinct-inspection"
            document={"Version":"2012-10-17","Statement":[{"Effect":"Deny","Action":"iam:ListUsers",
                      "Resource":f'arn:acloud:iam::{grant_fixture["NUMBER"]}:project/{projects[i][1]}'}]}
            cur.execute("INSERT INTO scoped_policy VALUES (%s,%s,%s,FALSE,%s)",
                        (policy,scope,"Distinct test policy",json.dumps(document)))
            cur.execute("INSERT INTO scoped_role_policy VALUES (%s,%s)",(scope+"/local-role",policy))
        if POLICY_SEARCH:
            policy=scope+"/projection-label"
            doc=json.dumps({"Version":"2012-10-17","Statement":[{"Effect":"Allow","Action":"iam:GetProject","Resource":"*"}]})
            cur.execute("INSERT INTO scoped_policy VALUES (%s,%s,%s,FALSE,%s)",(policy,scope,"Collection proof label",doc))
            cur.execute("INSERT INTO scoped_role_policy VALUES (%s,%s)",(scope+"/local-role",policy))



def verify(backend,password,log,wait,grant_fixture,before):
    account=grant_fixture["ACCOUNT"]
    viewer=grant_fixture["USER"]
    projects=grant_fixture["PROJECTS"]
    admin_role=grant_fixture["ADMIN_ROLE"]
    read_role=grant_fixture["LIST_ROLE"]

    def request(path,data,cookie=None,status=200):
        headers={"Content-Type":"application/json"}
        if cookie:
            headers["Cookie"]=cookie
        try:
            with urlopen(Request(backend+path,data=json.dumps(data).encode(),headers=headers),timeout=10) as response:
                assert response.status==status,(path,response.status,status)
                return json.load(response),response.headers.get("Set-Cookie")
        except HTTPError as exc:
            body=json.load(exc)
            assert exc.code==status,(path,exc.code,status,body)
            assert "items" not in body
            return None,None

    def login(name):
        return request("/api/login",{"username":name,"password":password})[1].split(";",1)[0]

    def scope_of(collection,row):
        return row["owner" if collection=="groups" else "scope"]

    cookie=login(viewer)
    queries={k:{"scope":account,"user":"gaoyan","collection":k,"all_projects":True,"limit":15,"query":q}
             for k,q in (("groups","Inspection probe"),("roles","被授角色"))}
    first_pages={}
    # Freeze only the list calls under measurement, not setup or details.
    def trace(offset):
        with log.open() as f:
            f.seek(offset)
            return [json.loads(line) for line in f if line.startswith("{") and line.rstrip().endswith("}")]

    if os.environ.get("ACLOUD_TEST_USER_GROUP_WINDOW")=="1":
        fallback=os.environ.get("ACLOUD_INSPECTION_WINDOW_LOCAL_DENIED")=="1"
        payload=queries["groups"]
        expected=[scope for i,(scope,_) in enumerate(projects) if i not in (1,3)]
        def measure(options, count):
            offset=log.stat().st_size
            page=request(ROUTE,options,cookie)[0]
            time.sleep(.12)
            events=trace(offset)
            rpc=sum(e.get("route")=="/v1/scoped/evaluate" and e.get("event")=="http_request" for e in events)
            assert len(page["items"])==count and not any(e.get("event")=="policy_decision"
                and e.get("action")=="iam:ListGroups" and ":project/" in e.get("resource","") for e in events)
            return page,rpc

        first,first_calls=measure(payload,15)
        empty,empty_calls=measure(payload|{"query":"does-not-match-this-project"},0)
        assert empty["next_cursor"] is None
        if fallback:
            assert [row["owner"] for row in first["items"]]==expected[:15]
            assert first_calls==empty_calls==14,(first_calls,empty_calls)
        else:
            assert (first_calls,empty_calls)==(4,2),(first_calls,empty_calls)
            rows=list(first["items"])
            cursor=first["next_cursor"]
            while cursor:
                assert len(rows)<len(expected)
                data,calls=measure(payload|{"cursor":cursor},min(15,len(expected)-len(rows)))
                assert calls<=4,calls
                rows.extend(data["items"])
                cursor=data["next_cursor"]
            assert [row["owner"] for row in rows]==expected
            active={"account":account,"role":admin_role}
            assert request(ROUTE,payload|{"active_role":active},cookie)[0]["items"]==first["items"]
            request(ROUTE,payload|{"active_role":{"account":account,"role":read_role}},cookie,403)
            request(ROUTE,payload|{"cursor":first["next_cursor"],"query":"different"},cookie,400)
        print(json.dumps({"relation":"groups","projects":160,"rows":len(expected),
            "first_http":first_calls,"empty_http":empty_calls,"fallback":fallback},sort_keys=True),flush=True)
        def check_window(status):
            for options in (payload,payload|{"query":"does-not-match-this-project"}):
                data=request(ROUTE,options,cookie,status)[0]
                if status==200:
                    assert data["items"]==(first["items"] if options==payload else [])
        return check_window

    if os.environ.get("ACLOUD_TEST_USER_ROLE_WINDOW")=="1":
        fallback=os.environ.get("ACLOUD_INSPECTION_WINDOW_LOCAL_DENIED")=="1"
        plain=queries["roles"]|{"source":"user"}
        payload=plain|{"query":"Collection proof label"} if POLICY_SEARCH else plain
        expected=[scope for i,(scope,_) in enumerate(projects) if i not in ((1,3,6) if POLICY_SEARCH else (1,3))]
        def measure(options):
            offset=log.stat().st_size
            page=request(ROUTE,options,cookie)[0]
            time.sleep(.12)
            events=trace(offset)
            rpc=sum(e.get("route")=="/v1/scoped/evaluate" and e.get("event")=="http_request" for e in events)
            assert not any(e.get("event")=="policy_decision" and e.get("action") in {
                "iam:ListRoles","iam:ListPolicies","iam:GetRole","iam:GetPolicy"}
                and ":project/" in e.get("resource","") for e in events)
            return page,rpc

        first,first_calls=measure(payload)
        empty,empty_calls=measure(payload|{"query":"does-not-match-this-project"})
        assert not empty["items"] and empty["next_cursor"] is None
        assert len(first["items"])==15 and first["next_cursor"]
        assert (first_calls,empty_calls)==((15,25) if fallback else (5,13)),(first_calls,empty_calls)
        for page_size in (30,50):
            wide,calls=measure(payload|{"limit":page_size})
            assert [r["scope"] for r in wide["items"]]==sorted(expected)[:page_size]
            assert wide["next_cursor"] and calls<=max(first_calls,page_size//4),calls
            continued=request(ROUTE,payload|{"cursor":wide["next_cursor"],"limit":page_size},cookie)[0]
            assert [r["scope"] for r in continued["items"]]==sorted(expected)[page_size:2*page_size]
        rows=list(first["items"])
        cursor=first["next_cursor"]
        while cursor:
            assert len(rows)<len(expected)
            page,_=measure(payload|{"cursor":cursor})
            rows.extend(page["items"])
            cursor=page["next_cursor"]
        assert [row["scope"] for row in rows]==sorted(expected),(expected[:20],rows[:20])
        if POLICY_SEARCH:
            target=projects[6][0]
            assert request(ROUTE,plain|{"grant_scope":target},cookie)[0]["items"][0]["scope"]==target
            if not fallback:
                assert request(ROUTE,payload|{"grant_scope":target},cookie)[0]["items"]==[]
        if not fallback:
            active={"account":account,"role":admin_role}
            assert request(ROUTE,payload|{"active_role":active},cookie)[0]["items"]==first["items"]
            request(ROUTE,payload|{"active_role":{"account":account,"role":read_role}},cookie,403)
        request(ROUTE,payload|{"cursor":first["next_cursor"],"query":"different"},cookie,400)
        print(json.dumps({"relation":"roles","projects":len(projects),"rows":len(rows),
            "first_http":first_calls,"empty_http":empty_calls,"fallback":fallback,
            "policy_search":POLICY_SEARCH},sort_keys=True),flush=True)
        def check_window(status):
            for options in (payload,payload|{"query":"does-not-match-this-project"}):
                data=request(ROUTE,options,cookie,status)[0]
                if status==200:
                    assert data["items"]==(first["items"] if options==payload else [])
        return check_window

    if POLICY_SEARCH:
        payload={"scope":account,"user":"gaoyan","collection":"roles","all_projects":True,"limit":15,"query":"Collection proof label"}
        expected=[scope for i,(scope,_) in enumerate(projects) if i not in (1,3,6)]
        got=[]
        initial=payload
        first_items=None
        expected_calls=(25,24,11) if before else (9,8,8)
        expected_named=(17,16,3) if before else (0,0,0)
        cursors=set()
        while True:
            time.sleep(.2)
            offset=log.stat().st_size
            page=request(ROUTE,payload,cookie)[0]
            time.sleep(.2)
            with log.open() as f:
                f.seek(offset)
                events=[json.loads(line) for line in f if line.startswith("{") and line.rstrip().endswith("}")]
            rows=[r for r in events if r.get("username")==viewer
                  and r.get("event") in {"policy_decision","workspace_project_projection"}]
            named=sum(r.get("action")=="iam:ListPolicies" and ":project/" in r.get("resource","") for r in rows)
            calls=len({r["policy_request_id"] for r in rows})
            index=len(cursors)
            assert calls==expected_calls[index] and named==expected_named[index],(index,calls,named)
            if first_items is None: first_items=page["items"]
            digest=hashlib.sha256(json.dumps(page["items"],separators=(",",":"),sort_keys=True).encode()).hexdigest()
            print(f"Policy label page {len(cursors)+1}: {len(page['items'])} rows, {named} named policy-list verdicts, {calls} HTTP calls; SHA256 {digest}",flush=True)
            got.extend(x["scope"] for x in page["items"])
            cursor=page["next_cursor"]
            if not cursor:
                break
            assert cursor not in cursors
            cursors.add(cursor)
            payload=payload|{"cursor":cursor}
        assert got==expected and len(cursors)==2,got
        normal=request(ROUTE,{"scope":account,"user":"gaoyan","collection":"roles","all_projects":True,
           "limit":50,"query":"被授角色"},cookie)[0]
        assert projects[6][0] in {row["scope"] for row in normal["items"]}

        active={"account":account,"role":admin_role}
        assert request(ROUTE,initial|{"active_role":active},cookie)[0]["items"]==first_items
        request(ROUTE,initial|{"active_role":{"account":account,"role":read_role}},cookie,403)
        request(ROUTE,initial|{"scope":"a/not-allowed"},cookie,403)
        first_again=request(ROUTE,initial,cookie)[0]
        request(ROUTE,initial|{"cursor":first_again["next_cursor"],"query":"different"},cookie,400)
        def check_search(status):
            result=request(ROUTE,initial,cookie,status)[0]
            if status==200:
                assert result["items"]==first_items
        return check_search

    if before:
        expected_rpc={"groups":7,"roles":8}
    elif os.environ.get("ACLOUD_INSPECTION_DISTINCT")=="1":
        expected_rpc={"groups":6,"roles":7}
    else:
        expected_rpc={"groups":4,"roles":5}
    for collection,payload in queries.items():
        time.sleep(.2)
        offset=log.stat().st_size
        first=request(ROUTE,payload,cookie)[0]
        first_pages[collection]=first["items"]
        assert len(first["items"])==15 and first["next_cursor"]
        def logged():
            rows=[r for r in trace(offset) if r.get("username")==viewer
                  and r.get("event") in {"policy_decision","workspace_project_projection"}]
            calls=len({r["policy_request_id"] for r in rows})
            if calls < expected_rpc[collection]:
                raise OSError("waiting for Policy traces")
            return rows
        rows=wait(logged)
        calls=len({r["policy_request_id"] for r in rows})
        events=trace(offset)
        http=sum(e.get("event")=="http_request" and e.get("method")=="POST"
                 and e.get("route")=="/v1/scoped/evaluate" for e in events)
        assert http==expected_rpc[collection],(collection,http,expected_rpc)
        projections=[e for e in events if e.get("event")=="workspace_project_projection"]
        print(f"Inspection measured {collection}: HTTP calls {http}, projection logs {len(projections)}, "
              f"decisions {sum(e.get('event')=='policy_decision' for e in events)}",flush=True)

        named=sum(r.get("action")=="iam:GetProject" and ":project/" in r.get("resource","") for r in rows)
        assert named==(36 if before else 0),(collection,named,calls)
        assert calls==expected_rpc[collection],(collection,calls)
        assert (36 if before else 0)==sum(r.get("action")=="iam:ViewMemberPermissions"
                and r.get("resource")=="arn:acloud:iam:::user/gaoyan" for r in rows)-1
        subject_arn="arn:acloud:iam:::user/gaoyan"
        admission=[r for r in rows if r.get("resource")==subject_arn
                   and r.get("action") in {"iam:ViewMemberPermissions","iam:GetUser"}]
        if not before:
            assert {r["action"] for r in admission}=={"iam:ViewMemberPermissions","iam:GetUser"},admission
            assert len({r["policy_request_id"] for r in admission})==1,admission
        gathered=list(first["items"])
        cursor=first["next_cursor"]
        sizes=[len(gathered)]
        while cursor:
            assert len(sizes)<4
            data=request(ROUTE,payload|{"cursor":cursor},cookie)[0]
            gathered.extend(data["items"])
            sizes.append(len(data["items"]))
            cursor=data["next_cursor"]
        assert sizes==[15,15,4],sizes
        assert [scope_of(collection,row) for row in gathered]==[scope for i,(scope,_) in enumerate(projects) if i not in (1,3)]
        checksum=hashlib.sha256(json.dumps(gathered,separators=(",",":"),sort_keys=True).encode()).hexdigest()
        print(f"User permissions {collection}: {named} named project reads; {calls} HTTP Policy calls; pages {sizes}; SHA256 {checksum}",flush=True)
        active={"account":account,"role":admin_role}
        assert request(ROUTE,payload|{"active_role":active},cookie)[0]["items"]==first["items"]
        request(ROUTE,payload|{"active_role":{"account":account,"role":read_role}},cookie,403)
        request(ROUTE,payload|{"scope":"a/not-allowed"},cookie,403)
        request(ROUTE,payload|{"cursor":first["next_cursor"],"query":"different"},cookie,400)
        own_params=payload|{"user":viewer,"limit":50}
        own=request(ROUTE,own_params,cookie)[0]
        own_scopes=[scope_of(collection,row) for row in own["items"]
                    if collection=="groups" or row["source"]=="user"]
        assert own_scopes==[scope for i,(scope,_) in enumerate(projects) if i!=1],own_scopes
        selected_own=request(ROUTE,own_params|{"active_role":active},cookie)[0]
        if collection=="roles":
            # A self role list restricted to the account reader does not
            # display the viewer's other project-role bindings.
            assert not selected_own["items"]
        else:
            assert selected_own["items"]==own["items"]
    print("User permission sets: exact selected role, self versus subject Deny, cross-account and cursor boundary passed",flush=True)
    def check(status):
        for collection,payload in queries.items():
            page=request(ROUTE,payload,cookie,status)[0]
            if status==200:
                assert page["items"]==first_pages[collection]
    return check
