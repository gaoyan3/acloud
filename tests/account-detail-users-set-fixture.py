"""Account detail member sets through disposable MySQL and real Policy."""
from concurrent.futures import ThreadPoolExecutor
import hashlib
import json
import os
import time
from urllib.error import HTTPError
from urllib.request import Request, urlopen

ROUTE = "/api/account/details-page"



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
    from console_split_fixture import add_identity_fixture
    document["Statement"] += [
        {"Effect":"Allow","Action":["iam:ViewAccountConsole","iam:ListUsers"],"Resource":"*"},
        {"Effect":"Deny","Action":"iam:ListUsers","Resource":
         f'arn:acloud:iam::{grant_fixture["NUMBER"]}:project/{projects[6][1]}'},
    ]
    cur.execute("UPDATE scoped_policy SET doc=%s WHERE id=%s",(json.dumps(document),role))
    noise=os.getenv("ACLOUD_TEST_ACCOUNT_OBJECT_WINDOW")
    if noise is not None:
        actions=["iam:ListGroups","iam:ListRoles","iam:ListPolicies"]
        number=grant_fixture["NUMBER"]
        document["Statement"] += [
            {"Effect":"Allow","Action":actions,"Resource":"*"},
            {"Effect":"Deny","Action":actions,"Resource":f"arn:acloud:iam::{number}:project/{projects[9][1]}"},
        ]
        cur.execute("UPDATE scoped_policy SET doc=%s WHERE id=%s",(json.dumps(document),role))
        def entry(owner,key,name):
            doc=json.dumps({"Version":"2012-10-17","Statement":[{"Effect":"Allow","Action":"docs:Get","Resource":"*"}]})
            cur.execute("INSERT INTO scoped_group VALUES (%s,%s,%s)",(key,owner,name))
            cur.execute("INSERT INTO scoped_role VALUES (%s,%s,%s,FALSE)",(key,owner,name))
            cur.execute("INSERT INTO scoped_policy VALUES (%s,%s,%s,FALSE,%s)",(key,owner,name,doc))
        for i,(project,_) in enumerate(projects):
            entry(project,project+"/object-window",f"Object Window {i:02}")
        for i in range(int(noise)):
            project=account+f"/unlinked-{i:03}"
            public_id=f"766710000000{i:04}"
            cur.execute("INSERT INTO scoped_scope VALUES (%s,%s,'project',%s,%s)",
                        (project,account,project.rsplit("/",1)[1],f"Unlinked {i}"))
            cur.execute("INSERT INTO scoped_workspace_number VALUES (%s,%s)",(public_id,project))
            key=project+"/unlinked-reader"
            cur.execute("INSERT INTO scoped_role VALUES (%s,%s,%s,FALSE)",(key,project,"Unlinked reader"))
            policy=json.dumps({"Version":"2012-10-17","Statement":[{"Effect":"Allow","Action":actions,
                              "Resource":f"arn:acloud:iam::{number}:project/{public_id}"}]})
            cur.execute("INSERT INTO scoped_policy VALUES (%s,%s,%s,FALSE,%s)",(key,project,"Unlinked reader",policy))
            cur.execute("INSERT INTO scoped_role_policy VALUES (%s,%s)",(key,key))
            cur.execute("INSERT INTO scoped_grant VALUES ('user',%s,%s,%s)",(viewer,key,project))
    for i,(scope,_) in enumerate(projects):
        subject=f"account-detail-bench-{i:02}"
        add_identity_fixture(cur,subject,subject)
        cur.execute("INSERT INTO scoped_user_login VALUES (%s,%s)",(subject,subject))
        cur.execute("INSERT INTO scoped_member (user_id,scope_id) VALUES (%s,%s)",(subject,scope))
        if i in (5,6):
            cur.execute("INSERT INTO scoped_member (user_id,scope_id) VALUES (%s,%s)",(subject,account))
    limited="account-detail-list-denied"
    add_identity_fixture(cur,limited,limited)
    cur.execute("INSERT INTO scoped_user_login VALUES (%s,%s)",(limited,limited))
    cur.execute("INSERT INTO scoped_member (user_id,scope_id) VALUES (%s,%s)",(limited,account))
    local=account+"/member-list-denied"
    cur.execute("INSERT INTO scoped_role VALUES (%s,%s,%s,FALSE)",(local,account,limited))
    guard=json.dumps({"Version":"2012-10-17","Statement":[
        {"Effect":"Allow","Action":["iam:GetAccount","iam:ViewAccountConsole"],"Resource":"*"},
        {"Effect":"Deny","Action":"iam:ListUsers","Resource":"*"},
        *([{"Effect":"Deny","Action":["iam:ListGroups","iam:ListRoles","iam:ListPolicies"],"Resource":"*"}]
          if noise is not None else []),
    ]})
    cur.execute("INSERT INTO scoped_policy VALUES (%s,%s,%s,FALSE,%s)",(local,account,limited,guard))
    cur.execute("INSERT INTO scoped_role_policy VALUES (%s,%s)",(local,local))
    cur.execute("INSERT INTO scoped_grant VALUES ('user',%s,%s,%s),('user',%s,'system/personal-self-service','system')",
                (limited,local,account,limited))
    subject="account-detail-bench-hidden"
    add_identity_fixture(cur,subject,subject)
    cur.execute("INSERT INTO scoped_user_login VALUES (%s,%s)",(subject,subject))
    cur.execute("INSERT INTO scoped_member (user_id,scope_id) VALUES (%s,%s)",(subject,projects[6][0]))


def verify(backend,password,log,wait,grant_fixture,before,account_origin):
    account=grant_fixture["ACCOUNT"]
    viewer=grant_fixture["USER"]
    def request(route,payload,cookie=None,origin=backend,status=200):
        headers={"Content-Type":"application/json",**({"Cookie":cookie} if cookie else {})}
        if route.startswith("/api/account/"):
            headers["X-ACloud-Intent"]="account-admin"
        try:
            with urlopen(Request(origin+route,data=json.dumps(payload).encode(),headers=headers),timeout=10) as res:
                assert res.status == status,(route,res.status,status)
                return json.load(res),res.headers.get("Set-Cookie")
        except HTTPError as exc:
            assert exc.code == status,(route,exc.code,status,exc.read())
            return None,None
    cookie=request("/api/login",{"username":viewer,"password":password})[1].split(";",1)[0]
    route=ROUTE
    if os.getenv("ACLOUD_TEST_ACCOUNT_OBJECT_WINDOW") is not None:
        tabs=("groups","roles","policies")
        denied=request("/api/login",{"username":"account-detail-list-denied","password":password})[1].split(";",1)[0]
        def fetch(tab,status=200,**kw):
            payload={"account":account,"tab":tab,"limit":15,"query":"Object Window"}|kw
            return request(route,payload,cookie,account_origin,status)[0]
        for tab in tabs:
            pages=[]
            args={}
            while True:
                time.sleep(.15)
                offset=log.stat().st_size
                page=fetch(tab,**args)
                time.sleep(.2)
                with log.open() as f:
                    f.seek(offset)
                    events=[json.loads(line) for line in f if line.startswith("{") and line.rstrip().endswith("}")]
                rpc=sum(r.get("event")=="http_request" and r.get("route")=="/v1/scoped/evaluate" for r in events)
                programs=sum(r["evaluation_programs"] for r in events if r.get("event")=="workspace_project_projection" and r.get("username")==viewer)
                want=int(os.getenv("ACLOUD_ACCOUNT_OBJECT_EXPECT_PROGRAMS","1"))
                assert rpc==2 and programs==want,(tab,rpc,programs,want)
                assert not any(r.get("action","") in {"iam:GetGroup","iam:GetRole","iam:GetPolicy"} for r in events if r.get("username")==viewer)
                pages.append(page)
                print(f"Account detail {tab} page {len(pages)}: {rpc} Policy HTTP, {programs} compiled programs",flush=True)
                if not page["next_cursor"]:
                    break
                args={"cursor":page["next_cursor"]}
                assert len(pages)<4
            assert [len(p["items"]) for p in pages]==[15,15,5]
            assert [r["name"] for p in pages for r in p["items"]]==[f"Object Window {i:02}" for i in range(36) if i!=9]
            assert fetch(tab,query="Object Window 09")["items"]==[]
            assert fetch(tab,query="Object Window 35")["items"]==pages[-1]["items"][-1:]
            assert fetch(tab,query="absent-window")["items"]==[]
            assert fetch(tab,query="")["items"]
            assert fetch(tab,limit=30)["items"]==pages[0]["items"]+pages[1]["items"]
            assert fetch(tab,limit=50)["items"]==[r for page in pages for r in page["items"]]
            fetch(tab,400,limit=1)
            request(route,{"account":account,"tab":tab,"limit":15,"query":"absent-window"},denied,account_origin,403)
            def one(_):
                start=time.perf_counter()
                assert fetch(tab)==pages[0]
                return (time.perf_counter()-start)*1000
            with ThreadPoolExecutor(max_workers=16) as pool:
                burst=list(pool.map(one,range(160)))
            print(f"Account detail {tab} at 16 concurrent: {len(burst)}/160 correct, P95 {sorted(burst)[151]:.2f} ms",flush=True)
            print(f"Account detail {tab} ordered SHA256:",hashlib.sha256(json.dumps(pages,
                   sort_keys=True,separators=(",",":")).encode()).hexdigest(),flush=True)
        def check(status):
            for tab in tabs:
                fetch(tab,status)
        return check
    payload={"account":account,"tab":"users","limit":15,"query":"account-detail-bench-"}
    first_payload=payload
    first_items=None
    all_rows=[]
    batched=os.environ.get('ACLOUD_TEST_ACCOUNT_DETAIL_ADMISSION_BATCH')=='1'
    for i,length in enumerate((15,15,6)):
        time.sleep(.2)
        offset=log.stat().st_size
        page=request(route,payload,cookie,account_origin)[0]
        assert len(page["items"])==length,page
        if i==0: first_items=page["items"]
        time.sleep(.2)
        with log.open() as f:
            f.seek(offset)
            events=[json.loads(line) for line in f if line.startswith("{") and line.rstrip().endswith("}")]
        rows=[r for r in events if r.get("username")==viewer
              and r.get("event") in {"policy_decision","workspace_project_projection"}]
        named=sum(r.get("action")=="iam:ListUsers" and ":project/" in r.get("resource","") for r in rows)
        calls=len({r["policy_request_id"] for r in rows})
        assert named==((14,16,7)[i] if before else 0) and calls==(2 if batched else 4),(i,named,calls)
        admission_actions={"iam:GetAccount","iam:ViewAccountConsole","iam:ListUsers"}
        account_arn=f'arn:acloud:iam::{grant_fixture["NUMBER"]}:account/{grant_fixture["NUMBER"]}'
        admission=[r for r in rows if r.get("resource")==account_arn and r.get("action") in admission_actions]
        assert {r["action"] for r in admission}==admission_actions,admission
        assert len({r["policy_request_id"] for r in admission})==(1 if batched else 3),admission
        digest=hashlib.sha256(json.dumps(page["items"],separators=(",",":"),sort_keys=True).encode()).hexdigest()
        print(f"Account detail users page {i+1}: {length} rows, {named} named ListUsers verdicts, {calls} HTTP calls; SHA256 {digest}",flush=True)
        all_rows.extend(page["items"])
        assert bool(page["next_cursor"])==(i<2)
        payload=payload|{"cursor":page["next_cursor"]}
    assert [row["username"] for row in all_rows]==[f"account-detail-bench-{i:02}" for i in range(36)]
    assert [row["username"] for row in all_rows if row["scope_kind"]=="account"]==["account-detail-bench-05","account-detail-bench-06"]
    denied=request("/api/login",{"username":"account-detail-list-denied","password":password})[1].split(";",1)[0]
    request(route,first_payload,denied,account_origin,403)
    request(route,first_payload|{"cursor":"invalid"},denied,account_origin,400)
    request(route,first_payload|{"account":"a/not-allowed"},cookie,account_origin,403)
    request(route,first_payload,None,account_origin,401)
    print("Account member set: direct-member precedence, project Deny, no unauthorized directory, and account ListUsers Deny passed",flush=True)
    def check(status):
        page=request(route,first_payload,cookie,account_origin,status)[0]
        if status==200:
            assert page["items"]==first_items
    return check
