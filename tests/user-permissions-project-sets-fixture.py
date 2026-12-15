"""IAM user-detail project sets through disposable MySQL and real Policy."""
import hashlib
import json
import time
from urllib.error import HTTPError
from urllib.request import Request, urlopen

ROUTE = "/api/scoped/user-permissions-page"


def seed(cur, grant_fixture):
    account=grant_fixture["ACCOUNT"]
    viewer=grant_fixture["USER"]
    projects=grant_fixture["PROJECTS"]
    role=grant_fixture["ADMIN_ROLE"]
    cur.execute("INSERT INTO scoped_member VALUES ('gaoyan',%s,FALSE)",(account,))
    cur.execute("SELECT doc FROM scoped_policy WHERE id=%s",(role,))
    document=json.loads(cur.fetchone()[0])
    document["Statement"] += [
        {"Effect":"Allow","Action":["iam:ViewMemberPermissions","iam:ListGroups","iam:ListRoles"],"Resource":"*"},
        {"Effect":"Deny","Action":"iam:GetProject","Resource":
         f'arn:acloud:iam::{grant_fixture["NUMBER"]}:project/{projects[1][1]}'},
    ]
    cur.execute("UPDATE scoped_policy SET doc=%s WHERE id=%s",(json.dumps(document),role))
    for i,(scope,_) in enumerate(projects):
        group=scope+"/inspection-probe"
        cur.execute("INSERT INTO scoped_group VALUES (%s,%s,%s)",(group,scope,f"Inspection probe {i:02}"))
        cur.execute("INSERT INTO scoped_group_member VALUES (%s,'gaoyan'),(%s,%s)",(group,group,viewer))
        cur.execute("INSERT INTO scoped_grant VALUES ('user',%s,%s,%s)",(viewer,scope+"/local-role",scope))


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
            if calls < {"groups":7,"roles":8}[collection]:
                raise OSError("waiting for Policy traces")
            return rows
        rows=wait(logged)
        calls=len({r["policy_request_id"] for r in rows})
        named=sum(r.get("action")=="iam:GetProject" and ":project/" in r.get("resource","") for r in rows)
        assert named==(36 if before else 0),(collection,named,calls)
        assert calls=={"groups":7,"roles":8}[collection],(collection,calls)
        assert (36 if before else 0)==sum(r.get("action")=="iam:ViewMemberPermissions"
                and r.get("resource")=="arn:acloud:iam:::user/gaoyan" for r in rows)-1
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
