"""Defensive cross-project role binding regression through MySQL and real Policy."""
import concurrent.futures
import hashlib
import json
import os
import statistics
import time
import urllib.error
import urllib.request

ACCOUNT = "a/grant-spread"
NUMBER = "766700000000"
PROJECTS = [(f"{ACCOUNT}/p{i:02}", f"76670000000000{i:02}") for i in range(36)]
if any(os.environ.get(name)=="1" for name in ("ACLOUD_TEST_USER_GROUP_WINDOW","ACLOUD_TEST_USER_ROLE_WINDOW","ACLOUD_TEST_OVERVIEW_POLICY_SCALE")):
    PROJECTS=[(f"{ACCOUNT}/p{i:03}",str(7667100000000000+i)) for i in range(160)]

USER = "grant-spread-manager"
TOO_FEW = "grant-spread-project-reader"
ADMIN_ROLE = ACCOUNT + "/manager"
LIST_ROLE = ACCOUNT + "/auditor"
GROUP = PROJECTS[4][0] + "/reader-group"
ROUTE = "/api/scoped/grants-page"
VARIANT = os.environ.get("ACLOUD_TEST_GRANT_SCOPE_HETEROGENEOUS", "")
HETEROGENEOUS = VARIANT in {"1", "in-window"}


from console_split_fixture import add_identity_fixture

def seed(cur):
    cur.execute("INSERT INTO scoped_scope VALUES (%s,'system','account','grant-spread','跨项目授权')", (ACCOUNT,))
    cur.execute("INSERT INTO scoped_workspace_number VALUES (%s,%s)", (NUMBER, ACCOUNT))
    cur.execute("INSERT INTO scoped_scope VALUES (%s,%s,'project','default','默认项目')",(ACCOUNT+"/default",ACCOUNT))
    cur.execute("INSERT INTO scoped_workspace_number VALUES ('7667000000000099',%s)",(ACCOUNT+"/default",))
    for i, (project, public_id) in enumerate(PROJECTS):
        cur.execute("INSERT INTO scoped_scope VALUES (%s,%s,'project',%s,%s)", (project, ACCOUNT, f"p{i:02}", f"项目 {i:02}"))
        cur.execute("INSERT INTO scoped_workspace_number VALUES (%s,%s)", (public_id, project))
        cur.execute("INSERT INTO scoped_role VALUES (%s,%s,%s,FALSE)", (project+"/local-role", project, f"被授角色 {i:02}"))
        cur.execute("INSERT INTO scoped_grant VALUES ('user','gaoyan',%s,%s)", (project+"/local-role",project))
    for user in (USER, TOO_FEW):
        add_identity_fixture(cur,user,user)
        cur.execute("INSERT INTO scoped_user_login VALUES (%s,%s)", (user,user))
        cur.execute("INSERT INTO scoped_grant VALUES ('user',%s,'system/personal-self-service','system')",(user,))
    cur.execute("INSERT INTO scoped_member (user_id,scope_id) VALUES (%s,%s),(%s,%s)",(USER,ACCOUNT,TOO_FEW,PROJECTS[-1][0]))
    project_arn = lambda i: f"arn:acloud:iam::{NUMBER}:project/{PROJECTS[i][1]}"
    account_arn = f"arn:acloud:iam::{NUMBER}:account/{NUMBER}"
    def statement(effect, action, resource="*"):
        return {"Effect":effect,"Action":action,"Resource":resource}
    def role(id, label, rules, owner=ACCOUNT):
        cur.execute("INSERT INTO scoped_role VALUES (%s,%s,%s,FALSE)",(id,owner,label))
        cur.execute("INSERT INTO scoped_policy VALUES (%s,%s,%s,FALSE,%s)",(id,owner,label,json.dumps({
            "Version":"2012-10-17","Statement":rules
        })))
        cur.execute("INSERT INTO scoped_role_policy VALUES (%s,%s)",(id,id))
    role(ADMIN_ROLE,"范围管理",[
        statement("Allow",["iam:GetAccount","iam:GetProject","iam:GetRole","iam:GetUser","iam:GetGroup","iam:ListWorkspace","iam:ListRoleGrants"]),
        statement("Allow","iam:ListScopeRoleGrants",[project_arn(i) for i in range(36)]),
        statement("Deny","iam:ListRoleGrants",project_arn(0)),
        statement("Deny","iam:ListScopeRoleGrants",project_arn(1)),
        statement("Deny","iam:GetRole",project_arn(2)+"/role/local-role"),
        statement("Deny","iam:GetUser","arn:acloud:iam:::user/gaoyan") |
            {"Condition":{"StringEquals":{"acloud:workspaceproject":PROJECTS[3][1]}}},
        statement("Deny","iam:ListScopeRoleGrants",account_arn),
    ])
    role(LIST_ROLE,"仅查看绑定",[statement("Allow",["iam:GetRole","iam:GetGroup","iam:ListRoleGrants"])])
    cur.execute("INSERT INTO scoped_grant VALUES ('user',%s,%s,%s),('user',%s,%s,%s),('user',%s,%s,%s)",
                (USER,ADMIN_ROLE,ACCOUNT,USER,LIST_ROLE,ACCOUNT,TOO_FEW,'system/builtin-project-reader',PROJECTS[-1][0]))
    cur.execute("INSERT INTO scoped_group VALUES (%s,%s,'范围验证组')",(GROUP,PROJECTS[4][0]))
    cur.execute("INSERT INTO scoped_grant VALUES ('group',%s,%s,%s),('user',%s,%s,%s)",
                (GROUP,PROJECTS[4][0]+"/local-role",PROJECTS[4][0],TOO_FEW,PROJECTS[-1][0]+"/local-role",PROJECTS[-1][0]))


    if HETEROGENEOUS:
        # One local override that matters on the first page, and independent
        # roles in projects after the page. Only the former needs a program.
        project, _ = PROJECTS[6]
        local = f"{project}/local-deny"
        role(local,"局部拒绝",[statement("Deny","iam:ListScopeRoleGrants",project_arn(6))],project)
        cur.execute("INSERT INTO scoped_grant VALUES ('user',%s,%s,%s)",(USER,local,project))
        if VARIANT == "in-window":
            # Separate project-local GetProject rules must not require
            # recompiling semantically identical List authorization.
            for project, number in PROJECTS[2:18]:
                local = f"{project}/independent-reader"
                role(local, "项目读取", [statement("Allow", "iam:GetProject",
                     f"arn:acloud:iam::{NUMBER}:project/{number}")], project)
                cur.execute("INSERT INTO scoped_grant VALUES ('user',%s,%s,%s)", (USER,local,project))
            return
        for i in range(16):
            slug = f"z{i:03}"
            project, number = f"{ACCOUNT}/{slug}", f"7667880000000{i:03}"
            cur.execute("INSERT INTO scoped_scope VALUES (%s,%s,'project',%s,%s)",
                        (project,ACCOUNT,slug,f"页外项目 {i:03}"))
            cur.execute("INSERT INTO scoped_workspace_number VALUES (%s,%s)",(number,project))
            local=f"{project}/local-reader"
            role(local,"页外项目角色",[statement("Allow","iam:GetProject",f"arn:acloud:iam::{NUMBER}:project/{number}")],project)
            cur.execute("INSERT INTO scoped_grant VALUES ('user',%s,%s,%s)",(USER,local,project))


def verify(backend, password, log, wait):
    def call(route, payload, cookie=None, status=200):
        headers = {"Content-Type":"application/json"}
        if cookie:
            headers["Cookie"] = cookie
        req = urllib.request.Request(backend+route, data=json.dumps(payload).encode(), headers=headers)
        try:
            with urllib.request.urlopen(req, timeout=10) as res:
                assert res.status == status
                return json.load(res), res.headers.get("Set-Cookie")
        except urllib.error.HTTPError as exc:
            assert exc.code == status, (route,payload,exc.code,exc.read())
            return None,None

    def login(username):
        return call("/api/login", {"username":username,"password":password})[1].split(";",1)[0]
    cookie = login(USER)
    defaults = {"scope":ACCOUNT,"all_projects":True,"limit":15,"query":"被授角色"}
    expected = [p for i,(p,_) in enumerate(PROJECTS) if i>=2 and not (HETEROGENEOUS and i==6)]
    expected_rows = [(p,"user","gaoyan",p+"/local-role") for p in expected]
    expected_rows.append((PROJECTS[4][0],"group",GROUP,PROJECTS[4][0]+"/local-role"))
    expected_rows.append((PROJECTS[-1][0],"user",TOO_FEW,PROJECTS[-1][0]+"/local-role"))
    expected_rows.sort()
    def page(**more):
        return call(ROUTE, defaults|more,cookie)[0]
    def grants(data):
        return [(r["scope"],r["kind"],r["subject"],r["role"]) for r in data["items"]]
    offset=log.stat().st_size
    first = page()
    first_rows = grants(first)
    assert first_rows==expected_rows[:15] and first["next_cursor"],first_rows

    if HETEROGENEOUS:
        def projection():
            with log.open() as stream:
                stream.seek(offset)
                events=[json.loads(line) for line in stream if line.startswith("{") and line.rstrip().endswith("}")]
            rows=[r["evaluation_programs"] for r in events
                  if r.get("event")=="workspace_project_projection" and r.get("username")==USER]
            if not rows:
                raise OSError("waiting for projection log")
            return rows
        if VARIANT == "in-window":
            assert wait(projection) == [51]
            print("Grant in-window first page: 15 exact rows, local Deny preserved, 16 independent projects", flush=True)
        else:
            assert wait(projection) == [6]
            print("Grant heterogeneous first page: 15 exact rows, local Deny preserved, 6 programs with 16 off-page attached policies", flush=True)
        def check(status):
            data,_=call(ROUTE,defaults,cookie,status)
            if status==200:
                assert grants(data)==first_rows
        return check

    seen = list(first_rows)
    cursor = first["next_cursor"]
    for _ in range(3):
        following = page(cursor=cursor)
        seen.extend(grants(following))
        cursor=following["next_cursor"]
        if not cursor:
            break
    assert cursor is None
    assert seen == expected_rows, seen
    print("Grant scope coverage SHA256",hashlib.sha256(json.dumps(seen,separators=(",",":")).encode()).hexdigest(),flush=True)
    assert grants(page(query="被授角色 35")) == expected_rows[-2:]
    call(ROUTE,defaults|{"scope":"a/no-access"},cookie,403)
    call(ROUTE,defaults|{"cursor":first["next_cursor"],"query":"其他搜索"},cookie,400)
    own = {"scope":ACCOUNT,"user":USER,"limit":15}
    mine = call(ROUTE,own,cookie)[0]
    assert {r["role"] for r in mine["items"]} == {ADMIN_ROLE,LIST_ROLE}
    def deny_revoke(row, revision, active_role=None):
        assert "can_revoke" not in row and not row["all_projects"]
        call("/api/scoped/changes",{"expected_revision":revision,"active_role":active_role,
            "change":{"kind":"revoke","scope":row["scope"],"role":row["role"],
                      "subject_kind":row["kind"],"subject":row["subject"]}},cookie,403)
    for row in mine["items"]:
        deny_revoke(row,mine["revision"])
    call(ROUTE,own|{"user":"gaoyan"},cookie,403)
    # Selecting a role keeps ordinary account-wide requests at the account.
    # The named group below exercises positive and negative role decisions
    # against a real project without inheriting another role's permissions.
    for active in (LIST_ROLE,ADMIN_ROLE):
        selected=page(active_role={"account":ACCOUNT,"role":active})
        assert grants(selected)==[] and selected["next_cursor"] is None
    for role,status in ((ADMIN_ROLE,200),(LIST_ROLE,403)):
        group = call(ROUTE,{"scope":PROJECTS[4][0],"group":GROUP,"limit":15,
            "active_role":{"account":ACCOUNT,"role":role}},cookie,status)[0]
        if group:
            assert len(group["items"]) == 1
            deny_revoke(group["items"][0],group["revision"],{"account":ACCOUNT,"role":role})
    single_cookie=login(TOO_FEW)
    # Project membership cannot authorize reading the parent account.
    call(ROUTE,defaults,single_cookie,403)
    time.sleep(.15)
    offset=log.stat().st_size
    records=[]
    for _ in range(30):
        start=time.perf_counter()
        assert grants(page())==first_rows
        records.append((time.perf_counter()-start)*1000)
    def rpc_count():
        with log.open() as stream:
            stream.seek(offset)
            rows=[json.loads(line) for line in stream if line.startswith("{") and line.rstrip().endswith("}")]
        rows=[r for r in rows if r.get("event") in {"policy_decision","workspace_project_projection"} and r.get("username")==USER]
        if sum(r.get("action","").lower()=="iam:getaccount" for r in rows)<30:
            raise OSError("waiting for the last Policy log")
        calls={r["policy_request_id"] for r in rows}
        if len(calls)%30:
            raise OSError("waiting for the last Policy log")
        count=len(calls)//30
        named=sum(r.get("action") in {"iam:ListRoleGrants","iam:ListScopeRoleGrants","iam:GetProject"}
                  and ":project/" in r.get("resource","") for r in rows)
        sets=sum(r.get("event")=="workspace_project_projection" for r in rows)
        assert named==0 and sets==30 and count==2,(named,sets,count)
        print(f"Grant scope raw: {named//30} named child verdicts, {sets//30} collection RPCs per page",flush=True)
        return count
    time.sleep(.15)  # Drain the nonblocking per-request Policy log.
    count=wait(rpc_count)
    def perf(xs):return f"P50 {statistics.median(xs):.2f} ms, P95 {sorted(xs)[(len(xs)*95+99)//100-1]:.2f} ms"
    print(f"Grant page across 36 projects, 15 rows, 30/30 correct: {count} Policy RPCs/page, {perf(records)}",flush=True)
    def one(_):
        start=time.perf_counter()
        assert grants(page())==first_rows
        return (time.perf_counter()-start)*1000
    with concurrent.futures.ThreadPoolExecutor(max_workers=16) as pool:
        burst=list(pool.map(one,range(160)))
    print(f"Grant pages at 16 concurrent: {len(burst)}/160 correct, {perf(burst)}",flush=True)
    print("Grant child ListScopeRoleGrants AND ListRoleGrants, detail-only Deny, role narrowing, exact self, cross-account, cursor and search: passed",flush=True)

    def check(status):
        data,_=call(ROUTE,defaults,cookie,status)
        if status==200:
            assert grants(data)==first_rows
    return check
