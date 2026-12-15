"""Real MySQL/Policy HTTP regression for an IAM page spanning many projects."""
import json
import statistics
import time
import urllib.error
import urllib.request

ACCOUNT = "a/spread-batch"
NUMBER = "766600000000"
PROJECTS = [(f"{ACCOUNT}/p{i:02}", f"76660000000000{i:02}") for i in range(36)]
BAD_SCOPE, BAD_LIST, BAD_ROLE = (PROJECTS[i][0] for i in (2, 3, 4))
ROLE = ACCOUNT + "/directory-reader"
USER = "spread-directory-reader"
PROJECT_USER = "spread-project-reader"


from console_split_fixture import add_identity_fixture

def seed(cur):
    cur.execute("INSERT INTO scoped_scope VALUES (%s,'system','account','spread-batch','多项目')", (ACCOUNT,))
    cur.execute("INSERT INTO scoped_workspace_number VALUES (%s,%s)", (NUMBER, ACCOUNT))
    cur.execute("INSERT INTO scoped_scope VALUES (%s,%s,'project','default','默认项目')", (ACCOUNT+"/default", ACCOUNT))
    cur.execute("INSERT INTO scoped_workspace_number VALUES ('7666000000000099',%s)", (ACCOUNT+"/default",))
    for i, (project, public_id) in enumerate(PROJECTS):
        cur.execute("INSERT INTO scoped_scope VALUES (%s,%s,'project',%s,%s)", (project, ACCOUNT, f"p{i:02}", f"项目 {i:02}"))
        cur.execute("INSERT INTO scoped_workspace_number VALUES (%s,%s)", (public_id, project))
        cur.execute("INSERT INTO scoped_role VALUES (%s,%s,%s,FALSE)", (project+"/local-role", project, f"专用角色 {i:02}"))
        cur.execute("INSERT INTO scoped_group VALUES (%s,%s,%s)", (project+"/local-group", project, f"专用组 {i:02}"))
        doc=json.dumps({"Version":"2012-10-17","Statement":[{"Effect":"Allow","Action":"iam:GetRole","Resource":"*"}]})
        cur.execute("INSERT INTO scoped_policy VALUES (%s,%s,%s,FALSE,%s)",
                    (project+"/local-policy", project, f"专用策略 {i:02}",doc))
    add_identity_fixture(cur,USER,'跨项目目录读者')
    cur.execute("INSERT INTO scoped_user_login VALUES (%s,%s)", (USER, USER))
    cur.execute("INSERT INTO scoped_member (user_id,scope_id) VALUES (%s,%s)", (USER, ACCOUNT))
    project_arn = lambda i: f"arn:acloud:iam::{NUMBER}:project/{PROJECTS[i][1]}"
    policy = {"Version":"2012-10-17","Statement":[
        {"Effect":"Allow","Action":["iam:GetAccount","iam:GetProject","iam:GetGroup","iam:GetRole","iam:GetPolicy","iam:ListGroups","iam:ListRoles","iam:ListPolicies"],"Resource":"*"},
        {"Effect":"Deny","Action":"iam:GetProject","Resource":project_arn(2)},
        {"Effect":"Deny","Action":["iam:ListRoles","iam:ListGroups"],"Resource":project_arn(3)},
        {"Effect":"Deny","Action":"iam:GetRole","Resource":project_arn(4)+"/role/local-role"},
        {"Effect":"Deny","Action":"iam:GetPolicy","Resource":project_arn(4)+"/policy/local-policy"},
        {"Effect":"Deny","Action":"iam:ListPolicies","Resource":project_arn(6)},
    ]}
    cur.execute("INSERT INTO scoped_role VALUES (%s,%s,'跨项目读者',FALSE)", (ROLE, ACCOUNT))
    cur.execute("INSERT INTO scoped_policy VALUES (%s,%s,'跨项目读者',FALSE,%s)", (ROLE, ACCOUNT, json.dumps(policy)))
    cur.execute("INSERT INTO scoped_role_policy VALUES (%s,%s)", (ROLE, ROLE))
    cur.execute("INSERT INTO scoped_grant VALUES ('user',%s,%s,%s),('user',%s,'system/personal-self-service','system')",
                (USER, ROLE, ACCOUNT, USER))
    add_identity_fixture(cur,PROJECT_USER,'单个项目读者')
    cur.execute("INSERT INTO scoped_user_login VALUES (%s,%s)", (PROJECT_USER, PROJECT_USER))
    cur.execute("INSERT INTO scoped_member (user_id,scope_id) VALUES (%s,%s)", (PROJECT_USER, PROJECTS[-1][0]))
    cur.execute("INSERT INTO scoped_grant VALUES ('user',%s,'system/builtin-project-reader',%s),('user',%s,'system/personal-self-service','system')",
                (PROJECT_USER, PROJECTS[-1][0], PROJECT_USER))


def verify(backend, password, log, wait):
    def call(route, body, cookie=None, expect=200):
        headers = {"Content-Type":"application/json"}
        if cookie:
            headers["Cookie"] = cookie
        request = urllib.request.Request(backend+route, data=json.dumps(body).encode(), headers=headers)
        try:
            with urllib.request.urlopen(request, timeout=10) as response:
                assert response.status == expect
                return json.load(response), response.headers.get("Set-Cookie")
        except urllib.error.HTTPError as exc:
            assert exc.code == expect, (route, body, exc.code, exc.read())
            return None, None

    _, session = call("/api/login", {"username":USER,"password":password})
    cookie = session.split(";",1)[0]
    params = {"workspace":{"scope":ACCOUNT,"all_projects":True},"kind":"role","limit":15,"search":"专用角色"}
    def role_page(query=params):
        return call("/api/scoped/catalog-page", query, cookie)[0]

    def collect(page):
        rows = []
        cursor = None
        for _ in range(4):
            found = page(cursor)
            rows.extend(r["owner"] for r in found["items"])
            cursor = found["next_cursor"]
            if not cursor:
                return rows
        raise AssertionError("cursor never reached end")

    expected_roles = expected_groups = [project for project,_ in PROJECTS if project != BAD_LIST]
    assert BAD_SCOPE in expected_roles and BAD_ROLE in expected_roles
    for active in [None, {"account":ACCOUNT,"role":ROLE}]:
        workspace = {**params["workspace"],"active_role":active}
        assert collect(lambda after: role_page({**params,"workspace":workspace,"cursor":after})) == expected_roles
        def groups(after):
            return call("/api/scoped/groups-page",{
                "scope":ACCOUNT,"all_projects":True,"query":"专用组","limit":15,"cursor":after,"active_role":active
            },cookie)[0]
        assert collect(groups) == expected_groups
        def policies(after):
            page={**params,"kind":"policy","workspace":workspace,"search":"专用策略","cursor":after}
            return call("/api/scoped/catalog-page",page,cookie)[0]
        assert collect(policies)==[id for id,_ in PROJECTS if id!=PROJECTS[6][0]]
        assert role_page({**params,"workspace":workspace,"search":"专用角色 35"})["items"][0]["owner"] == PROJECTS[-1][0]
    call("/api/scoped/catalog-item", {"workspace":{"scope":BAD_ROLE,"all_projects":False},
         "kind":"role","id":BAD_ROLE+"/local-role"},cookie,403)
    call("/api/scoped/catalog-page",{**params,"workspace":{"scope":"a/unrelated","all_projects":True}},cookie,403)
    _, single_session = call("/api/login", {"username":PROJECT_USER,"password":password})
    single_cookie = single_session.split(";",1)[0]
    single_roles = call("/api/scoped/catalog-page",params,single_cookie)[0]
    single_groups = call("/api/scoped/groups-page",{"scope":ACCOUNT,"all_projects":True,"query":"专用组","limit":15},single_cookie)[0]
    for page in [single_roles,single_groups]:
        assert [row["owner"] for row in page["items"]] == [PROJECTS[-1][0]]
        assert page["next_cursor"] is None
    # Flush non-measured requests before the timed loop. Requests below run
    # serially and no browser or other API traffic shares this fixture.
    time.sleep(.15)
    offset = log.stat().st_size
    durations = []
    for _ in range(30):
        start = time.perf_counter()
        data = role_page()
        durations.append((time.perf_counter()-start)*1000)
        assert [row["owner"] for row in data["items"]] == expected_roles[:15]
    def rpc_count():
        with log.open() as stream:
            stream.seek(offset)
            lines = stream.read().splitlines()
        calls=set()
        raw_project=0
        sets=0
        for line in lines:
            if not line.startswith("{") or not line.endswith("}"):
                continue
            row=json.loads(line)
            if row.get("username")!=USER:
                continue
            if row.get("event")=="workspace_project_projection":
                sets+=1
            elif row.get("event")=="policy_decision":
                assert row.get("action","").lower()=="iam:listroles",row
                raw_project+= "/project/" in row.get("resource","") or ":project/" in row.get("resource","")
            else:
                continue
            calls.add(row["policy_request_id"])
        if len(calls)<60:
            raise OSError("waiting for the last Policy log")
        assert sets==30 and raw_project==0,(sets,raw_project,calls)
        assert len(calls)==60,len(calls)
        return len(calls)//30
    count=wait(rpc_count)
    print(f"IAM across 36 projects: 15 rows, 30 HTTP requests, {count} Policy RPCs/page; "
          f"zero named child-project verdicts; P50 {statistics.median(durations):.2f} ms, P95 {sorted(durations)[28]:.2f} ms")
    import concurrent.futures
    def timed_request(_):
        start = time.perf_counter()
        page = role_page()
        assert [row["owner"] for row in page["items"]] == expected_roles[:15]
        return (time.perf_counter()-start)*1000
    with concurrent.futures.ThreadPoolExecutor(max_workers=16) as pool:
        burst = list(pool.map(timed_request, range(160)))
    print(f"IAM cross-project 16-worker burst: {len(burst)}/160 correct, "
          f"P50 {statistics.median(burst):.2f} ms, P95 {sorted(burst)[151]:.2f} ms.")
    print("IAM cross-project cursor, selected role, scope ListRoles/ListGroups Deny, independent GetProject/GetRole Deny, project-only isolation, and deep search: passed.")
