"""Compare authorized project scope sets via MySQL and the real Policy process."""
import hashlib
import json
import os
import time
import urllib.error
import urllib.request

ACCOUNT = "a/grant-spread"
NUMBER = "766700000000"
PROJECTS = [(f"{ACCOUNT}/p{i:02}", f"76670000000000{i:02}") for i in range(36)]
USER = "grant-spread-manager"
TOO_FEW = "grant-spread-project-reader"
ADMIN_ROLE = ACCOUNT + "/manager"
LIST_ROLE = ACCOUNT + "/auditor"
GROUP = PROJECTS[4][0] + "/reader-group"


from console_split_fixture import add_identity_fixture

def seed(cur):
    cur.execute("INSERT INTO scoped_scope VALUES (%s,'system','account','grant-spread','跨项目授权')", (ACCOUNT,))
    cur.execute("INSERT INTO scoped_workspace_number VALUES (%s,%s)", (NUMBER, ACCOUNT))
    cur.execute("INSERT INTO scoped_scope VALUES (%s,%s,'project','default','默认项目')",(ACCOUNT+"/default",ACCOUNT))
    cur.execute("INSERT INTO scoped_workspace_number VALUES ('7667000000000099',%s)",(ACCOUNT+"/default",))
    subject="entitlement-scope-subject"
    add_identity_fixture(cur,subject,subject)
    cur.execute("INSERT INTO scoped_member (user_id,scope_id) VALUES (%s,%s)",(subject,ACCOUNT))
    inverse=os.environ.get("ACLOUD_TEST_ENTITLEMENT_INVERSE")=="1"
    if inverse:
        shared=ACCOUNT+"/reusable-linked-policy"
        shared_arn=f"arn:acloud:iam::{NUMBER}:policy/reusable-linked-policy"
        document=json.dumps({"Version":"2012-10-17","Statement":[{"Effect":"Allow","Action":"iam:GetRole","Resource":"*"}]})
        cur.execute("INSERT INTO scoped_policy VALUES (%s,%s,%s,TRUE,%s)",(shared,ACCOUNT,"Shared inverse fixture",document))
    for i, (project, public_id) in enumerate(PROJECTS):
        cur.execute("INSERT INTO scoped_scope VALUES (%s,%s,'project',%s,%s)", (project, ACCOUNT, f"p{i:02}", f"项目 {i:02}"))
        cur.execute("INSERT INTO scoped_workspace_number VALUES (%s,%s)", (public_id, project))
        cur.execute("INSERT INTO scoped_role VALUES (%s,%s,%s,FALSE)", (project+"/local-role", project, f"被授角色 {i:02}"))
        document=json.dumps({"Version":"2012-10-17","Statement":[{"Effect":"Allow","Action":"iam:GetRole","Resource":"*"}]})
        cur.execute("INSERT INTO scoped_policy VALUES (%s,%s,%s,FALSE,%s)",(project+"/local-policy",project,f"预览策略 {i:02}",document))
        cur.execute("INSERT INTO scoped_role_policy VALUES (%s,%s)",(project+"/local-role",project+"/local-policy"))
        if inverse:
            cur.execute("INSERT INTO scoped_role_policy VALUES (%s,%s)",(project+"/local-role",shared))
        cur.execute("INSERT INTO scoped_member (user_id,scope_id) VALUES (%s,%s)",(subject,project))
        cur.execute("INSERT INTO scoped_grant VALUES ('user',%s,%s,%s)", (subject,project+"/local-role",project))
    for user in (USER, TOO_FEW):
        add_identity_fixture(cur,user,user)
        cur.execute("INSERT INTO scoped_user_login VALUES (%s,%s)", (user,user))
        cur.execute("INSERT INTO scoped_grant VALUES ('user',%s,'system/personal-self-service','system')",(user,))
    cur.execute("INSERT INTO scoped_member (user_id,scope_id) VALUES (%s,%s),(%s,%s)",(USER,ACCOUNT,TOO_FEW,PROJECTS[-1][0]))
    project_arn = lambda i: f"arn:acloud:iam::{NUMBER}:project/{PROJECTS[i][1]}"
    account_arn = f"arn:acloud:iam::{NUMBER}:account/{NUMBER}"
    def statement(effect, action, resource="*"):
        return {"Effect":effect,"Action":action,"Resource":resource}
    def role(id, label, rules):
        cur.execute("INSERT INTO scoped_role VALUES (%s,%s,%s,FALSE)",(id,ACCOUNT,label))
        cur.execute("INSERT INTO scoped_policy VALUES (%s,%s,%s,FALSE,%s)",(id,ACCOUNT,label,json.dumps({
            "Version":"2012-10-17","Statement":rules
        })))
        cur.execute("INSERT INTO scoped_role_policy VALUES (%s,%s)",(id,id))
    role(ADMIN_ROLE,"范围管理",[
        statement("Allow",["iam:GetAccount","iam:GetProject","iam:GetRole","iam:GetUser","iam:GetGroup","iam:ListWorkspace","iam:ListRoleGrants","iam:ViewEntitlements","iam:ListRoles","iam:GetPolicy"]),
        statement("Allow","iam:ListScopeRoleGrants",[project_arn(i) for i in range(36)]),
        statement("Deny","iam:ListRoleGrants",project_arn(0)),
        statement("Deny","iam:ListScopeRoleGrants",project_arn(1)),
        statement("Deny","iam:GetRole",project_arn(2)+"/role/local-role"),
        statement("Deny","iam:GetUser","arn:acloud:iam:::user/gaoyan") |
            {"Condition":{"StringEquals":{"acloud:workspaceproject":PROJECTS[3][1]}}},
        statement("Deny","iam:ListScopeRoleGrants",account_arn),
        statement("Deny","iam:ViewEntitlements",project_arn(6)),
        statement("Deny","iam:ListRoles",project_arn(8)),
        *([statement("Deny","iam:GetPolicy",shared_arn) |
            {"Condition":{"StringEquals":{"acloud:workspaceproject":PROJECTS[10][1]}}}] if inverse else []),
    ])
    role(LIST_ROLE,"仅查看绑定",[statement("Allow",["iam:GetRole","iam:GetGroup","iam:ListRoleGrants"])])
    cur.execute("INSERT INTO scoped_grant VALUES ('user',%s,%s,%s),('user',%s,%s,%s),('user',%s,%s,%s)",
                (USER,ADMIN_ROLE,ACCOUNT,USER,LIST_ROLE,ACCOUNT,TOO_FEW,'system/builtin-project-reader',PROJECTS[-1][0]))
    cur.execute("INSERT INTO scoped_group VALUES (%s,%s,'范围验证组')",(GROUP,PROJECTS[4][0]))
    cur.execute("INSERT INTO scoped_grant VALUES ('group',%s,%s,%s),('user',%s,%s,%s)",
                (GROUP,PROJECTS[4][0]+"/local-role",PROJECTS[4][0],TOO_FEW,PROJECTS[-1][0]+"/local-role",PROJECTS[-1][0]))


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
    overview="/api/scoped/entitlements-page"
    base={"scope":ACCOUNT,"tab":"grants","limit":15,"query":"被授角色"}
    visible=[p for i,(p,_) in enumerate(PROJECTS) if i!=6]
    results=[]
    marker=None
    for idx in range(4):
        time.sleep(.16)
        offset=log.stat().st_size
        data=call(overview,base|{"cursor":marker},cookie)[0]
        time.sleep(.16)
        results.extend((r["scope"]["id"],r["subject"]["kind"],r["role"]["id"]) for r in data["items"])
        with log.open() as stream:
            stream.seek(offset)
            events=[json.loads(line) for line in stream if line.startswith("{") and line.rstrip().endswith("}")]
        relevant=[r for r in events if r.get("username")==USER and r.get("event") in
                 {"workspace_project_projection","policy_decision"}]
        exact_projects=sum(e.get("action")=="iam:ViewEntitlements" and ":project/" in e.get("resource","") for e in relevant)
        proofs=sum(e["event"]=="workspace_project_projection" for e in relevant)
        baseline=os.environ.get("ACLOUD_TEST_ENTITLEMENT_SCOPE_BASELINE")=="1"
        if baseline:
            assert exact_projects>=1,(idx,exact_projects,proofs)
        else:
            assert not exact_projects and proofs>=1,(idx,exact_projects,proofs)
        print(f"Entitlements scope page {idx}: {len(data['items'])} rows, "
              f"{len({r['policy_request_id'] for r in relevant})} Policy RPCs, "
              f"{exact_projects} named project verdicts, {proofs} set RPCs, SHA256 "
              +hashlib.sha256(json.dumps(data,sort_keys=True,separators=(",",":")).encode()).hexdigest(),flush=True)
        marker=data["next_cursor"]
        if not marker:
            break
    assert not marker and sorted({r[0] for r in results})==visible,results
    assert not any(r[0]==PROJECTS[6][0] for r in results)
    call(overview,base|{"scope":"a/no-access"},cookie,403)
    call(overview,base|{"active_role":{"account":ACCOUNT,"role":LIST_ROLE}},cookie,403)


    cursor=None
    preview_scopes=[]
    for idx in range(4):
        time.sleep(.16)
        offset=log.stat().st_size
        page=call(overview,{"scope":ACCOUNT,"tab":"policies","limit":15,"query":"预览策略","cursor":cursor},cookie)[0]
        time.sleep(.16)
        for row in page["items"]:
            scope=row["scope"]["id"]
            links=row["links"]
            assert len(links)<=1,row
            if links:
                assert links[0]["id"]==scope+"/local-role",row
            preview_scopes.append((scope,bool(links)))
        with log.open() as stream:
            stream.seek(offset)
            log_rows=[json.loads(line) for line in stream if line.startswith("{") and line.rstrip().endswith("}")]
        events=[r for r in log_rows if r.get("username")==USER and r.get("event") in
                {"workspace_project_projection","policy_decision"}]
        per_project=sum(e.get("action") in {"iam:ViewEntitlements","iam:ListRoles"} and ":project/" in e.get("resource","") for e in events)
        assert not per_project,(idx,per_project)
        if os.environ.get("ACLOUD_TEST_ENTITLEMENT_INVERSE")!="1":
            assert len({r["policy_request_id"] for r in events})==4,(idx,events)

        print(f"Entitlement preview page {idx}: {len(page['items'])} rows, {len({r['policy_request_id'] for r in events})} RPCs, "
              f"{per_project} named coverage/list verdicts, SHA256 "
              +hashlib.sha256(json.dumps(page,sort_keys=True,separators=(",",":")).encode()).hexdigest(),flush=True)
        cursor=page["next_cursor"]
        if not cursor:break
    assert not cursor
    assert preview_scopes==[(p,i!=8) for i,(p,_) in enumerate(PROJECTS) if i!=6],preview_scopes


    if os.environ.get("ACLOUD_TEST_ENTITLEMENT_INVERSE")!="1":
        return
    cursor=None
    scopes=[]
    for idx in range(4):
        time.sleep(.16)
        offset=log.stat().st_size
        body={"scope":ACCOUNT,"tab":"policy_roles","target":ACCOUNT+"/reusable-linked-policy","limit":15,"cursor":cursor}
        data=call(overview,body,cookie)[0]
        time.sleep(.16)
        scopes.extend(row["scope"]["id"] for row in data["items"])
        with log.open() as stream:
            stream.seek(offset)
            events=[json.loads(line) for line in stream if line.startswith("{") and line.rstrip().endswith("}")]
        rows=[r for r in events if r.get("username")==USER and
              r.get("event") in {"policy_decision","workspace_project_projection"}]
        assert sum(r.get("action")=="iam:GetPolicy" for r in rows)==1,(idx,rows)
        assert not any(r.get("action")=="iam:ListRoles" for r in rows),(idx,rows)
        print(f"Shared policy inverse page {idx}: {len(data['items'])} rows, "
              f"{len({r['policy_request_id'] for r in rows})} Policy RPCs, "
              f"{sum(r.get('action')=='iam:GetPolicy' for r in rows)} exact policy reads, "
              f"{sum(r.get('action')=='iam:ListRoles' for r in rows)} named ListRoles verdicts, SHA256 "
              +hashlib.sha256(json.dumps(data,sort_keys=True,separators=(",",":")).encode()).hexdigest(),flush=True)
        cursor=data["next_cursor"]
        if not cursor:break
    assert not cursor and scopes==[p for i,(p,_) in enumerate(PROJECTS) if i not in {6,8,10}],scopes
