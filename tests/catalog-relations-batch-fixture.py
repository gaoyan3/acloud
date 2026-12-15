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
    arn=lambda i: f"arn:acloud:iam::{NUMBER}:project/{PROJECTS[i][1]}"
    policy(observer,[
        {"Effect":"Allow","Action":allow,"Resource":"*"},
        {"Effect":"Deny","Action":"iam:ListUsers","Resource":arn(1)},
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
        cur.execute("INSERT INTO scoped_group VALUES (%s,%s,%s)", (group,project,f"Group {i:02}"))
        cur.execute("INSERT INTO scoped_role_policy VALUES (%s,%s)", (role,POLICY))
        cur.execute("INSERT INTO scoped_grant VALUES ('user','gaoyan',%s,%s),('group',%s,%s,%s)", (ROLE,project,group,ROLE,project))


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
    baseline=os.getenv("ACLOUD_TEST_CATALOG_RELATIONS_BASELINE")=="1"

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

    for relation,kind,id,omit,omit_selected in (
        ("users","role",ROLE,{1,3},{1,3,6}),
        ("groups","role",ROLE,set(),{6}),
        ("roles","policy",POLICY,{2,4},{2,4,7}),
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
            requests=len({r["policy_request_id"] for r in rows})
            if counts["iam:getaccount"]!=n or requests%n or any(v%n for v in counts.values()):
                raise OSError("waiting for complete Policy log")
            return requests//n, {k:v//n for k,v in sorted(counts.items())}
        rpc,checks=wait(count)
        assert (rpc>=30 if baseline else rpc<=18),(relation,rpc,checks)
        with ThreadPoolExecutor(max_workers=16) as pool:
            burst=list(pool.map(one,range(160)))
        print(f"Catalogue {relation}: 36 projects, {rpc} RPCs, {sum(checks.values())} checks {checks}, "
              f"180/180 exact, serial P50 {statistics.median(serial):.2f} ms, "
              f"concurrent P95 {sorted(burst)[151]:.2f} ms",flush=True)

    return lambda status:read(base,status)
