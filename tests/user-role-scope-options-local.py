"""Compare bounded scope-label batching using local MySQL and real Policy."""
import argparse
import json
import os
from pathlib import Path
import runpy
import secrets

parser = argparse.ArgumentParser()
parser.add_argument("--bin-dir", type=Path, required=True)
parser.add_argument("--out", type=Path, required=True)
parser.add_argument("--baseline", action="store_true", help="Verify older, unbatched labels")
args = parser.parse_args()
repo = Path(__file__).resolve().parents[1]
hooks = runpy.run_path(str(repo / "tests/workspace-role-version-local.py"))
console, Relay = hooks["console"], hooks["Relay"]
relay = Relay()
password = secrets.token_urlsafe(24)
account = "a/role-scope-labels"
project = account + "/default"
actors = tuple("fixture-role-label-"+mode for mode in ("both","denied","unknown","project","selected"))
subject = "fixture-role-label-subject"
account_number, project_number = "773920000001", "7739200000000001"
with console.fixture.servers(mysqld=os.environ["ACLOUD_REVIEW_MYSQLD"],mysql=os.environ["ACLOUD_REVIEW_MYSQL"]) as db:
    creds=console.fixture.bootstrap(db,admin_hash=console.fixture.fixture_argon2id(password))
    iam=db["iam"]
    iam.root(f"""USE `acloud-iam`;
        INSERT INTO scoped_scope VALUES ('{account}','system','account','role-scope-labels','Account label fixture'),
            ('{project}','{account}','project','default','Project label fixture');
        INSERT INTO scoped_workspace_number VALUES ('{account_number}','{account}'),('{project_number}','{project}');
    """)
    for user in (*actors,subject):
        db["account"].root(f"""USE `acloud-account`;
            INSERT INTO scoped_user (id,name,password_hash) SELECT '{user}','Scope labels',u.password_hash
              FROM scoped_user u JOIN scoped_user_login l ON l.user_id=u.id AND l.username='admin';
            INSERT INTO scoped_user_login VALUES ('{user}','{user}');
        """)
        context = project if user.endswith("-project") or user==subject else account
        iam.root(f"""USE `acloud-iam`;
            INSERT INTO scoped_user VALUES ('{user}','Scope labels');
            INSERT INTO scoped_user_login VALUES ('{user}','{user}');
            INSERT INTO scoped_member VALUES ('{user}','{context}');
            INSERT INTO scoped_grant VALUES ('user','{user}','system/personal-self-service','system');
        """)
        actions=["iam:ViewMemberPermissions","iam:ListRoles","iam:GetUser","iam:GetProject","iam:GetAccount"]
        def grant(name,owner,rules):
            document=json.dumps({"Version":"2012-10-17","Statement":rules})
            loc=f"{owner}/{name}"
            iam.root(f"""USE `acloud-iam`;
                INSERT INTO scoped_role VALUES ('{loc}','{owner}','Fixture scope role',0);
                INSERT INTO scoped_policy VALUES ('{loc}','{owner}','Fixture scope policy',0,'{document}');
                INSERT INTO scoped_role_policy VALUES ('{loc}','{loc}');
                INSERT INTO scoped_grant VALUES ('user','{user}','{loc}','{owner}');
            """)
        rules=[{"Effect":"Allow","Action":actions,"Resource":"*"}]
        if user.endswith("-denied"):
            rules.append({"Effect":"Deny","Action":"iam:GetAccount","Resource":"*"})
        if user.endswith("-unknown"):
            rules.append({"Effect":"Deny","Action":"iam:GetAccount","Resource":"*",
                          "Condition":{"StringEquals":{"aws:username":"${acloud:missing-test-value}"}}})
        grant(user,context,rules)
        if user.endswith("-selected"):
            grant("selected",account,[{"Effect":"Allow","Action":actions[:-1],"Resource":"*"}])
    args.out.mkdir(parents=True,exist_ok=True)
    with console.serve(args.bin_dir.resolve(),db,creds,args.out.resolve(),fixture_password=password,policy_proxy=relay.listen) as (ports,unavailable):
        for actor in actors:
            relay.trace_actor=actor
            mode=actor.split("-")[-1]
            _,headers=console.expect(console.request(ports["iam"],"/api/login",method="POST",
                payload={"username":actor,"password":password}),{200},"fixture login")
            cookie=headers["set-cookie"].split(";",1)[0]
            payload={"user":subject,"scope":project,"collection":"roles","limit":15}
            if mode=="selected":
                payload["active_role"]={"account":account,"role":account+"/selected"}
            def page():
                return console.request(ports["iam"],"/api/scoped/user-permissions-page",method="POST",cookie=cookie,payload=payload)
            mark=len(relay.trace)
            status,body,_=page()
            trace=relay.trace[mark:]
            rows=[r["role"] for r in body.get("items",[])]
            scopes=body.get("scope_choices")
            record=dict(mode=mode,status=status,rows=rows,labels=[r["value"] for r in scopes or []],
                        policy_actions=[r[1] for r in trace],calls=len(trace))
            print(json.dumps(record),flush=True)
            expected_calls=(8 if args.baseline else 5) if mode=="selected" else (4 if args.baseline else 3)
            assert len(trace)==expected_calls,record
            if not args.baseline and mode=="selected":
                # The all-role and selected-role ListRoles bases share one
                # Policy request, independently of subject and label checks.
                assert [r[1] for r in trace if "iam:ListRoles" in r[1]]==[["iam:ListRoles","iam:ListRoles"]],record
            label_actions=[actions for actions in record["policy_actions"]
                           if set(actions)&{"iam:GetProject","iam:GetAccount"}]
            assert len(label_actions)==(2 if mode=="selected" else 1)*(2 if args.baseline else 1),record
            if mode=="unknown":
                assert status==503 and set(body)=={"error"},record
            else:
                assert status==200 and rows==[project+"/"+subject],record
                labels={r["value"] for r in scopes if r["kind"]!="system"}
                assert labels==({project,account} if mode=="both" else {project}),record
            if mode=="both":
                with unavailable("policy"):
                    assert page()[0]==503
                assert page()[1]==body
