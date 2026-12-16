"""Verify searched role and group project proofs against local IAM Policy."""
import argparse
import json
import os
from pathlib import Path
import runpy
import secrets
import tempfile

p=argparse.ArgumentParser()
p.add_argument("--bin-dir",type=Path,required=True)
p.add_argument("--out",type=Path,required=True)
p.add_argument("--baseline",action="store_true",help="Verify old eager project proofs")
p.add_argument("--terms",type=int,choices=(36,144),default=36)
p.add_argument("--previous-policy",type=Path,help="Begin with old Policy, then swap on the same session")
q=p.parse_args()
hooks=runpy.run_path(str(Path(__file__).with_name("workspace-role-version-local.py").resolve()))
console,Relay=hooks["console"],hooks["Relay"]
viewer,subject="fixture-project-search-viewer","fixture-project-search-user"
account="a/compact-projects"
number="773930000001"
password=secrets.token_urlsafe(24)
relay=Relay(trace_actor=viewer)
q.out.mkdir(parents=True,exist_ok=True)
with tempfile.TemporaryDirectory(prefix="acloud-project-proof-bins-") as temp, console.fixture.servers(
        mysqld=os.environ["ACLOUD_REVIEW_MYSQLD"],mysql=os.environ["ACLOUD_REVIEW_MYSQL"]) as db:
    binaries=q.bin_dir.resolve()
    if q.previous_policy:
        assert not q.baseline
        binaries=Path(temp)
        for binary in ("acloud-iam-api","acloud-iam-policy","acloud-dns-server"):
            source=q.previous_policy if binary=="acloud-iam-policy" else q.bin_dir.resolve()/binary
            assert source.is_file(),source
            (binaries/binary).symlink_to(source.resolve())
    creds=console.fixture.bootstrap(db,admin_hash=console.fixture.fixture_argon2id(password))
    iam=db["iam"]
    iam.root(f"""USE `acloud-iam`;
        INSERT INTO scoped_scope VALUES ('{account}','system','account','compact-projects','Project search fixture'),
            ('{account}/default','{account}','project','default','Default');
        INSERT INTO scoped_workspace_number VALUES ('{number}','{account}'),('7739300000000001','{account}/default');
    """)
    for user in (viewer,subject):
        db["account"].root(f"""USE `acloud-account`;
            INSERT INTO scoped_user (id,name,password_hash) SELECT '{user}','Project search fixture',u.password_hash
              FROM scoped_user u JOIN scoped_user_login l ON l.user_id=u.id AND l.username='admin';
            INSERT INTO scoped_user_login VALUES ('{user}','{user}');""")
        iam.root(f"""USE `acloud-iam`; INSERT INTO scoped_user VALUES ('{user}','Fixture');
            INSERT INTO scoped_user_login VALUES ('{user}','{user}');
            INSERT INTO scoped_member VALUES ('{user}','{account}');
            INSERT INTO scoped_grant VALUES ('user','{user}','system/personal-self-service','system');""")
    sql=[]
    def granted(role,owner,statements,member):
        doc=json.dumps(dict(Version="2012-10-17",Statement=statements))
        return f"""INSERT INTO scoped_role VALUES ('{role}','{owner}','Fixture','0');
          INSERT INTO scoped_policy VALUES ('{role}','{owner}','Fixture','0','{doc}');
          INSERT INTO scoped_role_policy VALUES ('{role}','{role}');
          INSERT INTO scoped_grant VALUES ('user','{member}','{role}','{owner}');"""
    base=[dict(Effect="Allow",Action=["iam:ViewMemberPermissions","iam:GetUser","iam:GetAccount",
           "iam:ListRoles","iam:ListGroups","iam:ListPolicies"],Resource="*")]
    sql.append(granted(account+"/observer",account,base,viewer))
    for i in range(48):
        code=f"range-{i:02}"; scope=f"{account}/{code}"; ident=f"773930000000{i+100:04}"
        role=scope+("/tail-leaf" if i==47 else "/ordinary")
        project_arn=f"arn:acloud:iam::{number}:project/{ident}"
        rules=[dict(Effect="Allow",Action="iam:GetProject",Resource=project_arn)]
        noise=[f"arn:acloud:iam::{number}:project/{9000000000000000+i*512+j}" for j in range(q.terms)]
        rules.append(dict(Effect="Allow",Action="iam:GetProject",Resource=noise))
        if i==5:rules.append(dict(Effect="Deny",Action="iam:GetProject",Resource=project_arn))
        if i==8:rules.append(dict(Effect="Deny",Action="iam:GetProject",Resource=project_arn,
                   Condition={"StringEquals":{"aws:username":"${acloud:missing-test-value}"}}))
        if i==45:rules.append(dict(Effect="Deny",Action="iam:ListPolicies",Resource="*"))
        sql.append(f"""INSERT INTO scoped_scope VALUES ('{scope}','{account}','project','{code}','{code}');
            INSERT INTO scoped_workspace_number VALUES ('{ident}','{scope}');""")
        sql.append(granted(scope+"/viewer",scope,rules,viewer))
        sql.append(f"""INSERT INTO scoped_role VALUES ('{role}','{scope}','Fixture target',0);
            INSERT INTO scoped_grant VALUES ('user','{subject}','{role}','{scope}');""")
        group=scope+("/tail-leaf" if i==47 else "/sample-group")
        sql.append(f"""INSERT INTO scoped_group VALUES ('{group}','{scope}','Fixture user group');
            INSERT INTO scoped_group_member VALUES ('{group}','{subject}');""")
        if i in (45,46):
            tag="Private label" if i==45 else "Searchable label"
            sql.append(f"""INSERT INTO scoped_policy VALUES ('{scope}/label','{scope}','{tag}',0,
                '{{"Version":"2012-10-17","Statement":[{{"Effect":"Allow","Action":"iam:GetUser","Resource":"*"}}]}}');
                INSERT INTO scoped_role_policy VALUES ('{role}','{scope}/label');""")
    for i in range(0,len(sql),15):iam.root("USE `acloud-iam`;\n"+"\n".join(sql[i:i+15]))
    with console.serve(binaries,db,creds,q.out.resolve(),fixture_password=password,policy_proxy=relay.listen) as (ports,unavailable):
        _,headers=console.expect(console.request(ports["iam"],"/api/login",method="POST",
              payload={"username":viewer,"password":password}),{200},"fixture login")
        cookie=headers["set-cookie"].split(";",1)[0]
        route="/api/scoped/user-permissions-page"
        def page(collection,term):
            mark=len(relay.trace)
            status,body,_=console.request(ports["iam"],route,method="POST",cookie=cookie,payload={
                "user":subject,"scope":account,"collection":collection,"all_projects":True,"limit":15,"query":term})
            r=relay.trace[mark:]
            ids=[v["role" if collection=="roles" else "id"] for v in body.get("items",[])]
            result=dict(collection=collection,query=term,status=status,ids=ids,
               widths=[len(t[1]) for t in r],policy_http=len(r))
            print(json.dumps(result),flush=True)
            if status==503:assert set(body)=={"error"},body
            elif status==200:assert body["next_cursor"] is None,result
            return status,ids,result
        if q.previous_policy:
            old_status,old_rows,old_trace=page("roles","tail-leaf")
            assert old_status==503 and old_rows==[],old_trace
            assert relay.trace[-1][2]==400,relay.trace[-1]
            with unavailable("policy"):
                link=binaries/"acloud-iam-policy"
                link.unlink()
                link.symlink_to(q.bin_dir.resolve()/"acloud-iam-policy")
            assert page("roles","tail-leaf")[:2]==(200,[f"{account}/range-47/tail-leaf"])
        for collection in ("roles","groups"):
            cases=[
                ("tail-leaf",[f"{account}/range-47/tail-leaf"],200),
                ("no-matching-grants",[],200),("range-05",[],200),("range-08",[],503),
            ]
            if collection=="roles":
                cases += [("Searchable label",[f"{account}/range-46/ordinary"],200),("Private label",[],200)]
            for term,wanted,status in cases:
                got,ids,details=page(collection,term)
                if q.baseline:
                    assert got==503 and not ids,details
                else:
                    assert got==status and ids==wanted,details
            if not q.baseline:
                with unavailable("policy"):assert page(collection,"tail-leaf")[0]==503
                assert page(collection,"tail-leaf")[:2]==(200,[f"{account}/range-47/tail-leaf"])
        if not q.baseline:
            _,admin_headers=console.expect(console.request(
                ports["iam"],"/api/login",method="POST",
                payload={"username":"admin","password":password}),{200},"fixture administrator login")
            admin=admin_headers["set-cookie"].split(";",1)[0]
            project=f"{account}/range-47"
            for kind,ids in (("revoke",[]),("grant",[project+"/tail-leaf"])):
                current,_=console.expect(console.request(ports["iam"],"/api/session",cookie=admin),
                    {200},"fixture revision before role binding change")
                updated,_=console.expect(console.request(ports["iam"],"/api/scoped/changes",method="POST",
                    cookie=admin,payload={"expected_revision":current["revision"],"change":{
                        "kind":kind,"scope":project,"subject_kind":"user","subject":viewer,
                        "role":project+"/viewer"}}),{201},"fixture project role binding change")
                assert updated["revision"]==current["revision"]+1,updated
                console.wait_policy_revision(ports["policy"],updated["revision"])
                for collection in ("roles","groups"):
                    mark=len(relay.trace)
                    assert page(collection,"tail-leaf")[:2]==(200,ids)
                    assert all(row[0]==updated["revision"] for row in relay.trace[mark:]),relay.trace[mark:]
                print(json.dumps({"change":kind,"revision":updated["revision"],"same_session":True}),flush=True)
