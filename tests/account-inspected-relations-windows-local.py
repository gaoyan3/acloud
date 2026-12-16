"""Verify Account personal-user role and group tab projections against real Policy."""
import argparse
import json
import os
import runpy
import secrets
from pathlib import Path
parser=argparse.ArgumentParser()
parser.add_argument("--bin-dir",type=Path,required=True)
parser.add_argument("--out",type=Path,required=True)
parser.add_argument("--mode",choices=("usual","dense","unknown"),required=True)
args=parser.parse_args()
helpers=runpy.run_path(str(Path(__file__).with_name("workspace-role-version-local.py").resolve()))
console,Relay=helpers["console"],helpers["Relay"]
actor="fixture-user-relations-viewer"
subject="fixture-inspection-subject"
password=secrets.token_urlsafe(24)
relay=Relay(trace_actor=actor)
args.out.mkdir(parents=True,exist_ok=True)
with console.fixture.servers(mysqld=os.environ["ACLOUD_REVIEW_MYSQLD"],mysql=os.environ["ACLOUD_REVIEW_MYSQL"]) as db:
    creds=console.fixture.bootstrap(db,admin_hash=console.fixture.fixture_argon2id(password))
    for name in (actor,subject):
        db["account"].root(f"""USE `acloud-account`;
            INSERT INTO scoped_user (id,name,password_hash) SELECT '{name}','Inspection fixture',u.password_hash
              FROM scoped_user u JOIN scoped_user_login l ON l.user_id=u.id AND l.username='admin';
            INSERT INTO scoped_user_login VALUES ('{name}','{name}');
        """)
    iam=db["iam"]
    iam.root(f"""USE `acloud-iam`;
      INSERT INTO scoped_user VALUES ('{actor}','Inspection viewer'),('{subject}','Inspection subject');
      INSERT INTO scoped_user_login VALUES ('{actor}','{actor}'),('{subject}','{subject}');
      INSERT INTO scoped_grant VALUES ('user','{actor}','system/personal-self-service','system');
      INSERT INTO scoped_role VALUES ('system/fixture-inspection-directory','system','Fixture user directory',0);
      INSERT INTO scoped_policy VALUES ('system/fixture-inspection-directory','system','Fixture user directory',0,
        '{{"Version":"2012-10-17","Statement":[{{"Effect":"Allow","Action":["iam:ListPersonalUsers","iam:GetUser"],"Resource":"*"}}]}}');
      INSERT INTO scoped_role_policy VALUES ('system/fixture-inspection-directory','system/fixture-inspection-directory');
      INSERT INTO scoped_grant VALUES ('user','{actor}','system/fixture-inspection-directory','system');
    """)
    sql=[]
    for i in range(72):
        slug=f"inspection-cold-{i:03}"; scope="a/"+slug; project=scope+"/default"; number=773910000000+i*200
        target=f"arn:acloud:iam::{number}:account/{number}"
        # Distinct irrelevant terms should not enlarge a proof for the
        # account window being displayed.
        rules=[{"Effect":"Allow","Action":"iam:GetAccount","Resource":f"arn:acloud:iam::{number+j}:account/{number+j}"}
               for j in range(1,145 if args.mode=="dense" else 25)]
        rules.extend([{"Effect":"Allow","Action":"iam:GetAccount","Resource":target},
                      {"Effect":"Allow","Action":["iam:ViewMemberPermissions","iam:ListRoles","iam:ListGroups","iam:GetGroup"],"Resource":"*"}])
        if i==2:
            deny={"Effect":"Deny","Action":"iam:GetAccount","Resource":target}
            if args.mode=="unknown":
                deny["Condition"]={"StringEquals":{"aws:username":"${acloud:missing-test-value}"}}
            rules.append(deny)
        if i in (0,3,6):
            rules.append({"Effect":"Deny","Action":{0:"iam:GetGroup",3:"iam:ListGroups",6:"iam:ListRoles"}[i],"Resource":"*"})
        document=json.dumps({"Version":"2012-10-17","Statement":rules})
        subject_rules=[{"Effect":"Allow","Action":"iam:GetAccount","Resource":"*"}]
        if args.mode=="dense-subject":
            subject_rules=[{"Effect":"Allow","Action":"iam:GetAccount",
                           "Resource":f"arn:acloud:iam::{number+j}:account/{number+j}"} for j in range(97)]
        if i==4:
            subject_rules.append({"Effect":"Deny","Action":"iam:GetAccount","Resource":target})
        subject_document=json.dumps({"Version":"2012-10-17","Statement":subject_rules})
        sql.append(f"""INSERT INTO scoped_scope VALUES ('{scope}','system','account','{slug}','{slug}'),
             ('{project}','{scope}','project','default','Default project');
           INSERT INTO scoped_workspace_number VALUES ('{number}','{scope}'),('{number}0000','{project}');
           INSERT INTO scoped_member VALUES ('{actor}','{scope}'),('{subject}','{scope}');
           INSERT INTO scoped_role VALUES ('{scope}/audit','{scope}','Inspection viewer',0),
               ('{scope}/subject','{scope}','Inspection subject',0);
           INSERT INTO scoped_policy VALUES ('{scope}/audit','{scope}','Inspection viewer',0,'{document}'),
               ('{scope}/subject','{scope}','Inspection subject',0,'{subject_document}');
           INSERT INTO scoped_role_policy VALUES ('{scope}/audit','{scope}/audit'),('{scope}/subject','{scope}/subject');
           INSERT INTO scoped_grant VALUES ('user','{actor}','{scope}/audit','{scope}'),('user','{subject}','{scope}/subject','{scope}');
           INSERT INTO scoped_group VALUES ('{scope}/fixture','{scope}','Fixture group {i:03}');
           INSERT INTO scoped_group_member VALUES ('{scope}/fixture','{subject}');""")
        if i in (0,1):
            sql.append(f"""INSERT INTO scoped_role VALUES ('{scope}/inherited','{scope}','Fixture inherited {i:03}',0);
               INSERT INTO scoped_role_policy VALUES ('{scope}/inherited','{scope}/subject');
               INSERT INTO scoped_grant VALUES ('group','{scope}/fixture','{scope}/inherited','{scope}');""")
    for i in range(0,len(sql),12): iam.root("USE `acloud-iam`;\n"+"\n".join(sql[i:i+12]))
    iam.root(f"INSERT INTO `acloud-iam`.scoped_account_suspension VALUES ('{subject}','a/inspection-cold-005');")
    with console.serve(args.bin_dir.resolve(),db,creds,args.out.resolve(),fixture_password=password,policy_proxy=relay.listen) as (ports,unavailable):
        _,headers=console.expect(console.request(ports["iam"],"/api/login",method="POST",
            payload={"username":actor,"password":password}),{200},"fixture login")
        cookie=headers["set-cookie"].split(";",1)[0]


        def page(tab,expected=200,**payload):
            mark=len(relay.trace)
            status,body,_=console.request(ports["account"],"/api/account/user-relations-page",method="POST",cookie=cookie,
                payload={"user":subject,"tab":tab,"page":{"limit":50,**payload}},intent="account-admin")
            trace=relay.trace[mark:]
            widths=[len(t[1]) for t in trace]
            rows=[(item["id"],item.get("source"),item["suspended"]) for item in body.get("items",[])]
            print(json.dumps(dict(tab=tab,query=payload.get("query"),status=status,rows=rows,widths=widths,
                policy_status=[t[2] for t in trace])),flush=True)
            assert status==expected,(status,body,widths)
            if expected!=200:assert set(body)=={"error"},body
            return body,rows,widths
        for tab,suffix,local_deny in (("roles","subject",6),("groups","fixture",3)):
            if args.mode=="unknown":
                page(tab,503)
                page(tab,503,query=f"inspection-cold-002/{suffix}")
                assert page(tab,query=f"inspection-cold-010/{suffix}")[1]==[(f"a/inspection-cold-010/{suffix}","user" if tab=="roles" else None,False)]
                continue
            wanted=[(f"a/inspection-cold-{n:03}/{suffix}","user" if tab=="roles" else None,n==5)
                    for n in range(72) if n not in (2,local_deny)]
            if tab=="roles":
                # Only the second inherited source is readable. The first
                # group can appear in ListGroups but its GetGroup is denied.
                wanted.append(("a/inspection-cold-001/inherited","group",False))
            initial,rows,widths=page(tab)
            assert rows==wanted[:50] and initial["next_cursor"],rows
            assert widths==[2,132,88],widths
            end,rows,widths=page(tab,cursor=initial["next_cursor"])
            assert rows==wanted[50:] and end["next_cursor"] is None,(rows,end)
            assert widths==([2,9,92,2] if tab=="roles" else [2,84]),widths
            assert page(tab,query=f"inspection-cold-010/{suffix}")[1]==[(f"a/inspection-cold-010/{suffix}","user" if tab=="roles" else None,False)]
            for denied in (2,local_deny):
                assert page(tab,query=f"inspection-cold-{denied:03}/{suffix}")[1]==[]
            if args.mode=="dense":
                with unavailable("policy"):page(tab,503)
                assert page(tab)[0]==initial
