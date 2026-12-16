"""Disposable read-only scale fixture for account inspection proofs."""
import argparse
import json
import os
import runpy
import secrets
from pathlib import Path
parser=argparse.ArgumentParser()
parser.add_argument("--bin-dir",type=Path,required=True)
parser.add_argument("--out",type=Path,required=True)
parser.add_argument("--mode",choices=("usual","dense","dense-subject","viewer-unknown"),required=True)
args=parser.parse_args()
helpers=runpy.run_path(str(Path(__file__).with_name("workspace-role-version-local.py").resolve()))
console,Relay=helpers["console"],helpers["Relay"]
actor="fixture-inspection-viewer"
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
               for j in range(1,97 if args.mode=="dense" else 25)]
        rules.extend([{"Effect":"Allow","Action":"iam:GetAccount","Resource":target},
                      {"Effect":"Allow","Action":"iam:ViewMemberPermissions","Resource":"*"}])
        if i==2:
            deny={"Effect":"Deny","Action":"iam:GetAccount","Resource":target}
            if args.mode=="viewer-unknown":
                deny["Condition"]={"StringEquals":{"aws:username":"${acloud:missing-test-value}"}}
            rules.append(deny)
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
           INSERT INTO scoped_grant VALUES ('user','{actor}','{scope}/audit','{scope}'),('user','{subject}','{scope}/subject','{scope}');""")
    for i in range(0,len(sql),12): iam.root("USE `acloud-iam`;\n"+"\n".join(sql[i:i+12]))
    iam.root(f"INSERT INTO `acloud-iam`.scoped_account_suspension VALUES ('{subject}','a/inspection-cold-005');")
    with console.serve(args.bin_dir.resolve(),db,creds,args.out.resolve(),fixture_password=password,policy_proxy=relay.listen) as (ports,unavailable):
        _,headers=console.expect(console.request(ports["iam"],"/api/login",method="POST",
            payload={"username":actor,"password":password}),{200},"fixture login")
        cookie=headers["set-cookie"].split(";",1)[0]

        def page(expected=200,**payload):
            mark=len(relay.trace)
            status,body,_=console.request(ports["account"],"/api/account/user-accounts-page",method="POST",cookie=cookie,
                payload={"user":subject,"page":{"limit":50,**payload}},intent="account-admin")
            trace=relay.trace[mark:]
            rows=[(item["id"],item["status"]) for item in body.get("accounts",[])]
            widths=[len(t[1]) for t in trace]
            print(json.dumps(dict(query=payload.get("query"),status=status,rows=rows,widths=widths,
                policy_status=[t[2] for t in trace])),flush=True)
            assert status==expected,(status,body,widths)
            if expected!=200:assert set(body)=={"error"},body
            return body,rows,widths

        if args.mode=="viewer-unknown":
            page(503)
            page(503,query="inspection-cold-002")
            assert page(query="inspection-cold-010")[1]==[("a/inspection-cold-010","account")]
        else:
            wanted=[(f"a/inspection-cold-{i:03}",{4:"restricted",5:"suspended"}.get(i,"account"))
                    for i in range(72) if i!=2]
            initial,rows,widths=page()
            assert rows==wanted[:50],rows
            assert initial["user"]["id"]==subject and initial["next_after"]==wanted[49][0],initial
            assert len(widths)==5,widths
            end,rows,widths=page(after=initial["next_after"],revision=initial["revision"])
            assert rows==wanted[50:] and end["next_after"] is None,end
            assert len(widths)==3,widths
            assert page(query="inspection-cold-010")[1]==[("a/inspection-cold-010","account")]
            assert page(query="inspection-cold-002")[1]==[]
            assert page(query="inspection-cold-004")[1]==[("a/inspection-cold-004","restricted")]
            assert page(query="inspection-cold-005")[1]==[("a/inspection-cold-005","suspended")]
            if args.mode=="dense":
                with unavailable("policy"):page(503)
                assert page()[0]==initial
