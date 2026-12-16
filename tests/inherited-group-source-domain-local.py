"""Exercise bounded inherited-source proofs with distinct group policy terms."""
import argparse
import hashlib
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
    for i in range(40):
        slug=f"inspection-cold-{i:03}"; scope="a/"+slug; project=scope+"/default"; number=773910000000+i*200
        target=f"arn:acloud:iam::{number}:account/{number}"
        # Distinct irrelevant terms should not enlarge a proof for the
        # account window being displayed.
        rules=[{"Effect":"Allow","Action":"iam:GetAccount","Resource":f"arn:acloud:iam::{number+j}:account/{number+j}"}
               for j in range(1,145 if args.mode=="dense" else 25)]
        rules.extend([{"Effect":"Allow","Action":"iam:GetAccount","Resource":target},
                      {"Effect":"Allow","Action":["iam:ViewMemberPermissions","iam:ListRoles","iam:ListGroups"],"Resource":"*"}])
        prefix=f"arn:acloud:iam::{number}:group/"
        exact_group=prefix+"fixture"
        noise=[prefix+hashlib.sha256(f"{i},{j}".encode()).hexdigest()[:10]
               for j in range(128 if args.mode=="dense" else 8)]
        rules.append({"Effect":"Allow","Action":"iam:GetGroup",
                      "Resource":noise if i==8 else [exact_group,*noise]})
        if i==7:
            rules.append({"Effect":"Deny","Action":"iam:GetGroup","Resource":prefix+"fixture-code"})
        if i==8:
            rules.append({"Effect":"Allow","Action":"iam:GetGroup","NotResource":prefix+"fixture-code"})
        if i==10 and args.mode=="unknown":
            rules.append({"Effect":"Deny","Action":"iam:GetGroup","Resource":exact_group,
                          "Condition":{"StringEquals":{"aws:username":"${acloud:missing-test-value}"}}})
        if args.mode=="unknown" and i in (12,13,14):
            uncertain="iam:GetAccount" if i==14 else "iam:ListRoles"
            rules.append({"Effect":"Deny","Action":uncertain,"Resource":"*",
                          "Condition":{"StringEquals":{"aws:username":"${acloud:missing-test-value}"}}})
            if i==12:
                rules.append({"Effect":"Deny","Action":"iam:GetGroup","Resource":"*"})
            if i==14:
                rules.append({"Effect":"Deny","Action":"iam:ListRoles","Resource":"*"})
        if args.mode=="unknown" and i==15:
            rules.append({"Effect":"Deny","Action":"iam:GetAccount","Resource":target})
            rules.append({"Effect":"Deny","Action":"iam:GetGroup","Resource":exact_group,
                          "Condition":{"StringEquals":{"aws:username":"${acloud:missing-test-value}"}}})
        if i==2:rules.append({"Effect":"Deny","Action":"iam:GetAccount","Resource":target})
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
        if i in (1,7,8):
            sql.append(f"INSERT INTO scoped_group_code VALUES ('{scope}/fixture','{scope}','fixture-code');")
        sql.append(f"""INSERT INTO scoped_role VALUES ('{scope}/inherited','{scope}','Fixture inherited {i:03}',0);
           INSERT INTO scoped_role_policy VALUES ('{scope}/inherited','{scope}/subject');
           INSERT INTO scoped_grant VALUES ('group','{scope}/fixture','{scope}/inherited','{scope}');""")
    for i in range(0,len(sql),12): iam.root("USE `acloud-iam`;\n"+"\n".join(sql[i:i+12]))
    iam.root(f"INSERT INTO `acloud-iam`.scoped_account_suspension VALUES ('{subject}','a/inspection-cold-005');")
    with console.serve(args.bin_dir.resolve(),db,creds,args.out.resolve(),fixture_password=password,policy_proxy=relay.listen) as (ports,unavailable):
        _,headers=console.expect(console.request(ports["iam"],"/api/login",method="POST",
            payload={"username":actor,"password":password}),{200},"fixture login")
        cookie=headers["set-cookie"].split(";",1)[0]



        def page(search,expected=200,**extra):
            mark=len(relay.trace)
            status,body,_=console.request(ports["account"],"/api/account/user-relations-page",method="POST",cookie=cookie,
                payload={"user":subject,"tab":"roles","page":{"limit":15,"query":search,**extra}},
                intent="account-admin")
            actual=relay.trace[mark:]
            widths=[len(t[1]) for t in actual]
            rows=[(item["id"],item["suspended"]) for item in body.get("items",[])]
            print(json.dumps(dict(query=search,status=status,rows=rows,widths=widths,
                policy_status=[t[2] for t in actual])),flush=True)
            assert status==expected,(body,widths)
            if expected!=200:assert set(body)=={"error"},body
            return body,rows,widths
        if args.mode=="unknown":
            page("inspection-cold-010/inherited",503)
            assert page("inspection-cold-011/inherited")[1]==[("a/inspection-cold-011/inherited",False)]
            # A hidden source never consumes its separate role collection
            # verdict. An unresolved source still fails closed when ListRoles denies.
            assert page("inspection-cold-012/inherited")[1]==[]
            page("inspection-cold-013/inherited",503)
            page("inspection-cold-014/inherited",503)
            # The previously denied account has no observable source.
            # Its group proof is not sent even when the document is unknown.
            _,rows,widths=page("inspection-cold-015/inherited")
            assert rows==[] and widths==[2,8],(rows,widths)
        else:
            wanted=[(f"a/inspection-cold-{n:03}/inherited",n==5) for n in range(40)
                    if n not in (0,2,6,7,8)]
            cursor=None
            for start in range(0,len(wanted),15):
                result,rows,_=page("Fixture inherited",cursor=cursor)
                assert rows==wanted[start:start+15],rows
                cursor=result["next_cursor"]
                assert bool(cursor)==(start+15<len(wanted)),cursor
            # A positively authorized legacy alias still qualifies.
            assert page("inspection-cold-001/inherited")[1]==[("a/inspection-cold-001/inherited",False)]
            assert page("inspection-cold-010/inherited")[1]==[("a/inspection-cold-010/inherited",False)]
            # Separate GetGroup Deny, alternate spelling Deny, or solely
            # NotResource Allow via the alternate spelling cannot disclose the source.
            for denied in (0,7,8):
                assert page(f"inspection-cold-{denied:03}/inherited")[1]==[]
            assert page("inspection-cold-010/inherited")[2]==[2,8,1]
            if args.mode=="dense":
                with unavailable("policy"):page("Fixture inherited",503)
                assert page("Fixture inherited")[1]==wanted[:15]
