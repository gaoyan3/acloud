"""Check existential Account product admission independently from system role listing."""
import argparse
import json
import os
import runpy
import secrets
from pathlib import Path
parser=argparse.ArgumentParser()
parser.add_argument("--bin-dir",type=Path,required=True)
parser.add_argument("--out",type=Path,required=True)
parser.add_argument("--mode",choices=("first","last","none","unknown-second","unknown-only","directory-deny"),required=True)
args=parser.parse_args()
helpers=runpy.run_path(str(Path(__file__).with_name("workspace-role-version-local.py").resolve()))
console,Relay=helpers["console"],helpers["Relay"]
actor="fixture-dense-account-product-reader"
password=secrets.token_urlsafe(24)
relay=Relay(trace_actor=actor)
n=160
args.out.mkdir(parents=True,exist_ok=True)
with console.fixture.servers(mysqld=os.environ["ACLOUD_REVIEW_MYSQLD"],mysql=os.environ["ACLOUD_REVIEW_MYSQL"]) as db:
    creds=console.fixture.bootstrap(db,admin_hash=console.fixture.fixture_argon2id(password))
    db["account"].root(f"""USE `acloud-account`;
        INSERT INTO scoped_user (id,name,password_hash) SELECT '{actor}','Cold account fixture',u.password_hash
          FROM scoped_user u JOIN scoped_user_login l ON l.user_id=u.id AND l.username='admin';
        INSERT INTO scoped_user_login VALUES ('{actor}','{actor}');
    """)
    iam=db["iam"]
    effect="Deny" if args.mode=="directory-deny" else "Allow"
    iam.root(f"""USE `acloud-iam`;
      INSERT INTO scoped_user VALUES ('{actor}','Cold account fixture');
      INSERT INTO scoped_user_login VALUES ('{actor}','{actor}');
      INSERT INTO scoped_grant VALUES ('user','{actor}','system/personal-self-service','system');
      INSERT INTO scoped_role VALUES ('system/product-directory-fixture','system','Fixture role list',0);
      INSERT INTO scoped_policy VALUES ('system/product-directory-fixture','system','Fixture role list',0,
         '{{"Version":"2012-10-17","Statement":[{{"Effect":"{effect}","Action":"iam:ListRoles","Resource":"*"}}]}}');
      INSERT INTO scoped_role_policy VALUES ('system/product-directory-fixture','system/product-directory-fixture');
      INSERT INTO scoped_grant VALUES ('user','{actor}','system/product-directory-fixture','system');
    """)
    chosen={"first":0,"last":n-1,"none":None,"unknown-second":n-1,"unknown-only":None,"directory-deny":0}[args.mode]
    sql=[]
    for i in range(n):
        slug=f"cold-scale-{i:03}"; scope="a/"+slug; p=scope+"/default"; num=773900000000+i*100; role=scope+"/query"
        target=f"arn:acloud:iam::{num}:account/{num}"
        rules=[{"Effect":"Allow","Action":"iam:ViewAccountConsole","Resource":f"arn:acloud:iam::{num+j}:account/{num+j}"}
               for j in range(1,33)]
        if i==chosen or (args.mode in ("unknown-second","unknown-only") and i==1):
            rules.append({"Effect":"Allow","Action":"iam:ViewAccountConsole","Resource":target})
        if args.mode=="last" and i==0:
            rules.extend({"Effect":effect,"Action":"iam:ViewAccountConsole","Resource":target}
                         for effect in ("Allow","Deny"))
        if args.mode in ("unknown-second","unknown-only") and i==1:
            rules.append({"Effect":"Deny","Action":"iam:ViewAccountConsole","Resource":target,
                         "Condition":{"StringEquals":{"aws:username":"${acloud:missing-test-value}"}}})
        doc=json.dumps({"Version":"2012-10-17","Statement":rules})
        sql.append(f"""INSERT INTO scoped_scope VALUES ('{scope}','system','account','{slug}','{slug}'),
             ('{p}','{scope}','project','default','Default project');
           INSERT INTO scoped_workspace_number VALUES ('{num}','{scope}'),('{num}0000','{p}');
           INSERT INTO scoped_member VALUES ('{actor}','{scope}');
           INSERT INTO scoped_role VALUES ('{role}','{scope}','Catalogue reader',0);
           INSERT INTO scoped_policy VALUES ('{role}','{scope}','Catalogue reader',0,'{doc}');
           INSERT INTO scoped_role_policy VALUES ('{role}','{role}');
           INSERT INTO scoped_grant VALUES ('user','{actor}','{role}','{scope}');""")
    for i in range(0,len(sql),16): iam.root("USE `acloud-iam`;\n"+"\n".join(sql[i:i+16]))
    with console.serve(args.bin_dir.resolve(),db,creds,args.out.resolve(),fixture_password=password,policy_proxy=relay.listen) as (ports,unavailable):
        _,headers=console.expect(console.request(ports["iam"],"/api/login",method="POST",
            payload={"username":actor,"password":password}),{200},"fixture login")
        cookie=headers["set-cookie"].split(";",1)[0]



        def read(endpoint,payload,expected):
            mark=len(relay.trace)
            status,response,_=console.request(ports["account"],"/api/account/"+endpoint,
                method="POST" if payload else "GET",cookie=cookie,payload=payload,intent="account-admin" if payload else None)
            trace=relay.trace[mark:]
            widths=[len(t[1]) for t in trace]
            print(json.dumps(dict(mode=args.mode,endpoint=endpoint,status=status,
                ids=[r["id"] for r in response.get("items",[])],widths=widths,
                policy_status=[t[2] for t in trace])),flush=True)
            assert status==expected,(status,response,widths)
            if expected!=200:assert set(response)=={"error"},response
            return response,widths
        # This actor has no GetAccount. Product admission is not permission
        # to pass the paired console summary gate or to read account data.
        read("summary",None,403)
        query={"limit":15,"query":"Fixture role list"}
        expected={"first":200,"last":200,"none":403,"unknown-second":200,"unknown-only":503,"directory-deny":403}[args.mode]
        directory,widths=read("system-role-directory-page",query,expected)
        if expected==200:
            assert [row["id"] for row in directory["items"]]==["system/product-directory-fixture"],directory
        expected_widths={"first":[1,9,1],"last":[1,9,153,1],"none":[1,9,153],"unknown-second":[1,9,153,1],
                         "unknown-only":[1,9,153],"directory-deny":[1,9,1]}
        assert widths==expected_widths[args.mode],widths
        if args.mode=="first":
            with unavailable("policy"):read("system-role-directory-page",query,503)
            recovered,_=read("system-role-directory-page",query,200)
            assert recovered==directory
