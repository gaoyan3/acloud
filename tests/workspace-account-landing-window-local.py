"""Real MySQL/Policy regression for ordered cold IAM and Kubernetes entry."""
import argparse
import json
import os
import runpy
import secrets
from pathlib import Path
parser=argparse.ArgumentParser()
parser.add_argument("--bin-dir",type=Path,required=True)
parser.add_argument("--out",type=Path,required=True)
parser.add_argument("--mode",choices=("first","second","last","none","unknown-second","project-only","picker","mixed-picker","mixed-unknown"),required=True)
args=parser.parse_args()
helpers=runpy.run_path(str(Path(__file__).with_name("workspace-role-version-local.py").resolve()))
console,Relay=helpers["console"],helpers["Relay"]
actor="fixture-cold-account-reader"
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
    iam.root(f"""USE `acloud-iam`;
      INSERT INTO scoped_user VALUES ('{actor}','Cold account fixture');
      INSERT INTO scoped_user_login VALUES ('{actor}','{actor}');
      INSERT INTO scoped_grant VALUES ('user','{actor}','system/personal-self-service','system');
    """)
    chosen={"first":0,"second":1,"last":n-1,"none":None,"unknown-second":2,"project-only":None,"picker":None,"mixed-picker":None,"mixed-unknown":None}[args.mode]
    picker_visible=(1,3,7,21,45,99,154,159)
    mixed=args.mode in ("mixed-picker","mixed-unknown")
    sql=[]
    for i in range(n):
        slug=f"cold-scale-{i:03}"; scope="a/"+slug; p=scope+"/default"; num=773900000000+i*100; role=scope+"/query"
        target=f"arn:acloud:iam::{num}:account/{num}"
        # Variable exact labels avoid a single identical shared program.
        rules=[{"Effect":"Allow","Action":"iam:GetAccount","Resource":f"arn:acloud:iam::{num+j}:account/{num+j}"}
               for j in range(1,33 if args.mode=="picker" or mixed else 25)]
        if (i==chosen or (i==1 and args.mode=="unknown-second")
                or ((args.mode=="picker" or mixed) and i in picker_visible)):
            rules.append({"Effect":"Allow","Action":"iam:GetAccount","Resource":target})
        if i==0 and args.mode!="first":
            rules.extend({"Effect":effect,"Action":"iam:GetAccount","Resource":target}
                         for effect in ("Allow","Deny"))
        if (args.mode=="project-only" or mixed) and i==0:
            rules.append({"Effect":"Allow","Action":"iam:GetProject",
                          "Resource":f"arn:acloud:iam::{num}:project/{num}0000"})
        if args.mode=="mixed-unknown" and i==1:
            rules.append({"Effect":"Deny","Action":"iam:GetAccount","Resource":target,
                          "Condition":{"StringEquals":{"aws:username":"${acloud:missing-test-value}"}}})
        if args.mode=="unknown-second" and i==1:
            rules.append({"Effect":"Deny","Action":"iam:GetAccount","Resource":target,
                          "Condition":{"StringEquals":{"aws:username":"${acloud:missing-test-value}"}}})
        doc=json.dumps({"Version":"2012-10-17","Statement":rules})
        display="Hidden workspace label" if mixed and i==0 else slug
        sql.append(f"""INSERT INTO scoped_scope VALUES ('{scope}','system','account','{slug}','{display}'),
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
        if args.mode=="picker":
            # The account directory's preexisting self-service permission
            # does not authorize either account details or hidden metadata.
            def page(query="",cursor=None):
                mark=len(relay.trace)
                status,response,_=console.request(ports["iam"],"/api/scoped/workspace-accounts-page",
                    method="POST",cookie=cookie,payload={"query":query,"cursor":cursor,"limit":3})
                assert status==200,(status,response)
                ids=[row["id"] for row in response["items"]]
                trace=relay.trace[mark:]
                widths=[len(row[1]) for row in trace]
                print(json.dumps(dict(query=query,ids=ids,widths=widths,next=bool(response["next_cursor"]))),
                      flush=True)
                return ids,response["next_cursor"],widths
            expected=[f"a/cold-scale-{i:03}" for i in picker_visible]
            cursor=None
            for start in range(0,len(expected),3):
                ids,cursor,widths=page(cursor=cursor)
                assert ids==expected[start:start+3],ids
                assert bool(cursor)==(start+3<len(expected)),cursor
                if start==0:
                    assert widths[:2]==[1,17],widths
            ids,cursor,widths=page("cold-scale-001")
            assert ids==expected[:1] and not cursor and widths==[1,2],(ids,cursor,widths)
            ids,cursor,widths=page("not-a-fixture-match")
            assert ids==[] and not cursor and widths==[1],(ids,cursor,widths)
            ids,cursor,widths=page("773900000000")
            assert ids==[] and not cursor,(ids,cursor,widths)
        if mixed:
            call=lambda payload:console.request(ports["iam"],"/api/scoped/workspace-choices-page",
                method="POST",cookie=cookie,payload={"limit":3,**payload})
            def page(payload,expected_status=200):
                mark=len(relay.trace)
                status,response,_=call(payload)
                assert status==expected_status,(status,response)
                if expected_status!=200:
                    assert set(response)=={"error"},response
                widths=[len(row[1]) for row in relay.trace[mark:]]
                print(json.dumps(dict(status=status,query=payload.get("query",""),
                    ids=[row["id"] for row in response.get("items",[])],widths=widths)),flush=True)
                return response,widths
            if args.mode=="mixed-unknown":
                _,widths=page({"query":"cold-scale-001"},503)
                assert max(widths)<=3,widths
            else:
                expected=["a/cold-scale-000","a/cold-scale-000/default"]+[f"a/cold-scale-{i:03}" for i in picker_visible]
                cursor=None
                for start in range(0,len(expected),3):
                    result,widths=page({"cursor":cursor})
                    items=result["items"]
                    assert [row["id"] for row in items]==expected[start:start+3],items
                    if start==0:
                        assert items[0]["name"]=="cold-scale-000" and not items[0]["public_id"] and not items[0]["arn"],items[0]
                        assert items[1]["parent_name"]=="cold-scale-000",items[1]
                    cursor=result["next_cursor"]
                    assert bool(cursor)==(start+3<len(expected)),cursor
                exact,widths=page({"query":"cold-scale-001"})
                assert [row["id"] for row in exact["items"]]==["a/cold-scale-001"] and max(widths)<=2,(exact,widths)
                hidden,_=page({"query":"Hidden workspace label"})
                assert hidden["items"]==[],hidden
                exact_child,_=page({"within":"a/cold-scale-000/default"})
                assert len(exact_child["items"])==1 and exact_child["items"][0]["parent_name"]=="cold-scale-000",exact_child
                with unavailable("policy"):
                    page({"query":"cold-scale-001"},503)
                recovered,_=page({"query":"cold-scale-001"})
                assert recovered==exact,(recovered,exact)
        for product in (() if args.mode=="picker" or mixed else ("iam","kubernetes")):
            mark=len(relay.trace)
            status,response,_=console.request(ports["iam"],"/api/scoped/workspace-context",method="POST",
                cookie=cookie,payload={"product":product})
            trace=relay.trace[mark:]
            selected=(response.get("selected") or {}).get("id")
            assert status==(503 if args.mode=="unknown-second" else 200),(status,response)
            expected=None if chosen is None else f"a/cold-scale-{chosen:03}"
            if args.mode=="unknown-second":
                expected=None
                assert set(response)=={"error"},response
            if args.mode=="project-only":
                expected="a/cold-scale-000/default"
            assert selected==expected,(status,response)
            if args.mode in ("second","unknown-second"):
                # One bounded account projection, not 160 account decisions.
                # A possible shared program is the extra slot.
                account_proof=[actions for _,actions,_,_ in trace
                               if len(actions)>1 and set(actions)=={"iam:GetAccount"}]
                assert len(account_proof)==1 and len(account_proof[0])<=9,trace
            if args.mode in ("last","none","project-only"):
                proofs=[actions for _,actions,_,_ in trace
                        if len(actions)>1 and set(actions)=={"iam:GetAccount"}]
                assert len(proofs)==2 and len(proofs[0])<=9 and len(proofs[1])<=153,trace
            print(json.dumps(dict(mode=args.mode,product=product,accounts=n,status=status,selected=selected,
                policy_rpcs=len(trace),widths=[len(t[1]) for t in trace],policy_status=[t[2] for t in trace],
                error=response.get("error"))),flush=True)
