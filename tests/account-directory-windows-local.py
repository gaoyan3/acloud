"""Cross-check Account directory admission, search and pagination with 270 accounts."""
import argparse
import json
import os
import runpy
import secrets
import math
import statistics
import time
from pathlib import Path
parser=argparse.ArgumentParser()
parser.add_argument("--bin-dir",type=Path,required=True)
parser.add_argument("--out",type=Path,required=True)
parser.add_argument("--mode",choices=("first","last","none","unknown-second","paged","system"),required=True)
parser.add_argument("--benchmark-pairs",type=int,default=0,
                    help="Repeat verified first/terminal page pairs in paged mode (1–128).")
args=parser.parse_args()
if not 0<=args.benchmark_pairs<=128 or (args.benchmark_pairs and args.mode!="paged"):
    parser.error("--benchmark-pairs must be 0–128 and nonzero only with --mode paged")
helpers=runpy.run_path(str(Path(__file__).with_name("workspace-role-version-local.py").resolve()))
console,Relay=helpers["console"],helpers["Relay"]
actor="fixture-large-account-directory-reader"
password=secrets.token_urlsafe(24)
relay=Relay(trace_actor=actor)
n=270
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
    chosen={"first":{0},"last":{n-1},"none":set(),"unknown-second":{2},"paged":set(range(21)),"system":set(range(21))}[args.mode]
    if args.mode=="system":
        iam.root(f"""USE `acloud-iam`;
          INSERT INTO scoped_role VALUES ('system/fixture-directory-entry','system','Fixture entry',0);
          INSERT INTO scoped_policy VALUES ('system/fixture-directory-entry','system','Fixture entry',0,
            '{{"Version":"2012-10-17","Statement":[{{"Effect":"Allow","Action":"iam:ViewAccountConsole","Resource":"arn:acloud:iam:::workspace/system"}}]}}');
          INSERT INTO scoped_role_policy VALUES ('system/fixture-directory-entry','system/fixture-directory-entry');
          INSERT INTO scoped_grant VALUES ('user','{actor}','system/fixture-directory-entry','system');
        """)
    sql=[]
    for i in range(n):
        slug=f"cold-scale-{i:03}"; scope="a/"+slug; p=scope+"/default"; num=773900000000+i*100; role=scope+"/query"
        target=f"arn:acloud:iam::{num}:account/{num}"
        # Variable exact labels avoid a single identical shared program.
        rules=[{"Effect":"Allow","Action":"iam:GetAccount","Resource":f"arn:acloud:iam::{num+j}:account/{num+j}"}
               for j in range(1,33)]
        if i in chosen or (i==1 and args.mode=="unknown-second"):
            rules.append({"Effect":"Allow","Action":"iam:GetAccount","Resource":target})
        if i==0 and args.mode in ("last","unknown-second"):
            rules.extend({"Effect":effect,"Action":"iam:GetAccount","Resource":target}
                         for effect in ("Allow","Deny"))
        if i in chosen or (args.mode in ("none","unknown-second") and i==1) or (args.mode=="last" and i==0):
            rules.append({"Effect":"Allow","Action":"iam:ViewAccountConsole","Resource":target})
        if args.mode=="none" and i==0:
            rules.append({"Effect":"Allow","Action":"iam:GetAccount","Resource":target})
        if args.mode=="unknown-second" and i==1:
            rules.append({"Effect":"Deny","Action":"iam:GetAccount","Resource":target,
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

        def call(path,payload,expected,*,samples=None):
            mark=len(relay.trace)
            started=time.perf_counter()
            status,response,_=console.request(ports["account"],path,method="POST" if payload else "GET",
                cookie=cookie,payload=payload,intent="account-admin" if payload else None)
            elapsed_ms=(time.perf_counter()-started)*1000
            trace=relay.trace[mark:]
            widths=[len(t[1]) for t in trace]
            if samples is None:
                print(json.dumps(dict(mode=args.mode,path=path,query=(payload or {}).get("query"),status=status,
                    account_ids=[row["id"] for row in response.get("accounts",[])],authenticated=response.get("authenticated"),
                    widths=widths,policy_status=[t[2] for t in trace])),flush=True)
            else:
                assert all(t[2]==200 for t in trace),widths
                samples.append(elapsed_ms)
            assert status==expected,(status,response,widths)
            return response,widths

        directory="/api/account/accounts-page"
        expected={"first":200,"last":200,"none":403,"unknown-second":503,"paged":200,"system":200}[args.mode]
        def rows(reply):
            return [item["id"] for item in reply["accounts"]]
        wanted=[f"a/cold-scale-{i:03}" for i in sorted(chosen)]
        page,widths=call(directory,{"limit":15},expected)
        if expected!=200:
            assert set(page)=={"error"},page
            invalid,_=call(directory,{"limit":17},expected)
            assert set(invalid)=={"error"},invalid
            conditional,_=call(directory,{"limit":15,"query":"cold-scale-002"},expected)
            assert set(conditional)=={"error"},conditional
        else:
            assert rows(page)==wanted[:15],page
            assert bool(page["next_after"])==(len(wanted)>15),page
            if args.mode=="system":
                assert len(widths)==1,widths
            first=page["revision"]
            if len(wanted)>15:
                continuation={"limit":15,"after":page["next_after"],"revision":first}
                end,end_widths=call(directory,continuation,200)
                assert rows(end)==wanted[15:] and end["next_after"] is None,end
                if args.benchmark_pairs:
                    measurements={"first":[],"terminal":[]}
                    cases=(("first",{"limit":15},page,widths),
                           ("terminal",continuation,end,end_widths))
                    for _ in range(args.benchmark_pairs):
                        for label,payload,reference,expected_widths in cases:
                            repeated,seen=call(directory,payload,200,samples=measurements[label])
                            assert repeated==reference and seen==expected_widths,(label,seen,expected_widths)
                    summary=dict(accounts=n,visible=len(wanted),page_size=15,pairs=args.benchmark_pairs)
                    for label,_,_,observed_widths in cases:
                        ordered=sorted(measurements[label])
                        summary[label]=dict(median_ms=round(statistics.median(ordered),3),
                            p95_ms=round(ordered[math.ceil(len(ordered)*.95)-1],3),
                            policy_rpcs_per_page=len(observed_widths),policy_batch_widths=observed_widths)
                    (args.out/"account-directory-benchmark.json").write_text(json.dumps(summary,indent=2)+"\n")
                    print(json.dumps(summary),flush=True)
            exact,widths=call(directory,{"limit":15,"query":wanted[-1].removeprefix("a/")},200)
            assert rows(exact)==wanted[-1:] and exact["next_after"] is None,exact
            if args.mode=="system":
                assert len(widths)==1 and widths[0]<=4,widths
            missing,_=call(directory,{"limit":15,"query":"not-a-directory-fixture"},200)
            assert missing["accounts"]==[],missing
            if args.mode=="last":
                unmatched,_=call(directory,{"limit":15,"query":"cold-scale-000"},200)
                assert unmatched["accounts"]==[],unmatched
            call(directory,{"limit":17},400)
            call(directory,{"limit":15,"after":wanted[0],"revision":first-1},409)
            if args.mode=="first":
                with unavailable("policy"):call(directory,{"limit":15},503)
                recovered,_=call(directory,{"limit":15},200)
                assert recovered==page,(recovered,page)
