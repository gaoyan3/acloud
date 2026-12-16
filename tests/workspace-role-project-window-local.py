#!/usr/bin/env python3
"""Verify scope-window authorization for role pickers using disposable MySQL and real Policy.

Run with --bin-dir target/debug --out /tmp/acloud-picker-check.
"""
import argparse
import json
import os
from pathlib import Path
import runpy
import secrets
import shutil

HERE = Path(__file__).resolve().parent
helpers = runpy.run_path(str(HERE / "workspace-role-version-local.py"))
console, Relay = helpers["console"], helpers["Relay"]
f = console.fixture


def verify_landing(ports, unavailable, relay, cookie, mode, n):
    expected_id = {"usual":"a/default/p000","second-witness":"a/default/p001",
                   "late-witness":f"a/default/p{n-1:03}"}.get(mode)
    expected_status = 503 if mode.startswith("unknown-") else 200

    def context(product):
        return console.request(ports["iam"],"/api/scoped/workspace-context",
                               method="POST",cookie=cookie,payload={"product":product})

    for product in ("iam","kubernetes"):
        offset=len(relay.trace)
        status, data, _=context(product)
        assert status==expected_status,(mode,product,status,data)
        selected=data.get("selected")
        assert (selected and selected.get("id"))==expected_id,(mode,product,selected)
        if expected_status==503: assert set(data)=={"error"},data
        widths=[len(trace[1]) for trace in relay.trace[offset:]]
        if mode=="usual":
            assert widths==[1]*(5 if product=="iam" else 4),(product,widths)
        if mode=="second-witness":
            assert widths==([1,1,1,1,2,1] if product=="iam" else [1,1,1,2,1]),(product,widths)
        if mode=="unknown-second":
            assert widths==([1,1,1,1,2] if product=="iam" else [1,1,1,2]),(product,widths)
        print(json.dumps({"mode":mode,"product":product,"selected":expected_id,
                          "status":status,"per_rpc_actions":widths}),flush=True)
    with unavailable("policy"):
        status,data,_=context("iam")
        assert status==503 and set(data)=={"error"},(status,data)
    assert context("iam")[0]==expected_status


def run(bins, out, mysqld, mysql, mode):
    n = 160
    expected = {"no-witness":403,"unknown-first":503}.get(mode,200)
    out.mkdir(parents=True,exist_ok=True)
    password=secrets.token_urlsafe(26)
    actor="audit-picker-only-reader"
    relay=Relay(trace_actor=actor)
    with f.servers(mysqld=mysqld,mysql=mysql) as dbs:
        creds=f.bootstrap(dbs,admin_hash=f.fixture_argon2id(password))
        dbs["account"].root(f"""USE `acloud-account`;
            INSERT INTO scoped_user (id,name,password_hash)
             SELECT '{actor}','Picker-only synthetic reader',u.password_hash FROM scoped_user u
              JOIN scoped_user_login l ON l.user_id=u.id AND l.username='admin';
            INSERT INTO scoped_user_login VALUES ('{actor}','{actor}');
        """)
        iam=dbs["iam"]
        iam.root(f"""USE `acloud-iam`;
           INSERT INTO scoped_user VALUES ('{actor}','Picker-only synthetic reader');
           INSERT INTO scoped_user_login VALUES ('{actor}','{actor}');
           INSERT INTO scoped_grant VALUES ('user','{actor}','system/personal-self-service','system');
        """)
        rows=[]
        for i in range(n):
            k=f"p{i:03}"; scope=f"a/default/{k}"; role=f"{scope}/reader"; number=f"188900000000{i:04}"
            stmts=[{"Effect":"Allow","Action":"iam:GetProject","Resource":"*",
                    "Condition":{"StringEquals":{"acloud:workspaceproject":number}}}]
            denied=((mode=="usual" and i==1) or (mode=="late-witness" and i!=n-1)
                    or (mode=="second-witness" and i!=1) or (mode=="unknown-second" and i==0)
                    or mode=="no-witness")
            if denied:
                stmts+=[{"Effect":"Deny","Action":"iam:GetProject","Resource":"*"}]
            if (mode=="unknown-first" and i==0) or (mode=="unknown-second" and i==1):
                stmts.append({"Effect":"Deny","Action":"iam:GetProject","Resource":"*",
                              "Condition":{"StringEquals":{"aws:username":"${acloud:missing-test-value}"}}})
            doc=json.dumps({"Version":"2012-10-17","Statement":stmts})
            rows.extend([
                f"INSERT INTO scoped_scope VALUES ('{scope}','a/default','project','{k}','Picker Scope {i:03}');",
                f"INSERT INTO scoped_workspace_number VALUES ('{number}','{scope}');",
                f"INSERT INTO scoped_member VALUES ('{actor}','{scope}');",
                f"INSERT INTO scoped_role VALUES ('{role}','{scope}','Picker Role {i:03}',0);",
                f"INSERT INTO scoped_policy VALUES ('{role}','{scope}','Picker Policy {i:03}',0,'{doc}');",
                f"INSERT INTO scoped_role_policy VALUES ('{role}','{role}');",
                f"INSERT INTO scoped_grant VALUES ('user','{actor}','{role}','{scope}');",
            ])
        for start in range(0,len(rows),100):
            iam.root("USE `acloud-iam`; "+"\n".join(rows[start:start+100]))
        with console.serve(bins,dbs,creds,out,fixture_password=password,policy_proxy=relay.listen) as (ports,unavailable):
            request=console.request; expect=console.expect
            _,headers=expect(request(ports["iam"],"/api/login",method="POST",payload={"username":actor,"password":password}),{200},"fixture login")
            cookie=headers["set-cookie"].split(";")[0]
            verify_landing(ports,unavailable,relay,cookie,mode,n)
            if mode in {"second-witness","unknown-second"}:
                return
            last=f"a/default/p{n-1:03}/reader"
            queries=[("first",{},1),("wide",{},15),("missing",{"query":"No matching role"},15),
                     ("late",{"query":f"Picker Role {n-1:03}"},15),("denied",{"query":"Picker Role 001"},15),
                     ("restore",{"selected_role":last},15),
                     ("restore-missing",{"selected_role":last,"query":"No matching role"},15),
                     ("restore-denied",{"selected_role":"a/default/p001/reader","query":"No matching role"},15)]
            request_page=lambda payload:request(ports["iam"],"/api/scoped/workspace-roles-page",method="POST",
                 cookie=cookie,payload=payload)
            base={"account":"a/default","scope":"a/default","limit":15}
            rows_seen=[]
            cursor=None
            for name,extra,limit in queries:
                mark=len(relay.trace)
                status,data,_=request_page(base|{"limit":limit}|extra)
                assert status==expected,(mode,name,status,data)
                rows=data.get("items",[]) if isinstance(data,dict) else []
                ids=[r["id"] for r in rows]
                selected=data.get("selected_role")
                if expected!=200: assert set(data)=={"error"},data
                if status==200 and name in {"missing","denied","restore-missing","restore-denied"}: assert not rows,(name,rows)
                if status==200 and name=="first": assert ids==(["a/default/p000/reader"] if mode=="usual" else [last]),rows
                if status==200 and name in {"restore","restore-missing"}: assert selected and selected["id"]==last,data
                if name=="restore-denied": assert selected is None,data
                if name=="wide" and status==200:
                    rows_seen=ids
                    cursor=data["next_cursor"]
                traces=relay.trace[mark:]
                assert all("iam:GetRole" not in trace[1] for trace in traces),traces
                if mode=="usual" and name in {"first","missing","denied","restore-denied"}:
                    assert [len(trace[1]) for trace in traces]==[1,1,17],(name,traces)
                if mode=="usual" and name=="wide":
                    assert len(rows)==15 and len(traces)<=4 and sum(len(t[1]) for t in traces)<=36,(rows,traces)
                    assert "a/default/p001/reader" not in ids,ids
                if mode=="late-witness":
                    assert all(row in {last,"system/personal-self-service"} for row in ids),ids
                    assert len(traces)<=5,(name,traces)
                print(json.dumps({"label":name,"projects":n,"status":status,"rows":len(rows),"ids":ids,"selected":selected and selected["id"],
                     "policy_rpcs":len(traces),"per_rpc_actions":[len(t[1]) for t in traces],
                     "upstream_status":[t[2] for t in traces],"error":data.get("error") if status!=200 and isinstance(data,dict) else None}),flush=True)
            if cursor:
                status,data,_=request_page(base|{"cursor":cursor})
                assert status==200 and data["items"] and set(rows_seen).isdisjoint(r["id"] for r in data["items"])
            with unavailable("policy"):
                status,data,_=request_page(base)
                assert status==503 and "items" not in data,(status,data)
            assert request_page(base)[0]==expected
            print("Independent admission, continuation and same-session outage recovery verified",flush=True)


def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--bin-dir",type=Path,required=True)
    parser.add_argument("--out",type=Path,required=True)
    parser.add_argument("--mysqld",default=os.environ.get("ACLOUD_REVIEW_MYSQLD") or shutil.which("mysqld"))
    parser.add_argument("--mysql",default=os.environ.get("ACLOUD_REVIEW_MYSQL") or shutil.which("mysql"))
    args=parser.parse_args()
    if not args.mysqld or not args.mysql:
        parser.error("MySQL 8.4 server and client are required")
    for mode in ("usual","late-witness","no-witness","unknown-first","second-witness","unknown-second"):
        run(args.bin_dir.resolve(),args.out.resolve()/mode,args.mysqld,args.mysql,mode)


if __name__=="__main__":
    main()
