#!/usr/bin/env python3
"""Regression for ordered account and mixed navigation through project grants."""
import argparse
import json
import os
from pathlib import Path
import runpy
import secrets
import shutil

helpers=runpy.run_path(str(Path(__file__).resolve().with_name("workspace-role-version-local.py")))
console,Relay=helpers["console"],helpers["Relay"]
f=console.fixture
MODES=("usual","second-witness","late-witness","no-witness","unknown-second","parent-unknown")


def verify_exact(ports,unavailable,relay,cookie,mode):
    p0,p1="a/default/p000","a/default/p001"
    expected={"usual":(200,200),"unknown-second":(200,503),"parent-unknown":(503,200)}[mode]

    def select(product,scope,role=None):
        start=len(relay.trace)
        status,data,_=console.request(ports["iam"],"/api/scoped/workspace-context",
            method="POST",cookie=cookie,payload={"product":product,"scope":scope,"role":role})
        return status,data,[trace[1] for trace in relay.trace[start:]]

    for product in ("iam","kubernetes"):
        for scope,wanted in zip((p0,p1),expected):
            status,data,actions=select(product,scope)
            assert status==wanted,(mode,product,scope,status,data)
            assert len(actions)==(3 if product=="iam" else 2),actions
            assert actions[0]==["iam:GetOwnSession","iam:ListOwnWorkspaces"],actions
            assert actions[-1]==["iam:GetProject","iam:GetAccount"],actions
            if status==503:
                assert set(data)=={"error"},data
            elif mode=="usual" and scope==p0:
                assert data["selected"]["id"]==scope and data["account"]["name"]=="default",data
                assert not any(data["account"].get(key) for key in ("public_id","arn","access")),data
            else:
                assert data["scope_unavailable"] and data["selected"] is None and "account" not in data,data
        if mode=="usual":
            for role in (p0+"/reader",p1+"/reader"):
                status,data,actions=select(product,p0,role)
                assert status==200 and data["selected"]["id"]==p0,data
                expected_role=role if role==p0+"/reader" else None
                assert (data["selected_role"] or {}).get("id")==expected_role,data
                assert data["role_unavailable"]==(expected_role is None),data
                assert actions[-1]==["iam:GetProject","iam:GetAccount"],actions
    with unavailable("policy"):
        status,data,_=select("kubernetes",p0)
        assert status==503 and set(data)=={"error"},(status,data)
    assert select("kubernetes",p0)[0]==expected[0]
    print(json.dumps({"picker":"exact","mode":mode,"statuses":expected}),flush=True)


def admin_policy_changes(ports,password):
    _,admin_headers=console.expect(console.request(ports["iam"],"/api/login",method="POST",
        payload={"username":"admin","password":password}),{200},"fixture admin")
    admin=admin_headers["set-cookie"].split(";")[0]
    rev=console.request(ports["iam"],"/api/session",cookie=admin)[1]["revision"]
    def change(data):
        nonlocal rev
        record,_=console.expect(console.request(ports["iam"],"/api/scoped/changes",method="POST",cookie=admin,
            payload={"expected_revision":rev,"change":data}),{201},data["kind"])
        rev=record["revision"]
        console.wait_policy_revision(ports["policy"],rev)
        return record
    return admin,change


def verify_self_admission(ports,relay,cookie,password,actor):
    _,change=admin_policy_changes(ports,password)
    modes={
        "both-allowed":(None,200,True),
        "list-denied":([("iam:ListOwnWorkspaces",False)],200,False),
        "list-indeterminate":([("iam:ListOwnWorkspaces",True)],503,False),
        "session-denied":([("iam:GetOwnSession",False)],403,False),
        "session-indeterminate":([("iam:GetOwnSession",True)],503,False),
        "session-denied-list-indeterminate":([("iam:GetOwnSession",False),("iam:ListOwnWorkspaces",True)],403,False),
    }
    for lane,(denies,wanted,admitted) in modes.items():
        binding=None
        if denies:
            statements=[]
            for action,unknown in denies:
                rule={"Effect":"Deny","Action":action,"Resource":"arn:acloud:iam:::user/*"}
                if unknown:
                    rule["Condition"]={"StringEquals":{"aws:username":"${acloud:missing-test-value}"}}
                statements.append(rule)
            policy=change({"kind":"policy","scope":"system","name":lane,
               "document_json":json.dumps({"Version":"2012-10-17","Statement":statements})})["id"]
            role=change({"kind":"role","scope":"system","name":lane,"policies":[policy]})["id"]
            binding={"scope":"system","role":role,"subject":actor,"subject_kind":"user"}
            change({"kind":"grant",**binding})
        start=len(relay.trace)
        home_status,home,_=console.request(ports["iam"],"/api/session",cookie=cookie)
        expected_home=wanted if lane.startswith("session-") else 200
        assert home_status==expected_home,(lane,home_status,home)
        assert [row[1] for row in relay.trace[start:]]==[["iam:GetOwnSession"]]
        if home_status==200:
            assert home["authenticated"] and home["session_view"]=="home-v1" and "selected" not in home,home
        else:
            assert set(home)=={"error"},home
        for product in ("iam","kubernetes"):
            start=len(relay.trace)
            got,info,_=console.request(ports["iam"],"/api/scoped/workspace-context",method="POST",cookie=cookie,
                payload={"product":product,"scope":"a/default/p000"})
            assert got==wanted,(lane,product,got,info)
            if wanted==200:
                assert info["authenticated"] and bool(info["selected"])==admitted,info
                if not admitted: assert info["scope_unavailable"],info
            else: assert set(info)=={"error"},info
            actions=[row[1] for row in relay.trace[start:]]
            assert actions[0]==["iam:GetOwnSession","iam:ListOwnWorkspaces"],actions
            assert len(actions)==((3 if product=="iam" else 2) if admitted else 1),actions
            print(json.dumps({"picker":"self-admission","lane":lane,"product":product,"status":got}),flush=True)
        if binding: change({"kind":"revoke",**binding})

def verify_kube_account(ports,unavailable,relay,cookie,password,actor):
    admin,change=admin_policy_changes(ports,password)
    payload={"product":"kubernetes","scope":"a/default"}
    admin_out,_=console.expect(console.request(ports["iam"],"/api/scoped/workspace-context",method="POST",cookie=admin,payload=payload),{200},"admin account landing")
    acct,default=admin_out["selected"]["arn"],admin_out["default_project"]["arn"]
    def stmt(action,resource,effect="Allow",unknown=False):
        out={"Effect":effect,"Action":action,"Resource":resource}
        if unknown: out["Condition"]={"StringEquals":{"aws:username":"${acloud:missing-test-value}"}}
        return out
    A,P=stmt("iam:GetAccount",acct),stmt("iam:GetProject",default)
    AD=stmt("iam:GetAccount",acct,"Deny")
    PD=stmt("iam:GetProject",default,"Deny")
    PU=stmt("iam:GetProject",default,"Deny",True)
    lanes={
       "metadata-and-default":([A,P],200,True,True),
       "metadata-hidden-default-readable":([A,AD,P],200,False,True),
       "metadata-visible-default-denied":([A,P,PD],200,True,False),
       "default-indeterminate":([A,P,PU],503,False,False),
        "earlier-project-indeterminate":(None,503,False,False),
        "only-navigation-witness":([],200,False,False),
    }
    for lane,(rules,status,direct,witness) in lanes.items():
        if lane=="earlier-project-indeterminate":
            change({"kind":"project","account":"a/default","name":"Earlier project","code":"aaa-before-default"})
            earlier,_=console.expect(console.request(ports["iam"],"/api/scoped/workspace-context",method="POST",cookie=admin,
                payload={"product":"kubernetes","scope":"a/default/aaa-before-default"}),{200},"earlier project")
            earlier_arn=earlier["selected"]["arn"]
            rules=[A,AD,P,stmt("iam:GetProject",earlier_arn),stmt("iam:GetProject",earlier_arn,"Deny",True)]
        binding=None
        if rules:
            policy=change({"kind":"policy","scope":"system","name":lane,"document_json":json.dumps(
                {"Version":"2012-10-17","Statement":rules})})["id"]
            role=change({"kind":"role","scope":"system","name":lane,"policies":[policy]})["id"]
            binding={"scope":"system","role":role,"subject":actor,"subject_kind":"user"}
            change({"kind":"grant",**binding})
        mark=len(relay.trace)
        got,info,_=console.request(ports["iam"],"/api/scoped/workspace-context",method="POST",cookie=cookie,payload=payload)
        assert got==status,(lane,got,info)
        if got==200:
            assert info["selected"]["id"]=="a/default" and info["selected"]["access"]==direct,info
            assert bool(info["selected"]["public_id"])==direct,info
            assert bool(info.get("default_project"))==witness,info
        else: assert set(info)=={"error"},info
        actions=[row[1] for row in relay.trace[mark:]]
        assert actions[:2]==[["iam:GetOwnSession","iam:ListOwnWorkspaces"],["iam:GetAccount","iam:GetProject"]],actions
        expected_calls={"metadata-and-default":2,"metadata-hidden-default-readable":3,"metadata-visible-default-denied":2,
                        "default-indeterminate":2,"earlier-project-indeterminate":3}
        if lane in expected_calls: assert len(actions)==expected_calls[lane],(lane,actions)
        print(json.dumps({"picker":"kube-account","lane":lane,"status":got,"policy":actions}),flush=True)

        # Omitting scope is not equivalent to explicit account navigation.
        # A readable child never promotes its hidden parent to the default.
        mark=len(relay.trace)
        cold_status,cold,_=console.request(ports["iam"],"/api/scoped/workspace-context",method="POST",
            cookie=cookie,payload={"product":"kubernetes"})
        expected_scope={
            "metadata-and-default":"a/default",
            "metadata-hidden-default-readable":"a/default/default",
            "metadata-visible-default-denied":"a/default",
            "only-navigation-witness":"a/default/p000",
        }.get(lane)
        assert cold_status==(200 if expected_scope else 503),(lane,cold_status,cold)
        if expected_scope:
            assert cold["selected"]["id"]==expected_scope,cold
            assert bool(cold.get("default_project"))==(lane=="metadata-and-default"),cold
            assert bool(cold["account"]["public_id"])==direct,cold
        else:
            assert set(cold)=={"error"},cold
        cold_actions=[row[1] for row in relay.trace[mark:]]
        if lane in ("metadata-and-default","metadata-visible-default-denied","default-indeterminate"):
            assert cold_actions==[["iam:GetOwnSession","iam:ListOwnWorkspaces"],["iam:GetAccount","iam:GetProject"]],cold_actions
        print(json.dumps({"picker":"kube-cold","lane":lane,"status":cold_status,"selected":expected_scope,
                          "policy_calls":len(cold_actions)}),flush=True)
        if binding: change({"kind":"revoke",**binding})
    with unavailable("policy"):
        status,data,_=console.request(ports["iam"],"/api/scoped/workspace-context",method="POST",cookie=cookie,payload=payload)
        assert status==503 and set(data)=={"error"},(status,data)
    status,data,_=console.request(ports["iam"],"/api/scoped/workspace-context",method="POST",cookie=cookie,payload=payload)
    assert status==200 and data["selected"]["id"]=="a/default" and not data["selected"]["access"],data

def run(bins,out,mode):
    n=160
    out.mkdir(parents=True,exist_ok=True)
    password=secrets.token_urlsafe(26)
    actor="audit-picker-only-reader"
    relay=Relay(trace_actor=actor)
    with f.servers(mysqld=os.environ["ACLOUD_REVIEW_MYSQLD"],mysql=os.environ["ACLOUD_REVIEW_MYSQL"]) as dbs:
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
            if (mode in ("usual","parent-unknown") and i==1) or (mode=="second-witness" and i!=1) or (mode=="late-witness" and i!=n-1) or mode=="no-witness":
                stmts+=[{"Effect":"Deny","Action":"iam:GetProject","Resource":"*"}]
            if mode=="unknown-second":
                if i==0:
                    stmts+=[{"Effect":"Deny","Action":"iam:GetProject","Resource":"*"}]
                if i==1:
                    stmts+=[{"Effect":"Deny","Action":"iam:GetProject","Resource":"*",
                             "Condition":{"StringEquals":{"aws:username":"${acloud:missing-test-value}"}}}]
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
        if mode=="usual":
            # A second parent with independent project proof. Both account
            # candidates must use one projection RPC, and continue by cursor.
            iam.root(f"""USE `acloud-iam`;
                INSERT INTO scoped_scope VALUES ('a/zz-picker','system','account','zz-picker','Restricted account label'),
                    ('a/zz-picker/default','a/zz-picker','project','default','Visible project');
                INSERT INTO scoped_workspace_number VALUES ('199900000000','a/zz-picker'),
                    ('1999000000000000','a/zz-picker/default');
                INSERT INTO scoped_member VALUES ('{actor}','a/zz-picker/default');
                INSERT INTO scoped_role VALUES ('a/zz-picker/default/read','a/zz-picker/default','Project reader',0);
                INSERT INTO scoped_policy VALUES ('a/zz-picker/default/read','a/zz-picker/default','Project read policy',0,
                    '{{"Version":"2012-10-17","Statement":[{{"Effect":"Allow","Action":"iam:GetProject","Resource":"*"}}]}}');
                INSERT INTO scoped_role_policy VALUES ('a/zz-picker/default/read','a/zz-picker/default/read');
                INSERT INTO scoped_grant VALUES ('user','{actor}','a/zz-picker/default/read','a/zz-picker/default');
            """)
        if mode=="parent-unknown":
            parent_doc=json.dumps({"Version":"2012-10-17","Statement":[
                {"Effect":"Allow","Action":"iam:GetAccount","Resource":"*"},
                {"Effect":"Deny","Action":"iam:GetAccount","Resource":"*",
                 "Condition":{"StringEquals":{"aws:username":"${acloud:missing-test-value}"}}},
            ]})
            iam.root(f"""USE `acloud-iam`;
                INSERT INTO scoped_member VALUES ('{actor}','a/default');
                INSERT INTO scoped_role VALUES ('a/default/unknown-label','a/default','Unknown label',0);
                INSERT INTO scoped_policy VALUES ('a/default/unknown-label','a/default','Unknown label',0,'{parent_doc}');
                INSERT INTO scoped_role_policy VALUES ('a/default/unknown-label','a/default/unknown-label');
                INSERT INTO scoped_grant VALUES ('user','{actor}','a/default/unknown-label','a/default');
            """)
        with console.serve(bins,dbs,creds,out,fixture_password=password,policy_proxy=relay.listen) as (ports,unavailable):
            request=console.request; expect=console.expect
            _,headers=expect(request(ports["iam"],"/api/login",method="POST",payload={"username":actor,"password":password}),{200},"fixture login")
            cookie=headers["set-cookie"].split(";")[0]
            if mode in ("usual","unknown-second","parent-unknown"):
                verify_exact(ports,unavailable,relay,cookie,mode)
            if mode=="parent-unknown":
                return

            def page(**payload):
                start=len(relay.trace)
                status,data,_=request(ports["iam"],"/api/scoped/workspace-accounts-page",
                                      method="POST",cookie=cookie,payload=payload)
                trace=relay.trace[start:]
                return status,data,[len(row[1]) for row in trace]
            status,data,widths=page(limit=1,query="a/default")
            expected_status=503 if mode=="unknown-second" else 200
            expected_ids=[] if mode in ("unknown-second","no-witness") else ["a/default"]
            assert status==expected_status and [row["id"] for row in data.get("items",[])]==expected_ids,(status,data)
            if expected_status==503:
                assert set(data)=={"error"},data
            for row in data.get("items",[]):
                assert row["name"]=="default" and not row.get("public_id") and not row.get("arn"),row
            assert widths==([1,1,3,128,33] if mode in ("late-witness","no-witness") else [1,1,3]),widths
            print(json.dumps({"mode":mode,"status":status,"items":expected_ids,"policy_batch_widths":widths}),flush=True)
            status,data,widths=page(limit=15,query="100000000000")
            assert status==200 and not data["items"] and widths==[1,1],(status,data,widths)
            def mixed(**payload):
                start=len(relay.trace)
                status,data,_=request(ports["iam"],"/api/scoped/workspace-choices-page",
                                      method="POST",cookie=cookie,payload=payload)
                return status,data,[len(row[1]) for row in relay.trace[start:]]

            opts={"within":"a/default","include_ancestors":True}
            status,data,widths=mixed(limit=15,**opts)
            want=[f"a/default/p{i:03}" for i in range(160) if
                  (mode=="usual" and i!=1) or (mode=="second-witness" and i==1)
                  or (mode=="late-witness" and i==159)]
            want=(["a/default"]+want)[:15] if want else []
            assert status==expected_status and [row["id"] for row in data.get("items",[])]==want,(status,data)
            if want:
                assert data["items"][0]["name"]=="default" and data["items"][0]["public_id"] is None,data
                assert all(row["parent_name"]=="default" for row in data["items"][1:]),data
            mixed_wide_widths={
                "usual":[1,1,22],
                "second-witness":[1,1,22,128,33,1],
                "late-witness":[1,1,22,128,33,1],
                "no-witness":[1,1,22,128,33,1],
                "unknown-second":[1,1,22],
            }
            assert widths==mixed_wide_widths[mode],(mode,widths)
            print(json.dumps({"picker":"mixed","mode":mode,"status":status,"items":want,
                              "policy_batch_widths":widths}),flush=True)

            if mode=="usual":
                status,start,widths=mixed(limit=1,**opts)
                assert status==200 and [row["id"] for row in start["items"]]==["a/default"],start
                assert widths==[1,1,15] and start["next_cursor"],(widths,start)
                status,mixed_next,_=mixed(limit=2,cursor=start["next_cursor"],**opts)
                assert status==200 and [row["id"] for row in mixed_next["items"]]==["a/default/p000","a/default/p002"],mixed_next
                status,private,_=mixed(limit=1,query="Restricted account label",within="a/zz-picker")
                assert status==200 and private["items"]==[] and private["next_cursor"] is None,private
                status,other,_=mixed(limit=2,within="a/zz-picker")
                assert status==200 and [row["id"] for row in other["items"]]==["a/zz-picker","a/zz-picker/default"],other
                assert other["items"][0]["name"]=="zz-picker" and other["items"][0]["public_id"] is None,other
                status,first,widths=page(limit=1)
                assert status==200 and [row["id"] for row in first["items"]]==["a/default"] and first["next_cursor"],first
                assert widths==[1,1,5],widths
                status,second,widths=page(limit=1,cursor=first["next_cursor"])
                assert status==200 and [row["id"] for row in second["items"]]==["a/zz-picker"],second
                assert second["next_cursor"] is None and not second["items"][0].get("public_id"),second
                with unavailable("policy"):
                    for read,payload in ((page,{"limit":1}),(mixed,{"limit":1,**opts})):
                        status,blocked,_=read(**payload)
                        assert status==503 and set(blocked)=={"error"},(status,blocked)
                status,recovered,_=page(limit=1)
                assert status==200 and recovered==first,recovered
                status,recovered,_=mixed(limit=1,**opts)
                assert status==200 and recovered==start,recovered
                verify_self_admission(ports,relay,cookie,password,actor)
                verify_kube_account(ports,unavailable,relay,cookie,password,actor)

def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--bin-dir",type=Path,required=True)
    parser.add_argument("--out",type=Path,required=True)
    parser.add_argument("--mode",choices=MODES)
    args=parser.parse_args()
    for key,tool in (("ACLOUD_REVIEW_MYSQLD","mysqld"),("ACLOUD_REVIEW_MYSQL","mysql")):
        if not os.environ.get(key):
            executable=shutil.which(tool)
            if executable is None: parser.error(f"{tool} is required")
            os.environ[key]=executable
    for mode in (args.mode,) if args.mode else MODES:
        run(args.bin_dir.resolve(),args.out.resolve()/mode,mode)


if __name__=="__main__":
    main()
