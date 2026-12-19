#!/usr/bin/env python3
"""End-to-end for the direct development deployment entry and homepage."""
import contextlib
import json
import os
from pathlib import Path
import secrets
import shutil
import socket
import subprocess
import sys
import tempfile
import time
import urllib.request

import pymysql

from httproute_fixture import local_gateway
from console_split_fixture import setup, product_env, service_tokens, add_identity_fixture

repo=Path(__file__).resolve().parents[1]
api=Path(sys.argv[1]).resolve()
out=Path(sys.argv[2]).resolve()
out.mkdir(parents=True,exist_ok=True)

allocated_ports=set()

def port():
    # Closing a probe lets the OS select its port again before the first
    # fixture listener starts. Never assign that port to a second service.
    for _ in range(100):
        with socket.socket() as s:
            s.bind(("127.0.0.1",0))
            chosen=s.getsockname()[1]
        if chosen not in allocated_ports:
            allocated_ports.add(chosen)
            return chosen
    raise RuntimeError("could not allocate a distinct loopback fixture port")

def wait(check):
    for _ in range(200):
        try:
            return check()
        except (OSError,pymysql.MySQLError): time.sleep(.06)
    raise RuntimeError("local fixture failed to become ready")

with tempfile.TemporaryDirectory(prefix="acloud-products-") as d,contextlib.ExitStack() as stack:
    tmp=Path(d)
    logs=[]
    def spawn(cmd,env,cwd=None,label="run"):
        log=stack.enter_context((tmp/(label+".log")).open("w+"))
        logs.append((label,log))
        child=subprocess.Popen(cmd,env=env,stdout=log,stderr=log,cwd=cwd)
        def stop():
            if child.poll() is None:
                child.terminate()
                try: child.wait(timeout=8)
                except subprocess.TimeoutExpired: child.kill();child.wait()
        stack.callback(stop)
        return child
    dns_capacity=int(os.environ.get("ACLOUD_TEST_DNS_LIMITED_CAPACITY","0"))
    dns_mixed=os.environ.get("ACLOUD_TEST_DNS_CAPACITY_MIXED")=="1"
    if mysql_image := os.environ.get("ACLOUD_TEST_MYSQL_IMAGE"):
        from importlib.util import module_from_spec, spec_from_file_location
        spec=spec_from_file_location("browser_database",repo/"tests/four-service-isolation-local.py")
        database=module_from_spec(spec)
        spec.loader.exec_module(database)
        node=stack.enter_context(database.docker_servers(mysql_image, capture_statement_text=bool(dns_capacity)))["iam"]
        mysql_port,root_password=node.port,node.password
        allocated_ports.add(mysql_port)
    else:
        mysql_port,root_password=port(),""
        datadir=tmp/"mysql";datadir.mkdir()
        mysql_exe=os.environ.get("ACLOUD_REVIEW_MYSQLD") or shutil.which("mysqld")
        if not mysql_exe: raise RuntimeError("set ACLOUD_REVIEW_MYSQLD")
        m=[mysql_exe,"--no-defaults",f"--datadir={datadir}"]
        for suffix,flag in (("BASE","basedir"),("MESSAGES","lc-messages-dir")):
            if os.environ.get("ACLOUD_REVIEW_MYSQL_"+suffix):
                m.append("--"+flag+"="+os.environ["ACLOUD_REVIEW_MYSQL_"+suffix])
        m_env=dict(os.environ)
        if os.environ.get("ACLOUD_REVIEW_MYSQL_LIBS"):m_env["LD_LIBRARY_PATH"]=os.environ["ACLOUD_REVIEW_MYSQL_LIBS"]
        data=subprocess.run(m+["--initialize-insecure"],env=m_env,stdout=subprocess.DEVNULL,stderr=subprocess.PIPE)
        if data.returncode:raise RuntimeError(data.stderr.decode())
        if dns_capacity:
            m.append("--performance-schema-max-sql-text-length=4096")
        spawn(m+["--bind-address=127.0.0.1",f"--port={mysql_port}","--socket=","--secure-file-priv=NULL",
            "--mysqlx=OFF",f"--pid-file={tmp/'mysql.pid'}"],m_env,label="mysql")
    api_port,iam_port,iam_static_port,kube_static_port,kube_api_port,account_static_port,account_api_port=[port() for _ in range(7)]
    def connect_root(**kwargs):
        return pymysql.connect(host="127.0.0.1",port=mysql_port,user="root",password=root_password,**kwargs)

    try:
        seeded=os.environ.get("ACLOUD_TEST_ACCESS_BOOTSTRAP")=="1"
        test_db="acloud-iam"
        pw=secrets.token_urlsafe(24)
        with wait(lambda:connect_root(ssl_disabled=True,autocommit=True)) as db,db.cursor() as sql:
            passwords=setup(sql,"admin" if seeded else "gaoyan",pw,bootstrap=seeded)
            # The ordinary projection never has the Account credential column.
            sql.execute("SHOW COLUMNS FROM scoped_user")
            assert "password_hash" not in {row[0] for row in sql.fetchall()}
        iam=f"http://acloud-unlisted-{iam_port}.localhost:{iam_port}"
        backend=f"http://127.0.0.1:{api_port}"
        env=product_env({**os.environ,"POLICY_MYSQL_HOST":"127.0.0.1","POLICY_MYSQL_PORT":str(mysql_port)},passwords,"iam")
        env.pop("POLICY_MYSQL_SOCKET",None)
        iam_readiness=os.environ.get("ACLOUD_TEST_IAM_READINESS")=="1"
        iam_traffic_drain=os.environ.get("ACLOUD_TEST_IAM_TRAFFIC_DRAIN")=="1"
        readiness_fixture=None
        if iam_readiness:
            import runpy
            readiness_fixture=runpy.run_path(str(repo/"tests/iam-replica-baseline-fixture.py"))
            mysql_hop,db_online=stack.enter_context(readiness_fixture["loopback_gate"](mysql_port))
            allocated_ports.add(mysql_hop)
            env["POLICY_MYSQL_PORT"]=str(mysql_hop)
        dns_http=port()
        env.update(ACLOUD_ACCOUNT_ORIGIN=f"http://127.0.0.1:{account_api_port}",
                   ACLOUD_DNS_ORIGIN=f"http://127.0.0.1:{dns_http}",
                   ACLOUD_KUBE_ORIGIN=f"http://127.0.0.1:{kube_api_port}")
        import yaml
        row=next(x for x in yaml.safe_load_all((repo/"deploy/k3s/server/acloud-iam-server.yaml").read_text()) if (x or {}).get("metadata",{}).get("name")=="acloud-iam-console-seed")
        registry=tmp/"actions.jsonl";registry.write_text(row["data"]["initial.jsonl"])
        if seeded and os.environ.get("ACLOUD_TEST_DNS")=="1":
            action_registry=json.loads(registry.read_text())
            action_registry["actions"]["dns:FixtureFutureRead"]=action_registry["actions"]["docs:Get"]
            registry.write_text(json.dumps(action_registry)+"\n")
        kube_dist=Path(os.environ.get("ACLOUD_LATEST_EMBEDDED_BUILD",str(repo/"web/acloud-kubernetes/dist"))).resolve()
        assert (kube_dist/"index.html").exists()
        edge_port=port()
        edge_base=f"http://127.0.0.1:{edge_port}"
        keys=service_tokens()
        options_batch=os.environ.get("ACLOUD_TEST_GRANT_OPTIONS_BATCH")=="1"
        options_fault=None
        if options_batch:
            import runpy
            options_fixture=runpy.run_path(str(repo/"tests/grant-options-batch-fixture.py"))
            if os.environ.get("ACLOUD_TEST_GRANT_OPTIONS_FAULT")=="1":
                options_fault=stack.enter_context(options_fixture["row_failure_proxy"](edge_port))
        options_policy=f"http://127.0.0.1:{options_fault[0]}" if options_fault else edge_base
        home_compact=os.environ.get("ACLOUD_TEST_HOME_COMPACT")=="1"
        group_page=os.environ.get("ACLOUD_TEST_GROUP_MEMBERS_PAGING")=="1"
        workspace_switch=os.environ.get("ACLOUD_TEST_WORKSPACE_SWITCH_PAGING")=="1"
        if home_compact or group_page or workspace_switch or dns_capacity:
            import runpy
            trace_policy=runpy.run_path(str(repo/"tests/four-service-console-local.py"))["trace_policy_http"]
            class ReadBudget:
                def append(self,trace):
                    status,actions,_,requested,served,exact=trace
                    record={"status":status,"actions":actions,"version_matches":bool(exact and requested==served)}
                    if dns_capacity:
                        record.update(requested_revision=requested,served_revision=served)
                    line=json.dumps(record)+"\n"
                    with (tmp/"policy-read-budget.jsonl").open("a") as file:
                        file.write(line)
            (tmp/"policy-read-budget.jsonl").touch()
            options_policy=stack.enter_context(trace_policy(edge_port,ReadBudget(),version_proof=True,
                listen_backlog=64 if dns_mixed else None))
        if iam_readiness:
            policy_hop,policy_online=stack.enter_context(readiness_fixture["loopback_gate"](edge_port))
            allocated_ports.add(policy_hop)
            options_policy=f"http://127.0.0.1:{policy_hop}"
        env.update(keys,ACLOUD_SCOPED_POLICY_URL=options_policy)
        edge_bin=api.with_name("acloud-iam-policy")
        edge_cmd=[str(edge_bin),"scoped-policy",f"127.0.0.1:{edge_port}",backend,str(tmp/"scoped-policy.sqlite")]
        edge_env={**os.environ,**keys}
        api_cmd=[str(api),"scoped-console",f"127.0.0.1:{api_port}",str(registry)]
        compact_scale=int(os.environ.get("ACLOUD_TEST_WORKSPACE_CONTEXT_SCALE","0"))
        if compact_scale:
            assert not seeded and 20<=compact_scale<=10000
            with connect_root(database=test_db,
                                 ssl_disabled=True,autocommit=True) as db,db.cursor() as cur:
                ids=[f"compact-{i:05}" for i in range(compact_scale)]
                cur.executemany("INSERT INTO scoped_scope VALUES (%s,'system','account',%s,%s)",
                    [(f"a/{id}",id,f"范围 {id}") for id in ids])
                cur.executemany("INSERT INTO scoped_workspace_number VALUES (%s,%s)",
                    [(f"{900000000000+i}",f"a/{id}") for i,id in enumerate(ids)])
                cur.executemany("INSERT INTO scoped_scope VALUES (%s,%s,'project','default','默认项目')",
                    [(f"a/{id}/default",f"a/{id}") for id in ids])
                cur.executemany("INSERT INTO scoped_workspace_number VALUES (%s,%s)",
                    [(f"{9000000000000000+i}",f"a/{id}/default") for i,id in enumerate(ids)])
                add_identity_fixture(cur,"entry-fixture-reader","仅项目测试用户")
                project=f"a/{ids[-1]}/default"
                cur.execute("INSERT INTO scoped_member (user_id,scope_id) VALUES ('entry-fixture-reader',%s)",(project,))
                cur.executemany("INSERT INTO scoped_grant VALUES ('user','entry-fixture-reader',%s,%s)",
                    [('system/personal-self-service','system'),('system/builtin-project-reader',project)])
                add_identity_fixture(cur,"entry-fixture-exact","指定账号测试用户")
                exact="system/entry-fixture-exact"
                account_number=f"{900000000000+compact_scale-1}"
                policy=json.dumps({"Version":"2012-10-17","Statement":[
                    {"Effect":"Allow","Action":"iam:GetAccount","Resource":f"arn:acloud:iam::{account_number}:account/{account_number}"},
                    {"Effect":"Deny","Action":"iam:ListWorkspace","Resource":"*"},
                ]})
                cur.execute("INSERT INTO scoped_role VALUES (%s,'system','Exact account read',FALSE)",(exact,))
                cur.execute("INSERT INTO scoped_policy VALUES (%s,'system','Exact account read',FALSE,%s)",(exact,policy))
                cur.execute("INSERT INTO scoped_role_policy VALUES (%s,%s)",(exact,exact))
                cur.executemany("INSERT INTO scoped_grant VALUES ('user','entry-fixture-exact',%s,'system')",
                    [('system/personal-self-service',),(exact,)])
            print(f"Compact fixture: {compact_scale} accounts and {compact_scale} projects")
        project_batch=os.environ.get("ACLOUD_TEST_PROJECT_BATCH")=="1"
        if project_batch:
            import runpy
            project_fixture=runpy.run_path(str(repo/"tests/cross-project-policy-fixture.py"))
            with connect_root(database=test_db,
                                 ssl_disabled=True,autocommit=True) as db,db.cursor() as cur:
                project_fixture["seed"](cur)
        resource_crud=os.environ.get("ACLOUD_TEST_IAM_RESOURCE_CRUD")=="1"
        if resource_crud:
            assert not seeded
            with connect_root(database=test_db,
                                 ssl_disabled=True,autocommit=True) as db,db.cursor() as cur:
                account="a/crud-dns-guard"
                project=account+"/dns-used"
                cur.execute("INSERT INTO scoped_scope VALUES (%s,'system','account','crud-dns-guard','DNS 测试'),"
                    "(%s,%s,'project','default','默认项目'),(%s,%s,'project','dns-used','已有域名项目')",
                    (account,account+"/default",account,project,account))
                cur.execute("INSERT INTO scoped_workspace_number VALUES ('772345680011',%s),('7723456800110000',%s),('7723456800110001',%s)",
                    (account,account+"/default",project))
                cur.execute("INSERT INTO `acloud-dns`.acloud_dns_zone VALUES ('12345678901234567890123456789012','crud-resource.test',%s,'7723456800110001','',1)",(project,))

        project_parent_window=os.environ.get("ACLOUD_TEST_PROJECT_PARENT_WINDOW")=="1"
        account_search_window=os.environ.get("ACLOUD_TEST_ACCOUNT_SEARCH_WINDOW")=="1" or project_parent_window
        account_entry_proof=os.environ.get("ACLOUD_TEST_ACCOUNT_ENTRY_PROOF")=="1" or account_search_window
        account_reset_internal=os.environ.get("ACLOUD_TEST_ACCOUNT_RESET_INTERNAL")=="1"
        iam_reset_flow=os.environ.get("ACLOUD_TEST_IAM_RESET_FLOW")=="1"
        if account_reset_internal or iam_reset_flow:
            assert not seeded
            with connect_root(database=test_db,ssl_disabled=True,autocommit=True) as db,db.cursor() as cur:
                if account_reset_internal:
                    for user in ("account-reset-target","account-reset-other"):
                        add_identity_fixture(cur,user,user)
                for statement in (repo/"tools/sql/acloud-account/password-reset-grants.sql").read_text().split(";"):
                    if statement.strip():
                        cur.execute(statement)
        if account_entry_proof:
            import runpy
            fixture_name="account-search-window-fixture.py" if account_search_window else "account-entry-proof-fixture.py"
            entry_fixture=runpy.run_path(str(repo/"tests"/fixture_name))
            with connect_root(database=test_db,
                                 ssl_disabled=True,autocommit=True) as db,db.cursor() as cur:
                entry_fixture["seed"](cur,**({"project_management":True} if project_parent_window else {}))
        project_only_workspace=os.environ.get("ACLOUD_TEST_PROJECT_ONLY_WORKSPACE")=="1"
        workspace_navigation=os.environ.get("ACLOUD_TEST_WORKSPACE_NAVIGATION")=="1"
        if project_only_workspace or workspace_navigation:
            import runpy
            project_only_fixture=runpy.run_path(str(repo/"tests/project-only-workspace-fixture.py"))
            with connect_root(database=test_db,
                                 ssl_disabled=True,autocommit=True) as db,db.cursor() as cur:
                project_only_fixture["seed"](cur)
        catalog_relations_batch=os.environ.get("ACLOUD_TEST_CATALOG_RELATIONS_BATCH")=="1"
        if catalog_relations_batch:
            import runpy
            relations_fixture=runpy.run_path(str(repo/"tests/catalog-relations-batch-fixture.py"))
            with connect_root(database=test_db,
                                 ssl_disabled=True,autocommit=True) as db,db.cursor() as cur:
                relations_fixture["seed"](cur)
        grant_scope_batch=os.environ.get("ACLOUD_TEST_GRANT_SCOPE_BATCH")=="1"
        user_inspection_sets=os.environ.get("ACLOUD_TEST_USER_INSPECTION_SETS")
        account_detail_user_sets=os.environ.get("ACLOUD_TEST_ACCOUNT_DETAIL_USER_SETS")
        workspace_restore_sets=os.environ.get("ACLOUD_TEST_WORKSPACE_RESTORE_SETS")
        dns_project_picker_sets=os.environ.get("ACLOUD_TEST_DNS_PROJECT_PICKER_SETS")
        dns_account_picker_sets=os.environ.get("ACLOUD_TEST_DNS_ACCOUNT_PICKER_SETS")
        dns_default_sets=os.environ.get("ACLOUD_TEST_DNS_DEFAULT_SETS")
        document_store_review=os.environ.get("ACLOUD_TEST_DOCUMENT_STORE_REVIEW")=="1"
        if document_store_review:
            import runpy
            assert not seeded and os.environ.get("ACLOUD_TEST_DNS_LIMITED_SCOPE")!="1"
            document_fixture=runpy.run_path(str(repo/"tests/document-store-review-fixture.py"))
            with connect_root(database=test_db,ssl_disabled=True,autocommit=True) as db,db.cursor() as cur:
                document_fixture["seed"](cur)
        if iam_reset_flow:
            import runpy
            reset_flow_fixture=runpy.run_path(str(repo/"tests/iam-password-reset-flow-fixture.py"))
            relay_port=port()
            reset_relay=stack.enter_context(reset_flow_fixture["account_relay"](relay_port,account_api_port))
            env.update(ACLOUD_IAM_PASSWORD_RESET_INTERNAL="1",ACLOUD_ACCOUNT_ORIGIN=f"http://127.0.0.1:{relay_port}")
        iam_person_signin=os.environ.get("ACLOUD_TEST_IAM_PERSON_SIGNIN")=="1"
        iam_replica_shared=os.environ.get("ACLOUD_TEST_IAM_SHARED_SESSION")=="1" or iam_readiness or iam_traffic_drain or iam_person_signin or iam_reset_flow
        iam_replica_catchup=os.environ.get("ACLOUD_TEST_IAM_REPLICA_CATCHUP")=="1" or iam_replica_shared
        iam_replica_baseline=os.environ.get("ACLOUD_TEST_IAM_REPLICA_BASELINE")=="1" or iam_replica_catchup
        if iam_replica_baseline:
            env["ACLOUD_IAM_SNAPSHOT_CATCHUP"]="1" if iam_replica_shared else "0"
            env["ACLOUD_IAM_SHARED_SESSIONS"]="1" if iam_replica_shared else "0"
        dns_limited_scope=os.environ.get("ACLOUD_TEST_DNS_LIMITED_SCOPE")=="1" or iam_replica_baseline
        if dns_limited_scope:
            import runpy
            assert not seeded
            limited_scope_fixture=runpy.run_path(str(repo/"tests/dns-limited-scope-fixture.py"))
            with connect_root(database=test_db,ssl_disabled=True,autocommit=True) as db,db.cursor() as cur, \
                 connect_root(database="acloud-dns",ssl_disabled=True,autocommit=True) as dns_db,dns_db.cursor() as dns_cur:
                limited_scope_fixture["seed"](cur,dns_cur)
                if iam_reset_flow:
                    reset_flow_fixture["seed_denied_operator"](cur)
                if dns_capacity:
                    dns_capacity_fixture=runpy.run_path(str(repo/"tests/dns-limited-capacity-fixture.py"))
                    dns_capacity_fixture["seed"](cur,dns_cur,dns_capacity,mixed=dns_mixed)
        assert not dns_capacity or dns_limited_scope
        dns_window_scale=int(os.environ.get("ACLOUD_TEST_DNS_PICKER_WINDOW_SCALE","0"))
        if dns_window_scale:
            import runpy
            dns_window_fixture=runpy.run_path(str(repo/"tests/dns-picker-window-stress-fixture.py"))
            with connect_root(database=test_db,
                                 ssl_disabled=True,autocommit=True) as db,db.cursor() as cur:
                dns_window_fixture["seed"](cur,dns_window_scale)
        if dns_account_picker_sets or dns_default_sets:
            import runpy
            dns_account_fixture=runpy.run_path(str(repo/"tests/dns-account-picker-sets-fixture.py"))
            with connect_root(database=test_db,
                                 ssl_disabled=True,autocommit=True) as db,db.cursor() as cur:
                dns_account_fixture["seed"](cur)
                if dns_default_sets:
                    dns_default_fixture=runpy.run_path(str(repo/"tests/dns-default-sets-fixture.py"))
                    dns_default_fixture["seed"](cur)
        if grant_scope_batch or user_inspection_sets or account_detail_user_sets or workspace_restore_sets or dns_project_picker_sets:
            import runpy
            grant_scope_fixture=runpy.run_path(str(repo/"tests/grant-scope-batch-fixture.py"))
            with connect_root(database=test_db,
                                 ssl_disabled=True,autocommit=True) as db,db.cursor() as cur:
                grant_scope_fixture["seed"](cur)
                if dns_project_picker_sets:
                    dns_project_fixture=runpy.run_path(str(repo/"tests/dns-project-picker-sets-fixture.py"))
                    dns_project_fixture["seed"](cur,grant_scope_fixture)
                if workspace_restore_sets:
                    restore_fixture=runpy.run_path(str(repo/"tests/workspace-restore-sets-fixture.py"))
                    restore_fixture["seed"](cur,grant_scope_fixture)
                if user_inspection_sets:
                    inspection_fixture=runpy.run_path(str(repo/"tests/user-permissions-project-sets-fixture.py"))
                    inspection_fixture["seed"](cur,grant_scope_fixture)
                if account_detail_user_sets:
                    account_user_fixture=runpy.run_path(str(repo/"tests/account-detail-users-set-fixture.py"))
                    account_user_fixture["seed"](cur,grant_scope_fixture)
        entitlement_scope_batch=os.environ.get("ACLOUD_TEST_ENTITLEMENT_SCOPE_BATCH")=="1"
        if entitlement_scope_batch:
            import runpy
            entitlement_scope_fixture=runpy.run_path(str(repo/"tests/entitlement-scope-fixture.py"))
            with connect_root(database=test_db,
                                 ssl_disabled=True,autocommit=True) as db,db.cursor() as cur:
                entitlement_scope_fixture["seed"](cur)
        if options_batch:
            with connect_root(database=test_db,
                                 ssl_disabled=True,autocommit=True) as db,db.cursor() as cur:
                options_fixture["seed"](cur)
        overview_roles=os.environ.get("ACLOUD_TEST_OVERVIEW_ROLES")=="1"
        overview_policies=os.environ.get("ACLOUD_TEST_OVERVIEW_POLICIES")=="1"
        overview_batch=os.environ.get("ACLOUD_TEST_OVERVIEW_BATCH")=="1" or overview_roles or overview_policies
        if overview_batch:
            import runpy
            fixture_name=("overview-policies-batch-fixture.py" if overview_policies else
                          "overview-roles-batch-fixture.py" if overview_roles else "overview-batch-fixture.py")
            overview_fixture=runpy.run_path(str(repo/"tests"/fixture_name))
            with connect_root(database=test_db,
                                 ssl_disabled=True,autocommit=True) as db,db.cursor() as cur:
                overview_fixture["seed"](cur)
        if group_page:
            assert not seeded
            with connect_root(database=test_db,
                                 ssl_disabled=True,autocommit=True) as db,db.cursor() as cur:
                acct="a/group-paging"
                scope=acct+"/default"
                group=scope+"/readers"
                cur.execute("INSERT INTO scoped_scope VALUES (%s,'system','account','group-paging','组员分页账号'),(%s,%s,'project','default','默认项目')",(acct,scope,acct))
                cur.execute("INSERT INTO scoped_workspace_number VALUES ('712345678901',%s),('7123456789012345',%s)",(acct,scope))
                cur.execute("INSERT INTO scoped_group VALUES (%s,%s,'研发读者组')",(group,scope))
                users=[(f"member-{i:02}", "甲二十五" if i==25 else f"组员 {i:02}") for i in range(1,26)]
                for ident,name in [("group-auditor","分页观察员"),*users]:
                    add_identity_fixture(cur,ident,name)
                    cur.execute("INSERT INTO scoped_user_login VALUES (%s,%s)",(ident,ident))
                cur.executemany("INSERT INTO scoped_group_member VALUES (%s,%s)",[(group,ident) for ident,_ in users])
                cur.execute("INSERT INTO scoped_member (user_id,scope_id) VALUES ('group-auditor',%s)",(acct,))
                role=acct+"/viewer"
                policy={"Version":"2012-10-17","Statement":[
                    {"Effect":"Allow","Action":["iam:GetAccount","iam:GetProject","iam:GetGroup","iam:GetUser","iam:ListUsers"],"Resource":"*"},
                    {"Effect":"Deny","Action":"iam:GetUser","Resource":"arn:acloud:iam:::user/member-01"},
                    {"Effect":"Deny","Action":["iam:ListWorkspace","iam:AddGroupMember","iam:RemoveGroupMember"],"Resource":"*"}]}
                cur.execute("INSERT INTO scoped_role VALUES (%s,%s,'受限组员查看者',TRUE)",(role,acct))
                cur.execute("INSERT INTO scoped_policy VALUES (%s,%s,'隐藏一位组员',TRUE,%s)",(role,acct,json.dumps(policy)))
                cur.execute("INSERT INTO scoped_role_policy VALUES (%s,%s)",(role,role))
                cur.execute("INSERT INTO scoped_grant VALUES ('user','group-auditor',%s,%s),('user','group-auditor','system/personal-self-service','system')",(role,acct))
                cur.execute("INSERT INTO scoped_grant VALUES ('group',%s,%s,%s)",(group,role,scope))
                for key,actions in [("no-list",["iam:GetGroup","iam:GetUser"]),("no-group",["iam:ListUsers","iam:GetUser"]),
                    ("roles-only",["iam:GetGroup","iam:ListRoleGrants","iam:ListScopeRoleGrants"])]:
                    narrow=acct+"/"+key
                    doc={"Version":"2012-10-17","Statement":[{"Effect":"Allow","Action":actions,"Resource":"*"}]}
                    cur.execute("INSERT INTO scoped_role VALUES (%s,%s,%s,TRUE)",(narrow,acct,key))
                    cur.execute("INSERT INTO scoped_policy VALUES (%s,%s,%s,TRUE,%s)",(narrow,acct,key,json.dumps(doc)))
                    cur.execute("INSERT INTO scoped_role_policy VALUES (%s,%s)",(narrow,narrow))
                    cur.execute("INSERT INTO scoped_grant VALUES ('user','group-auditor',%s,%s)",(narrow,acct))
        user_detail_check=os.environ.get("ACLOUD_TEST_USER_DETAIL_PAGING")=="1"
        user_roles_batch=os.environ.get("ACLOUD_TEST_USER_ROLES_BATCH")=="1"
        if user_detail_check or user_roles_batch:
            assert not seeded
            with connect_root(database=test_db,
                                 ssl_disabled=True,autocommit=True) as db,db.cursor() as cur:
                acct,scope="a/detail-paging","a/detail-paging/default"
                cur.execute("INSERT INTO scoped_scope VALUES (%s,'system','account','detail-paging','详情分页账号'),(%s,%s,'project','default','详情分页项目')",(acct,scope,acct))
                cur.execute("INSERT INTO scoped_workspace_number VALUES ('772345678901',%s),('7723456789012345',%s)",(acct,scope))
                for ident,name in [("detail-auditor","详情观察员"),("detail-user","测试用户")]:
                    add_identity_fixture(cur,ident,name)
                    cur.execute("INSERT INTO scoped_user_login VALUES (%s,%s)",(ident,ident))
                    cur.execute("INSERT INTO scoped_member (user_id,scope_id) VALUES (%s,%s)",(ident,scope))
                    cur.execute("INSERT INTO scoped_grant VALUES ('user',%s,'system/personal-self-service','system')",(ident,))
                policy_base={"Version":"2012-10-17","Statement":[
                    {"Effect":"Allow","Action":["iam:GetAccount","iam:GetProject","iam:ListWorkspace","iam:GetRole","iam:GetGroup","iam:GetPolicy"],"Resource":"*"}]}
                for i in range(25):
                    policy,role,group=scope+f"/p-{i:02}",scope+f"/r-{i:02}",scope+f"/g-{i:02}"
                    label=f"策略 {i:02}" if i!=1 else "策略 01 机密策略"
                    cur.execute("INSERT INTO scoped_policy VALUES (%s,%s,%s,FALSE,%s)",(policy,scope,label,json.dumps(policy_base)))
                    cur.execute("INSERT INTO scoped_group VALUES (%s,%s,%s)",(group,scope,f"用户组 {i:02}"))
                    cur.execute("INSERT INTO scoped_group_member VALUES (%s,'detail-user')",(group,))
                    cur.execute("INSERT INTO scoped_role VALUES (%s,%s,%s,FALSE)",(role,scope,f"角色 {i:02}"))
                    cur.execute("INSERT INTO scoped_grant VALUES ('user','detail-user',%s,%s)",(role,scope))
                for i in range(25):
                    cur.execute("INSERT INTO scoped_role_policy VALUES (%s,%s)",(scope+"/r-00",scope+f"/p-{i:02}"))
                for n in (1,24):
                    cur.execute("INSERT INTO scoped_grant VALUES ('group',%s,%s,%s)",(scope+f"/g-{n:02}",scope+"/r-00",scope))
                prefix="arn:acloud:iam::772345678901:project/7723456789012345/"
                observer=scope+"/observer"
                visibility={"Version":"2012-10-17","Statement":[
                    {"Effect":"Allow","Action":["iam:GetAccount","iam:GetProject","iam:ListWorkspace","iam:ViewMemberPermissions","iam:GetUser","iam:GetGroup","iam:GetRole","iam:GetPolicy"],"Resource":"*"},
                    *[{"Effect":"Deny","Action":"iam:Get"+kind.title(),"Resource":prefix+kind+"/"+i} for kind,i in
                    [("group","g-01"),("role","r-01"),("policy","p-01")]]]}
                cur.execute("INSERT INTO scoped_policy VALUES (%s,%s,'观察者权限',FALSE,%s)",(observer,scope,json.dumps(visibility)))
                cur.execute("INSERT INTO scoped_role VALUES (%s,%s,'观察者',FALSE)",(observer,scope))
                cur.execute("INSERT INTO scoped_role_policy VALUES (%s,%s)",(observer,observer))
                cur.execute("INSERT INTO scoped_grant VALUES ('user','detail-auditor',%s,%s)",(observer,scope))
                if user_roles_batch:
                    import runpy
                    user_roles_fixture=runpy.run_path(str(repo/"tests/user-roles-batch-fixture.py"))
                    user_roles_fixture["seed"](cur)
        direct_grants=os.environ.get("ACLOUD_TEST_DIRECT_GRANTS")=="1"
        if direct_grants:
            assert not seeded
            with connect_root(database=test_db,
                                 ssl_disabled=True,autocommit=True) as db,db.cursor() as cur:
                account="a/direct-grants"
                scope=account+"/default"
                other=account+"/other"
                foreign="a/foreign-grants"
                cur.executemany("INSERT INTO scoped_scope VALUES (%s,%s,%s,%s,%s)",[
                    (account,"system","account","direct-grants","直接授权测试"),(scope,account,"project","default","直接授权项目"),
                    (other,account,"project","other","同账号其他项目"),(foreign,"system","account","foreign-grants","其他账号"),
                    (foreign+"/default",foreign,"project","default","默认项目")])
                cur.executemany("INSERT INTO scoped_workspace_number VALUES (%s,%s)",[
                    ("886100000001",account),("8861000000000001",scope),("8861000000000002",other),("886200000001",foreign),("8862000000000001",foreign+"/default")])
                for ident,name,member in [("direct-subject","被授权成员",account),("direct-other","其他成员",account),
                  ("direct-observer","受限查看者",scope),("direct-foreign","另一个账号成员",foreign)]:
                    add_identity_fixture(cur,ident,name)
                    cur.execute("INSERT INTO scoped_user_login VALUES (%s,%s)",(ident,ident))
                    cur.execute("INSERT INTO scoped_member (user_id,scope_id) VALUES (%s,%s)",(ident,member))
                    cur.execute("INSERT INTO scoped_grant VALUES ('user',%s,'system/personal-self-service','system')",(ident,))
                roles=[(scope+f"/r-{i:04}",scope,f"项目候选角色 {i:04}") for i in range(1000)]
                cur.executemany("INSERT INTO scoped_role VALUES (%s,%s,%s,FALSE)",roles)
                cur.executemany("INSERT INTO scoped_grant VALUES ('user',%s,%s,%s)",
                    [("direct-subject",r[0],scope) for r in roles[:34]]+
                    [("direct-other",r[0],scope) for r in roles[34:]])
                inherited=account+"/shared-reader"
                cur.execute("INSERT INTO scoped_role VALUES (%s,%s,'账号继承角色',TRUE)",(inherited,account))
                cur.execute("INSERT INTO scoped_grant VALUES ('user','direct-subject',%s,%s)",(inherited,account))
                target="arn:jaco:docs:::bucket/direct-grants-fixture/report"
                allow={"Version":"2012-10-17","Statement":[{"Effect":"Allow","Action":"docs:Get","Resource":target}]}
                new_role=scope+"/r-0999"
                cur.execute("INSERT INTO scoped_resource VALUES (%s,%s,'测试条目','object')",(target,scope))
                cur.execute("INSERT INTO scoped_policy VALUES (%s,%s,'目标条目只读',FALSE,%s)",(new_role,scope,json.dumps(allow)))
                cur.execute("INSERT INTO scoped_role_policy VALUES (%s,%s)",(new_role,new_role))

                observer=scope+"/observer"
                prefix="arn:acloud:iam::886100000001:project/8861000000000001/role/"
                visibility={"Version":"2012-10-17","Statement":[
                    {"Effect":"Allow","Action":["iam:GetAccount","iam:GetProject","iam:ListWorkspace",
                        "iam:ListRoleGrants","iam:ListGrantOptions","iam:GetUser","iam:GetRole"],"Resource":"*"},
                    {"Effect":"Deny","Action":"iam:GetRole","Resource":[prefix+"r-0001",prefix+"r-0998"]}]}
                cur.execute("INSERT INTO scoped_role VALUES (%s,%s,'受限管理视图',FALSE)",(observer,scope))
                cur.execute("INSERT INTO scoped_policy VALUES (%s,%s,'受限管理视图',FALSE,%s)",(observer,scope,json.dumps(visibility)))
                cur.execute("INSERT INTO scoped_role_policy VALUES (%s,%s)",(observer,observer))
                cur.execute("INSERT INTO scoped_grant VALUES ('user','direct-observer',%s,%s)",(observer,scope))
                scope_listing=scope+"/observer-scope-list"
                listing={"Version":"2012-10-17","Statement":[
                    {"Effect":"Allow","Action":"iam:ListScopeRoleGrants","Resource":"*"}]}
                cur.execute("INSERT INTO scoped_role VALUES (%s,%s,'查看项目授权列表',FALSE)",(scope_listing,scope))
                cur.execute("INSERT INTO scoped_policy VALUES (%s,%s,'查看项目授权列表',FALSE,%s)",
                            (scope_listing,scope,json.dumps(listing)))
                cur.execute("INSERT INTO scoped_role_policy VALUES (%s,%s)",(scope_listing,scope_listing))
                cur.execute("INSERT INTO scoped_grant VALUES ('user','direct-observer',%s,%s)",(scope_listing,scope))
        strict_admin=os.environ.get("ACLOUD_TEST_STRICT_ADMIN")=="1"
        if strict_admin:
            assert not seeded
            with connect_root(database=test_db,
                                 ssl_disabled=True,autocommit=True) as db,db.cursor() as cur:
                add_identity_fixture(cur,"admin","普通用户 admin")
                cur.execute("INSERT INTO scoped_scope VALUES ('a/legacy','system','account','legacy','遗留账号'),('a/legacy/default','a/legacy','project','default','默认项目')")
                cur.execute("INSERT INTO scoped_workspace_number VALUES ('123456789012','a/legacy'),('1234567890123456','a/legacy/default')")
                cur.execute("INSERT INTO scoped_member (user_id,scope_id) VALUES ('admin','a/legacy')")
                cur.execute("INSERT INTO scoped_account_owner VALUES ('a/legacy','admin')")
                cur.execute("INSERT INTO scoped_grant VALUES ('user','admin','system/personal-self-service','system'),('user','admin','system/builtin-account-reader','a/legacy')")
                cur.execute("SELECT role_id FROM scoped_grant WHERE subject_id='admin'")
                assert set(cur.fetchall())=={("system/personal-self-service",),("system/builtin-account-reader",)}
        api_child=spawn(api_cmd,env,label="iam-api")
        edge_child=spawn(edge_cmd,edge_env,label="scoped-policy")
        def policy_ready():
            with urllib.request.urlopen(edge_base+"/ready",timeout=1) as r:
                return json.load(r)["mode"]=="scoped-policy"
        assert wait(policy_ready)
        assert (tmp/"scoped-policy.sqlite").exists()
        import urllib.error
        unauthorized=urllib.request.Request(edge_base+"/v1/scoped/evaluate",data=b"{}",headers={"Content-Type":"application/json"})
        try:
            urllib.request.urlopen(unauthorized,timeout=3)
            raise AssertionError("Policy accepted an unauthenticated request")
        except urllib.error.HTTPError as err:
            assert err.code==401,err.code

        for slug, static_port, dist in (("iam",iam_static_port,Path(os.environ.get("ACLOUD_TEST_IAM_DIST",repo/"web/acloud-iam/dist"))),("kubernetes",kube_static_port,kube_dist)):
            spawn(["node",str(repo/"web/packages/static-server.mjs")],
                  {**os.environ,"ACLOUD_PRODUCT_PREFIX":f"/{slug}/","ACLOUD_PRODUCT_DIST":str(dist),"ACLOUD_PRODUCT_PORT":str(static_port)},
                  label=slug+"-static")
            def static_ready():
                with urllib.request.urlopen(f"http://127.0.0.1:{static_port}/{slug}/",timeout=1) as r: return r.status
            assert wait(static_ready)==200
        domains=os.environ.get("ACLOUD_TEST_PRODUCT_DOMAINS")=="1"
        # Test identities are provisioned through the Account backend.
        account_dist=Path(os.environ.get("ACLOUD_TEST_ACCOUNT_DIST",repo/"web/acloud-account/dist")).resolve()
        assert (account_dist/"index.html").exists()
        spawn(["node",str(repo/"web/packages/static-server.mjs")],{**os.environ,
            "ACLOUD_PRODUCT_PREFIX":"/account/","ACLOUD_PRODUCT_DIST":str(account_dist),
            "ACLOUD_PRODUCT_PORT":str(account_static_port)},label="account-static")
        account_api_env=product_env(env,passwords,"account")
        if account_reset_internal or iam_reset_flow:
            account_api_env["ACLOUD_ACCOUNT_PASSWORD_RESET"]="1"
        account_cmd=[str(api),"account-console",f"127.0.0.1:{account_api_port}",backend]
        account_child=spawn(account_cmd,account_api_env,label="account-api")
        account_env={"PORTAL_ACCOUNT_ORIGIN":f"http://127.0.0.1:{account_static_port}",
            "PORTAL_ACCOUNT_BACKEND_URL":f"http://127.0.0.1:{account_api_port}"}
        def account_ready():
            with urllib.request.urlopen(account_env["PORTAL_ACCOUNT_BACKEND_URL"]+"/api/account/health",timeout=1) as r:return r.status
        assert wait(account_ready)==200
        def account_static_ready():
            with urllib.request.urlopen(account_env["PORTAL_ACCOUNT_ORIGIN"]+"/account/",timeout=1) as r:return r.status
        assert wait(account_static_ready)==200
        dns_check=os.environ.get("ACLOUD_TEST_DNS")=="1"
        outage_check=os.environ.get("ACLOUD_TEST_IAM_OUTAGE")=="1"
        console_chrome=os.environ.get("ACLOUD_TEST_CONSOLE_CHROME")=="1"
        dns_env={}
        dns_backends={}
        dns_web=port()
        dns_binary=api.with_name("acloud-dns-server")
        dns_root=repo/"web/acloud-dns/dist"
        dns_cmd=[str(dns_binary)]
        dns_process_env=product_env({**env,"ACLOUD_DNS_LISTEN":f"127.0.0.1:{dns_http}","ACLOUD_DNS_IAM_ORIGIN":backend},passwords,"dns")
        dns_child=spawn(dns_cmd,dns_process_env,label="dns-api")
        spawn(["node",str(repo/"web/packages/static-server.mjs")],{
            **os.environ,"ACLOUD_PRODUCT_PREFIX":"/dns/","ACLOUD_PRODUCT_DIST":str(dns_root),
            "ACLOUD_PRODUCT_PORT":str(dns_web)},label="dns-static")
        dns_env={"PORTAL_DNS_ORIGIN":f"http://127.0.0.1:{dns_web}",
            "PORTAL_DNS_BACKEND_URL":f"http://127.0.0.1:{dns_http}"}
        dns_backends={"acloud-dns-web":dns_web}
        for url in (dns_env["PORTAL_DNS_ORIGIN"]+"/dns/",dns_env["PORTAL_DNS_BACKEND_URL"]+"/api/dns/health"):
            def dns_status():
                with urllib.request.urlopen(url,timeout=1) as r:return r.status
            assert wait(dns_status)==200
        kube_check=os.environ.get("ACLOUD_TEST_KUBERNETES_DIRECTORY")=="1"
        inventory_check=os.environ.get("ACLOUD_TEST_KUBERNETES_INVENTORY")=="1"
        kube_env={}
        kube_cmd=[str(api),"kubernetes-console",f"127.0.0.1:{kube_api_port}",backend]
        kube_child=spawn(kube_cmd,product_env(env,passwords,"kubernetes"),label="kube-api")
        kube_env["PORTAL_KUBE_BACKEND_URL"]=f"http://127.0.0.1:{kube_api_port}"
        def kube_ready():
            with urllib.request.urlopen(kube_env["PORTAL_KUBE_BACKEND_URL"]+"/api/kubernetes/health",timeout=1) as r:return r.status
        assert wait(kube_ready)==200
        if inventory_check:
            # The product owns its directory; a legacy IAM resource record
            # does not create a Kubernetes cluster or an inventory parent.
            initial_admin="admin" if seeded else "gaoyan"
            login_request=urllib.request.Request(backend+"/api/login",
                data=json.dumps({"username":initial_admin,"password":pw}).encode(),
                headers={"Content-Type":"application/json"})
            with urllib.request.urlopen(login_request,timeout=8) as res:
                inventory_cookie=res.headers["Set-Cookie"].split(";",1)[0]
            def inventory_iam(path,body=None):
                req=urllib.request.Request(backend+path,data=None if body is None else json.dumps(body).encode(),
                    headers={"Cookie":inventory_cookie,"Content-Type":"application/json"})
                with urllib.request.urlopen(req,timeout=8) as res:return json.load(res)
            inventory_revision=inventory_iam("/api/session")["revision"]
            for change in ([{"kind":"account","code":code,"owner_user":initial_admin} for code in ("platform","foreign")]
                + [{"kind":"project","account":"a/platform","code":code,"name":name} for code,name in (("obsi","可观测"),("lab","演练"))]
                + ([{"kind":"project","account":"a/platform","code":f"scale-{n:02}","name":f"Scope {n:02}"}
                    for n in range(40)] if os.environ.get("ACLOUD_TEST_KUBERNETES_PAGING")=="1" else [])):
                inventory_revision=inventory_iam("/api/scoped/changes",{"expected_revision":inventory_revision,"change":change})["revision"]
            with connect_root(database=test_db,
                                 ssl_disabled=True,autocommit=True) as db,db.cursor() as cur:
                cur.execute("SELECT scope_id,public_id FROM scoped_workspace_number")
                owners=dict(cur.fetchall())
                clusters=[("inventory-obsi","a/platform/obsi","观测集群"),
                          ("inventory-lab","a/platform/lab","演练集群"),
                          ("inventory-foreign","a/foreign","外部集群")]
                if os.environ.get("ACLOUD_TEST_KUBERNETES_PAGING")=="1":
                    clusters += [(f"paging-kube-{n:02}","a/platform/obsi",f"Paging Test {n:02}") for n in range(24)]
                if os.environ.get("ACLOUD_TEST_KUBERNETES_PAGING_BENCH") in {"before","after"}:
                    clusters.append(("paging-kube-bench","a/platform/obsi","Pagination Benchmark"))
                cur.executemany("INSERT INTO `acloud-kubernetes`.kubernetes_cluster_directory "
                    "(arn,account,scope,scope_owner,name,description,version,updated_by) VALUES (%s,%s,%s,%s,%s,'',0,'fixture')",
                    [(f"arn:acloud:kubernetes:::cluster/{id}","/".join(scope.split("/")[:2]),scope,owners[scope],name)
                     for id,scope,name in clusters])
                cur.executemany("INSERT INTO `acloud-kubernetes`.kubernetes_node_inventory(cluster_id,node_id,name,status) VALUES (%s,%s,%s,%s)",
                    [("inventory-obsi","worker-1","worker-1","ready"),("inventory-obsi","protected-1","protected-1","ready"),
                     ("inventory-lab","lab-1","lab-1","ready"),("inventory-foreign","foreign-1","foreign-1","ready")])
                cur.executemany("INSERT INTO `acloud-kubernetes`.kubernetes_pod_inventory(cluster_id,namespace,pod_id,name,status,node) VALUES (%s,%s,%s,%s,%s,%s)",
                    [("inventory-obsi","monitoring","p-prom","prometheus-0","Running","worker-1"),
                     ("inventory-obsi","secret-ns","p-vault","vault-0","Running","protected-1"),
                     ("inventory-lab","default","p-demo","demo-0","Pending","lab-1"),
                     ("inventory-foreign","monitoring","p-foreign","foreign-pod","Running","foreign-1")])
                if os.environ.get("ACLOUD_TEST_KUBERNETES_PAGING")=="1":
                    cur.executemany("INSERT INTO `acloud-kubernetes`.kubernetes_node_inventory(cluster_id,node_id,name,status) VALUES (%s,%s,%s,%s)",
                        [("paging-kube-00",f"a-hidden-{n:04d}",f"a-hidden-{n:04d}","ready") for n in range(64)]
                        + [("paging-kube-00",f"page-node-{n:04d}",f"page-node-{n:04d}","ready") for n in range(24)])
                    cur.executemany("INSERT INTO `acloud-kubernetes`.kubernetes_pod_inventory(cluster_id,namespace,pod_id,name,status,node) VALUES (%s,%s,%s,%s,%s,%s)",
                        [("paging-kube-00","a-hidden",f"hidden-{n:04d}",f"hidden-{n:04d}","Running", "hidden-node") for n in range(64)]
                        + [("paging-kube-00","paged",f"page-pod-{n:04d}",f"page-pod-{n:04d}","Running", "page-node") for n in range(24)])
                if os.environ.get("ACLOUD_TEST_KUBERNETES_PAGING_BENCH") in {"before","after"}:
                    cur.executemany("INSERT INTO `acloud-kubernetes`.kubernetes_node_inventory(cluster_id,node_id,name,status) VALUES (%s,%s,%s,%s)",
                        [("paging-kube-bench",f"bench-node-{n:04d}",f"bench-node-{n:04d}","ready") for n in range(1600)])
                    cur.executemany("INSERT INTO `acloud-kubernetes`.kubernetes_pod_inventory(cluster_id,namespace,pod_id,name,status,node) VALUES (%s,%s,%s,%s,%s,%s)",
                        [("paging-kube-bench","bench",f"bench-pod-{n:04d}",f"bench-pod-{n:04d}","Running","bench-node") for n in range(1600)])
        spawn(["node","serve.mjs"],{**os.environ,**kube_env,**account_env,**dns_env,"PORTAL_WEB_PORT":str(iam_port),"PORTAL_BACKEND_URL":backend,
              "PORTAL_COOKIE_DOMAIN":"acloud.example.test" if domains else "",
              "PORTAL_IAM_ORIGIN":f"http://127.0.0.1:{iam_static_port}","PORTAL_KUBE_ORIGIN":f"http://127.0.0.1:{kube_static_port}"},
              repo/"web/acloud-home",label="iam-web")
        def health():
            with urllib.request.urlopen(f"http://127.0.0.1:{iam_port}/api/health",timeout=1) as r:return r.status
        assert wait(health)==200
        if domains:
            gateway=stack.enter_context(local_gateway(repo/"deploy/k3s/httproute",{
                "acloud-home-web":iam_port,"acloud-iam-web":iam_static_port,"acloud-kubernetes-web":kube_static_port,"acloud-account-web":account_static_port,**dns_backends,
            }))
            iam=f"http://acloud.example.test:{gateway}"
        workspace_check=os.environ.get("ACLOUD_TEST_WORKSPACE_MANAGEMENT")=="1"
        ownership_check=os.environ.get("ACLOUD_TEST_OWNERSHIP")=="1"
        lifecycle_check=os.environ.get("ACLOUD_TEST_USER_LIFECYCLE")=="1"
        arn_check=os.environ.get("ACLOUD_TEST_IAM_RESOURCE_NAMES")=="1"
        entitlements_check=os.environ.get("ACLOUD_TEST_ENTITLEMENTS")=="1"
        product_check=os.environ.get("ACLOUD_TEST_ACCOUNT_PRODUCT")=="1"
        defaults_check=os.environ.get("ACLOUD_TEST_DEFAULT_ROLES")=="1"
        browser_script=("console-chrome-browser.cjs" if console_chrome else "direct-user-grants-browser.cjs" if direct_grants else "workspace-context-browser.cjs" if compact_scale else "role-editor-paging-browser.cjs" if os.environ.get("ACLOUD_TEST_ROLE_EDITOR_PAGING")=="1" else "workspace-switch-paging-browser.cjs" if workspace_switch else "user-detail-paging-browser.cjs" if user_detail_check else "workspace-members-page-browser.cjs" if os.environ.get("ACLOUD_TEST_MEMBER_PAGE")=="1" else "grant-options-paging-browser.cjs" if os.environ.get("ACLOUD_TEST_GRANT_OPTIONS_PAGING")=="1" else "home-compact-browser.cjs" if home_compact else "iam-catalogue-paging-browser.cjs" if os.environ.get("ACLOUD_TEST_IAM_CATALOGUE_PAGING")=="1" else "grant-page-browser.cjs" if os.environ.get("ACLOUD_TEST_GRANT_PAGE")=="1" else "group-members-paging-browser.cjs" if group_page else "strict-admin-browser.cjs" if strict_admin else "default-roles-browser.cjs" if defaults_check else "dns-browser.cjs" if dns_check else "kubernetes-inventory-browser.cjs" if inventory_check else "entitlements-browser.cjs" if entitlements_check else "account-product-browser.cjs" if product_check else "iam-resource-names-browser.cjs" if arn_check else "kubernetes-directory-browser.cjs" if kube_check else "user-lifecycle-browser.cjs" if lifecycle_check else
                        "ownership-browser.cjs" if ownership_check else
                        "workspace-management-browser.cjs" if workspace_check else "default-console-browser.cjs")
        if resource_crud:
            browser_script="iam-resource-crud-browser.cjs"
        if os.environ.get("ACLOUD_TEST_WORKSPACE_SWITCH_STABILITY")=="1":
            browser_script="workspace-switch-stability-browser.cjs"
        if os.environ.get("ACLOUD_TEST_LIST_ALIASES")=="1":
            browser_script="iam-list-alias-browser.cjs"
        if os.environ.get("ACLOUD_TEST_ACCOUNT_DETAILS")=="1":
            browser_script="account-details-browser.cjs"
        if os.environ.get("ACLOUD_TEST_NODE_PAGING")=="1":
            import runpy
            runpy.run_path(str(repo/"tests/control-paging-fixture.py"))["verify"](api,env,port(),spawn,wait)
        if os.environ.get("ACLOUD_TEST_COLLECTION_EQUIVALENCE") in ("baseline","candidate","workspace-before","workspace-after","item-outage"):
            import runpy
            check_collection=runpy.run_path(str(repo/"tests/iam-collection-equivalence.py"))["verify"](
                backend,pw,tmp/"scoped-policy.log",os.environ["ACLOUD_TEST_COLLECTION_EQUIVALENCE"])
            edge_child.terminate();edge_child.wait(timeout=8)
            check_collection(503)
            spawn(edge_cmd,edge_env,label="scoped-policy-collection-restarted")
            assert wait(policy_ready)
            check_collection(200)
            print("Collection/item verification: an actual Policy restart returns 200 / 503 / 200",flush=True)
            sys.exit(0)
        if account_detail_user_sets:
            check=account_user_fixture["verify"](backend,pw,tmp/"scoped-policy.log",wait,grant_scope_fixture,
                account_detail_user_sets=="baseline",account_env["PORTAL_ACCOUNT_BACKEND_URL"])
            edge_child.terminate();edge_child.wait(timeout=8)
            check(503)
            spawn(edge_cmd,edge_env,label="scoped-policy-account-members-restarted")
            assert wait(policy_ready)
            check(200)
            print("Account detail member sets: 200 before, 503 during, 200 after real Policy restart",flush=True)
            sys.exit(0)
        if account_reset_internal:
            disabled_port=port()
            spawn([str(api),"account-console",f"127.0.0.1:{disabled_port}",backend],
                  {**account_api_env,"ACLOUD_ACCOUNT_PASSWORD_RESET":"0"},label="account-api-reset-disabled")
            def disabled_ready():
                with urllib.request.urlopen(f"http://127.0.0.1:{disabled_port}/api/account/health",timeout=1) as response:
                    return response.status
            assert wait(disabled_ready)==200
            def grant_insert(allowed):
                with connect_root(database="acloud-account",ssl_disabled=True,autocommit=True) as db,db.cursor() as cur:
                    if allowed:
                        cur.execute("GRANT INSERT ON `acloud-account`.scoped_password_reset_receipt TO 'acloud-account'@'%'")
                    else:
                        cur.execute("REVOKE INSERT ON `acloud-account`.scoped_password_reset_receipt FROM 'acloud-account'@'%'")
            def receipts():
                with connect_root(database="acloud-account",ssl_disabled=True,autocommit=True) as db,db.cursor() as cur:
                    cur.execute("SHOW COLUMNS FROM scoped_password_reset_receipt")
                    assert {row[0] for row in cur.fetchall()}=={"receipt_order","operation_id","user_id","committed_at"}
                    cur.execute("SELECT operation_id,user_id FROM scoped_password_reset_receipt ORDER BY receipt_order")
                    return list(cur.fetchall())
            def restart_account():
                account_child.terminate();account_child.wait(timeout=8)
                child=spawn(account_cmd,account_api_env,label="account-api-reset-restarted")
                assert wait(account_ready)==200 and child.poll() is None
            import runpy
            result=runpy.run_path(str(repo/"tests/account-password-reset-fixture.py"))["verify"](
                account_api_port,disabled_port,pw,keys["ACLOUD_ACCOUNT_IAM_TOKEN"],grant_insert,receipts,restart_account)
            (out/"account-password-reset.json").write_text(json.dumps(result,indent=2)+"\n")
            print(json.dumps(result),flush=True)
            sys.exit(0)
        if document_store_review:
            document_fixture["verify"](tmp,api,api_port,pw,keys,spawn,port,wait)
            sys.exit(0)
        if dns_capacity:
            with connect_root(database="acloud-dns",ssl_disabled=True,autocommit=True) as db,db.cursor() as cur:
                dns_capacity_fixture["verify"](backend,dns_env["PORTAL_DNS_BACKEND_URL"],pw,cur,
                    tmp/"policy-read-budget.jsonl",tmp/"iam-api.log",out/"dns-limited-capacity.json",
                    dns_capacity,api.parent.name,int(os.environ.get("ACLOUD_TEST_DNS_CAPACITY_ROUNDS","30")),
                    {"iam":api_child.pid,"policy":edge_child.pid,"dns":dns_child.pid},mixed=dns_mixed)
            sys.exit(0)
        if iam_replica_baseline:
            peer_port,peer_edge_port=port(),port()
            peer_cmd=[*api_cmd[:2],f"127.0.0.1:{peer_port}",*api_cmd[3:]]
            if iam_readiness:
                alternate=json.loads(registry.read_text())
                alternate["actions"]["docs:ReadinessFixture"]=alternate["actions"]["docs:Get"]
                alternate_path=tmp/"alternate-actions.jsonl"
                alternate_path.write_text(json.dumps(alternate)+"\n")
                peer_cmd[-1]=str(alternate_path)
            peer_env={**env,"ACLOUD_SCOPED_POLICY_URL":f"http://127.0.0.1:{peer_edge_port}",
                      "ACLOUD_IAM_SNAPSHOT_CATCHUP":"1" if iam_replica_catchup else "0"}
            if iam_reset_flow:
                peer_env["ACLOUD_IAM_PASSWORD_RESET_INTERNAL"]="0"
            if iam_person_signin:
                import runpy
                signin_fixture=runpy.run_path(str(repo/"tests/iam-person-signin-fixture.py"))
                gate_port=port()
                verification_gate=stack.enter_context(signin_fixture["verification_gate"](gate_port,account_api_port))
                peer_env["ACLOUD_ACCOUNT_ORIGIN"]=f"http://127.0.0.1:{gate_port}"
            spawn([*edge_cmd[:2],f"127.0.0.1:{peer_edge_port}",backend,str(tmp/"peer-policy.sqlite")],
                  edge_env,label="scoped-policy-peer")
            def ready_peer():
                with urllib.request.urlopen(f"http://127.0.0.1:{peer_port}/api/health",timeout=1) as r:
                    return r.status
            def start_peer(label):
                child=spawn(peer_cmd,peer_env,label=label)
                assert wait(ready_peer)==200 and child.poll() is None
                return child
            peer=start_peer("iam-api-peer")
            def restart_peer():
                peer.terminate();peer.wait(timeout=8)
                start_peer("iam-api-peer-restarted")
            def set_db_revision(revision):
                with connect_root(database=test_db,ssl_disabled=True,autocommit=True) as db,db.cursor() as cur:
                    cur.execute("UPDATE scoped_revision SET revision=%s WHERE id=1",(revision,))
            shared=None
            if iam_replica_shared:
                import hashlib
                def verify_digest_only(token,user):
                    with connect_root(database=test_db,ssl_disabled=True,autocommit=True) as db,db.cursor() as cur:
                        cur.execute("SHOW COLUMNS FROM scoped_console_session")
                        assert {row[0] for row in cur.fetchall()}=={"digest","user_id","expires_at"}
                        cur.execute("SELECT user_id FROM scoped_console_session WHERE digest=%s",(hashlib.sha256(token.encode()).digest(),))
                        assert cur.fetchall()==((user,),)
                def expire(token):
                    with connect_root(database=test_db,ssl_disabled=True,autocommit=True) as db,db.cursor() as cur:
                        assert cur.execute("UPDATE scoped_console_session SET expires_at=UTC_TIMESTAMP(6)-INTERVAL 1 SECOND WHERE digest=%s",
                                           (hashlib.sha256(token.encode()).digest(),))==1
                def store_available(available):
                    with connect_root(database=test_db,ssl_disabled=True,autocommit=True) as db,db.cursor() as cur:
                        if available:
                            cur.execute("RENAME TABLE test_offline_console_session TO scoped_console_session")
                        else:
                            cur.execute("RENAME TABLE scoped_console_session TO test_offline_console_session")
                shared=dict(verify_digest_only=verify_digest_only,expire=expire,store_available=store_available)
            if iam_reset_flow:
                def restart_a():
                    api_child.terminate();api_child.wait(timeout=8)
                    child=spawn(api_cmd,env,label="iam-reset-restarted")
                    def ready_a():
                        with urllib.request.urlopen(backend+"/api/health",timeout=1) as r:
                            return r.status
                    assert wait(ready_a)==200 and child.poll() is None

                def read_state(user,operation):
                    with connect_root(database=test_db,ssl_disabled=True,autocommit=True) as db,db.cursor() as cur:
                        cur.execute("SELECT o.started_revision,o.completed_revision,h.operation_id IS NOT NULL "
                                    "FROM scoped_person_reset_operation o LEFT JOIN scoped_person_reset_hold h "
                                    "ON h.operation_id=o.operation_id AND h.user_id=o.user_id "
                                    "WHERE o.operation_id=%s AND o.user_id=%s",(operation,user))
                        row=cur.fetchone()
                        cur.execute("SELECT COUNT(*) FROM scoped_console_session WHERE user_id=%s",(user,))
                        sessions,=cur.fetchone()
                        cur.execute("SELECT operation FROM scoped_audit WHERE target=%s AND operation IN "
                                    "('begin_person_password_reset','finish_person_password_reset') ORDER BY revision",(user,))
                        audit=[kind for (kind,) in cur.fetchall()]
                    with connect_root(database="acloud-account",ssl_disabled=True,autocommit=True) as db,db.cursor() as cur:
                        cur.execute("SELECT COUNT(*) FROM scoped_password_reset_receipt WHERE user_id=%s",(user,))
                        receipts,=cur.fetchone()
                    return row,sessions,audit,receipts

                result=reset_flow_fixture["verify"](api_port,peer_port,edge_port,peer_edge_port,account_api_port,
                    pw,keys["ACLOUD_ACCOUNT_IAM_TOKEN"],reset_relay,read_state,restart_a)
                (out/"iam-password-reset-flow.json").write_text(json.dumps(result,indent=2)+"\n")
                print(json.dumps(result),flush=True)
                sys.exit(0)
            if iam_person_signin:
                def evidence(user):
                    with connect_root(database=test_db,ssl_disabled=True,autocommit=True) as db,db.cursor() as cur:
                        cur.execute("SELECT 1 FROM scoped_person_signin_block WHERE user_id=%s",(user,))
                        blocked=cur.fetchone() is not None
                        cur.execute("SELECT COUNT(*) FROM scoped_console_session WHERE user_id=%s",(user,))
                        count,=cur.fetchone()
                        cur.execute("SELECT revision,operation FROM scoped_audit WHERE target=%s AND operation IN "
                                    "('disable_person_signin','enable_person_signin') ORDER BY revision",(user,))
                        return blocked,count,list(cur.fetchall())
                def stage_reset_fixture(user, operation, pending):
                    # Install synthetic IAM-only state; no feature route calls Account.
                    with connect_root(database=test_db,ssl_disabled=True,autocommit=False) as db,db.cursor() as cur:
                        cur.execute("SELECT revision FROM scoped_revision WHERE id=1 FOR UPDATE")
                        old,=cur.fetchone()
                        new=old+1
                        if pending:
                            cur.execute("INSERT INTO scoped_person_reset_operation"
                                        "(operation_id,user_id,started_revision) VALUES(%s,%s,%s)",
                                        (operation,user,new))
                            cur.execute("INSERT INTO scoped_person_reset_hold(user_id,operation_id) VALUES(%s,%s)",
                                        (user,operation))
                            # Leave the fixture's session row to exercise the hold's lookup guard.
                        else:
                            cur.execute("DELETE FROM scoped_console_session WHERE user_id=%s",(user,))
                            assert cur.execute("UPDATE scoped_person_reset_operation SET completed_revision=%s "
                                               "WHERE operation_id=%s AND user_id=%s AND completed_revision IS NULL",
                                               (new,operation,user))==1
                            assert cur.execute("DELETE FROM scoped_person_reset_hold WHERE user_id=%s AND operation_id=%s",
                                               (user,operation))==1
                        cur.execute("UPDATE scoped_revision SET revision=%s WHERE id=1",(new,))
                        db.commit()
                        return new
                result=signin_fixture["verify"](
                    api_port,peer_port,edge_port,peer_edge_port,account_api_port,dns_http,pw,evidence,verification_gate,
                    stage_reset_fixture,restart_peer)
                (out/"iam-person-signin.json").write_text(json.dumps(result,indent=2)+"\n")
                print(json.dumps(result),flush=True)
                sys.exit(0)
            if iam_traffic_drain:
                def stop_policy():
                    edge_child.terminate();edge_child.wait(timeout=8)
                def start_cold_policy():
                    cold=tmp/"cold-traffic-policy.sqlite"
                    assert not cold.exists()
                    spawn([*edge_cmd[:-1],str(cold)],edge_env,label="scoped-policy-traffic-cold")
                import runpy
                result=runpy.run_path(str(repo/"tests/iam-traffic-drain-fixture.py"))["verify"](
                    api_port,peer_port,edge_port,peer_edge_port,pw,keys["ACLOUD_SCOPED_SYNC_TOKEN"],
                    stop_policy,start_cold_policy)
                (out/"iam-traffic-drain.json").write_text(json.dumps(result,indent=2)+"\n")
                print(json.dumps(result),flush=True)
                sys.exit(0)
            if iam_readiness:
                readiness_fixture["wait_policy_revision"](peer_edge_port,
                    readiness_fixture["request"](edge_port,"/ready")[1]["revision"])
                result=readiness_fixture["verify_readiness"](api_port,peer_port,edge_port,peer_edge_port,
                    pw,db_online,policy_online,set_db_revision,shared["store_available"])
                (out/"iam-readiness.json").write_text(json.dumps(result,indent=2)+"\n")
                print(json.dumps(result),flush=True)
                sys.exit(0)
            import runpy
            result=runpy.run_path(str(repo/"tests/iam-replica-baseline-fixture.py"))["verify"](
                api_port,peer_port,edge_port,peer_edge_port,dns_http,pw,restart_peer,
                catchup=iam_replica_catchup,set_db_revision=set_db_revision,shared=shared)
            if iam_replica_catchup and not iam_replica_shared:
                log=[json.loads(line) for line in (tmp/"iam-api-peer.log").read_text().splitlines() if '"iam_snapshot_catchup"' in line]
                assert [(row["previous_revision"],row["revision"]) for row in log]==[
                    (result["before_revision"],result["after_revision"])],log
                result["snapshot_publications"]=len(log)
            name="iam-shared-session" if iam_replica_shared else "iam-replica-catchup" if iam_replica_catchup else "iam-replica-baseline"
            (out/(name+".json")).write_text(json.dumps(result,indent=2)+"\n")
            print(json.dumps(result),flush=True)
            sys.exit(0)
        if dns_limited_scope:
            if os.environ.get("ACLOUD_TEST_DNS_LIMITED_BROWSER")=="1":
                import runpy
                proxy=runpy.run_path(str(repo/"tests/iam-browser-smoke.py"))["browser_origin"]
                dist=Path(os.environ.get("ACLOUD_TEST_IAM_DIST",repo/"web/acloud-iam/dist")).resolve()
                with proxy(dist,{"iam":api_port,"account":account_api_port,"dns":dns_http,"kubernetes":kube_api_port},account_dist=account_dist) as origin:
                    result=spawn(["node",str(repo/"tests/iam-restricted-grant-readback-browser.cjs")],
                                 {**os.environ,"ACLOUD_SCOPE_UI":origin,"ACLOUD_CONSOLE_BROWSER_PASSWORD":pw},
                                 label="restricted-grant-readback-browser")
                    assert result.wait(timeout=110)==0,"restricted DNS readback browser regression failed"
                    print((tmp/"restricted-grant-readback-browser.log").read_text(),end="",flush=True)
            with connect_root(database=test_db,ssl_disabled=True,autocommit=True) as db,db.cursor() as cur:
                limited_scope_fixture["verify"](backend,dns_env["PORTAL_DNS_BACKEND_URL"],pw,
                                                keys["ACLOUD_DNS_LIFECYCLE_TOKEN"],cur,account_env["PORTAL_ACCOUNT_BACKEND_URL"])
            sys.exit(0)
        if dns_window_scale:
            if os.environ.get("ACLOUD_TEST_IAM_PICKER_WINDOW")=="1":
                dns_window_fixture["verify_iam"](backend,pw,tmp/"scoped-policy.log",dns_window_scale)
            else:
                dns_window_fixture["verify"](backend,dns_env["PORTAL_DNS_BACKEND_URL"],pw,tmp/"scoped-policy.log",dns_window_scale)
            sys.exit(0)
        if dns_default_sets:
            check=dns_default_fixture["verify"](backend,dns_env["PORTAL_DNS_BACKEND_URL"],pw,
                tmp/"scoped-policy.log",dns_default_sets=="baseline")
            edge_child.terminate();edge_child.wait(timeout=8)
            check(503)
            spawn(edge_cmd,edge_env,label="scoped-policy-dns-default-restarted")
            assert wait(policy_ready)
            check(200)
            print("DNS startup: 200 before, 503 during, 200 after real Policy restart",flush=True)
            sys.exit(0)
        if dns_account_picker_sets:
            check=dns_account_fixture["verify"](backend,dns_env["PORTAL_DNS_BACKEND_URL"],pw,
                tmp/"scoped-policy.log",dns_account_picker_sets=="baseline")
            edge_child.terminate();edge_child.wait(timeout=8)
            check(503)
            spawn(edge_cmd,edge_env,label="scoped-policy-dns-accounts-restarted")
            assert wait(policy_ready)
            check(200)
            print("DNS account picker: 200 before, 503 during, 200 after real Policy restart",flush=True)
            sys.exit(0)
        if dns_project_picker_sets:
            check=dns_project_fixture["verify"](backend,dns_env["PORTAL_DNS_BACKEND_URL"],pw,
                tmp/"scoped-policy.log",grant_scope_fixture,dns_project_picker_sets=="baseline")
            edge_child.terminate();edge_child.wait(timeout=8)
            check(503)
            spawn(edge_cmd,edge_env,label="scoped-policy-dns-projects-restarted")
            assert wait(policy_ready)
            check(200)
            print("DNS project picker: 200 before, 503 during, 200 after real Policy restart",flush=True)
            sys.exit(0)
        if workspace_restore_sets:
            check=restore_fixture["verify"](backend,pw,tmp/"scoped-policy.log",wait,grant_scope_fixture,workspace_restore_sets=="baseline")
            edge_child.terminate();edge_child.wait(timeout=8)
            check(503)
            spawn(edge_cmd,edge_env,label="scoped-policy-workspace-restore-restarted")
            assert wait(policy_ready)
            check(200)
            print("Workspace restore: 200 before, 503 during, 200 after real Policy restart",flush=True)
            sys.exit(0)
        if user_inspection_sets:
            check=inspection_fixture["verify"](backend,pw,tmp/"scoped-policy.log",wait,grant_scope_fixture,user_inspection_sets=="baseline")
            edge_child.terminate();edge_child.wait(timeout=8)
            check(503)
            spawn(edge_cmd,edge_env,label="scoped-policy-user-inspection-restarted")
            assert wait(policy_ready)
            check(200)
            print("User inspection sets: 200 before, 503 during, 200 after real Policy restart",flush=True)
            sys.exit(0)
        if project_batch:
            project_fixture["verify"](backend,pw,tmp/"scoped-policy.log",wait)
        elif grant_scope_batch:
            check=grant_scope_fixture["verify"](backend,pw,tmp/"scoped-policy.log",wait)
            edge_child.terminate();edge_child.wait(timeout=8)
            check(503)
            spawn(edge_cmd,edge_env,label="scoped-policy-grants-restarted")
            assert wait(policy_ready)
            check(200)
            print("Grant project listing: 200 before, 503 during, 200 after real Policy restart",flush=True)
            sys.exit(0)
        if entitlement_scope_batch:
            entitlement_scope_fixture["verify"](backend,pw,tmp/"scoped-policy.log",wait)
        elif options_batch:
            options_fixture["verify"](backend,pw,tmp/"scoped-policy.log",wait,options_fault)
        elif account_entry_proof:
            check=entry_fixture["verify"](backend,account_env["PORTAL_ACCOUNT_BACKEND_URL"],pw,tmp/"scoped-policy.log",
                **({"project_management":True} if project_parent_window else {}))
            edge_child.terminate();edge_child.wait(timeout=8)
            check(503)
            spawn(edge_cmd,edge_env,label="scoped-policy-account-entry-restarted")
            assert wait(policy_ready)
            check(200)
            print("Account entry outage: 200 before, 503 during, 200 after real Policy restart")
        elif project_only_workspace or workspace_navigation:
            check=project_only_fixture["verify"](backend,pw,tmp/"scoped-policy.log",navigation=workspace_navigation)
            edge_child.terminate();edge_child.wait(timeout=8)
            check(503)
            spawn(edge_cmd,edge_env,label="scoped-policy-project-only-restarted")
            assert wait(policy_ready)
            check(200)
            print("Project-only workspace outage: 200 before, 503 during, 200 after real Policy restart")
        elif catalog_relations_batch:
            check=relations_fixture["verify"](backend,pw,tmp/"scoped-policy.log",wait)
            edge_child.terminate();edge_child.wait(timeout=8)
            check(503)
            spawn(edge_cmd,edge_env,label="scoped-policy-catalogue-restarted")
            assert wait(policy_ready)
            check(200)
            print("Catalogue relations outage: 200 before, 503 during, 200 after real Policy restart")
        elif user_roles_batch:
            check=user_roles_fixture["verify"](backend,pw,tmp/"scoped-policy.log",wait)
            edge_child.terminate();edge_child.wait(timeout=8)
            check(503)
            spawn(edge_cmd,edge_env,label="scoped-policy-user-roles-restarted")
            assert wait(policy_ready)
            check(200)
            print("User detail Roles outage: 200 before, 503 during, 200 after real Policy restart")
        elif overview_batch:
            check=overview_fixture["verify"](backend,pw,tmp/"scoped-policy.log",wait)
            edge_child.terminate();edge_child.wait(timeout=8)
            check(503)
            spawn(edge_cmd,edge_env,label="scoped-policy-overview-restarted")
            assert wait(policy_ready)
            check(200)
            print("Authorization Overview outage: 200 before, 503 during, 200 after real Policy restart")
        else:
            subprocess.run(["node",str(repo/"tests"/browser_script)],env={**os.environ,
                "ACLOUD_IAM_TEST":iam,"ACLOUD_DIRECT_WEB_PORT":str(iam_port),"ACLOUD_CONSOLE_BROWSER_PASSWORD":pw,"ACLOUD_CONSOLE_OUT":str(out),
                "ACLOUD_CONSOLE_POLICY_LOG":str(tmp/"scoped-policy.log"),
                "ACLOUD_CONSOLE_POLICY_READ_BUDGET":str(tmp/"policy-read-budget.jsonl")},check=True)
        if group_page:
            import urllib.error
            login=urllib.request.Request(backend+"/api/login",
                data=json.dumps({"username":"group-auditor","password":pw}).encode(),
                headers={"Content-Type":"application/json"})
            with urllib.request.urlopen(login,timeout=5) as res:
                group_cookie=res.headers["Set-Cookie"].split(";",1)[0]
            def group_members(limit=15,query="",status=200,authenticated=True):
                request=urllib.request.Request(backend+"/api/scoped/group-members-page",
                    data=json.dumps({"scope":acct,"group":group,"limit":limit,"query":query}).encode(),
                    headers={"Content-Type":"application/json",**({"Cookie":group_cookie} if authenticated else {})})
                try: response=urllib.request.urlopen(request,timeout=5)
                except urllib.error.HTTPError as error: response=error
                with response:
                    result=json.load(response)
                    assert response.status==status,(response.status,status,result)
                    if status!=200: assert "items" not in result
                    return result
            budget=tmp/"policy-read-budget.jsonl"
            for size,query,expected_rows in [(15,"missing-member",0),(15,"",15),(30,"",25)]:
                offset=budget.stat().st_size
                assert len(group_members(size,query)["items"])==expected_rows
                with budget.open("rb") as stream:
                    stream.seek(offset)
                    calls=[json.loads(line) for line in stream]
                assert len(calls)==1 and calls[0]["status"]==200 and calls[0]["version_matches"],calls
                assert sorted(calls[0]["actions"])==["iam:GetGroup","iam:ListUsers"],calls
                print(f"Group member page ({expected_rows} rows): one Policy RPC",flush=True)
            group_members(status=401,authenticated=False)
            edge_child.terminate();edge_child.wait(timeout=8)
            group_members(status=503)
            spawn(edge_cmd,edge_env,label="scoped-policy-group-members-restarted")
            assert wait(policy_ready)
            group_members()
            print("Group members with real Policy outage: 200 before, 503 without rows during, 200 after restart",flush=True)
        if resource_crud:
            with connect_root(database=test_db,
                                 ssl_disabled=True,autocommit=True) as db,db.cursor() as cur:
                cur.execute("SELECT operation,COUNT(*) FROM scoped_audit WHERE operation IN "
                    "('delete_policy','delete_group','delete_role','remove_group_member','remove_workspace') GROUP BY operation")
                assert dict(cur.fetchall())==dict.fromkeys(
                    ("delete_policy","delete_group","delete_role","remove_group_member","remove_workspace"),1)
                cur.execute("SELECT COUNT(*) FROM `acloud-dns`.acloud_dns_zone WHERE scope='a/crud-dns-guard/dns-used'")
                assert cur.fetchone()==(1,)
            print("MySQL: each successful deletion/removal audited exactly once; blocked DNS project and its zone remain intact.",flush=True)
        if os.environ.get("ACLOUD_TEST_MEMBERS_BATCH")=="1":
            import statistics
            login=urllib.request.Request(backend+"/api/login",
                data=json.dumps({"username":"gaoyan","password":pw}).encode(),
                headers={"Content-Type":"application/json"})
            with urllib.request.urlopen(login,timeout=5) as res:
                cookie=res.headers["Set-Cookie"].split(";",1)[0]
            for size in (5,15):
                def member_page():
                    req=urllib.request.Request(backend+"/api/scoped/workspace-members-page",
                        data=json.dumps({"scope":"a/members-fixture","limit":size,"query":"workspace-person"}).encode(),
                        headers={"Cookie":cookie,"Content-Type":"application/json"})
                    with urllib.request.urlopen(req,timeout=8) as res:
                        body=json.load(res)
                        assert len(body["items"])==size and body["next_cursor"]
                log=tmp/"scoped-policy.log"
                time.sleep(.15)
                offset=log.stat().st_size
                elapsed=[]
                for _ in range(30):
                    start=time.perf_counter()
                    member_page()
                    elapsed.append((time.perf_counter()-start)*1000)
                def requests():
                    with log.open() as stream:
                        stream.seek(offset)
                        raw=stream.read()
                    rows=[json.loads(line) for line in raw.splitlines() if line.startswith("{") and line.endswith("}")]
                    rows=[r for r in rows if r.get("event")=="policy_decision" and r.get("username")=="gaoyan"]
                    actions=lambda name:[r for r in rows if r.get("action","").lower()==name]
                    baseline=os.getenv("ACLOUD_TEST_LIST_SCOPE_BASELINE")=="1"
                    scalar=os.getenv("ACLOUD_TEST_SINGLE_ROW_BASELINE")=="1"
                    expected_get=(size+1 if scalar else 1) if (baseline or scalar) else 0
                    calls={r["policy_request_id"] for r in rows}
                    expected=4+expected_get if (baseline or scalar) else 1
                    if len(actions("iam:listusers"))<30 or len(calls)<30*expected:
                        raise OSError("waiting for policy requests")
                    assert len(calls)==30*expected and len(actions("iam:listusers"))==30,(size,len(calls),expected)
                    assert len({r["policy_request_id"] for r in actions("iam:getuser")})==30*expected_get,(size,len(rows))
                    return expected,expected_get
                count,gets=wait(requests)
                print(f"IAM members {size} rows, 30 requests: {count} Policy RPCs/page, {gets} for GetUser; "
                      f"P50 {statistics.median(elapsed):.2f} ms, P95 {sorted(elapsed)[28]:.2f} ms")
            if not os.getenv("ACLOUD_TEST_SINGLE_ROW_BASELINE"):
                import urllib.error
                edge_child.terminate()
                edge_child.wait(timeout=8)
                try:
                    member_page()
                    raise AssertionError("Policy outage must not return a successful or empty list")
                except urllib.error.HTTPError as exc:
                    assert exc.code==503, exc
                spawn(edge_cmd,edge_env,label="scoped-policy-members-restarted")
                assert wait(policy_ready)
                member_page()
                print("IAM members with Policy outage: 200 before, 503 while unavailable, 200 after restart")
        if os.environ.get("ACLOUD_TEST_POLICY_DECISION_LOG")=="1":
            def real_policy_records():
                rows=[]
                for line in (tmp/"scoped-policy.log").read_text().splitlines():
                    try:
                        row=json.loads(line)
                    except ValueError:
                        continue
                    if row.get("event")=="policy_decision" and row.get("status")==200:
                        rows.append(row)
                if not any(row.get("policy_basis")=="selected_role" for row in rows):
                    raise OSError("waiting for role-specific Policy log")
                return rows
            rows=wait(real_policy_records)
            selected=[r for r in rows if r["policy_basis"]=="selected_role"]
            entry="acloud-dns-server" if dns_check else "acloud-iam-server"
            assert any(r["caller_service"]=="acloud-iam-server" and r["requester"] and r["username"] and
                       r["selected_role"] and r["entry_service"]==entry and r["resource"].startswith("arn:") and
                       ":" in r["action"] and r["decision"] in {"allow","explicit_deny","implicit_deny"} for r in selected)
            assert any(r["policy_basis"]=="all_roles" and r["selected_role"] is None for r in rows)
            if dns_check:
                assert any(r["entry_service"]==entry and r["target_service"]=="dns" for r in rows)
            else:
                assert any(r["entry_service"]=="acloud-account-server" and r["target_service"]=="iam" for r in rows)
            print("IAM -> Policy logs: real entry service, requester/username, selected and default roles, ARN and decision verified")
        if os.environ.get("ACLOUD_TEST_GRANT_PAGE")=="1":
            import urllib.error
            login=urllib.request.Request(backend+"/api/login",
                data=json.dumps({"username":"gaoyan","password":pw}).encode(),
                headers={"Content-Type":"application/json"})
            with urllib.request.urlopen(login,timeout=5) as res:
                cookie=res.headers["Set-Cookie"].split(";",1)[0]
            def grant_status(audit=False):
                route="/api/scoped/grant-audit-page" if audit else "/api/scoped/grants-page"
                payload=({"scope":"a/page-fixture/reporting","filter":{"field":"actor","value":"gaoyan"},"limit":15}
                         if audit else {"scope":"a/page-fixture","all_projects":True,"limit":15})
                req=urllib.request.Request(backend+route,
                    data=json.dumps(payload).encode(),
                    headers={"Cookie":cookie,"Content-Type":"application/json"})
                try:
                    with urllib.request.urlopen(req,timeout=8) as res:return res.status
                except urllib.error.HTTPError as e:return e.code
            assert grant_status()==200
            policy_log=tmp/"scoped-policy.log"
            audit_offset=policy_log.stat().st_size
            assert grant_status(audit=True)==200
            def audit_requests():
                rows=[]
                for line in policy_log.read_bytes()[audit_offset:].splitlines():
                    try:
                        row=json.loads(line)
                    except ValueError:
                        continue
                    if row.get("event")=="policy_decision" and row.get("action")=="iam:ListGrantAudit":
                        rows.append(row)
                if not rows:
                    raise OSError("waiting for the audit Policy log")
                return {row["policy_request_id"] for row in rows}
            assert len(wait(audit_requests))==1, "one Policy request per filtered audit page"
            print("Filtered audit: one real Policy request for the page, not per event")
            edge_child.terminate();edge_child.wait(timeout=8)
            assert grant_status()==grant_status(audit=True)==503, "a Policy outage cannot look like an empty page"
            spawn(edge_cmd,edge_env,label="scoped-policy-grant-page-restarted")
            assert wait(policy_ready)
            assert grant_status()==grant_status(audit=True)==200
            print("Grant page and filtered audit Policy outage: 200 before, 503 during, 200 after real Policy restart")
        if strict_admin:
            with connect_root(database=test_db,
                                 ssl_disabled=True,autocommit=True) as db,db.cursor() as cur:
                cur.execute("SELECT COUNT(*) FROM information_schema.COLUMNS WHERE TABLE_SCHEMA=DATABASE() AND ((TABLE_NAME='scoped_user' AND COLUMN_NAME='platform_admin') OR (TABLE_NAME='scoped_member' AND COLUMN_NAME='is_admin'))")
                assert cur.fetchone()==(0,),"fresh schema must not define administrator flags"
                cur.execute("SELECT m.scope_id,o.user_id FROM scoped_member m JOIN scoped_account_owner o ON o.account_id=m.scope_id AND o.user_id=m.user_id WHERE m.user_id='admin'")
                assert cur.fetchone()==("a/legacy","admin"),"membership and ownership must remain"
                cur.execute("SELECT role_id FROM scoped_grant WHERE subject_id='admin'")
                assert set(cur.fetchall())=={("system/personal-self-service",),("system/builtin-account-reader",),("system/empty-admin",)}
                cur.execute("SELECT COUNT(*) FROM scoped_scope WHERE slug IN ('name-bypass','no-policy','deny-admin','after-revoke','owner-bypass')")
                assert cur.fetchone()==(0,)
                print("MySQL verified: membership and account ownership still exist, but the revoked admin role is absent and rejected changes wrote nothing")
        if outage_check:
            import urllib.error
            login=urllib.request.Request(backend+"/api/login",data=json.dumps({"username":"gaoyan","password":pw}).encode(),
                headers={"Content-Type":"application/json"})
            with urllib.request.urlopen(login,timeout=5) as res:
                cookie=res.headers["Set-Cookie"].split(";",1)[0]
            def call_status(url,cookie=None):
                headers={"Cookie":cookie} if cookie else {}
                body=None
                if url.endswith("/api/account/users-page"):
                    headers.update({"Content-Type":"application/json","X-ACloud-Intent":"account-admin"})
                    body=b'{"limit":15}'
                req=urllib.request.Request(url,data=body,headers=headers)
                try:
                    with urllib.request.urlopen(req,timeout=8) as res: return res.status
                except urllib.error.HTTPError as e:
                    return e.code
            cases=[
                ("Account",account_env["PORTAL_ACCOUNT_BACKEND_URL"]+"/api/account/users-page",{503}),
                ("DNS",dns_env["PORTAL_DNS_BACKEND_URL"]+"/api/dns/zones?scope=a%2Fops%2Fdev",{503}),
                ("Kubernetes",kube_env["PORTAL_KUBE_BACKEND_URL"]+"/api/kubernetes/clusters?scope=a%2Fops%2Fdev",{503}),
            ]
            evidence=[]
            for product,url,_ in cases:
                anon=call_status(url)
                before=call_status(url,cookie)
                assert (anon,before)==(401,200),(product,anon,before)
                evidence.append({"service":product,"no_session":anon,"iam_available":before})
            # Leave IAM/session and MySQL running: only the actual PDP stops.
            edge_child.terminate();edge_child.wait(timeout=8)
            for row,(product,url,expected) in zip(evidence,cases):
                code=call_status(url,cookie)
                assert code in expected,(product,code)
                row["iam_unavailable"]=code
            spawn(edge_cmd,edge_env,label="scoped-policy-restarted")
            assert wait(policy_ready)
            for row,(_,url,_) in zip(evidence,cases):
                assert call_status(url,cookie)==200
                row["edge_restarted"]=200
            (out/"iam-fail-closed.json").write_text(json.dumps(evidence,indent=2))
            print("Direct Account, DNS, Kubernetes APIs: 401 without session, 200 with Policy Allow, 503 when only Policy edge is stopped, 200 after restart")
        if os.environ.get("ACLOUD_TEST_UNIFIED")=="1":
            import hashlib
            import sqlite3
            with sqlite3.connect(tmp/"scoped-policy.sqlite") as cached:
                version,doc=cached.execute("SELECT version,document FROM scoped_review_cache WHERE id=1").fetchone()
            checksum=hashlib.sha256(doc.encode()).hexdigest()
            def fence(revision,fingerprint,expect):
                req=urllib.request.Request(edge_base+"/v1/scoped/evaluate",
                    headers={"Authorization":"Bearer "+keys["ACLOUD_SCOPED_CHECK_TOKEN"],"Content-Type":"application/json"},
                    data=json.dumps({"revision":revision,"fingerprint":fingerprint,"checks":[]}).encode())
                try:
                    response=urllib.request.urlopen(req,timeout=4)
                except urllib.error.HTTPError as e:
                    response=e
                with response:
                    assert response.code==expect,(response.code,expect,revision)
            fence(version,checksum,200)
            fence(version-1,checksum,503)
            fence(version,"0"*64,503)
            print("Policy version fence: current snapshot accepted; stale revision and mismatched fingerprint refused")
        if entitlements_check:
            with connect_root(database=test_db,ssl_disabled=True) as db,db.cursor() as cur:
                cur.execute("SELECT details FROM scoped_grant_batch_log ORDER BY revision")
                assert [json.loads(row[0])["scopes"] for row in cur.fetchall()]==[["a/ops/prod","a/ops/qa"],["a/ops"]]
            print("MySQL: batch audit preserves exact scopes and contains no partial writes")
        if dns_check:
            # New process must read its catalog from the same database.
            dns_child.terminate();dns_child.wait(timeout=8)
            spawn(dns_cmd,dns_process_env,label="dns-api-restarted")
            assert wait(dns_status)==200
            login=urllib.request.Request(backend+"/api/login",
                data=json.dumps({"username":"admin" if os.environ.get("ACLOUD_TEST_ACCESS_BOOTSTRAP")=="1" else "gaoyan","password":pw}).encode(),
                headers={"Content-Type":"application/json"})
            with urllib.request.urlopen(login) as res: cookie=res.headers["Set-Cookie"].split(";")[0]
            if os.environ.get("ACLOUD_TEST_UNIFIED")=="1":
                unsupported=urllib.request.Request(backend+"/api/scoped/dns/authorize",
                    headers={"Cookie":cookie,"Content-Type":"application/json",
                             "Authorization":"Bearer "+keys["ACLOUD_DNS_IAM_TOKEN"]},
                    data=json.dumps({"scope":"a/infra/default","action":"dns:ListZones"}).encode())
                try:
                    urllib.request.urlopen(unsupported,timeout=4)
                    raise AssertionError("scope-only DNS protocol must not be accepted")
                except urllib.error.HTTPError as e:
                    assert e.code==400,e.code
                print("Old DNS scope-only protocol rejected before authorization")
            url=dns_env["PORTAL_DNS_BACKEND_URL"]+"/api/dns/zones?scope=a%2Finfra%2Fdefault"
            with urllib.request.urlopen(urllib.request.Request(url,headers={"Cookie":cookie})) as res: zones=json.load(res)["items"]
            expected=["dns-auth-demo.internal","persist.internal"] if os.environ.get("ACLOUD_TEST_UNIFIED")=="1" else ["persist.internal"]
            assert sorted(z["name"] for z in zones)==expected
            url=url.replace("/zones?","/zones/"+next(z for z in zones if z["name"]=="persist.internal")["id"]+"/records?")
            if os.environ.get("ACLOUD_TEST_UNIFIED")=="1":
                import sqlite3
                with sqlite3.connect(tmp/"scoped-policy.sqlite") as edge:
                    rev,raw=edge.execute("SELECT version,document FROM scoped_review_cache WHERE id=1").fetchone()
                    assert rev==json.loads(raw)["revision"]
                    assert set(json.loads(raw))=={"revision","registry","policies"}
                with connect_root(database=test_db,ssl_disabled=True,autocommit=True) as db,db.cursor() as cur:
                    cur.execute("SELECT name,version FROM `acloud-dns`.acloud_dns_zone WHERE name IN ('dns-auth-demo.internal','dns-unauthorized.internal','dns-after-revoke.internal')")
                    assert cur.fetchall()==(("dns-auth-demo.internal",2),)
                print("MySQL and Policy cache: no denied writes, revisioned policy bundle contains no credentials")
            with urllib.request.urlopen(urllib.request.Request(url,headers={"Cookie":cookie})) as res: records=json.load(res)["items"]
            assert [(r["type"],r["value"],r["version"]) for r in records]==[("MX","mail.persist.internal.",1)]
            print("DNS: domain and MX record survive backend restart; no resolver involved")
        if product_check:
            with connect_root(database=test_db,ssl_disabled=True) as db,db.cursor() as cur:
                cur.execute("SELECT a.account_id,l.username FROM scoped_account_owner a JOIN scoped_user_login l ON l.user_id=a.user_id JOIN scoped_member m ON m.user_id=a.user_id AND m.scope_id=a.account_id")
                expected_owners={('a/engineering','portal-owner'),('a/delivery','gaoyan')}
                if os.environ.get("ACLOUD_TEST_ACCOUNT_ALL_PAGING")=="1":
                    expected_owners.update((f'a/paged-account-{n:02}','paging-user-16') for n in range(17))
                owners=set(cur.fetchall())
                assert owners==expected_owners,owners
                cur.execute("SELECT COUNT(*) FROM scoped_scope WHERE id IN ('a/missing-owner','a/unknown-owner')")
                assert cur.fetchone()==(0,)
                cur.execute("SELECT m.scope_id FROM scoped_member m JOIN scoped_user_login l ON l.user_id=m.user_id WHERE l.username='portal-member' ORDER BY m.scope_id")
                assert cur.fetchall()==(('a/delivery',),)
                cur.execute("SELECT COUNT(*) FROM scoped_grant g JOIN scoped_user_login l ON l.user_id=g.subject_id "
                            "WHERE l.username='portal-member' AND g.subject_kind='user' "
                            "AND (g.scope_id=%s OR g.scope_id LIKE %s)", ("a/engineering", "a/engineering/%"))
                assert cur.fetchone()==(0,)
                cur.execute("SELECT COUNT(*) FROM scoped_account_suspension")
                assert cur.fetchone()==(0,)
                cur.execute("SELECT u.name,d.description,d.email,d.phone FROM scoped_user u JOIN scoped_user_login l ON l.user_id=u.id JOIN scoped_person_details d ON d.user_id=u.id WHERE l.username='portal-member'")
                assert cur.fetchall()==(("控制台测试用户","用于验证独立资料编辑","member@example.test","1234567890"),)
            print("MySQL: account owner, personal profile update, saved membership, and account-only access removal verified")
        if inventory_check or kube_check:
            verbs = ("CordonNode", "UncordonNode") if inventory_check else ("UpdateCluster", "DeleteCluster")
            actions = {"kubernetes:" + verb for verb in verbs}
            def mutation_checks():
                seen = {}
                for line in (tmp/"scoped-policy.log").read_bytes().splitlines():
                    try:
                        row = json.loads(line)
                    except ValueError:
                        continue
                    if row.get("event") == "policy_decision" and row.get("action") in actions:
                        seen.setdefault(row["policy_request_id"], set()).add(row["action"])
                if set().union(*seen.values()) != actions:
                    raise OSError("waiting for both actual Kubernetes mutation decisions")
                return seen
            requests = wait(mutation_checks)
            assert all(len(checks) == 1 for checks in requests.values()), requests
            print(f"Kubernetes: {len(requests)} real mutation requests evaluated only the submitted write action")
        if inventory_check:
            with connect_root(database=test_db,ssl_disabled=True) as db,db.cursor() as cur:
                cur.execute("SELECT node_id,unschedulable,version FROM `acloud-kubernetes`.kubernetes_node_inventory WHERE cluster_id='inventory-obsi' ORDER BY node_id")
                assert cur.fetchall()==(("protected-1",0,0),("worker-1",0,2))
                cur.execute("SELECT node_id,unschedulable,inventory_version FROM `acloud-kubernetes`.kubernetes_node_scheduling_audit ORDER BY seq")
                assert cur.fetchall()==(("worker-1",1,1),("worker-1",0,2))
            print("MySQL: both permitted scheduling changes and no denied writes were persisted")
        if kube_check:
            fixture=json.loads((out/"kubernetes-directory-ids.json").read_text())
            with connect_root(database="acloud-kubernetes",ssl_disabled=True) as db,db.cursor() as cur:
                cur.execute("SELECT scope,name,description,version,deleted FROM kubernetes_cluster_directory WHERE arn=%s",
                            ("arn:acloud:kubernetes:::cluster/"+fixture["created"],))
                row=cur.fetchone()
                assert row and row[0]=='a/platform/default' and row[4]==0, row
                cur.execute("SELECT COUNT(*) FROM kubernetes_cluster_audit")
                assert cur.fetchone()[0]>=4
        if lifecycle_check:
            with connect_root(database=test_db,ssl_disabled=True) as db,db.cursor() as cur:
                cur.execute("SELECT u.id,u.password_hash FROM `acloud-account`.scoped_user u JOIN `acloud-account`.scoped_user_login l ON l.user_id=u.id WHERE l.username='monitor-reader'")
                user_id,password_hash=cur.fetchone()
                assert user_id.startswith('u_') and len(user_id)==34 and password_hash.startswith('$argon2id$')
                cur.execute("SELECT description,email,phone FROM scoped_person_details WHERE user_id=%s",(user_id,))
                assert cur.fetchone()==('已更新的用户描述','monitor-reader@example.com','+86 13800000000')
                cur.execute("SELECT scope_id FROM scoped_member WHERE user_id=%s",(user_id,))
                assert cur.fetchone()==('a/research/observability',)
                cur.execute("SELECT operation,target FROM scoped_audit WHERE operation='add_member' ORDER BY revision")
                assert cur.fetchall()==(('add_member','a/research/observability:'+user_id),)
                cur.execute("SELECT COUNT(*) FROM scoped_invitation WHERE user_id=%s",(user_id,))
                assert cur.fetchone()==(0,)
                policy_id='a/research/observability/MonitorDocumentRead'
                cur.execute("SELECT d.role_id FROM scoped_role_description d JOIN scoped_role_policy p ON d.role_id=p.role_id "
                            "WHERE p.policy_id=%s AND d.description=%s",(policy_id,'项目管理员可编辑本项目角色'))
                [(role_id,)]=cur.fetchall()
                assert role_id.startswith('a/research/observability/r_')
                cur.execute("SELECT group_id FROM scoped_group_description WHERE description='更新后的组说明'")
                assert cur.fetchone()==('a/research/observability/monitor-readers',)
                cur.execute("SELECT code FROM scoped_group_code WHERE group_id='a/research/observability/monitor-readers'")
                assert cur.fetchone()==('monitor-readers',)
                cur.execute("SELECT p.owner,p.name,d.description FROM scoped_policy p JOIN scoped_policy_description d "
                            "ON p.id=d.policy_id WHERE p.id=%s",(policy_id,))
                assert cur.fetchall()==(('a/research/observability','监控文档限制','项目管理员可编辑本项目策略'),)
                cur.execute("SELECT operation,target,COUNT(*) FROM scoped_audit "
                            "WHERE operation IN ('edit_policy','edit_role') GROUP BY operation,target")
                assert set(cur.fetchall())=={('edit_policy',policy_id,2),('edit_role',role_id,2)}
            print("MySQL: identity and membership audit, updated workspace metadata and Policy/Role edit audit persisted")
        if ownership_check:
            with connect_root(database=test_db,ssl_disabled=True) as db,db.cursor() as cur:
                cur.execute("SELECT owner FROM scoped_resource WHERE id='arn:jaco:docs:::bucket/manual'")
                assert cur.fetchone()==('a/engineering/monitoring',)
                for table in ('scoped_policy','scoped_role','scoped_group','scoped_resource'):
                    cur.execute(f"SELECT DISTINCT owner FROM {table}")
                    assert {'system','a/engineering','a/engineering/monitoring'}.issubset({row[0] for row in cur})
            print("MySQL: all four object tables persist the canonical owner")
        if workspace_check:
            with connect_root(database=test_db,ssl_disabled=True) as db,db.cursor() as cur:
                cur.execute("SELECT s.name,m.description FROM scoped_scope s JOIN scoped_scope_metadata m ON m.scope_id=s.id WHERE s.id='a/r-and-d/monitoring'")
                assert cur.fetchone()==("监控与可观测性","集中管理告警规则与监控资源")
                cur.execute("SELECT operation FROM scoped_audit WHERE target='a/r-and-d/monitoring' ORDER BY revision")
                assert cur.fetchall()==(('project',),('edit_workspace',))
                cur.execute("SELECT COUNT(*) FROM scoped_scope WHERE id='a/r-and-d/temporary'")
                assert cur.fetchone()==(0,)
            with connect_root(database=test_db,ssl_disabled=True,autocommit=True) as db,db.cursor() as cur:
                cur.execute("SELECT public_id FROM scoped_workspace_number WHERE scope_id='a/r-and-d/monitoring'")
                existing_number=cur.fetchone()[0]
                assert len(existing_number)==16 and existing_number.isdecimal()
                cur.execute("SELECT public_id FROM scoped_workspace_number WHERE scope_id='a/r-and-d/default'")
                original_default=cur.fetchone()[0]
            api_child.terminate();api_child.wait(timeout=8)
            edge_child.terminate();edge_child.wait(timeout=8)
            # Restart without bootstrap settings: the saved account tree must
            # be rebuilt from MySQL, not injected from deployment config.
            spawn(api_cmd,env,label="iam-api-restarted")
            spawn(edge_cmd,edge_env,label="scoped-policy-workspace-restarted")
            assert wait(policy_ready)
            assert wait(health)==200
            req=urllib.request.Request(backend+"/api/login",
                data=json.dumps({"username":"admin" if os.environ.get("ACLOUD_TEST_ACCESS_BOOTSTRAP")=="1" else "gaoyan","password":pw}).encode(),
                headers={"Content-Type":"application/json"})
            with urllib.request.urlopen(req,timeout=5) as res: after=json.load(res)
            scopes={entry["id"]:entry for entry in after["scopes"]}
            assert scopes["a/r-and-d"]["name"]=="研发平台"
            assert scopes["a/r-and-d/monitoring"]["parent"]=="a/r-and-d"
            assert scopes["a/r-and-d/monitoring"]["description"]=="集中管理告警规则与监控资源"
            assert scopes["a/r-and-d/monitoring"]["public_id"]==existing_number
            import re
            assert scopes["a/r-and-d/default"]["public_id"]==original_default
            assert len([s for s in scopes.values() if s["kind"]=="account"])==len([s for s in scopes.values() if s["is_default"]])
            print("MySQL: legacy accounts get default projects; existing default IDs and names survive restart")
    except Exception:
        for label,log in logs:
            log.seek(0);sys.stderr.write(f"\n{label}:\n"+log.read())
        raise
