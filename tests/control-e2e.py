#!/usr/bin/env python3
"""Real MySQL, two Policy controls and a SQLite edge, without the old proxy.
Run against a fresh, disposable database with the upstream test credentials.
"""
import argparse
import contextlib
import json
import os
from pathlib import Path
import secrets
import socket
import subprocess
import time
import urllib.error
import urllib.parse
import urllib.request

p=argparse.ArgumentParser(description=__doc__)
p.add_argument("--bin-dir",type=Path,required=True)
p.add_argument("--out",type=Path,required=True)
args=p.parse_args()
if os.environ.get("ACLOUD_TEST_DISPOSABLE_MYSQL")!="YES":
    p.error("set ACLOUD_TEST_DISPOSABLE_MYSQL=YES only for a dedicated empty test database")
args.out=args.out.resolve()
args.out.mkdir(parents=True,exist_ok=True)
BIN=args.bin_dir.resolve()/"acloud-iam-api"
EDGE=args.bin_dir.resolve()/"acloud-iam-policy"
ENGINE=Path(__file__).resolve().parents[1]/"server/acloud-iam/core"
def port():
    with socket.socket() as s:
        s.bind(("127.0.0.1",0))
        return s.getsockname()[1]
a,b,e=[port() for _ in range(3)]
def url(t):return "http://127.0.0.1:"+str(t)
def emit(test,**data):print(json.dumps(dict(test=test,**data),ensure_ascii=False),flush=True)
def token():return secrets.token_hex(28)
admin,sync,check,local=(token() for _ in range(4))
cluster="control-test-"+token()[:9]
env={**os.environ,"POLICY_CLUSTER_ID":cluster,"POLICY_ADMIN_TOKEN":admin,
     "POLICY_SYNC_TOKEN":sync,"IAM_CHECK_TOKEN":check,"IAM_ADMIN_TOKEN":local,
     "IAM_EXPLAIN_TOKEN":token(),"POLICY_AUTH_MODE":"async",
     "POLICY_CONTROL_NOTIFY":"binlog","POLICY_TARGET_NODES":"edge-console","IAM_WORKERS":"2"}
opener_base=urllib.request.build_opener(urllib.request.ProxyHandler({}))
def call(t,path,expect=200,body=None,auth=None):
    headers={}
    if auth:headers["Authorization"]="Bearer "+auth
    if body is not None:
        headers["Content-Type"]="application/json"
        body=body if isinstance(body,bytes) else json.dumps(body,ensure_ascii=False,indent=None).encode()
    req=urllib.request.Request(url(t)+path,data=body,headers=headers,method="POST" if body is not None else None)
    try:r=opener_base.open(req,timeout=4)
    except urllib.error.HTTPError as err:r=err
    with r:
        raw=r.read()
        try:data=json.loads(raw) if raw else None
        except ValueError:data=raw.decode(errors="replace")
        assert expect is None or r.code==expect,(path,r.code,data)
        return r.code,data,r.headers
def wait(label,fn,seconds=30):
    end=time.monotonic()+seconds
    while time.monotonic()<end:
        try:
            result=fn()
            if result:return result
        except (OSError,ValueError):pass
        time.sleep(.04)
    raise AssertionError("timed out: "+label)
def start(stack,name,cmd,settings,cwd=None):
    with (args.out/(name+".log")).open("w") as out:
        child=subprocess.Popen([str(x) for x in cmd],env={**env,**settings},cwd=cwd,stdout=out,stderr=out)
    def stop():
        if child.poll() is not None:return
        child.terminate()
        try:child.wait(timeout=4)
        except subprocess.TimeoutExpired:child.kill();child.wait()
    stack.callback(stop)
def upstream(t,path,auth=admin):
    return call(t,path,expect=None,auth=auth)
def control(path,**opts):
    return call(a,"/v1"+path,auth=admin,**opts)
def pub(payload,expect=200,raw=None):
    return control("/changes",expect=expect,body=raw or payload)[1]
def release(revision):
    data=control(f"/releases/{revision}")[1]
    return data["status"]=="applied" and data["targets"][0]["last_ack_revision"]==revision
def verdict(revision,decision,body):
    code,data,_=call(e,"/v1/iam/check-user",expect=None,body=body,auth=check)
    if code==200 and data.get("revision")==revision:
        assert data["decision"]==decision,data
        emit("policy_authorization_response",http_status=code,revision=revision,decision=data["decision"])
        return True
    return False
def identity(kind,id,value=None,op="put"):
    d=dict(op=op,kind=kind,id=id)
    if value is not None:d["value"]=value
    return d
def pathquery(path,**params):
    return path+"?"+urllib.parse.urlencode(params)

from policy_sql_fixture import REPO, seed_rows
import pymysql

bundle=(ENGINE/"examples/initial.jsonl").read_bytes()
header, initial_revision, seed_bindings=seed_rows(bundle)
edge_path=args.out/"edge.sqlite"
assert not edge_path.exists(), "real control E2E requires a fresh local edge volume"
with pymysql.connect(host=env.get("POLICY_MYSQL_HOST","127.0.0.1"),
    port=int(env.get("POLICY_MYSQL_PORT","3306")),user=env["POLICY_MYSQL_USER"],
    password=env.get("POLICY_MYSQL_PASSWORD",""),database=env["POLICY_MYSQL_DB"],
    unix_socket=env.get("POLICY_MYSQL_SOCKET"),ssl_disabled=True) as db, db.cursor() as cur:
    ddl=(REPO/"tools/sql/acloud-iam/ddl.sql").read_text()
    control_ddl=ddl[ddl.index("CREATE TABLE IF NOT EXISTS policy_authority"):ddl.index("CREATE TABLE IF NOT EXISTS scoped_workspace_delete_journal")]
    for statement in control_ddl.split(";"):
        if statement.strip():cur.execute(statement)
    cur.execute("INSERT INTO policy_authority VALUES (1,%s,%s,%s,%s)",(cluster,initial_revision,initial_revision,header))
    cur.execute("INSERT INTO policy_seed_chunks VALUES (0,%s)",(bundle,))
    cur.executemany("INSERT INTO policy_bindings VALUES (%s,%s,%s,%s)",[r[1:5] for r in seed_bindings])
    db.commit()

with contextlib.ExitStack() as stack:
    start(stack,"control-a",[BIN,"policy-control",f"127.0.0.1:{a}"],
          {"POLICY_BINLOG_SERVER_ID":"105021"})
    assert wait("initial authority",lambda:upstream(a,"/v1/head")[0]==200)
    start(stack,"control-b",[BIN,"policy-control",f"127.0.0.1:{b}"],{"POLICY_BINLOG_SERVER_ID":"105022"})
    assert wait("B streaming",lambda:upstream(b,"/v1/sync-status")[0]==200 and upstream(b,"/v1/sync-status")[1]["stream_connected"])
    commit_notifications_before = upstream(b,"/v1/sync-status",auth=sync)[1]["policy_commit_notifications"]
    start(stack,"edge",[EDGE,"sync",args.out/"edge.sqlite",f"127.0.0.1:{e}"],
          {"POLICY_NODE_ID":"edge-console","POLICY_CONTROL_URL":url(b)})
    assert wait("edge ready",lambda:upstream(e,"/ready",auth=check)[0]==200)
    assert edge_path.is_file()
    emit("empty_edge_bootstrapped_from_mysql_authority",**upstream(e,"/ready",auth=check)[1])
    call(a,"/v1/policies",expect=401)
    call(a,"/v1/policies",expect=401,auth=sync)
    call(a,"/v1/identities?kind=user",expect=401,auth=sync)
    head=control("/head")[1]["revision"]
    assert head==42
    emit("control_admin_secret_required",revision=head)

    key="control +例/1"
    user="arn:aws:iam::111111111111:user/alice"
    graph=[identity("role","console-reader",{"policy_scopes":["console-scope"]}),
           identity("group","console-group",{"roles":["console-reader"]}),
           identity("user",user,{"account":"111111111111","groups":["console-group"]})]
    check_request=json.loads((ENGINE/"examples/check-local-user.json").read_text())
    resource="arn:jaco:docs:::bucket/console-preview"
    check_request["checks"][0]["resource"]=resource
    raw_policy={"Version":"2012-10-17","Statement":{"Effect":"Allow","Action":"docs:Get","Resource":resource}}
    # This unused statement uses an integer above IEEE 754 exact range.
    exact=9007199254740993
    raw_policy["Statement"]=[raw_policy["Statement"],{"Effect":"Allow","Action":"docs:Get","Resource":"arn:jaco:docs:::bucket/precision",
                              "Condition":{"NumericEquals":{"example:counter":exact}}}]
    policy=dict(op="put",id=key,kind="identity",scope="console-scope",policy=raw_policy)
    changes=dict(expected_revision=head,operation_id=token(),changes=[policy],identity_changes=graph)
    raw=json.dumps(changes,ensure_ascii=False,separators=(",",":")).encode()
    call(a,"/v1/changes",body=raw,expect=401)
    call(a,"/v1/changes",body=raw,auth=sync,expect=401)
    assert control("/head")[1]["revision"]==42
    result=pub(changes,raw=raw)
    assert result=={"revision":43,"replayed":False},result
    wait("version 43 edge applied",lambda:release(43))
    observed_commits = wait("B observes MySQL binlog commit",lambda: (
        n if (n := upstream(b,"/v1/sync-status",auth=sync)[1]["policy_commit_notifications"]) > commit_notifications_before else None))
    emit("second_control_observed_binlog",notification_delta=observed_commits-commit_notifications_before)
    assert verdict(43,"allow",check_request)
    assert pub(changes,raw=raw)=={"revision":43,"replayed":True}
    record=control(pathquery("/policies",id=key))[1]["items"][0]
    assert str(exact) in record["policy_json"] and json.loads(record["policy_json"])==raw_policy
    page=control("/policies?limit=1")[1]
    assert page["revision"]==43 and len(page["items"])==1 and "policy_json" not in page["items"][0]
    assert control(pathquery("/policies",after=page["next_cursor"],limit=1))[1]["items"][0]["id"]!=page["items"][0]["id"]
    group=control(pathquery("/identities",kind="group",id="console-group"))[1]["items"][0]
    assert group["value"]["roles"]==["console-reader"]
    assert "value" not in control("/identities?kind=group")[1]["items"][0]
    assert control("/identities?kind=tenant",expect=400)[0]==400
    assert control("/policies?limit=0",expect=400)[0]==400
    assert control("/policies?id=a&id=b",expect=400)[0]==400
    call(a, "/v1/relations?view=grants", expect=401, auth=sync)
    call(a, "/v1/relations?view=grants", expect=401)
    control("/relations?view=role-users", expect=400)
    control("/relations?view=grants&after=bad%20cursor", expect=400)
    def relations(view, **params):
        return control(pathquery("/relations",view=view,**params))[1]
    by_user=relations("user-grants",id=user)
    assert by_user["revision"]==43
    assert len(by_user["items"])==1
    inherited=by_user["items"][0]
    assert inherited["subject_id"]==user and inherited["role_id"]=="console-reader"
    assert inherited["policy_id"]==key and inherited["via_group"]=="console-group"
    assert inherited["updated_revision"]==43 and inherited["updated_at"].endswith("Z")
    assert [r["id"] for r in relations("group-users",id="console-group")["items"]]==[user]
    assert [r["id"] for r in relations("role-users",id="console-reader")["items"]]==[user]
    assert [r["id"] for r in relations("role-groups",id="console-reader")["items"]]==["console-group"]
    assert [r["id"] for r in relations("role-policies",id="console-reader")["items"]]==[key]
    assert relations("group-grants",id="console-group")["items"][0]["subject_kind"]=="group"
    summary=control("/identities?kind=user&summary=1")[1]["items"][0]["summary"]
    assert summary["groups"]==["console-group"] and summary["direct_roles"]==0
    first=relations("grants",limit=1)
    second=relations("grants",limit=1,after=first["next_cursor"])
    assert first["items"][0]["cursor"]!=second["items"][0]["cursor"] and second["next_cursor"] is None
    emit("relationship_views_and_pagination",revision=43)
    emit("policy_and_graph_from_real_mysql_to_edge_allow",revision=43,precise_numeric_json=True)

    policy["policy"]={"Version":"2012-10-17","Statement":{"Effect":"Deny","Action":"docs:Get","Resource":resource}}
    replace=dict(expected_revision=43,operation_id=token(),changes=[policy])
    assert pub(replace)["revision"]==44
    wait("version 44 applied",lambda:release(44))
    assert verdict(44,"explicit_deny",check_request)
    pub(dict(expected_revision=43,operation_id=token(),changes=[policy]),expect=409)
    assert control("/head")[1]["revision"]==44
    emit("edit_new_deny_and_stale_revision_conflict",revision=44)

    remove=dict(expected_revision=44,operation_id=token(),
                identity_changes=[identity("role","console-reader",op="delete")])
    assert pub(remove)["revision"]==45
    wait("version 45 applied",lambda:release(45))
    assert verdict(45,"implicit_deny",check_request)
    assert control("/identities?kind=role&id=console-reader")[1]["items"]==[]
    assert relations("user-grants",id=user)["items"]==[]
    assert relations("role-users",id="console-reader")["items"]==[]
    pub(dict(expected_revision=45,operation_id=token(),identity_changes=[graph[0]]),expect=422)
    assert pub(dict(expected_revision=45,operation_id=token(),changes=[dict(op="delete",id=key)]))["revision"]==46
    wait("version 46 applied",lambda:release(46))
    assert control(pathquery("/policies",id=key))[1]["items"]==[]
    status=control("/nodes")[1]
    assert status["revision"]==46 and status["nodes"][0]["last_ack_revision"]==46
    call(a,"/v1/nodes",expect=401)
    emit("role_revoke_policy_delete_and_node_ack",revision=46)
