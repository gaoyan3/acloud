"""Separate process, ordinary scoped IAM bindings, and a disposable review edge."""
from contextlib import closing
import http.client
import json
import os
from pathlib import Path
import secrets
import sqlite3
import sys
import time

from console_split_fixture import add_identity_fixture

ACCOUNT = "a/docs-review"
LEFT = ACCOUNT + "/default"
RIGHT = ACCOUNT + "/right"
PUBLIC = "7921000000000001"
SIBLING = "7921000000000002"
SAME = "d"*32
PRIVATE = "e"*32
USER = "docs-review-reader"
NO_GRANT = "docs-review-no-grant"
GROUP = LEFT + "/readers"
ROLE = LEFT + "/reader"
OTHER_ROLE = LEFT + "/unrelated"
DOC_ARN = "arn:jaco:docs:::bucket/review-left/report"
PRIVATE_ARN = "arn:jaco:docs:::bucket/review-left/private"
SIBLING_ARN = "arn:jaco:docs:::bucket/review-right/report"


def seed(cur):
    cur.executemany("INSERT INTO scoped_scope VALUES (%s,%s,%s,%s,%s)", [
        (ACCOUNT,"system","account","docs-review","Document review"),
        (LEFT,ACCOUNT,"project","default","Left bucket"),
        (RIGHT,ACCOUNT,"project","right","Right bucket"),
    ])
    cur.executemany("INSERT INTO scoped_workspace_number VALUES (%s,%s)",
                    [("792100000001",ACCOUNT),(PUBLIC,LEFT),(SIBLING,RIGHT)])
    for actor in (USER,NO_GRANT):
        add_identity_fixture(cur,actor,actor)
        cur.execute("INSERT INTO scoped_user_login VALUES (%s,%s)",(actor,actor))
        cur.execute("INSERT INTO scoped_member (user_id,scope_id) VALUES (%s,%s)",(actor,ACCOUNT))
    cur.executemany("INSERT INTO scoped_resource VALUES (%s,%s,%s,'object')",[
        (DOC_ARN,LEFT,"Report"),(PRIVATE_ARN,LEFT,"Private"),(SIBLING_ARN,RIGHT,"Other report"),
    ])
    policy=json.dumps({"Version":"2012-10-17","Statement":[
        {"Effect":"Allow","Action":"docs:Get","Resource":[DOC_ARN,PRIVATE_ARN]},
        {"Effect":"Deny","Action":"docs:Get","Resource":PRIVATE_ARN},
    ]})
    cur.executemany("INSERT INTO scoped_role VALUES (%s,%s,%s,FALSE)",
                    [(ROLE,LEFT,"Document reader"),(OTHER_ROLE,LEFT,"Unrelated role")])
    cur.execute("INSERT INTO scoped_policy VALUES (%s,%s,'Document read',FALSE,%s)",(ROLE,LEFT,policy))
    cur.execute("INSERT INTO scoped_role_policy VALUES (%s,%s)",(ROLE,ROLE))
    cur.execute("INSERT INTO scoped_group VALUES (%s,%s,'Document readers')",(GROUP,LEFT))
    cur.execute("INSERT INTO scoped_group_member VALUES (%s,%s)",(GROUP,USER))
    cur.execute("INSERT INTO scoped_grant VALUES ('group',%s,%s,%s)",(GROUP,ROLE,LEFT))
    cur.execute("INSERT INTO scoped_grant VALUES ('user',%s,%s,%s)",(USER,OTHER_ROLE,LEFT))


def call(port, method, path, body=None, headers=None):
    connection=http.client.HTTPConnection("127.0.0.1",port,timeout=5)
    try:
        data=None if body is None else json.dumps(body)
        connection.request(method,path,data,headers or {})
        response=connection.getresponse()
        return response.status,json.loads(response.read()),response.getheader("Set-Cookie")
    finally:
        connection.close()


def verify(directory, api, api_port, password, keys, spawn, port, wait):
    review_port,docs_port=port(),port()
    cache=directory/"documents-review.sqlite"
    schema=Path(__file__).resolve().parents[1]/"tools/sqlite/30-scoped-review.sql"
    with closing(sqlite3.connect(cache)) as db:
        db.executescript(schema.read_text())
    review_env={k:os.environ[k] for k in ("LD_LIBRARY_PATH",) if k in os.environ}
    review_env.update(ACLOUD_SCOPED_SYNC_TOKEN=keys["ACLOUD_SCOPED_SYNC_TOKEN"],
                      ACLOUD_SCOPED_CHECK_TOKEN=keys["ACLOUD_SCOPED_CHECK_TOKEN"])
    review=spawn([str(api),"scoped-edge-review",f"127.0.0.1:{review_port}",
                  f"http://127.0.0.1:{api_port}",str(cache)],
                 review_env,label="documents-review-edge")
    login=call(api_port,"POST","/api/login",{"username":"gaoyan","password":password},
               {"Content-Type":"application/json"})
    assert login[0]==200 and login[2],login[:1]
    headers={"Cookie":login[2].split(";",1)[0],"Content-Type":"application/json"}
    status,session,_=call(api_port,"GET","/api/session",headers=headers)
    assert status==200
    initial=session["revision"]

    def set_revision(revision):
        staged=directory/"docs-revision.next"
        staged.write_text(str(revision),encoding="ascii")
        staged.replace(directory/"docs-revision")

    def await_revision(revision):
        for _ in range(100):
            try:
                if call(review_port,"GET","/v1/scoped/status")[1]["active_revision"]==revision:
                    return
            except OSError:
                pass
            time.sleep(.1)
        raise AssertionError(f"review edge did not receive fixture revision {revision}")

    tokens={name:secrets.token_urlsafe(32) for name in ("all","selected","unrelated","none")}
    config={
        "review_port":review_port,"review_token":keys["ACLOUD_SCOPED_CHECK_TOKEN"],
        "revision_file":str(directory/"docs-revision"),
        "sessions":{
            tokens["all"]:{"user":USER},
            tokens["selected"]:{"user":USER,"active_role":{"account":ACCOUNT,"role":ROLE}},
            tokens["unrelated"]:{"user":USER,"active_role":{"account":ACCOUNT,"role":OTHER_ROLE}},
            tokens["none"]:{"user":NO_GRANT},
        },
        "documents":[
            {"project":PUBLIC,"scope":LEFT,"id":SAME,"arn":DOC_ARN,"content":"left report"},
            {"project":PUBLIC,"scope":LEFT,"id":PRIVATE,"arn":PRIVATE_ARN,"content":"private report"},
            {"project":SIBLING,"scope":RIGHT,"id":SAME,"arn":SIBLING_ARN,"content":"right report"},
            # Disagreeing authoritative catalogs cannot turn a valid allow for
            # the left project into permission to return another project's row.
            {"project":SIBLING,"scope":RIGHT,"id":PRIVATE,"arn":DOC_ARN,"content":"mismatched scope"},
        ],
    }
    file=directory/"docs-fixture.json"
    file.touch(mode=0o600,exist_ok=False)
    file.write_text(json.dumps(config),encoding="utf-8")
    set_revision(initial)
    await_revision(initial)
    spawn([sys.executable,str(Path(__file__).with_name("document_store_review_server.py")),
           str(docs_port),str(file)],{},label="document-store-review")
    path=f"/documents/{PUBLIC}/{SAME}"

    def get(expected,url=path,principal="all",extra=None):
        auth={"Authorization":"Bearer "+tokens[principal]} if principal is not None else {}
        status,result,_=call(docs_port,"GET",url,headers={**auth,**(extra or {})})
        assert status==expected,(url,principal,status,expected)
        if expected!=200:
            assert set(result)=={"error"}
        return result

    assert wait(lambda:get(401,principal=None))
    assert get(200)=={"content":"left report"}
    assert get(200,principal="selected")=={"content":"left report"}
    get(403,principal="unrelated",extra={"X-ACloud-Role":ROLE})
    get(403,principal="none",extra={"X-ACloud-User":USER})
    denied=get(403,url=f"/documents/{PUBLIC}/{PRIVATE}")
    get(403,url=f"/documents/{SIBLING}/{SAME}",extra={"X-ACloud-Project":PUBLIC})
    get(503,url=f"/documents/{SIBLING}/{PRIVATE}")
    assert get(403,url=f"/documents/{PUBLIC}/{'f'*32}")==denied
    get(404,url=path+"?owner="+LEFT)

    set_revision(initial+1)
    get(503)  # Still on the old review snapshot; refuse before reading data.
    change={"expected_revision":initial,"change":{"kind":"remove_group_member","group":GROUP,"user":USER}}
    status,result,_=call(api_port,"POST","/api/scoped/changes",change,headers)
    assert status==201 and result["revision"]==initial+1,(status,result)
    await_revision(initial+1)
    get(403)
    set_revision(initial)
    get(503)  # A newer snapshot must not be mistaken for the pinned revision either.
    set_revision(initial+1)
    review.terminate()
    review.wait(timeout=8)
    get(503)
    print("Independent document HTTP store: IAM group binding, role narrowing, explicit Deny, cross-project same ID, ownership mismatch, stale revision, same-session revocation and review-edge outage passed.",flush=True)
