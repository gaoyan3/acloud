"""Normal DNS console pages in a tenant with many independent project policies."""
import json
import time
from urllib.error import HTTPError
from urllib.parse import urlencode
from urllib.request import Request, urlopen

from console_split_fixture import add_identity_fixture

ACCOUNT="a/dns-proof-window"
ACCOUNT_NUMBER="710000000070"
ACTOR="dns-picker-window-reader"
REGULAR=36
LARGE=192
FIELDS=("id","kind","name","public_id")


def project(i):
    return f"{ACCOUNT}/p{i:04}"


def seed(cur,scale):
    assert scale in (REGULAR,LARGE)
    add_identity_fixture(cur,ACTOR,ACTOR)
    cur.execute("INSERT INTO scoped_user_login VALUES (%s,%s)",(ACTOR,ACTOR))
    cur.execute("INSERT INTO scoped_scope VALUES (%s,'system','account','dns-proof-window','DNS proof window')",(ACCOUNT,))
    cur.execute("INSERT INTO scoped_workspace_number VALUES (%s,%s)",(ACCOUNT_NUMBER,ACCOUNT))
    cur.execute("INSERT INTO scoped_member (user_id,scope_id) VALUES (%s,%s)",(ACTOR,ACCOUNT))
    cur.execute("INSERT INTO scoped_grant VALUES ('user',%s,'system/personal-self-service','system')",(ACTOR,))
    default=f"{ACCOUNT}/default"
    cur.execute("INSERT INTO scoped_scope VALUES (%s,%s,'project','default','Default project')",(default,ACCOUNT))
    cur.execute("INSERT INTO scoped_workspace_number VALUES (%s,%s)",(ACCOUNT_NUMBER+"9999",default))
    role=f"{ACCOUNT}/viewer"
    def policy(i,owner,rules):
        cur.execute("INSERT INTO scoped_role VALUES (%s,%s,'DNS directory read',FALSE)",(i,owner))
        cur.execute("INSERT INTO scoped_policy VALUES (%s,%s,'DNS directory read',FALSE,%s)",(i,owner,json.dumps({
            "Version":"2012-10-17","Statement":rules})))
        cur.execute("INSERT INTO scoped_role_policy VALUES (%s,%s)",(i,i))
        cur.execute("INSERT INTO scoped_grant VALUES ('user',%s,%s,%s)",(ACTOR,i,owner))
    policy(role,ACCOUNT,[{"Effect":"Allow","Action":["dns:ListZones","iam:GetProject"],"Resource":"*"}])
    for i in range(scale):
        tab=project(i)
        public=f"{ACCOUNT_NUMBER}{i:04}"
        cur.execute("INSERT INTO scoped_scope VALUES (%s,%s,'project',%s,%s)",(tab,ACCOUNT,f"p{i:04}",f"DNS project {i:04}"))
        cur.execute("INSERT INTO scoped_workspace_number VALUES (%s,%s)",(public,tab))
        if i==3:
            policy(tab+"/masked",tab,[{"Effect":"Deny","Action":"iam:GetProject","Resource":"*"}])
        elif i==5:
            policy(tab+"/hidden",tab,[{"Effect":"Deny","Action":"dns:ListZones","Resource":"*"}])
        elif i>=20:
            policy(tab+"/reader",tab,[
                {"Effect":"Allow","Action":"iam:GetProject","Resource":f"arn:acloud:iam::{ACCOUNT_NUMBER}:project/{public}"},
                {"Effect":"Allow","Action":"dns:ListZones","Resource":f"arn:acloud:dns::{ACCOUNT_NUMBER}:scope/project/{public}"}
            ])


def verify(iam,dns,password,log,scale):
    req=Request(iam+"/api/login",data=json.dumps({"username":ACTOR,"password":password}).encode(),
                headers={"Content-Type":"application/json"})
    with urlopen(req,timeout=10) as response:
        cookie=response.headers["Set-Cookie"].split(";",1)[0]
    params={"kind":"projects","scope":ACCOUNT,"q":"p0","limit":15}
    expected=[project(i) for i in range(scale) if i!=5]
    for page in range(3):
        time.sleep(.15)
        offset=log.stat().st_size
        req=Request(dns+"/api/dns/scopes?"+urlencode(params),headers={"Cookie":cookie})
        start=time.monotonic()
        try:
            with urlopen(req,timeout=15) as response:
                result=json.load(response)
        except HTTPError as exc:
            print(f"DNS proof window scale {scale}, page {page+1}: HTTP {exc.code}",flush=True)
            raise
        dt=(time.monotonic()-start)*1000
        time.sleep(.15)
        with log.open() as f:
            f.seek(offset)
            rows=[json.loads(x) for x in f if x.startswith("{") and x.rstrip().endswith("}")]
        checks=[r for r in rows if r.get("event")=="workspace_project_projection" and r.get("username")==ACTOR]
        programs=sum(r["evaluation_programs"] for r in checks)
        assert [row["id"] for row in result["items"]]==expected[page*15:(page+1)*15]
        if page==0:
            masked=next(row for row in result["items"] if row["id"]==project(3))
            assert masked["name"]=="p0003" and masked["public_id"] is None
        print(f"DNS proof window scale {scale}, page {page+1}: {len(result['items'])} rows, {len(checks)} Policy requests, {programs} program inputs, {dt:.1f} ms",flush=True)
        if not result["next_cursor"]:
            break
        params["cursor"]=result["next_cursor"]


def verify_iam(iam,password,log,scale):
    """Measure both IAM project readers with the same strongly scoped test actor."""
    req=Request(iam+"/api/login",data=json.dumps({"username":ACTOR,"password":password}).encode(),
                headers={"Content-Type":"application/json"})
    with urlopen(req,timeout=10) as response:
        cookie=response.headers["Set-Cookie"].split(";",1)[0]
    endpoints=(("/api/scoped/projects-page",{"account":ACCOUNT}),
               ("/api/scoped/workspace-choices-page",{"within":ACCOUNT,"include_ancestors":False}))
    expected=[project(i) for i in range(scale) if i!=3]
    for path,scope in endpoints:
        params=scope|{"query":"p0","limit":15}
        for page in range(3):
            offset=log.stat().st_size
            t0=time.monotonic()
            req=Request(iam+path,data=json.dumps(params).encode(),
                        headers={"Cookie":cookie,"Content-Type":"application/json"})
            with urlopen(req,timeout=15) as response:
                result=json.load(response)
            dt=(time.monotonic()-t0)*1000
            time.sleep(.15)
            with log.open() as stream:
                stream.seek(offset)
                rows=[json.loads(x) for x in stream if x.startswith("{") and x.rstrip().endswith("}")]
            checks=[r for r in rows if r.get("event")=="workspace_project_projection" and r.get("username")==ACTOR]
            named=[r for r in rows if r.get("event")=="policy_decision" and r.get("username")==ACTOR
                and r.get("action")=="iam:GetProject" and ":project/" in r.get("resource","")]
            programs=sum(r["evaluation_programs"] for r in checks)
            assert not named,(path,named)
            assert [row["id"] for row in result["items"]]==expected[page*15:(page+1)*15]
            print(f"IAM proof window {path}, scale {scale}, page {page+1}: {len(result['items'])} rows, "
                  f"{len(checks)} project Policy requests, {programs} program inputs, {dt:.1f} ms",flush=True)
            if not result["next_cursor"]:
                break
            params["cursor"]=result["next_cursor"]
