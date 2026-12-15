"""DNS account directory: direct visibility versus masked navigation via a project."""
import json
import time
from urllib.error import HTTPError
from urllib.parse import urlencode
from urllib.request import Request, urlopen

from console_split_fixture import add_identity_fixture

ACTOR = "dns-account-directory-reader"
ACCOUNTS = [f"a/dns-dir-{i:02}" for i in range(36)]


def seed(cur):
    add_identity_fixture(cur,ACTOR,ACTOR)
    cur.execute("INSERT INTO scoped_user_login VALUES (%s,%s)",(ACTOR,ACTOR))
    cur.execute("INSERT INTO scoped_grant VALUES ('user',%s,'system/personal-self-service','system')",(ACTOR,))
    for i,account in enumerate(ACCOUNTS):
        number=f"78000000{i:04}"
        slug=account.rsplit("/",1)[1]
        project=f"{account}/default"
        cur.execute("INSERT INTO scoped_scope VALUES (%s,'system','account',%s,%s)",(account,slug,f"Picker name {i:02}"))
        cur.execute("INSERT INTO scoped_workspace_number VALUES (%s,%s)",(number,account))
        cur.execute("INSERT INTO scoped_scope VALUES (%s,%s,'project','default','Default project')",(project,account))
        cur.execute("INSERT INTO scoped_workspace_number VALUES (%s,%s)",(number+"0000",project))
        scope=project if i==1 else account
        cur.execute("INSERT INTO scoped_member (user_id,scope_id) VALUES (%s,%s)",(ACTOR,scope))
        role=scope+"/directory"
        if i==1:
            rules=[{"Effect":"Allow","Action":"dns:ListZones","Resource":"arn:acloud:dns::*:scope/project/*"}]
        else:
            rules=[{"Effect":"Allow","Action":["dns:ListZones","iam:GetAccount"],"Resource":"*"}]
            if i==2:
                rules.append({"Effect":"Deny","Action":"iam:GetAccount","Resource":"*"})
            if i==3:
                rules.append({"Effect":"Deny","Action":"dns:ListZones","Resource":"*"})
        doc=json.dumps({"Version":"2012-10-17","Statement":rules})
        cur.execute("INSERT INTO scoped_role VALUES (%s,%s,'DNS directory',FALSE)",(role,scope))
        cur.execute("INSERT INTO scoped_policy VALUES (%s,%s,'DNS directory',FALSE,%s)",(role,scope,doc))
        cur.execute("INSERT INTO scoped_role_policy VALUES (%s,%s)",(role,role))
        cur.execute("INSERT INTO scoped_grant VALUES ('user',%s,%s,%s)",(ACTOR,role,scope))


def verify(iam,dns,password,log,before):
    req=Request(iam+"/api/login",data=json.dumps({"username":ACTOR,"password":password}).encode(),
        headers={"Content-Type":"application/json"})
    with urlopen(req,timeout=10) as response:
        cookie=response.headers["Set-Cookie"].split(";",1)[0]

    def get(params,status=200):
        uri=dns+"/api/dns/scopes?"+urlencode({"kind":"accounts"}|params)
        try:
            with urlopen(Request(uri,headers={"Cookie":cookie}),timeout=10) as res:
                assert res.status==status
                return json.load(res)
        except HTTPError as err:
            assert err.code==status,(err.code,status,err.read())
            return None

    for limit in (1,100):
        time.sleep(.15)
        offset=log.stat().st_size
        result=get({"limit":limit})
        time.sleep(.15)
        expected=[a for i,a in enumerate(ACCOUNTS) if i!=3][:limit]
        assert [r["id"] for r in result["items"]]==expected
        with log.open() as stream:
            stream.seek(offset)
            entries=[json.loads(line) for line in stream if line.startswith("{") and line.rstrip().endswith("}")]
        events=[e for e in entries if e.get("username")==ACTOR and e.get("policy_request_id")]
        named=sum(e.get("event")=="policy_decision" and e.get("action") in
            {"dns:ListZones","iam:GetAccount","iam:GetProject"} for e in events)
        calls=len({e["policy_request_id"] for e in events})
        assert (named>0)==before,(limit,named,calls)
        print(f"DNS account choices limit {limit}: {len(expected)} rows, {named} named checks, {calls} Policy calls",flush=True)
        if limit==1:
            cursor=result["next_cursor"]
            assert cursor and get({"limit":100,"cursor":cursor})["items"][0]["id"]==ACCOUNTS[1]
            get({"limit":100,"cursor":cursor,"q":"dns-dir-01"},400)
        else:
            assert not result["next_cursor"]
            full,child,masked=result["items"][:3]
            assert full["name"]=="Picker name 00" and full["public_id"]
            assert child["name"]=="dns-dir-01" and child["public_id"] is None
            assert masked["name"]=="dns-dir-02" and masked["public_id"] is None

    assert not get({"q":"Picker name 01"})["items"]
    assert get({"q":"dns-dir-01"})["items"][0]["id"]==ACCOUNTS[1]
    assert not get({"q":"dns-dir-03"})["items"]
    get({"scope":ACCOUNTS[0],"role":ACCOUNTS[0]+"/directory"},400)
    return lambda status:get({"limit":100},status)
