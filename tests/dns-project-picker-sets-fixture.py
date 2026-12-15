"""Verify DNS navigation versus IAM metadata with real Policy and synthetic projects."""
import json
import time
from urllib.error import HTTPError
from urllib.parse import urlencode
from urllib.request import Request, urlopen


def seed(cur, fixture):
    account=fixture["ACCOUNT"]
    actor=fixture["USER"]
    number=fixture["NUMBER"]
    projects=fixture["PROJECTS"]
    active=account+"/dns-scope-reader"
    def arn(i):
        return f"arn:acloud:dns::{number}:scope/project/{projects[i][1]}"
    dns={"Version":"2012-10-17","Statement":[
        {"Effect":"Allow","Action":"dns:ListZones","Resource":f"arn:acloud:dns::{number}:scope/project/*"},
        {"Effect":"Allow","Action":"iam:GetProject","Resource":"*"},
    ]}
    cur.execute("INSERT INTO scoped_role VALUES (%s,%s,'DNS browser',FALSE)",(active,account))
    cur.execute("INSERT INTO scoped_policy VALUES (%s,%s,'DNS browser',FALSE,%s)",(active,account,json.dumps(dns)))
    cur.execute("INSERT INTO scoped_role_policy VALUES (%s,%s)",(active,active))
    cur.execute("INSERT INTO scoped_grant VALUES ('user',%s,%s,%s)",(actor,active,account))
    admin=fixture["ADMIN_ROLE"]
    cur.execute("SELECT doc FROM scoped_policy WHERE id=%s",(admin,))
    doc=json.loads(cur.fetchone()[0])
    doc["Statement"] += [
        {"Effect":"Deny","Action":"dns:ListZones","Resource":[arn(1),f"arn:acloud:dns::{number}:scope/project/7667000000000099"]},
        {"Effect":"Deny","Action":"iam:GetProject","Resource":f"arn:acloud:iam::{number}:project/{projects[2][1]}"},
    ]
    cur.execute("UPDATE scoped_policy SET doc=%s WHERE id=%s",(json.dumps(doc),admin))


def verify(iam,dns,password,log,fixture,before):
    account=fixture["ACCOUNT"]
    actor=fixture["USER"]
    projects=fixture["PROJECTS"]
    active=account+"/dns-scope-reader"
    login=Request(iam+"/api/login",data=json.dumps({"username":actor,"password":password}).encode(),
                  headers={"Content-Type":"application/json"})
    with urlopen(login,timeout=10) as res:
        cookie=res.headers["Set-Cookie"].split(";",1)[0]

    def get(route,params,status=200):
        try:
            with urlopen(Request(dns+route+"?"+urlencode(params),headers={"Cookie":cookie}),timeout=10) as response:
                assert response.status==status
                return json.load(response)
        except HTTPError as exc:
            assert exc.code==status,(route,exc.code,status,exc.read())
            return None

    base={"scope":account,"kind":"projects","role":active}
    for limit,want in ((1,[projects[0][0]]),(100,[p for i,(p,_) in enumerate(projects) if i!=1])):
        time.sleep(.15)
        offset=log.stat().st_size
        result=get("/api/dns/scopes",base|{"limit":limit})
        time.sleep(.15)
        assert [r["id"] for r in result["items"]]==want
        assert bool(result["next_cursor"])==(limit==1)
        with log.open() as stream:
            stream.seek(offset)
            events=[json.loads(line) for line in stream if line.startswith("{") and line.rstrip().endswith("}")]
        rows=[r for r in events if r.get("username")==actor and
              r.get("event") in {"policy_decision","workspace_project_projection"}]
        named=[r for r in rows if r.get("event")=="policy_decision" and
              (":scope/project/" in r.get("resource","") or ":project/" in r.get("resource",""))
              and r.get("action") in {"dns:ListZones","iam:GetProject"}]
        calls=len({r["policy_request_id"] for r in rows})
        assert bool(named)==before,(limit,calls,named)
        if not before:
            assert calls==2,(limit,calls)
        print(f"DNS project choices limit {limit}: {len(want)} rows, {len(named)} named project checks, {calls} Policy calls",flush=True)
        if limit==1:
            cursor=result["next_cursor"]
            assert get("/api/dns/scopes",base|{"limit":100,"cursor":cursor})["items"][0]["id"]==projects[2][0]
            get("/api/dns/scopes",base|{"limit":100,"cursor":cursor,"q":"p03"},400)
        else:
            denied_metadata=result["items"][1]
            assert denied_metadata["id"]==projects[2][0]
            assert denied_metadata["name"]=="p02" and denied_metadata["public_id"] is None
            assert result["items"][0]["name"]!="p00" and result["items"][0]["public_id"]
    denied=get("/api/dns/scopes",base|{"limit":100,"role":fixture["ADMIN_ROLE"]})
    assert not denied["items"]
    fallback=get("/api/dns/profile",{"scope":account,"role":active})
    assert fallback["current"]["id"]==projects[0][0]
    hidden=get("/api/dns/profile",{"scope":projects[1][0],"role":active})
    assert hidden["current"] is None
    foreign=get("/api/dns/scopes",{"scope":"a/not-allowed","kind":"projects"},403)
    assert foreign is None

    def check(status):
        result=get("/api/dns/scopes",base|{"limit":100},status)
        if status==200:
            assert result["items"][0]["id"]==projects[0][0]
    return check
