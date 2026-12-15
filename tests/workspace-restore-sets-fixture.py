"""A fixed role restored across its eligible workspace placements."""
import json
import time
from urllib.request import Request, urlopen
from urllib.error import HTTPError

ROUTE = "/api/scoped/workspace-context"


def seed(cur, fixture):
    account=fixture["ACCOUNT"]
    actor=fixture["USER"]
    projects=fixture["PROJECTS"]
    admin=fixture["ADMIN_ROLE"]
    cur.execute("SELECT doc FROM scoped_policy WHERE id=%s",(admin,))
    doc=json.loads(cur.fetchone()[0])
    arns=[f'arn:acloud:iam::{fixture["NUMBER"]}:project/{number}' for _,number in projects[:-1]]
    doc["Statement"].append({"Effect":"Deny","Action":"iam:GetProject","Resource":arns})
    cur.execute("UPDATE scoped_policy SET doc=%s WHERE id=%s",(json.dumps(doc),admin))
    for name,bound in (("single",projects[-1:]),("many",projects),("blocked",projects[:-1])):
        role=f"{account}/{name}"
        cur.execute("INSERT INTO scoped_role VALUES (%s,%s,%s,TRUE)",(role,account,name))
        for scope,_ in bound:
            cur.execute("INSERT INTO scoped_grant VALUES ('user',%s,%s,%s)",(actor,role,scope))


def verify(backend,password,log,wait,fixture,before):
    account=fixture["ACCOUNT"]
    username=fixture["USER"]
    projects=fixture["PROJECTS"]
    def post(path,payload,cookie=None,status=200):
        headers={"Content-Type":"application/json"}
        if cookie:
            headers["Cookie"]=cookie
        req=Request(backend+path,data=json.dumps(payload).encode(),headers=headers)
        try:
            with urlopen(req,timeout=10) as res:
                assert res.status==status,(path,res.status,status)
                return json.load(res),res.headers.get("Set-Cookie")
        except HTTPError as exc:
            assert exc.code==status,(path,exc.code,status,exc.read())
            return None,None
    session=post("/api/login",{"username":username,"password":password})[1].split(";",1)[0]
    for name,before_count,after_count in (("single",1,1),("many",36,0),("blocked",35,0)):
        role=f"{account}/{name}"
        payload={"product":"iam","scope":account,"role":role}
        time.sleep(.15)
        offset=log.stat().st_size
        result,_=post(ROUTE,payload,session)
        time.sleep(.15)
        with log.open() as stream:
            stream.seek(offset)
            entries=[json.loads(line) for line in stream if line.startswith("{") and line.rstrip().endswith("}")]
        traces=[row for row in entries if row.get("username")==username and
                row.get("event") in {"policy_decision","workspace_project_projection"}]
        named=sum(row.get("action")=="iam:GetProject" and ":project/" in row.get("resource","") for row in traces)
        calls=len({row["policy_request_id"] for row in traces})
        assert named==(before_count if before else after_count),(name,named,calls)
        assert result["selected"]["id"]==account
        assert result["role_unavailable"]==(name=="blocked")
        assert result["selected_role"]==(None if name=="blocked" else {"id":role,"name":name})
        print(f"Workspace role restore {name}: {named} named project reads; {calls} Policy calls",flush=True)
    role=f"{account}/many"
    hidden,_=post(ROUTE,{"product":"iam","scope":projects[0][0],"role":role},session)
    assert hidden["scope_unavailable"] and hidden["selected_role"] is None
    selected,_=post(ROUTE,{"product":"iam","scope":projects[-1][0],"role":role},session)
    assert selected["selected"]["id"]==projects[-1][0] and selected["selected_role"]["id"]==role
    foreign,_=post(ROUTE,{"product":"iam","scope":"a/not-allowed","role":role},session)
    assert foreign["scope_unavailable"] and foreign["selected_role"] is None
    def check(status):
        result,_=post(ROUTE,{"product":"iam","scope":account,"role":role},session,status)
        if status==200:
            assert result["selected_role"]["id"]==role
    return check
