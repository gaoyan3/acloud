"""DNS startup keeps its exact preference order without probing every scope."""
import json
import time
from urllib.error import HTTPError
from urllib.request import Request, urlopen

from console_split_fixture import add_identity_fixture

ACCOUNT=lambda i:f"a/dns-dir-{i:02}"
NUMBER=lambda i:f"78000000{i:04}"
PROJECT=lambda i:f"{ACCOUNT(i)}/default"
ACTORS={key:f"dns-startup-{key}" for key in ("default","account","regular","none")}
ROUTE="/api/dns/profile"


def seed(cur):
    regular=ACCOUNT(35)+"/ordinary"
    cur.execute("INSERT INTO scoped_scope VALUES (%s,%s,'project','ordinary','Ordinary project')",(regular,ACCOUNT(35)))
    cur.execute("INSERT INTO scoped_workspace_number VALUES (%s,%s)",(NUMBER(35)+"0001",regular))
    for kind,actor in ACTORS.items():
        add_identity_fixture(cur,actor,actor)
        cur.execute("INSERT INTO scoped_user_login VALUES (%s,%s)",(actor,actor))
        cur.execute("INSERT INTO scoped_grant VALUES ('user',%s,'system/personal-self-service','system')",(actor,))
        action="dns:ListZones"
        first_account=f"arn:acloud:dns::{NUMBER(0)}:scope/account/{NUMBER(0)}"
        last_default=f"arn:acloud:dns::{NUMBER(35)}:scope/project/{NUMBER(35)}0000"
        last_regular=f"arn:acloud:dns::{NUMBER(35)}:scope/project/{NUMBER(35)}0001"
        resources={"default":[first_account,last_default],"account":[first_account],"regular":[last_regular],"none":["*"]}[kind]
        doc=json.dumps({"Version":"2012-10-17","Statement":[
            {"Effect":"Deny" if kind=="none" else "Allow","Action":action,"Resource":resources}
        ]})
        ids=range(36) if kind=="default" else [35 if kind=="regular" else 0]
        for i in ids:
            scope=ACCOUNT(i)
            cur.execute("INSERT INTO scoped_member (user_id,scope_id) VALUES (%s,%s)",(actor,scope))
            role=f"{scope}/startup-{kind}"
            cur.execute("INSERT INTO scoped_role VALUES (%s,%s,%s,FALSE)",(role,scope,f"DNS startup {kind}"))
            cur.execute("INSERT INTO scoped_policy VALUES (%s,%s,%s,FALSE,%s)",(role,scope,f"DNS startup {kind}",doc))
            cur.execute("INSERT INTO scoped_role_policy VALUES (%s,%s)",(role,role))
            cur.execute("INSERT INTO scoped_grant VALUES ('user',%s,%s,%s)",(actor,role,scope))


def verify(iam,dns,password,log,before):
    def session(actor):
        req=Request(iam+"/api/login",data=json.dumps({"username":actor,"password":password}).encode(),
                    headers={"Content-Type":"application/json"})
        with urlopen(req,timeout=10) as response:
            return response.headers["Set-Cookie"].split(";",1)[0]

    def get(cookie,path=ROUTE,status=200):
        try:
            with urlopen(Request(dns+path,headers={"Cookie":cookie}),timeout=10) as res:
                assert res.status==status
                return json.load(res)
        except HTTPError as err:
            assert err.code==status,(err.code,status,err.read())
            return None

    ending=None
    for key,expected in [("default",PROJECT(35)),("account",ACCOUNT(0)),("regular",ACCOUNT(35)+"/ordinary"),("none",None)]:
        actor=ACTORS[key]
        cookie=session(actor)
        time.sleep(.15)
        offset=log.stat().st_size
        result=get(cookie)["current"]
        time.sleep(.15)
        assert (result and result["id"])==expected,(key,result)
        if result:
            assert result["public_id"] is None and result["name"]==expected.rsplit("/",1)[1]
        with log.open() as f:
            f.seek(offset)
            events=[json.loads(line) for line in f if line.startswith("{") and line.rstrip().endswith("}")]
        rows=[r for r in events if r.get("username")==actor and r.get("policy_request_id")]
        named=sum(r.get("event")=="policy_decision" and r.get("action") in
                  {"dns:ListZones","iam:GetAccount","iam:GetProject"} for r in rows)
        calls=len({r["policy_request_id"] for r in rows})
        assert (named>0)==before,(key,named,calls)
        print(f"DNS startup {key}: {named} named checks, {calls} Policy calls",flush=True)
        if key=="default":
            ending=cookie
            mixed=get(cookie,"/api/dns/scopes?limit=1")
            assert [r["id"] for r in mixed["items"]]==[ACCOUNT(0)] and mixed["next_cursor"]
            second=get(cookie,"/api/dns/scopes?limit=1&cursor="+mixed["next_cursor"])
            assert [r["id"] for r in second["items"]]==[PROJECT(35)] and not second["next_cursor"]
            assert get(cookie,ROUTE+"?scope="+PROJECT(0))["current"] is None
    def check(status):
        result=get(ending,status=status)
        if status==200:
            assert result["current"]["id"]==PROJECT(35)
    return check
