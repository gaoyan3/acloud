"""Real Policy benchmark for a user with many independent inherited role grants."""
from concurrent.futures import ThreadPoolExecutor
import hashlib
import json
import statistics
import time
from urllib.error import HTTPError
from urllib.request import Request, urlopen

SCOPE = "a/detail-paging/default"
VIEWER = "detail-auditor"
ACTOR = "detail-inherited"
ENDPOINT = "/api/scoped/user-permissions-page"


from console_split_fixture import add_identity_fixture

def seed(cur):
    add_identity_fixture(cur,ACTOR,'Inherited roles')
    cur.execute("INSERT INTO scoped_user_login VALUES (%s,%s)", (ACTOR,ACTOR))
    cur.execute("INSERT INTO scoped_member (user_id,scope_id) VALUES (%s,%s)", (ACTOR,SCOPE))
    observer = SCOPE+"/observer"
    cur.execute("SELECT doc FROM scoped_policy WHERE id=%s", (observer,))
    doc = json.loads(cur.fetchone()[0])
    arn = "arn:acloud:iam::772345678901:project/7723456789012345/"
    doc["Statement"].extend([
        {"Effect":"Deny","Action":"iam:Get"+kind.title(),"Resource":arn+kind+"/"+name}
        for kind,name in [("group","batch-g01"),("role","batch-r02"),("policy","batch-p03")]
    ])
    doc["Statement"].append({"Effect":"Allow","Action":["iam:ListRoles","iam:ListPolicies"],"Resource":"*"})
    cur.execute("UPDATE scoped_policy SET doc=%s WHERE id=%s", (json.dumps(doc),observer))
    body=json.dumps({"Version":"2012-10-17","Statement":[{"Effect":"Allow","Action":"docs:Get","Resource":"*"}]})
    for i in range(40):
        group,role,policy=(SCOPE+f"/batch-{kind}{i:02}" for kind in "grp")
        cur.execute("INSERT INTO scoped_group VALUES (%s,%s,%s)", (group,SCOPE,f"Source {i:02}"))
        cur.execute("INSERT INTO scoped_group_member VALUES (%s,%s)", (group,ACTOR))
        cur.execute("INSERT INTO scoped_role VALUES (%s,%s,%s,FALSE)", (role,SCOPE,f"Role {i:02}"))
        cur.execute("INSERT INTO scoped_policy VALUES (%s,%s,%s,FALSE,%s)", (policy,SCOPE,f"Linked Search Token {i:02}",body))
        cur.execute("INSERT INTO scoped_role_policy VALUES (%s,%s)", (role,policy))
        cur.execute("INSERT INTO scoped_grant VALUES ('group',%s,%s,%s)", (group,role,SCOPE))


def verify(backend,password,log,wait):
    def call(route,args,cookie=None,status=200):
        headers={"Content-Type":"application/json"}
        if cookie: headers["Cookie"]=cookie
        try:
            with urlopen(Request(backend+route,data=json.dumps(args).encode(),headers=headers),timeout=12) as res:
                assert res.status==status
                return json.load(res),res.headers.get("Set-Cookie")
        except HTTPError as err:
            assert err.code==status,(route,err.code,status,err.read())
            return None,None
    cookie=call("/api/login",{"username":VIEWER,"password":password})[1].split(";",1)[0]
    base={"user":ACTOR,"scope":SCOPE,"collection":"roles","limit":15}

    def read(payload,status=200,**kw):
        return call(ENDPOINT,payload|kw,cookie,status)[0]
    def verify_page(term,expected_calls):
        payload=base|{"query":term}
        first=read(payload)
        assert len(first["items"])==15 and first["next_cursor"]
        pages=[first]
        while cursor:=pages[-1]["next_cursor"]:
            pages.append(read(payload,cursor=cursor))
            assert len(pages)<=3
        expected=[(SCOPE+f"/batch-g{i:02}",SCOPE+f"/batch-r{i:02}") for i in range(40)]
        assert [(r["grant"]["source_id"],r["role"]) for page in pages for r in page["items"]]==expected
        assert read(payload,query="linked search token 39")["items"]==pages[-1]["items"][-1:]
        print(f"User roles {term or 'unfiltered'} ordered SHA256:",
            hashlib.sha256(json.dumps(pages,sort_keys=True,separators=(",",":")).encode()).hexdigest(),flush=True)
        time.sleep(.15)
        offset=log.stat().st_size
        def one(_):
            start=time.perf_counter()
            assert read(payload)==first
            return (time.perf_counter()-start)*1000
        n=30
        serial=[one(i) for i in range(n)]
        def count():
            with log.open() as stream:
                stream.seek(offset)
                events=[json.loads(line) for line in stream if line.startswith("{") and line.rstrip().endswith("}")]
            rows=[r for r in events if r.get("event")=="policy_decision" and r.get("username")==VIEWER]
            if sum(r["action"].lower()=="iam:viewmemberpermissions" for r in rows)<n:
                raise OSError("waiting for complete Policy log")
            assert not any(r["action"] in {"iam:GetRole","iam:GetGroup","iam:GetPolicy"} for r in rows)
            rpc=len({r["policy_request_id"] for r in rows})
            if rpc%n: raise OSError("waiting for remaining Policy calls")
            return rpc//n
        rpc=wait(count)
        assert rpc==expected_calls,rpc
        with ThreadPoolExecutor(max_workers=16) as pool:
            burst=list(pool.map(one,range(160)))
        print(f"User roles {term or 'unfiltered'}: 40 groups, 15/page, {rpc} Policy RPCs, 30/30 and 160/160 correct, "
              f"serial P50 {statistics.median(serial):.2f} ms, concurrent P95 {sorted(burst)[151]:.2f} ms",flush=True)
    verify_page("",5)
    verify_page("linked search token",6)
    return lambda status:read(base,status)
