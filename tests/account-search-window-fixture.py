"""Account lists should not compile authorization for unrelated scopes."""
import json
import time
from urllib.error import HTTPError
from urllib.request import Request, urlopen

from console_split_fixture import add_identity_fixture

owner="entry-window-budget"
def account_slug(i):
    return f"window-{'match' if i<18 else 'unrelated'}-{i:03}"


known=[f"a/{account_slug(i)}" for i in range(18) if i!=2]
sparse="entry-window-sparse"


def seed(cur, *, project_management=False):
    add_identity_fixture(cur,owner,owner)
    cur.execute("INSERT INTO scoped_user_login VALUES (%s,%s)",(owner,owner))
    def bind(scope,slug,rules,subject=owner):
        id=scope+"/"+slug
        cur.execute("INSERT INTO scoped_role VALUES (%s,%s,%s,FALSE)",(id,scope,slug))
        cur.execute("INSERT INTO scoped_policy VALUES (%s,%s,%s,FALSE,%s)",(id,scope,slug,
            json.dumps({"Version":"2012-10-17","Statement":rules})))
        cur.execute("INSERT INTO scoped_role_policy VALUES (%s,%s)",(id,id))
        cur.execute("INSERT INTO scoped_grant VALUES ('user',%s,%s,%s)",(subject,id,scope))
    cur.execute("INSERT INTO scoped_grant VALUES ('user',%s,'system/personal-self-service','system')",(owner,))
    bind("system","entry-window-console",[{"Effect":"Allow","Action":"iam:ViewAccountConsole",
        "Resource":"arn:acloud:iam:::workspace/system"}])
    add_identity_fixture(cur,sparse,sparse)
    cur.execute("INSERT INTO scoped_user_login VALUES (%s,%s)",(sparse,sparse))
    cur.execute("INSERT INTO scoped_grant VALUES ('user',%s,'system/personal-self-service','system')",(sparse,))
    bind("system","entry-window-sparse-console",[{"Effect":"Allow","Action":"iam:ViewAccountConsole",
        "Resource":"arn:acloud:iam:::workspace/system"}],sparse)
    for i in range(270 if project_management else 110):
        slug=account_slug(i)
        scope="a/"+slug
        n=773800100000+100*i
        cur.execute("INSERT INTO scoped_scope VALUES (%s,'system','account',%s,%s)",(scope,slug,slug))
        project=scope+"/default"
        cur.execute("INSERT INTO scoped_scope VALUES (%s,%s,'project','default','Default project')",(project,scope))
        cur.execute("INSERT INTO scoped_workspace_number VALUES (%s,%s),(%s,%s)",(str(n),scope,str(n)+"1000",project))
        cur.execute("INSERT INTO scoped_member (user_id,scope_id) VALUES (%s,%s)",(owner,scope))
        resources=[f"arn:acloud:iam::{n+j}:account/{n+j}" for j in range(24)]
        # Separate exact statements model a custom policy with object-specific rules.
        rules=[{"Effect":"Allow","Action":["iam:GetAccount","iam:ViewAccountConsole"],"Resource":res} for res in resources]
        if project_management:
            for rule in rules:
                rule["Action"].append("iam:ListProjects")
            if i==2:
                rules.append({"Effect":"Deny","Action":"iam:ListProjects","Resource":resources[0]})
            if i==3:
                rules.append({"Effect":"Deny","Action":"iam:GetAccount","Resource":resources[0]})
            if i in (107,269):
                cur.execute("INSERT INTO scoped_scope VALUES (%s,%s,'project','extra','Extra project')",(scope+"/extra",scope))
                cur.execute("INSERT INTO scoped_workspace_number VALUES (%s,%s)",(str(n)+"1001",scope+"/extra"))
        elif i==2:
            rules.append({"Effect":"Deny","Action":"iam:GetAccount","Resource":resources[0]})
        bind(scope,"window-role",rules)
        cur.execute("INSERT INTO scoped_member (user_id,scope_id) VALUES (%s,%s)",(sparse,scope))
        # Most ARN selectors are valid but belong to no row using this local
        # signature. The fallback must find the three real, deep matches.
        bind(scope,"window-sparse-role",[{"Effect":"Allow","Action":["iam:GetAccount","iam:ViewAccountConsole"],
            "Resource":resource} for resource in (resources if i>=107 else resources[1:])],sparse)
    # Neither a current search nor results define account-console admission.
    only_other="entry-window-elsewhere"
    split="entry-window-split"
    for subject in (only_other,split):
        add_identity_fixture(cur,subject,subject)
        cur.execute("INSERT INTO scoped_user_login VALUES (%s,%s)",(subject,subject))
        cur.execute("INSERT INTO scoped_grant VALUES ('user',%s,'system/personal-self-service','system')",(subject,))
        bind("system",subject+"-deny",[{"Effect":"Deny","Action":"iam:ViewAccountConsole",
            "Resource":"arn:acloud:iam:::workspace/system"}],subject)
        for account in ("a/window-match-000","a/window-unrelated-019"):
            cur.execute("INSERT INTO scoped_member (user_id,scope_id) VALUES (%s,%s)",(subject,account))
    bind("a/window-unrelated-019","paired-console",[{"Effect":"Allow",
        "Action":["iam:GetAccount","iam:ViewAccountConsole"],"Resource":"*"}],only_other)
    bind("a/window-match-000","metadata-only",[{"Effect":"Allow","Action":"iam:GetAccount","Resource":"*"}],split)
    bind("a/window-unrelated-019","console-only",[{"Effect":"Allow","Action":"iam:ViewAccountConsole","Resource":"*"}],split)


def verify(backend, account_backend, password, log, *, project_management=False):
    def call(path, payload, expected, cookie=None):
        product=path.startswith("/api/account/")
        headers={"Content-Type":"application/json"}
        if cookie:
            headers["Cookie"]=cookie
        if product:
            headers["X-ACloud-Intent"]="account-admin"
        req=Request((account_backend if product else backend)+path,
                    data=json.dumps(payload).encode(),headers=headers)
        try:
            with urlopen(req,timeout=12) as response:
                assert response.status==expected
                return json.load(response),response.headers.get("Set-Cookie")
        except HTTPError as error:
            assert error.code==expected,(path,error.code,expected)
            return json.loads(error.read()),None

    def login(subject):
        _,session=call("/api/login",{"username":subject,"password":password},200)
        return session.split(";",1)[0]

    cookie=login(owner)
    if project_management:
        return project_pages(call,cookie,log)

    def page(args,expected):
        offset=log.stat().st_size
        data,_=call("/api/account/accounts-page",args,200,cookie)
        assert [r["id"] for r in data["accounts"]]==expected,data
        time.sleep(.12)
        events=[json.loads(line) for line in log.read_bytes()[offset:].splitlines() if line.startswith(b"{") and line.endswith(b"}")]
        programs=[e["evaluation_programs"] for e in events if e.get("event")=="account_collection_projection"]
        rpc=[e for e in events if e.get("event")=="http_request" and e.get("route")=="/v1/scoped/evaluate"]
        assert len(programs)==len(rpc)==1 and not [e for e in events if e.get("action")=="iam:GetAccount"],events
        return data,programs[0]
    first,a=page({"limit":15,"query":"window-match"},known[:15])
    second,b=page({"limit":15,"query":"window-match","after":first["next_after"],"revision":first["revision"]},known[15:])
    assert first["next_after"]==known[14] and second["next_after"] is None
    _,none=page({"limit":15,"query":"no-account-matches"},[])
    assert 0<a<=40 and 0<b<=8 and none==0,(a,b,none)
    expected=[f"a/{account_slug(i)}" for i in range(110) if i!=2]
    page_sizes={}
    for limit in (15,30,50):
        actual=[]
        counts=[]
        args={"limit":limit}
        for _ in range((len(expected)+limit-1)//limit):
            chunk=expected[len(actual):len(actual)+limit]
            data,checks=page(args,chunk)
            actual.extend(chunk)
            counts.append(len(chunk))
            assert 0<checks<=2*(limit+2+limit//2),checks
            if data["next_after"] is None:
                assert len(actual)==len(expected)
                break
            assert len(actual)<len(expected) and data["next_after"]==chunk[-1]
            args={"limit":limit,"after":data["next_after"],"revision":data["revision"]}
        assert actual==expected
        page_sizes[str(limit)]=counts
    sparse_cookie=login(sparse)
    offset=log.stat().st_size
    sparse_rows,_=call("/api/account/accounts-page",{"limit":15},200,sparse_cookie)
    assert [r["id"] for r in sparse_rows["accounts"]]==[f"a/{account_slug(i)}" for i in range(107,110)]
    assert sparse_rows["next_after"] is None
    time.sleep(.12)
    events=[json.loads(line) for line in log.read_bytes()[offset:].splitlines()
            if line.startswith(b"{") and line.endswith(b"}")]
    sparse_proofs=[e["evaluation_programs"] for e in events if e.get("event")=="account_collection_projection"]
    assert sparse_proofs==[48,222] and not any(e.get("action")=="iam:GetAccount" for e in events),events
    print(json.dumps({"high_complexity_sparse":200,"programs":sparse_proofs,"rows":3}),flush=True)
    print(json.dumps({"unfiltered_pages":page_sizes,"unfiltered_policy_rpcs":1,"sparse_not_truncated":True},sort_keys=True),flush=True)
    search={"limit":15,"query":"window-match"}
    elsewhere=login("entry-window-elsewhere")
    empty,_=call("/api/account/accounts-page",search,200,elsewhere)
    assert empty["accounts"]==[] and empty["next_after"] is None
    outside,_=call("/api/account/accounts-page",search|{"query":"window-unrelated-019"},200,elsewhere)
    assert [row["id"] for row in outside["accounts"]]==["a/window-unrelated-019"]
    denied,_=call("/api/account/accounts-page",search,403,login("entry-window-split"))
    assert "accounts" not in denied
    bad,_=call("/api/account/accounts-page",search|{"after":"a/window-match-000","revision":outside["revision"]-1},409,elsewhere)
    assert "accounts" not in bad
    print(json.dumps({"pages":[15,2,0],"programs":[a,b,none],"policy_rpcs":[1,1,1],
        "explicit_deny":True,"scope_admission_independent":True},sort_keys=True),flush=True)
    def check(status):
        for args in ({"limit":15,"query":"window-match"},{"limit":30},{"limit":50}):
            data,_=call("/api/account/accounts-page",args,status,cookie)
            if status==200:
                rows=known if "query" in args else expected
                assert [r["id"] for r in data["accounts"]]==rows[:args["limit"]]
            else:
                assert "accounts" not in data
    return check


def project_pages(call,cookie,log):
    route="/api/scoped/project-directory-page"
    def page(query,cursor=None):
        import time
        offset=log.stat().st_size
        args={"query":query,"limit":15}
        if cursor is not None:
            args["cursor"]=cursor
        data,_=call(route,args,200,cookie)
        time.sleep(.1)
        events=[json.loads(line) for line in log.read_bytes()[offset:].splitlines()
                if line.startswith(b"{") and line.endswith(b"}")]
        rpc=[e for e in events if e.get("route")=="/v1/scoped/evaluate"]
        assert len(rpc)==1 and not any(e.get("action") in {"iam:ListProjects","iam:GetAccount"} for e in events)
        return data
    expected=[f"a/{account_slug(i)}/default" for i in range(270) if i!=2]
    one=page("window-match-001")
    assert [r["id"] for r in one["items"]]==[expected[1]],one
    assert not page("window-match-002")["items"]
    masked=page("window-match-003")
    assert [r["account_name"] for r in masked["items"]]==[None]
    assert not page("no-matching-project")["items"]
    rows=[]; cursor=None; counts=[]
    expected.extend(f"a/{account_slug(i)}/extra" for i in (107,269))
    for _ in range(19):
        data=page("",cursor)
        counts.append(len(data["items"]))
        rows.extend(r["id"] for r in data["items"])
        cursor=data["next_cursor"]
    assert rows==expected and cursor is None, (len(rows),cursor)
    print(json.dumps({"project_counts":counts,"rows":len(rows),"request_per_page":1,
        "deny_label_empty_covered":True},sort_keys=True),flush=True)

    def check(status):
        for query in ("window-match-001","no-matching-project"):
            data,_=call(route,{"query":query,"limit":15},status,cookie)
            if status==200:
                assert [r["id"] for r in data["items"]]==([expected[1]] if query=="window-match-001" else [])
            else:
                assert set(data)=={"error"}
    return check
