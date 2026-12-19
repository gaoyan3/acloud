"""DNS grant acceptance with real IAM, Policy and DNS in a disposable harness."""
import json
from urllib.error import HTTPError
from urllib.parse import urlencode
from urllib.request import Request, urlopen

from console_split_fixture import add_identity_fixture

ACCOUNT = "a/dns-limited"
PROJECT = ACCOUNT + "/prod"
OWNER = "7845000000000001"
ACTOR = "dns-limited-reader"
FULL = "dns-all-reader"
OFFBOARDER = "member-removal-only"
ACCOUNT_EXIT = "account-exit-reader"
VIEWER = "limited-binding-viewer"
DENIED_VIEWER = "limited-binding-denied-viewer"
RELATION_READER = "account-limited-reader"
RELATION_DENIED = "account-limited-denied-reader"
GROUP = PROJECT + "/developers"
SECOND_GROUP = PROJECT + "/auditors"
READER = PROJECT + "/reader"
EDITOR = PROJECT + "/editor"
BINDING_READER = PROJECT + "/binding-reader"
DNS_DETAIL_READER = PROJECT + "/dns-detail-reader"
ROLE_READER = PROJECT + "/role-reader"
OVERVIEW_ONLY = PROJECT + "/overview-only"
BINDING_DENY = PROJECT + "/binding-deny"
GROUP_VIEWER = PROJECT + "/group-binding-viewer"
ZONE = {label: f"{i:032x}" for i, label in enumerate("abcd", 1)}
RECORD = {label: f"{i:032x}" for i, label in enumerate("abcd", 11)}


def seed(iam, dns):
    iam.execute(
        "INSERT INTO scoped_scope VALUES (%s,'system','account','dns-limited','DNS limited fixture'),"
        "(%s,%s,'project','prod','Production'),(%s,%s,'project','default','Default')",
        (ACCOUNT, PROJECT, ACCOUNT, ACCOUNT+"/default", ACCOUNT),
    )
    iam.executemany("INSERT INTO scoped_workspace_number VALUES (%s,%s)",
                    [("784500000001", ACCOUNT), (OWNER, PROJECT), ("7845000000000002", ACCOUNT+"/default")])
    for user in (ACTOR, FULL, OFFBOARDER, ACCOUNT_EXIT, VIEWER, DENIED_VIEWER):
        add_identity_fixture(iam, user, user)
        iam.execute("INSERT INTO scoped_user_login VALUES (%s,%s)", (user, user))
        iam.execute("INSERT INTO scoped_member (user_id,scope_id) VALUES (%s,%s)", (user, PROJECT))
        iam.execute("INSERT INTO scoped_grant VALUES ('user',%s,'system/personal-self-service','system')", (user,))
    iam.execute("INSERT INTO scoped_member (user_id,scope_id) VALUES (%s,%s)", (ACCOUNT_EXIT, ACCOUNT))
    relation_actions=["iam:ViewAccountConsole","iam:ListPersonalUsers","iam:GetUser",
        "iam:ViewMemberPermissions","iam:GetProject","iam:ListRoles","iam:GetGroup","iam:ListRoleGrants","iam:ListScopeRoleGrants"]
    for user in (RELATION_READER,RELATION_DENIED):
        add_identity_fixture(iam,user,user)
        iam.execute("INSERT INTO scoped_user_login VALUES (%s,%s)",(user,user))
        iam.execute("INSERT INTO scoped_grant VALUES ('user',%s,'system/personal-self-service','system')",(user,))
        role="system/"+user
        statements=[{"Effect":"Allow","Action":relation_actions,"Resource":"*"}]
        if user==RELATION_DENIED:
            statements.append({"Effect":"Deny","Action":"iam:ListScopeRoleGrants","Resource":"*"})
        else:
            statements.append({"Effect":"Deny","Action":"iam:GetGroup",
                "Resource":f"arn:acloud:iam::784500000001:project/{OWNER}/group/developers"})
        iam.execute("INSERT INTO scoped_role VALUES (%s,'system',%s,FALSE)",(role,user))
        iam.execute("INSERT INTO scoped_policy VALUES (%s,'system',%s,FALSE,%s)",
                    (role,user,json.dumps({"Version":"2012-10-17","Statement":statements})))
        iam.execute("INSERT INTO scoped_role_policy VALUES (%s,%s)",(role,role))
        iam.execute("INSERT INTO scoped_grant VALUES ('user',%s,%s,'system')",(user,role))
    for role, actions in ((READER, ["dns:ListZones", "dns:ListRecords"]),
                          (EDITOR, ["dns:ListZones", "dns:ListRecords", "dns:UpdateRecord", "dns:CreateZone"]),
                          (PROJECT + "/offboarder", ["iam:RemoveMember"]),
                          (BINDING_READER, ["iam:ListRoleGrants","iam:ListScopeRoleGrants","iam:GetProject","iam:GetUser","iam:GetGroup"]),
                          (GROUP_VIEWER, ["iam:ListRoleGrants","iam:ListScopeRoleGrants","iam:GetProject","iam:GetUser","iam:ListGroups","iam:ViewMemberPermissions"]),
                          (ROLE_READER, ["iam:ListRoleSubjects"]),
                          (OVERVIEW_ONLY, ["iam:ViewEntitlements"]),
                          (DNS_DETAIL_READER, ["iam:ListRoleGrants","iam:ListScopeRoleGrants","iam:GetProject","iam:GetUser","iam:ViewEntitlements","dns:ListZones"]),
                          (BINDING_DENY, ["iam:ListRoleGrants","iam:ListRoleSubjects"])):
        statements=[{"Effect": "Deny" if role==BINDING_DENY else "Allow", "Action": actions, "Resource": "*"}]
        if role==DNS_DETAIL_READER:
            statements.append({"Effect":"Deny","Action":"dns:ListZones",
                "Resource":f"arn:acloud:dns::784500000001:scope/project/{OWNER}/zone/{ZONE['b']}"})
        policy = json.dumps({"Version":"2012-10-17","Statement":statements})
        iam.execute("INSERT INTO scoped_role VALUES (%s,%s,%s,FALSE)", (role, PROJECT, role))
        iam.execute("INSERT INTO scoped_policy VALUES (%s,%s,%s,FALSE,%s)", (role, PROJECT, role, policy))
        iam.execute("INSERT INTO scoped_role_policy VALUES (%s,%s)", (role, role))
    iam.execute("INSERT INTO scoped_group VALUES (%s,%s,'Developers')", (GROUP, PROJECT))
    iam.execute("INSERT INTO scoped_group VALUES (%s,%s,'Auditors')", (SECOND_GROUP, PROJECT))
    iam.execute("INSERT INTO scoped_group_member VALUES (%s,%s)", (GROUP, ACTOR))
    iam.execute("INSERT INTO scoped_group_member VALUES (%s,%s)", (SECOND_GROUP, ACTOR))
    for i, kind, subject, role, labels in (
        (1, "user", ACTOR, READER, "ab"), (2, "user", ACTOR, EDITOR, "b"),
        (3, "group", GROUP, READER, "c"), (4, "user", ACCOUNT_EXIT, READER, "b"),
        (5, "group", SECOND_GROUP, READER, "a")
    ):
        grant = f"{i:032x}"
        iam.execute("INSERT INTO scoped_limited_grant VALUES (%s,%s,%s,%s,%s,%s,'dns','zone','include')",
                    (grant, kind, subject, role, PROJECT, OWNER))
        iam.executemany("INSERT INTO scoped_limited_grant_resource VALUES (%s,%s)",
                        [(grant, ZONE[label]) for label in labels])
    iam.execute("INSERT INTO scoped_grant VALUES ('user',%s,%s,%s)", (FULL, READER, PROJECT))
    iam.execute("INSERT INTO scoped_grant VALUES ('user',%s,%s,%s)", (OFFBOARDER, PROJECT+"/offboarder", PROJECT))
    iam.executemany("INSERT INTO scoped_grant VALUES ('user',%s,%s,%s)",
                    [(user, role, PROJECT) for user in (VIEWER,DENIED_VIEWER)
                     for role in (BINDING_READER, ROLE_READER,GROUP_VIEWER)] + [(DENIED_VIEWER,BINDING_DENY,PROJECT)])
    iam.execute("INSERT INTO scoped_grant VALUES ('user',%s,%s,%s)",(VIEWER,DNS_DETAIL_READER,PROJECT))
    iam.execute("INSERT INTO scoped_grant VALUES ('user',%s,%s,%s)",(VIEWER,OVERVIEW_ONLY,PROJECT))
    dns.executemany("INSERT INTO acloud_dns_zone VALUES (%s,%s,%s,%s,'',1)",
                    [(zone, label+".scope.test", PROJECT, OWNER) for label, zone in ZONE.items()])
    dns.executemany("INSERT INTO acloud_dns_record VALUES (%s,%s,'api','A','192.0.2.31',300,0,1)",
                    [(RECORD[label], zone) for label, zone in ZONE.items()])


def verify(iam, dns, password, service_token, sql, account):
    def request(url, expected=200, cookie=None, method="GET", body=None, intent=None, bearer=None):
        headers = {"Content-Type": "application/json"}
        if cookie:
            headers["Cookie"] = cookie
        if intent:
            headers["X-ACloud-Intent"] = intent
        if bearer:
            headers["Authorization"] = "Bearer " + bearer
        req = Request(url, method=method, headers=headers, data=None if body is None else json.dumps(body).encode())
        try:
            with urlopen(req, timeout=10) as res:
                payload = res.read()
                assert res.status == expected, (url, res.status, expected, payload)
                return (json.loads(payload) if payload else None, res.headers)
        except HTTPError as e:
            payload = e.read()
            assert e.code == expected, (url, e.code, expected, payload)
            return json.loads(payload), e.headers

    def login(username):
        _, headers = request(iam+"/api/login", method="POST", body={"username": username, "password": password})
        return headers["Set-Cookie"].split(";", 1)[0]

    actor, full, admin = (login(user) for user in (ACTOR, FULL, "gaoyan"))
    session, _ = request(iam+"/api/session",cookie=admin)
    request(iam+"/api/scoped/changes",400,admin,"POST",{
        "expected_revision":session["revision"],"change":{
            "kind":"grant_limited","subject_kind":"user","subject":FULL,
            "scope":PROJECT,"role":EDITOR,
            "data_scope":{"mode":"include","service":"dns","resource_type":"zone","ids":[ZONE["b"]]},
        }})
    request(iam+"/api/scoped/changes",400,admin,"POST",{
        "expected_revision":session["revision"],"change":{
            "kind":"revoke_limited","subject_kind":"user","subject":ACTOR,
            "scope":PROJECT,"role":READER,"grant_id":f"{1:032x}",
        }})
    request(iam+"/api/scoped/changes",400,admin,"POST",{
        "expected_revision":session["revision"],"change":{
            "kind":"replace_grant_scope","subject_kind":"user","subject":ACTOR,
            "scope":PROJECT,"role":READER,"grant_id":f"{1:032x}",
            "data_scope":{"mode":"include","service":"dns","resource_type":"zone","ids":[ZONE["b"]]},
        }})
    assert request(iam+"/api/session",cookie=admin)[0]["revision"] == session["revision"]
    def call(path, *, cookie=actor, status=200, role=None, method="GET", body=None, **params):
        query = {"scope": PROJECT, **params}
        if role:
            query["role"] = role
        return request(dns+"/api/dns/"+path+"?"+urlencode(query), status, cookie, method, body,
                       None if method == "GET" else "dns-mutation")[0]
    def relations(cookie=admin, tab="restricted_roles", user=ACTOR, expected=200, **opts):
        return request(account+"/api/account/user-relations-page",expected,cookie,"POST",
            {"user":user,"tab":tab,"page":{"limit":15,**opts}},intent="account-admin")[0]

    personal=relations()
    assert personal["next_cursor"] is None
    expected_rows={("user",ACTOR,READER,2),("user",ACTOR,EDITOR,1),
        ("group",GROUP,READER,1),("group",SECOND_GROUP,READER,1)}
    def role_keys(response):
        return {(r["source"],r["source_id"],r["id"],r["data_scope"]["resource_count"]) for r in response["items"]}
    assert role_keys(personal)==expected_rows,personal
    first=relations(limit=1)
    cursor=first["next_cursor"]
    assert cursor and len(first["items"])==1
    relations(cursor=cursor,user=FULL,expected=400)
    relations(cursor=cursor,query="other",expected=400)
    relations(cursor=cursor,tab="roles",expected=400)
    collected=role_keys(first)
    continuation=cursor
    while continuation:
        step=relations(limit=1,cursor=continuation)
        rows=role_keys(step)
        assert len(rows)==1 and not (rows & collected)
        collected |= rows
        continuation=step["next_cursor"]
    assert collected==expected_rows
    assert all(r["scope"]==PROJECT and r["data_scope"]["mode"]=="include" for r in personal["items"])
    assert all(z not in json.dumps(personal) and ".scope.test" not in json.dumps(personal) for z in ZONE.values())
    assert not any(r["id"] in (READER,EDITOR) for r in relations(tab="roles")["items"])
    assert role_keys(relations(query="Auditors"))=={("group",SECOND_GROUP,READER,1)}
    assert role_keys(relations(login(RELATION_READER)))==expected_rows-{("group",GROUP,READER,1)}
    denied=login(RELATION_DENIED)
    assert relations(denied,tab="roles",user=FULL)["items"],"ordinary relations must remain visible"
    assert relations(denied)["items"]==[]
    print("Account restricted relations: direct and inherited summaries, full bindings separate, independent list and group visibility, no DNS names or IDs.",flush=True)

    def records(label):
        return "zones/"+ZONE[label]+"/records"
    def labels(data):
        return [row["name"] for row in data["items"]]

    ownership = dns + "/internal/dns/grant-targets"
    requested = {"scope": PROJECT, "owner": OWNER, "ids": [ZONE["b"], ZONE["a"]]}
    request(ownership, expected=401, cookie=actor, method="POST", body=requested)
    def verify_targets(body, expected=200):
        payload, _ = request(ownership, expected, method="POST", body=body, bearer=service_token)
        return payload
    assert verify_targets(requested) == {"status": "verified"}
    unknown = verify_targets({**requested, "ids": [ZONE["a"], "f"*32]}, 404)
    assert unknown == verify_targets({**requested, "scope": ACCOUNT+"/default"}, 404)
    assert unknown == verify_targets({**requested, "owner": "7845000000000009"}, 404)
    for ids in ([], [ZONE["a"], ZONE["a"]], [f"{i:032x}" for i in range(129)]):
        verify_targets({**requested, "ids": ids}, 400)
    name_lookup=dns+"/internal/dns/grant-target-names"
    request(name_lookup,401,actor,"POST",requested)
    payload,_=request(name_lookup,200,method="POST",body={**requested,"ids":[ZONE["a"],"f"*32]},bearer=service_token)
    assert payload=={"items":[{"id":ZONE["a"],"name":"a.scope.test"}]}
    for props in ({"owner":"7845000000000009"},{"scope":ACCOUNT+"/default"}):
        payload,_=request(name_lookup,200,method="POST",body={**requested,**props},bearer=service_token)
        assert payload=={"items":[]}
    print("DNS ownership verification: trusted service, one exact project generation and all IDs; invalid or partial batches fail closed.", flush=True)

    bindings_url = iam + "/api/scoped/restricted-grants-page"
    def bindings(cookie=admin, expected=200, **overrides):
        return request(bindings_url, expected, cookie, "POST", {"scope":PROJECT,"limit":3,**overrides})[0]

    first_bindings = bindings()
    binding_cursor = first_bindings["next_cursor"]
    second_bindings = bindings(cursor=binding_cursor)
    assert second_bindings["next_cursor"] is None
    configured = first_bindings["items"] + second_bindings["items"]
    assert {(row["subject"], row["role"], row["resource_count"]) for row in configured} == {
        (ACTOR, READER, 2), (ACTOR, EDITOR, 1), (GROUP, READER, 1), (ACCOUNT_EXIT, READER, 1),
        (SECOND_GROUP, READER, 1)}
    direct = {"kind":"user","id":ACTOR}
    assert {row["role"] for row in bindings(filter=direct)["items"]} == {READER,EDITOR}
    assert bindings(filter={"kind":"group","id":GROUP})["items"][0]["subject_kind"] == "group"
    role_filter = {"kind":"role","id":READER}
    role_page = bindings(filter=role_filter)
    assert {r["subject"] for r in role_page["items"] + bindings(filter=role_filter,cursor=role_page["next_cursor"])["items"]} == {ACTOR,GROUP,SECOND_GROUP,ACCOUNT_EXIT}
    assert bindings(scope=ACCOUNT+"/default")["items"] == []
    bindings(scope=ACCOUNT, expected=400)
    bindings(scope=ACCOUNT+"/default",cursor=binding_cursor,expected=400)
    bindings(filter=direct,cursor=binding_cursor,expected=400)
    bindings(cookie=actor,expected=403)
    bindings(cookie=actor,expected=403,filter=role_filter,active_role={"account":ACCOUNT,"role":EDITOR})
    viewer, denied_viewer = login(VIEWER), login(DENIED_VIEWER)
    selected_binding_role = {"account":ACCOUNT,"role":BINDING_READER}
    selected_role_reader = {"account":ACCOUNT,"role":ROLE_READER}
    assert len(bindings(cookie=viewer,filter=direct,active_role=selected_binding_role)["items"]) == 2
    bindings(cookie=viewer,filter=role_filter,active_role=selected_binding_role,expected=403)
    assert len(bindings(cookie=viewer,filter=role_filter,active_role=selected_role_reader)["items"]) == 3
    bindings(cookie=viewer,active_role=selected_role_reader,expected=403)
    bindings(cookie=denied_viewer,active_role=selected_binding_role,expected=403)
    bindings(cookie=denied_viewer,filter=role_filter,active_role=selected_role_reader,expected=403)
    for row in configured:
        assert set(row)=={"scope","subject_kind","subject","role","service","resource_type","mode","resource_count"}
        assert row["scope"]==PROJECT and row["mode"]=="include"
    assert all(z not in json.dumps(configured) for z in ZONE.values())
    details_url=iam+"/api/scoped/restricted-grant-detail"
    detail_body={"scope":PROJECT,"expected_revision":first_bindings["revision"],
        "subject_kind":"user","subject":ACTOR,"role":READER}
    def details(cookie=admin,expected=200,**overrides):
        return request(details_url,expected,cookie,"POST",{**detail_body,**overrides})[0]
    full_detail=details()
    assert full_detail["resource_count"]==2 and full_detail["unavailable_count"]==0
    assert full_detail["items"]==[{"id":ZONE[x],"name":x+".scope.test"} for x in "ab"]
    group_detail=details(subject_kind="group",subject=GROUP)
    assert details(overview=True,subject_kind="group",subject=GROUP)==group_detail
    assert group_detail["items"]==[{"id":ZONE["c"],"name":"c.scope.test"}]
    selected_dns_detail={"account":ACCOUNT,"role":DNS_DETAIL_READER}
    overview_by_role={"cookie":viewer,"active_role":selected_dns_detail,"overview":True}
    overview_first=bindings(**overview_by_role)
    overview_second=bindings(**overview_by_role,cursor=overview_first["next_cursor"])
    assert overview_first["items"]+overview_second["items"]==configured
    bindings(**overview_by_role,cursor=binding_cursor,expected=400)
    bindings(**overview_by_role,filter=direct,expected=400)
    for selected in (selected_binding_role,{"account":ACCOUNT,"role":OVERVIEW_ONLY}):
        bindings(cookie=viewer,active_role=selected,overview=True,expected=403)
        details(viewer,403,active_role=selected,overview=True)
    assert bindings(overview=True,scope=ACCOUNT+"/default")["items"]==[]
    bindings(overview=True,scope=ACCOUNT,expected=400)
    partial_detail=details(viewer,active_role=selected_dns_detail)
    assert details(viewer,active_role=selected_dns_detail,overview=True)==partial_detail
    assert partial_detail["resource_count"]==2 and partial_detail["unavailable_count"]==1
    assert partial_detail["items"]==[{"id":ZONE["a"],"name":"a.scope.test"}]
    no_names=details(viewer,active_role=selected_binding_role)
    assert no_names["items"]==[] and no_names["resource_count"]==no_names["unavailable_count"]==2
    for detail in (partial_detail,no_names):
        assert ZONE["b"] not in json.dumps(detail) and "b.scope.test" not in json.dumps(detail)
    details(denied_viewer,403,active_role=selected_binding_role)
    details(actor,403)
    details(expected=403,scope=ACCOUNT)
    details(expected=404,role="does-not-own-this-binding")
    details(expected=409,expected_revision=first_bindings["revision"]-1)
    print("Restricted grant detail: exact project generation and revision; IAM list access does not disclose DNS names; explicit DNS denial redacts ID and name.",flush=True)
    print("Current restricted bindings: project and generation, user/group/role filters, pagination, selected role, explicit denial and redaction passed.",flush=True)

    inherited = {"kind":"inherited_user","id":ACTOR}
    group_view = {"account":ACCOUNT,"role":GROUP_VIEWER}
    first_inherited = bindings(filter=inherited,limit=1,cookie=viewer,active_role=group_view)
    group_cursor = first_inherited["next_cursor"]
    second_inherited = bindings(filter=inherited,limit=1,cursor=group_cursor,cookie=viewer,active_role=group_view)
    assert second_inherited["next_cursor"] is None
    assert {r["subject"] for r in first_inherited["items"]+second_inherited["items"]} == {GROUP,SECOND_GROUP}
    assert bindings(filter={"kind":"inherited_user","id":FULL})["items"] == []
    assert bindings(filter=inherited,scope=ACCOUNT+"/default")["items"] == []
    bindings(filter=inherited,active_role=selected_binding_role,cookie=viewer,expected=403)
    bindings(filter=inherited,active_role=group_view,cookie=denied_viewer,expected=403)
    bindings(filter=direct,cursor=group_cursor,cookie=viewer,active_role=group_view,expected=400)
    assert all(z not in json.dumps([first_inherited,second_inherited]) for z in ZONE.values())

    assert call("profile")["current"]["id"] == PROJECT
    assert labels(call("zones")) == [label+".scope.test" for label in "abc"]
    assert labels(call("zones", cookie=full)) == [label+".scope.test" for label in "abcd"]
    assert labels(call("zones", role=EDITOR)) == ["b.scope.test"]
    assert labels(call("zones", q="d.scope.test")) == []
    first = call("zones", limit=1)
    assert labels(first) == ["a.scope.test"]
    assert first["next_after"]
    assert labels(call("zones", limit=10, after=first["next_after"])) == ["b.scope.test", "c.scope.test"]
    for label in "abc":
        assert call(records(label))["items"][0]["id"] == RECORD[label]
    call(records("d"), status=403)
    updated = {"name": "api", "type": "A", "value": "192.0.2.32", "ttl": 300, "version": 1}
    call(records("a")+"/"+RECORD["a"], status=403, method="PATCH", body=updated)
    assert call(records("a"))["items"][0]["version"] == 1
    got = call(records("b")+"/"+RECORD["b"], role=EDITOR, method="PATCH", body=updated)
    assert (got["value"], got["version"]) == ("192.0.2.32", 2)
    call("zones", status=403, role=EDITOR, method="POST", body={"name": "not-granted.scope.test"})
    auth, _ = request(iam+"/api/session", cookie=admin)
    request(iam+"/api/scoped/changes", expected=201, cookie=admin, method="POST",
            body={"expected_revision": auth["revision"],
                  "change": {"kind":"remove_group_member", "group": GROUP, "user": ACTOR}})
    relations(limit=1,cursor=cursor,expected=409)
    assert role_keys(relations())==expected_rows-{("group",GROUP,READER,1)}
    bindings(filter=inherited,cursor=group_cursor,cookie=viewer,active_role=group_view,expected=409)
    assert [r["subject"] for r in bindings(filter=inherited,cookie=viewer,active_role=group_view)["items"]] == [SECOND_GROUP]
    print("Inherited summaries: current membership, exact project, independent list authorization, and old cursor rejection after leaving a group passed.",flush=True)
    assert labels(call("zones")) == ["a.scope.test", "b.scope.test"]
    assert labels(call("zones", limit=10, after=first["next_after"])) == ["b.scope.test"]
    call(records("c"), status=403)
    print("Restricted DNS grants: real list/record/write scope, selected role, full-grant control and same-session group revocation passed.", flush=True)
    offboarder = login(OFFBOARDER)
    auth, _ = request(iam+"/api/session", cookie=admin)
    change = {"expected_revision": auth["revision"],
              "change": {"kind":"remove_member","scope":PROJECT,"user":ACTOR}}
    request(iam+"/api/scoped/changes", 403, offboarder, "POST", change)
    assert labels(call("zones")) == ["a.scope.test", "b.scope.test"]
    sql.execute("SELECT COUNT(*) FROM scoped_limited_grant_audit WHERE subject_id=%s", (ACTOR,))
    assert sql.fetchone()[0] == 0
    result, _ = request(iam+"/api/scoped/changes", 201, admin, "POST", change)
    call("zones", status=403)
    assert labels(call("zones", cookie=full)) == [label+".scope.test" for label in "abcd"]
    sql.execute("SELECT subject_kind,subject_id FROM scoped_limited_grant ORDER BY grant_id")
    assert sql.fetchall() == (("group", GROUP), ("user", ACCOUNT_EXIT), ("group", SECOND_GROUP))
    sql.execute("""SELECT a.revision, a.role_id, a.removed_resources, l.operation
        FROM scoped_limited_grant_audit a JOIN scoped_audit l USING(revision)
        WHERE a.subject_id=%s ORDER BY a.grant_id""", (ACTOR,))
    assert [(rev, role, json.loads(ids), op) for rev, role, ids, op in sql.fetchall()] == [
        (result["revision"], READER, [ZONE["a"], ZONE["b"]], "remove_member"),
        (result["revision"], EDITOR, [ZONE["b"]], "remove_member"),
    ]
    print("Member exit: denied without RevokeRole; authorized exit removed direct bindings, audited exact IDs, and preserved independent group/user grants.", flush=True)

    account_user = login(ACCOUNT_EXIT)
    assert labels(call("zones", cookie=account_user)) == ["b.scope.test"]
    account_change = {"expected_revision": result["revision"],
                      "change": {"kind":"remove_account_access","account":ACCOUNT,"user":ACCOUNT_EXIT}}
    account_result, _ = request(iam+"/api/scoped/changes", 201, admin, "POST", account_change)
    call("zones", status=403, cookie=account_user)
    sql.execute("SELECT COUNT(*) FROM scoped_member WHERE user_id=%s", (ACCOUNT_EXIT,))
    assert sql.fetchone()[0] == 0
    sql.execute("SELECT subject_kind,subject_id FROM scoped_limited_grant ORDER BY grant_id")
    assert sql.fetchall() == (("group", GROUP), ("group", SECOND_GROUP))
    sql.execute("""SELECT a.revision, a.removed_resources, l.operation
        FROM scoped_limited_grant_audit a JOIN scoped_audit l USING(revision)
        WHERE a.subject_id=%s""", (ACCOUNT_EXIT,))
    rev, ids, op = sql.fetchone()
    assert (rev, json.loads(ids), op) == (account_result["revision"], [ZONE["b"]], "remove_account_access")
    print("Account exit: member and project-scoped direct grant revoked together; group grant preserved.", flush=True)

    bindings(cursor=binding_cursor,expected=409)
    assert bindings(filter=direct)["items"] == []
    assert [r["subject"] for r in bindings(filter=role_filter)["items"]] == [GROUP,SECOND_GROUP]
    print("Current restricted bindings: old cursor rejected after revocation; new page only shows the remaining group grant.",flush=True)

    audit_url = iam + "/api/scoped/restricted-grant-audit-page"
    def summary(cookie=admin, expected=200, **overrides):
        return request(audit_url,expected,cookie,"POST",{"scope":PROJECT,"limit":1,**overrides})[0]
    first = summary()
    assert first["items"][0]["revision"] == account_result["revision"] and first["items"][0]["resource_count"] == 1
    second = summary(cursor=first["next_cursor"])
    third = summary(cursor=second["next_cursor"])
    assert second["items"][0]["revision"] == third["items"][0]["revision"] == result["revision"]
    assert {second["items"][0]["resource_count"],third["items"][0]["resource_count"]} == {1,2}
    assert third["next_cursor"] is None
    for reply in (first,second,third):
        assert all(z not in json.dumps(reply) for z in ZONE.values()), reply
        assert "removed_resources" not in reply["items"][0]
    summary(cookie=offboarder, expected=403)
    assert summary(scope=ACCOUNT)["items"] == []
    summary(scope=ACCOUNT, cursor=first["next_cursor"], expected=400)
    print("Restricted grant audit: exact scope, cursor ties, Policy gate and resource ID redaction passed.", flush=True)
