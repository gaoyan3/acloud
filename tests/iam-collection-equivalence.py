"""Real MySQL + Policy regression for exact-equivalent IAM collection checks."""
import collections
import json
import os
import statistics
import time
import urllib.error
import urllib.request

def verify(backend,pw,log,mode):
    def api(route,body=None,cookie=None,status=200):
        headers={"Content-Type":"application/json"}
        if cookie:headers["Cookie"]=cookie
        req=urllib.request.Request(backend+"/api"+route,headers=headers,
            data=None if body is None else json.dumps(body).encode())
        try:res=urllib.request.urlopen(req,timeout=15)
        except urllib.error.HTTPError as e:res=e
        with res:
            value=json.load(res)
            assert res.status==status,(route,status,res.status,value)
            return res.headers,value
    headers,_=api("/login",{"username":"gaoyan","password":pw})
    cookie=headers["Set-Cookie"].split(";",1)[0]
    revision=api("/session",cookie=cookie)[1]["revision"]
    def write(kind,**fields):
        nonlocal revision
        _,out=api("/scoped/changes",{"expected_revision":revision,"change":{"kind":kind,**fields}},cookie,201)
        revision=out["revision"]
        return out.get("id")
    def document(*statements):return json.dumps({"Version":"2012-10-17","Statement":statements},ensure_ascii=False)
    write("account",code="collection-proof",name="Collection proof",owner_user="gaoyan")
    scope="a/collection-proof"
    write("project",account=scope,code="nested",name="Proof child")
    workspace={"scope":scope,"all_projects":True}
    cat="/scoped/catalog-page"; item="/scoped/catalog-item"
    policies=[]
    for n in range(24):
        suffix=f"{n:02}"
        policies.append(write("policy",scope=scope,id="proof-policy-"+suffix,name="Proof policy "+suffix,
            document_json=document({"Effect":"Allow","Action":"iam:GetRole","Resource":"*"})))
        role=write("role",scope=scope,id="proof-role-"+suffix,name="Proof role "+suffix,policies=[])
        write("group",scope=scope,code="proof-group-"+suffix,name="Proof group "+suffix)
    write("policy",scope=scope+"/nested",id="child-proof",name="Child-only proof",
        document_json=document({"Effect":"Allow","Action":"iam:GetRole","Resource":"*"}))

    def traced(route,body,status=200):
        offset=log.stat().st_size
        started=time.perf_counter()
        _,result=api(route,body,cookie,status)
        duration=(time.perf_counter()-started)*1000
        time.sleep(.015)  # Allow the Policy access-log middleware to finish writing.
        with log.open("rb") as stream:
            stream.seek(offset)
            events=[json.loads(row) for row in stream if row.startswith(b"{") and b'"event":"policy_decision"' in row]
        if mode.startswith("workspace-") and status==200 and (
            body.get("scope")==scope or body.get("workspace",{}).get("scope")==scope
        ):
            for read in ("iam:GetAccount","iam:GetProject"):
                # The surrounding fixtures may open child scopes separately.
                # For a single owning scope only inspect its two entry checks.
                gates=[x for x in events if x["action"]==read]
                if len(gates)==1:
                    gate=gates[0]
                    lists=[x for x in events if x["action"]=="iam:ListWorkspace"
                        and x["resource"]==gate["resource"]]
                    if len(lists)==1 and read=="iam:GetAccount" and not gate.get("selected_role"):
                        assert (gate["policy_request_id"]==lists[0]["policy_request_id"])==(mode=="workspace-after"),(mode,gate,lists)
        return result,collections.Counter(x["action"] for x in events),len({x["policy_request_id"] for x in events}),duration

    if mode=="listing-only" or (mode=="workspace-after" and os.environ.get("ACLOUD_TEST_COLLECTION_ACTION_PROOF")!="before"):
        write("group",scope=scope+"/nested",code="allowed-child",name="Child group")
        write("role",scope=scope+"/nested",name="Child-only role",policies=[])
        for kind in ("policy","role","group"):
            action="iam:List"+("Policies" if kind=="policy" else kind.title()+"s")
            route="/scoped/groups-page" if kind=="group" else cat
            q=({"scope":scope,"query":"proof-group","limit":15} if kind=="group"
                else {"workspace":{"scope":scope},"kind":kind,"search":"Proof "+kind+" ","limit":15})
            first,checks,rpc,_=traced(route,q)
            assert len(first["items"])==15 and first["next_cursor"]
            assert checks=={action:1} and rpc==1,(kind,checks,rpc)
            second,checks,rpc,_=traced(route,{**q,"cursor":first["next_cursor"]})
            assert len(second["items"])==9 and checks=={action:1} and rpc==1
            ids=[row["id"] for row in first["items"]+second["items"]]
            assert len(ids)==len(set(ids))
            exact=first["items"][0]
            pid=write("policy",scope=scope,id=f"list-proof-deny-get-{kind}",name=f"Deny detail {kind}",document_json=document(
                {"Effect":"Deny","Action":"iam:Get"+kind.title(),"Resource":exact["arn"]}))
            rid=write("role",scope=scope,id=f"list-proof-role-{kind}",name=f"Detail deny role {kind}",policies=[pid])
            write("grant",scope=scope,subject_kind="user",subject="gaoyan",role=rid)
            again,checks,rpc,_=traced(route,q)
            assert [row["id"] for row in again["items"]]==ids[:15] and checks=={action:1} and rpc==1
            target_route="/scoped/group-item" if kind=="group" else item
            target={"scope":scope,"group":exact["id"]} if kind=="group" else {
                "workspace":{"scope":scope},"kind":kind,"id":exact["id"]}
            _,checks,_,_=traced(target_route,target,403)
            assert checks["iam:Get"+kind.title()]>0
            lp=write("policy",scope=scope,id=f"list-proof-deny-list-{kind}",name=f"Deny list {kind}",document_json=document(
                {"Effect":"Deny","Action":action,"Resource":"*",
                    "Condition":{"Null":{"acloud:workspaceproject":"true"}}}))
            lr=write("role",scope=scope,id=f"list-proof-list-role-{kind}",name=f"List deny role {kind}",policies=[lp])
            write("grant",scope=scope,subject_kind="user",subject="gaoyan",role=lr)
            _,checks,rpc,_=traced(route,q,403)
            assert checks=={action:1} and rpc==1
            child_query={"scope":scope,"all_projects":True,"limit":15} if kind=="group" else {
                "workspace":{"scope":scope,"all_projects":True},"kind":kind,"limit":15}
            aggregated,_,_,_=traced(route,child_query)
            assert aggregated["items"] and all(row["owner"]==scope+"/nested" for row in aggregated["items"])
            write("revoke",scope=scope,subject_kind="user",subject="gaoyan",role=lr)
            write("revoke",scope=scope,subject_kind="user",subject="gaoyan",role=rid)
            print(json.dumps({"directory":kind,"rows":len(ids),"per_page_policy_rpc":1,
                "per_page_policy_decisions":1,"action":action,"get_deny_independent":True,
                "base_list_deny_403":True,"allowed_child_fallback":True}),flush=True)
        return lambda status:api(cat,{"workspace":{"scope":scope},"kind":"policy","limit":15},cookie,status)

    if mode=="item-outage":
        for kind,entry in (("role",role),("policy",policies[2])):
            query={"workspace":workspace,"kind":kind,"id":entry}
            reply,counts,rpc,_=traced(item,query)
            assert reply["item"]["id"]==entry
            assert counts=={"iam:GetAccount":1,"iam:Get"+kind.title():1} and rpc==2,(kind,counts,rpc)
            assert ("document" in reply["item"])==(kind=="policy")
        print("Exact item trace: two batched-transport calls per detail, GetAccount + GetRole/GetPolicy, no layout or directory permission.",flush=True)
        def check_items(status):
            for kind,entry in (("role",role),("policy",policies[2])):
                _,data=api(item,{"workspace":workspace,"kind":kind,"id":entry},cookie,status)
                if status==200:
                    assert data["item"]["id"]==entry
                else:
                    assert "item" not in data
        return check_items

    # Compare with the pre-action-proof master using the exact same fixture.
    before_action_proof=os.environ.get("ACLOUD_TEST_COLLECTION_ACTION_PROOF")=="before"
    for kind in ("policy","role","group"):
        query=({"scope":scope,"query":"proof-group","limit":15} if kind=="group"
            else {"workspace":workspace,"kind":kind,"search":"Proof "+kind+" ","limit":15})
        route="/scoped/groups-page" if kind=="group" else cat
        measure=[traced(route,query) for _ in range(30)]
        first,counts,trips,_=measure[-1]
        assert all(value[0]==first and value[1]==counts for value in measure)
        action="iam:Get"+kind.title()
        expected=(16 if mode=="baseline" or before_action_proof else 1)
        assert counts[action]==expected,(kind,counts,expected)
        if mode.startswith("workspace-"):
            want=(4 if kind=="group" and mode=="workspace-before" else 3)-(mode=="workspace-after")
            assert trips==want,(kind,trips,want,counts)

        second,other,_,_=traced(route,{**query,"cursor":first["next_cursor"]})
        assert len(first["items"])==15 and len(second["items"])==9 and second["next_cursor"] is None
        assert {e["name"] for e in first["items"]+second["items"]}=={f"Proof {kind} {n:02}" for n in range(24)}
        print(json.dumps({"mode":mode,"kind":kind,"items":15,"decisions":counts[action],
            "policy_rpc":trips,"median_ms":round(statistics.median(m[3] for m in measure),2)},ensure_ascii=False),flush=True)

    mixed,counts,_,_=traced(cat,{"workspace":workspace,"kind":"policy","limit":100})
    assert len({row["view"] for row in mixed["items"]})>=2
    # System ARN, account ARN and project view must have independent witnesses.
    if mode=="candidate":assert counts["iam:GetPolicy"]>=3
    denied=api(item,{"workspace":workspace,"kind":"policy","id":policies[2]},cookie)[1]["item"]
    deny_arn=denied["arn"]
    conditions=[
        {"Effect":"Deny","Action":"iam:GetPolicy","Resource":deny_arn},
        {"Effect":"Deny","Action":"iam:GetPolicy","Resource":"*",
            "Condition":{"StringEquals":{"acloud:resourcearn":deny_arn}}}
    ]
    for n,rule in enumerate(conditions):
        pid=write("policy",scope=scope,id=f"guard-policy-{n}",name=f"Guard policy {n}",document_json=document(rule))
        rid=write("role",scope=scope,id=f"guard-role-{n}",name=f"Guard role {n}",policies=[pid])
        write("grant",scope=scope,subject_kind="user",subject="gaoyan",role=rid)
        fallback,sc,_,_=traced(cat,{"workspace":workspace,"kind":"policy","search":"Proof policy ","limit":30})
        assert len(fallback["items"])==23 and all(row["id"]!=policies[2] for row in fallback["items"])
        assert sc["iam:GetPolicy"]==24
        _,one,_,_=traced(item,{"workspace":workspace,"kind":"policy","id":policies[2]},403)
        assert one["iam:GetPolicy"]==1
        write("revoke",scope=scope,subject_kind="user",subject="gaoyan",role=rid)
    if mode.startswith("workspace-"):
        for n,action in enumerate(("iam:GetAccount","iam:ListWorkspace")):
            pid=write("policy",scope=scope,id=f"gate-policy-{n}",name=f"Gate policy {n}",document_json=document(
                {"Effect":"Deny","Action":action,"Resource":"*"}))
            rid=write("role",scope=scope,id=f"gate-role-{n}",name=f"Gate role {n}",policies=[pid])
            write("grant",scope=scope,subject_kind="user",subject="gaoyan",role=rid)
            for route,body in ((cat,{"workspace":{"scope":scope},"kind":"policy","limit":15}),
                               ("/scoped/groups-page",{"scope":scope,"limit":15})):
                _,checks,_,_=traced(route,body,403)
                assert not (checks["iam:GetPolicy"] or checks["iam:GetGroup"]),checks
            write("revoke",scope=scope,subject_kind="user",subject="gaoyan",role=rid)
        print("Workspace entry: each exact gate can independently deny; no object reads after denial",flush=True)
    # Selected role can never reuse a broader all-role Allow.
    narrow=write("role",scope=scope,id="narrow-without-policy",name="Narrow without policy",policies=[])
    write("grant",scope=scope,subject_kind="user",subject="gaoyan",role=narrow)
    active={"account":scope,"role":narrow}
    empty,_,_,_=traced(cat,{"workspace":{**workspace,"active_role":active},"kind":"policy","search":"Proof policy ","limit":15})
    assert empty["items"]==[]
    print("Collection equivalence: pages, inherited ARNs, exact and conditional deny fallback, detail deny and selected role verified",flush=True)
    return lambda status:api(cat,{"workspace":workspace,"kind":"policy","search":"Proof policy ","limit":15},cookie,status)
