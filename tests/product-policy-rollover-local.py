#!/usr/bin/env python3
"""Check product lists against newly committed Policy versions on disposable data."""
import argparse
from concurrent.futures import ThreadPoolExecutor
from threading import Barrier, Event
import json
import os
from pathlib import Path
import runpy
import secrets
import shutil
from statistics import median
from time import perf_counter_ns, sleep
from urllib.parse import urlencode

ROOT = Path(__file__).resolve().parents[1]
BENCH = runpy.run_path(str(ROOT / "benchmarks/console-policy/run.py"))
console, fixture = BENCH["console"], BENCH["fixture"]


def check_dns_list_contract(c,dns,peer,admin,reader,user,identity,traced,change,policies):
    change({"kind":"add_member","scope":peer,"username":user})
    endpoint="/api/dns/zones"
    ids=[]
    for i in range(6):
        data,_=c.expect(c.request(dns,endpoint+"?"+urlencode({"scope":peer}),method="POST",
                        cookie=admin,intent="dns-mutation",payload={"name":f"list-contract-{i}.test"}),
                        {201},"synthetic test zone")
        ids.append(data["id"])
    all_rows,_=c.expect(c.request(dns,endpoint+"?"+urlencode({"scope":peer,"limit":6}),cookie=admin),
                        {200},"synthetic DNS zone ARNs")
    rows=all_rows["items"]
    assert {row["id"] for row in rows}==set(ids)
    base=rows[0]["arn"].rsplit("/zone/",1)[0]
    target=rows[2]["arn"]
    def doc(resources,denied=None):
        rules=[{"Effect":"Allow","Action":"dns:ListZones","Resource":resources}]
        if denied:
            rules.append({"Effect":"Deny","Action":"dns:ListZones","Resource":denied})
        return json.dumps({"Version":"2012-10-17","Statement":rules})
    label="DNS contract fixture"
    db_policy=change({"kind":"policy","scope":peer,"name":label,"document_json":doc(target)})["id"]
    dns_role=change({"kind":"role","scope":peer,"name":label,"policies":[db_policy]})["id"]
    revision=change({"kind":"grant","scope":peer,"role":dns_role,"subject_kind":"user","subject":identity},
                    wait=False)["revision"]
    calls=0
    def read(expect,revision,*,limit=6,after=None):
        nonlocal calls
        params={"scope":peer,"limit":limit,"role":dns_role}
        if after is not None: params["after"]=after
        off=len(traced)
        result,_=c.expect(c.request(dns,endpoint+"?"+urlencode(params),cookie=reader),{expect},"DNS scope/row contract")
        assert len(traced[off:])==1
        status,actions,_,asked,used,exact=traced[off]
        assert status==200 and set(actions)=={"dns:ListZones"} and 1<=len(actions)<=2 and asked==used==revision and exact,(status,actions,asked,used,revision,exact)
        calls+=1
        return result
    def edit(resources,denied=None):
        return change({"kind":"edit_policy","policy":db_policy,"name":label,"description":"",
                       "document_json":doc(resources,denied)},wait=False)["revision"]
    refused=read(403,revision)
    assert "items" not in refused and "next_after" not in refused
    allowed=edit([base,target])
    assert [x["id"] for x in read(200,allowed)["items"]]==[x["id"] for x in rows]
    old=read(200,allowed,limit=3)["next_after"]
    assert old is not None
    new=edit([base,target],target)
    assert [x["id"] for x in read(200,new)["items"]]==[x["id"] for x in rows if x["arn"]!=target]
    assert [x["id"] for x in read(200,new,after=old)["items"]]==[x["id"] for x in rows[3:]]
    print(json.dumps({"dns_list_contract":True,"exact_calls":calls,"policies":policies},sort_keys=True))


def check_dns_records(c,sides,scope,peer,admin,reader,traced,change,p,n,policies,unavailable):
    dns_port,zones,_,selected_role,intent=sides["dns"]
    zone_list,_=c.expect(c.request(dns_port,zones+"?"+urlencode({"scope":scope,"limit":16}),cookie=reader),{200},"fixture zones")
    zone=zone_list["items"][0]
    endpoint=zones+"/"+zone["id"]+"/records"
    for i in range(16):
        c.expect(c.request(dns_port,endpoint+"?"+urlencode({"scope":scope}),method="POST",cookie=admin,intent=intent,
            payload={"name":f"probe-{i:02}","type":"A","value":"192.0.2.10","ttl":300}),{201},"synthetic record")
    calls=0
    check_counts=set()
    def records(*,limit=16,after=None,selected=True,revision=None,status=200,target=scope,term=None,kind=None):
        nonlocal calls
        query={"scope":target,"limit":limit}
        if after is not None: query["after"]=after
        if term is not None: query["q"]=term
        if kind is not None: query["type"]=kind
        if selected: query["role"]=selected_role
        start=len(traced)
        data,_=c.expect(c.request(dns_port,endpoint+"?"+urlencode(query),cookie=reader),{status},"record access")
        batch=traced[start:]
        if revision is not None:
            calls+=1
            assert len(batch)==1,(status,batch)
            code,actions,_,requested,evaluated,exact=batch[0]
            assert code==200 and set(actions)=={"dns:ListRecords","dns:ListZones"}
            # Scope + parent per action, at most twice for the role bases.
            for action in ("dns:ListRecords","dns:ListZones"):
                assert 2<=actions.count(action)<=(4 if selected else 2),actions
            check_counts.add(len(actions))
            assert requested==evaluated==revision and exact,batch
        if status!=200: assert not isinstance(data,dict) or "items" not in data
        return data
    baseline=records()
    ids=[x["id"] for x in baseline["items"]]
    assert len(ids)==len(set(ids))==16 and baseline["zone_name"]==zone["name"]
    selected_ids={ids[i] for i in (0,4,5,15)}
    targets=[x["arn"] for x in baseline["items"] if x["id"] in selected_ids]
    old=records(limit=5)["next_after"]
    assert old==ids[4]
    def publish(action,resource,*,effect="Deny"):
        doc=json.dumps({"Version":"2012-10-17","Statement":[
            {"Effect":effect,"Action":action,"Resource":resource}]})
        return change({"kind":"edit_policy","policy":p,"name":n,"description":"","document_json":doc},wait=False)["revision"]
    v=publish("dns:ListRecords",targets)
    for selected in (False,True):
        rest=records(limit=5,after=old,selected=selected,revision=v)
        assert [x["id"] for x in rest["items"]]==[id for id in ids[5:] if id not in selected_ids][:5]
        after,seen=None,[]
        for _ in range(len(ids)+1):
            data=records(limit=5,after=after,selected=selected,revision=v)
            seen.extend(x["id"] for x in data["items"])
            after=data["next_after"]
            if after is None: break
        assert after is None and seen==[id for id in ids if id not in selected_ids]
    # Search and record type are applied before pagination, together with
    # typed policy exclusions. A hit on a denied record is still empty.
    allowed=[row for row in baseline["items"] if row["id"] not in selected_ids]
    denied_name=baseline["items"][4]["name"]
    for selected in (False,True):
        data=records(limit=5,selected=selected,revision=v,term="probe-",kind="A")
        assert [row["id"] for row in data["items"]]==[row["id"] for row in allowed[:5]]
        assert data["next_after"]==allowed[4]["id"]
        for term,kind,wanted in ((denied_name,"A",[]),(allowed[0]["name"],"A",[allowed[0]["id"]]),
                                 ("probe-","TXT",[])):
            data=records(limit=1,selected=selected,revision=v,term=term,kind=kind)
            assert [row["id"] for row in data["items"]]==wanted and data["next_after"] is None
    # An outage must not widen the last acknowledged partial Deny.
    with unavailable("policy"):
        for selected in (False,True):
            records(selected=selected,status=503)
    for selected in (False,True):
        data=records(selected=selected,revision=v)
        assert [x["id"] for x in data["items"]]==[key for key in ids if key not in selected_ids]
    v=publish("dns:ListRecords",zone["arn"])
    for selected in (False,True):
        records(selected=selected,revision=v,status=403)
    v=publish("dns:ListZones",zone["arn"])
    for selected in (False,True):
        data=records(selected=selected,revision=v)
        assert data["zone_name"] is None and [x["id"] for x in data["items"]]==ids
    v=publish("dns:ListRecords","*",effect="Allow")
    for selected in (False,True):
        data=records(selected=selected,revision=v)
        assert data["zone_name"]==zone["name"] and [x["id"] for x in data["items"]]==ids
    records(status=403,target=peer)
    print(json.dumps({"policies":policies,"record_page_and_denial_requests":calls,"policy_rpcs":calls,"policy_checks_per_request":sorted(check_counts),
        "record_exclusion_cursor":True,"search_preserves_partial_deny":True,"outage_preserves_partial_deny":True,"parent_deny_blocks_children":True,"zone_metadata_separate":True},sort_keys=True))


def check_kube_inventory(c,db,credentials,ports,scope,peer,cluster,role,reader,traced,change,policy,name,policies,unavailable):
    # Inventory fixtures live only in the disposable Kubernetes schema.
    assert cluster.isascii() and cluster.replace("-","").isalnum()
    nodes=[f"fixture-node-{i:02}" for i in range(24)]
    pods=[f"fixture-pod-{i:02}" for i in range(24)]
    namespaces=["example-a"]*12+["example-b"]*12
    node_rows=",".join(f"('{cluster}','{key}','{key}','ready')" for key in nodes)
    pod_rows=",".join(f"('{cluster}','{ns}','{key}','{key}','Running','fixture-node-00')"
                     for ns,key in zip(namespaces,pods))
    db["kubernetes"].connect(*credentials["kubernetes"],
        "USE `acloud-kubernetes`; "
        "INSERT INTO kubernetes_node_inventory (cluster_id,node_id,name,status) VALUES "+node_rows+"; "
        "INSERT INTO kubernetes_pod_inventory (cluster_id,namespace,pod_id,name,status,node) VALUES "+pod_rows+";")
    checks={"nodes":set(),"pods":set()}
    pages=0

    def page(family,selected,limit,*,after=None,revision=None,namespace=None,target=scope,status=200,cordon_ids=()):
        nonlocal pages
        params={"scope":target,"cluster":cluster,"limit":limit}
        if selected: params["role"]=role
        if after is not None: params["after"]=after
        if namespace is not None: params["namespace"]=namespace
        start=len(traced)
        data,_=c.expect(c.request(ports["kubernetes"],"/api/kubernetes/"+family+"?"+urlencode(params),
                                 cookie=reader),{status},"inventory page")
        if status!=200:
            assert not isinstance(data,dict) or "items" not in data
            return data
        calls=traced[start:]
        assert len(calls)==1,(family,calls)
        code,actions,_,requested,evaluated,exact=calls[0]
        expected={"kubernetes:ListPods" if family=="pods" else "kubernetes:ListNodes"}
        cap=2 if selected else 1
        assert set(actions)==expected and all(1<=actions.count(a)<=cap for a in expected),actions
        assert code==200 and exact and type(requested) is int and requested==evaluated==data["revision"]
        if revision is not None: assert requested==revision,(requested,revision)
        assert all(row["cluster"]==cluster and row["scope"]==scope for row in data["items"])
        if family=="nodes":
            assert all("can_cordon" not in row and "can_uncordon" not in row for row in data["items"])
        checks[family].add(len(actions))
        pages+=1
        return data

    old={}
    for family,ids in (("nodes",nodes),("pods",pods)):
        for selected in (False,True):
            for size in (1,16):
                data=page(family,selected,size)
                assert [row["id"] for row in data["items"]]==ids[:size]
                if size==16: old[family]=data["next_cursor"]
        assert old[family]
    arn="arn:acloud:kubernetes:::cluster/"+cluster
    hidden_nodes={nodes[i] for i in (0,8,15,16,23)}
    revocations=[
        {"Effect":"Deny","Action":"kubernetes:ListNodes","Resource":[arn+"/node/"+key for key in sorted(hidden_nodes)]},
        {"Effect":"Deny","Action":"kubernetes:ListPods","Resource":arn+"/namespace/example-a/pod/*"},
    ]
    def publish(statements):
        doc=json.dumps({"Version":"2012-10-17","Statement":statements})
        return change({"kind":"edit_policy","policy":policy,"name":name,"description":"","document_json":doc},
                      wait=False)["revision"]

    rev=publish(revocations)
    allowed={"nodes":[key for key in nodes if key not in hidden_nodes],"pods":pods[12:]}
    for family,ids in (("nodes",nodes),("pods",pods)):
        for selected in (False,True):
            data=page(family,selected,5,after=old[family],revision=rev)
            assert [row["id"] for row in data["items"]]==[key for key in ids[16:] if key in allowed[family]][:5]
            after,seen=None,[]
            for _ in range(len(ids)+1):
                data=page(family,selected,5,after=after,revision=rev)
                seen.extend(row["id"] for row in data["items"])
                after=data["next_cursor"]
                if after is None: break
            assert after is None and seen==allowed[family]
    for selected in (False,True):
        assert page("pods",selected,16,namespace="example-a",revision=rev)["items"]==[]
    rev=publish([{"Effect":"Allow","Action":["kubernetes:ListNodes","kubernetes:ListPods"],"Resource":"*"}])
    for family,ids in (("nodes",nodes),("pods",pods)):
        for selected in (False,True):
            assert [r["id"] for r in page(family,selected,24,revision=rev)["items"]]==ids
        page(family,False,1,target=peer,status=403)
    # A different role may carry scheduling rights; selecting the reader
    # must not inherit them, but the same list still returns all read rows.
    cordon_ids={nodes[0],nodes[-1]}
    rev=publish([{"Effect":"Allow","Action":"kubernetes:CordonNode",
                  "Resource":[arn+"/node/"+key for key in sorted(cordon_ids)]}])
    for selected in (False,True):
        expected_cordon=() if selected else cordon_ids
        data=page("nodes",selected,24,revision=rev,cordon_ids=expected_cordon)
        assert [row["id"] for row in data["items"]]==nodes
    with unavailable("policy"):
        for family in ("nodes","pods"):
            for selected in (False,True):
                page(family,selected,1,status=503)
    for selected in (False,True):
        for family,ids in (("nodes",nodes),("pods",pods)):
            data=page(family,selected,24,revision=rev,cordon_ids=() if selected else cordon_ids)
            assert [row["id"] for row in data["items"]]==ids
    print(json.dumps({"policies":policies,"inventory_pages":pages,"policy_rpcs":pages,
        "policy_checks_per_request":{k:sorted(v) for k,v in checks.items()},
        "old_cursors_refilter":True,"namespace_deny":True,"scope_isolated":True,
        "list_has_no_scheduling_permissions":True,"outage_fail_closed":True},sort_keys=True))


def check_kube_inventory_account(c,db,credentials,kube,scope,cluster,role,reader,identity,user,traced,change,unavailable):
    account=scope.rsplit("/",1)[0]
    change({"kind":"add_member","scope":account,"username":user})
    for i in range(40):
        slug=f"inventory-other-{i:02}"
        change({"kind":"project","account":account,"code":slug,"name":slug})
    change({"kind":"grant","scope":account,"role":role,"subject_kind":"user","subject":identity})
    sizes={}

    def page(family,target,limit,selected,status=200,expect_target=True):
        params={"scope":account,"cluster":target,"limit":limit}
        if selected: params["role"]=role
        start=len(traced)
        data,_=c.expect(c.request(kube,"/api/kubernetes/"+family+"?"+urlencode(params),cookie=reader),
                        {status},"account inventory with one cluster selected")
        if status==503:
            assert "items" not in data
            return []
        calls=traced[start:]
        assert len(calls)==1 and calls[0][-1] and calls[0][3]==calls[0][4]==data["revision"]
        if target==cluster and expect_target:
            assert all(row["cluster"]==cluster and row["scope"]==scope for row in data["items"])
            count=len(calls[0][1])
            assert count==(2 if selected else 1),calls
            sizes[f"{family}-role{int(selected)}-{limit}"]=count
        return [row["id"] for row in data["items"]]

    missing="fixture-no-such-cluster"
    for family,prefix in (("nodes","fixture-node-"),("pods","fixture-pod-")):
        for selected in (False,True):
            for size in (1,16):
                assert page(family,cluster,size,selected)==[f"{prefix}{i:02}" for i in range(size)]
        assert page(family,missing,16,True)==[]
    with unavailable("policy"):
        for family in ("nodes","pods"):
            for target in (cluster,missing):
                page(family,target,16,True,status=503)
    for family,prefix in (("nodes","fixture-node-"),("pods","fixture-pod-")):
        assert page(family,cluster,16,True)==[f"{prefix}{i:02}" for i in range(16)]
    # A directory record left from an older workspace generation is
    # structurally related but not owned by the current incarnation.
    assert cluster.isascii() and cluster.replace("-","").isalnum()
    store=db["kubernetes"]
    access=credentials["kubernetes"]
    def kube_sql(sql):
        result=store.connect(*access,"USE `acloud-kubernetes`; "+sql)
        assert result.returncode==0,"fixture inventory SQL failed"
        return result.stdout.splitlines()
    key=f"arn='arn:acloud:kubernetes:::cluster/{cluster}'"
    original=kube_sql("SELECT scope_owner FROM kubernetes_cluster_directory WHERE "+key)[-1]
    assert original.isascii() and original.isdigit() and len(original) in (16,18)
    stale=("9" if original[0]!="9" else "8")+original[1:]
    kube_sql(f"UPDATE kubernetes_cluster_directory SET scope_owner='{stale}' WHERE "+key)
    try:
        for family in ("nodes","pods"):
            assert page(family,cluster,16,True,expect_target=False)==[]
    finally:
        kube_sql(f"UPDATE kubernetes_cluster_directory SET scope_owner='{original}' WHERE "+key)
    for family,prefix in (("nodes","fixture-node-"),("pods","fixture-pod-")):
        assert page(family,cluster,16,True)==[f"{prefix}{i:02}" for i in range(16)]
    print(json.dumps({"account_exact_cluster_checks":sizes,"extra_projects":40,
                      "missing_cluster_empty":True,"account_filter_outage_fail_closed":True,"stale_owner_hidden":True},sort_keys=True))


def check_kube_whole_account(c,db,credentials,kube,scope,cluster,role,reader,admin,identity,traced,change,unavailable):
    account=scope.rsplit("/",1)[0]
    # The earlier exact-cluster scenario has already created 40 empty
    # projects. Add 130, exceeding the old whole-account projection budget.
    for i in range(40,170):
        slug=f"inventory-other-{i:02}"
        change({"kind":"project","account":account,"code":slug,"name":slug})
    sql=db["kubernetes"]
    def fixture_sql(statement):
        result=sql.connect(*credentials["kubernetes"],"USE `acloud-kubernetes`; "+statement)
        assert result.returncode==0,"fixture inventory SQL failed"
    requests={}
    def page(family,selected,limit,*,after=None,status=200,revision=None):
        params={"scope":account,"limit":limit}
        if selected: params["role"]=role
        if after is not None: params["after"]=after
        start=len(traced)
        data,_=c.expect(c.request(kube,"/api/kubernetes/"+family+"?"+urlencode(params),cookie=reader),
                        {status},"whole account inventory")
        if status!=200:
            assert "items" not in data
            return None,None
        calls=traced[start:]
        assert len(calls)==1 and calls[0][-1] and calls[0][3]==calls[0][4]==data["revision"]
        if revision is not None: assert data["revision"]==revision
        keys=[(r["cluster"],r["id"]) for r in data["items"]]
        return (keys,data["next_cursor"]),len(calls[0][1])

    for family,prefix in (("nodes","fixture-node-"),("pods","fixture-pod-")):
        for selected in (False,True):
            counts=set()
            for size in (1,16):
                (seen,_),count=page(family,selected,size)
                assert seen==[(cluster,f"{prefix}{i:02}") for i in range(size)]
                counts.add(count)
            assert counts=={(2 if selected else 1)}
            requests[f"{family}-role{int(selected)}"]=counts.pop()

    other_scope=account+"/inventory-other-169"
    d,_=c.expect(c.request(kube,"/api/kubernetes/clusters?"+urlencode({"scope":other_scope}),
                 method="POST",cookie=admin,intent="cluster-mutation",payload={"name":"Rollover late project"}),
                 {201},"second cluster")
    other=d["id"]
    assert other.isascii() and other.replace("-","").isalnum()
    fixture_sql("INSERT INTO kubernetes_node_inventory (cluster_id,node_id,name,status) "
                f"VALUES ('{other}','fixture-extra-node','fixture-extra-node','ready'); "
                "INSERT INTO kubernetes_pod_inventory (cluster_id,namespace,pod_id,name,status,node) "
                f"VALUES ('{other}','example-b','fixture-extra-pod','fixture-extra-pod','Running','fixture-extra-node');")

    def collect(family,selected,expected,revision=None):
        found=[]; after=None
        for _ in range(len(expected)+1):
            (items,after),count=page(family,selected,5,after=after,revision=revision)
            assert 0<count<=2*(2 if selected else 1)
            found.extend(items)
            if after is None: break
        assert after is None and found==expected,(family,found,expected)
    for family,pre,tail in (("nodes","fixture-node-","fixture-extra-node"),("pods","fixture-pod-","fixture-extra-pod")):
        for selected in (False,True):
            collect(family,selected,sorted([(cluster,f"{pre}{i:02}") for i in range(24)]+[(other,tail)]))

    doc=json.dumps({"Version":"2012-10-17","Statement":[
        {"Effect":"Deny","Action":["kubernetes:ListNodes","kubernetes:ListPods"],"Resource":"*"}]})
    policy=change({"kind":"policy","scope":other_scope,"name":"Inventory exclusion","document_json":doc})["id"]
    denial=change({"kind":"role","scope":other_scope,"name":"Inventory exclusion","policies":[policy]})["id"]
    rev=change({"kind":"grant","scope":other_scope,"role":denial,"subject_kind":"user","subject":identity},wait=False)["revision"]
    for family,prefix in (("nodes","fixture-node-"),("pods","fixture-pod-")):
        for selected in (False,True):
            collect(family,selected,[(cluster,f"{prefix}{i:02}") for i in range(24)],rev)

    # Empty inventory still goes through Policy with a zero-check plan.
    assert cluster.isascii() and cluster.replace("-","").isalnum()
    for table in ("kubernetes_node_inventory","kubernetes_pod_inventory"):
        # The application user cannot delete inventory rows. Only the
        # isolated fixture owner removes its synthetic test records here.
        sql.root(f"USE `acloud-kubernetes`; DELETE FROM {table} WHERE cluster_id IN ('{cluster}','{other}');")
    for family in ("nodes","pods"):
        for selected in (False,True):
            assert page(family,selected,16,revision=rev)==(([],None),0)
    with unavailable("policy"):
        for family in ("nodes","pods"):
            page(family,True,16,status=503)
    for family in ("nodes","pods"):
        assert page(family,True,16,revision=rev)==(([],None),0)
    print(json.dumps({"whole_account_extra_projects":170,"checks":requests,"multi_owner_pages":True,
                      "selected_role_preserves_deny":True,"zero_checks_still_calls_policy":True},sort_keys=True))


def check_dense_inventory(c,db,credentials,kube,scope,cluster,role,reader,identity,user,traced,change,unavailable,policies,benchmark=None,role_revocation=None,product_fixture=None):
    account=scope.rsplit("/",1)[0]
    change({"kind":"add_member","scope":account,"username":user})
    group=None
    if role_revocation=="group":
        group=change({"kind":"group","scope":account,"code":"dense-inventory-readers","name":"Dense inventory readers"})["id"]
        change({"kind":"grant","scope":account,"role":role,"subject_kind":"group","subject":group})
        change({"kind":"group_member","group":group,"user":identity})
    else:
        change({"kind":"grant","scope":account,"role":role,"subject_kind":"user","subject":identity})
    for i in range(170):
        slug=f"inventory-dense-{i:03}"
        change({"kind":"project","account":account,"code":slug,"name":slug})
    # Only the disposable fixture reads the canonical IDs across test
    # schemas; production Kubernetes never connects to the IAM database.
    owners=dict(db["iam"].root("USE `acloud-iam`; SELECT scope_id,public_id FROM scoped_workspace_number "
                               "WHERE scope_id LIKE 'a/default/inventory-dense-%';"))
    statements=[]
    for i in range(170):
        key=f"inventory-dense-{i:03}"
        tenant=f"{account}/{key}"
        owner=owners[tenant]
        assert owner.isascii() and owner.isdigit() and len(owner) in (16,18)
        statements.extend((
            "INSERT INTO kubernetes_cluster_directory(arn,account,scope,scope_owner,name,description,version,updated_by)"
            f" VALUES ('arn:acloud:kubernetes:::cluster/{key}','{account}','{tenant}','{owner}','{key}','',0,'fixture');",
            "INSERT INTO kubernetes_node_inventory(cluster_id,node_id,name,status)"
            f" VALUES ('{key}','dense-node','{key}','ready');",
            "INSERT INTO kubernetes_pod_inventory(cluster_id,namespace,pod_id,name,status,node)"
            f" VALUES ('{key}','{key}','dense-pod','{key}','Running','dense-node');",
        ))
    result=db["kubernetes"].connect(*credentials["kubernetes"],"USE `acloud-kubernetes`;"+" ".join(statements))
    assert result.returncode==0,"dense inventory fixture creation failed"

    pages=0
    def page(selected,*,size=16,after=None,revision=None,status=200,edge_status=200):
        nonlocal pages
        query={"scope":account,"limit":size}
        if selected: query["role"]=role
        if after is not None: query["after"]=after
        start=len(traced)
        data,_=c.expect(c.request(kube,"/api/kubernetes/nodes?"+urlencode(query),cookie=reader),
                        {status},"dense node list")
        calls=traced[start:]
        assert len(calls)==1,(status,calls)
        code,actions,_,requested,evaluated,exact=calls[0]
        assert code==edge_status and 1<=len(actions)<=9,(code,actions)
        if status!=200:
            assert "items" not in data
            return None,None
        assert exact and requested==evaluated==data["revision"]
        if revision is not None: assert data["revision"]==revision
        assert set(actions)=={"kubernetes:ListNodes"},actions
        assert all("can_cordon" not in row and "can_uncordon" not in row for row in data["items"])
        pages+=1
        return [(r["cluster"],r["id"]) for r in data["items"]],data["next_cursor"]

    expected=sorted([(cluster,f"fixture-node-{i:02}") for i in range(24)]
                    +[(f"inventory-dense-{i:03}","dense-node") for i in range(170)])
    for selected in (False,True):
        for size in (1,16):
            items,_=page(selected,size=size)
            assert items==expected[:size]
    protected="inventory-dense-015"
    denied=(protected,"dense-node")
    cursor="/".join(denied)
    expected.remove(denied)
    project_condition={"StringEquals":{"acloud:workspaceproject":owners[f"{account}/{protected}"]}}
    def document(actions):
        statements=[{"Effect":"Deny","Action":actions,"Resource":"*","Condition":project_condition}]
        if benchmark=="complex":
            # Resource patterns are representable but match no fixture rows.
            # Only the protected owner could activate them, and that owner
            # is already explicitly denied by the first statement.
            statements.extend({"Effect":"Deny","Action":"kubernetes:ListNodes",
                "Resource":[f"arn:acloud:kubernetes:::cluster/fixture-absent-{i}-{j}/node/*" for j in range(20)],
                "Condition":project_condition} for i in range(4))
        return json.dumps({"Version":"2012-10-17","Statement":statements})
    name="Dense exact project condition"
    listing=["kubernetes:ListNodes","kubernetes:ListPods"]
    policy=change({"kind":"policy","scope":account,"name":name,"document_json":document(listing)})["id"]
    deny=change({"kind":"role","scope":account,"name":name,"policies":[policy]})["id"]
    revision=change({"kind":"grant","scope":account,"role":deny,"subject_kind":"user","subject":identity},wait=False)["revision"]
    if benchmark:
        latency={}
        for selected in (False,True):
            for _ in range(4):
                assert page(selected,revision=revision)[0]==expected[:16]
            samples=[]
            for _ in range(36):
                begin=perf_counter_ns()
                assert page(selected,revision=revision)[0]==expected[:16]
                samples.append((perf_counter_ns()-begin)/1e6)
            samples.sort()
            latency["selected" if selected else "all_roles"]={
                "p50_ms":round(median(samples),3),"p95_ms":round(samples[34],3),"samples":len(samples)}
        print(json.dumps({"inventory_selector_benchmark":benchmark,"policies":policies,
            "evaluated_revision":revision,"policy_rpcs_per_page":1,"http_latency":latency},sort_keys=True))
    for selected in (False,True):
        items,_=page(selected,after=cursor,revision=revision)
        assert items==[key for key in expected if key>denied][:16]
        seen=[]; after=None
        for _ in range((len(expected)+15)//16):
            items,after=page(selected,after=after,revision=revision)
            seen.extend(items)
            if after is None: break
        assert after is None and seen==expected,(len(seen),len(expected))
    def edit(actions):
        return change({"kind":"edit_policy","policy":policy,"name":name,"description":"",
                       "document_json":document(actions)},wait=False)["revision"]
    # Project-dependent writes must not add work or deny an otherwise
    # authorized inventory list. Actual mutations are checked separately.
    unrelated=edit([*listing,"kubernetes:CordonNode","kubernetes:UncordonNode"])
    for selected in (False,True):
        assert page(selected,revision=unrelated)[0]==expected[:16]
    revision=edit(listing)
    for selected in (False,True):
        assert page(selected,revision=revision)[0]==expected[:16]
    with unavailable("policy"):
        for selected in (False,True):
            page(selected,status=503,edge_status=502)
    for selected in (False,True):
        assert page(selected,revision=revision)[0]==expected[:16]
    def filtered(family,params,selected,expected,checks,*,status=200):
        search={"scope":account,"limit":1,**params}
        if selected: search["role"]=role
        start=len(traced)
        data,_=c.expect(c.request(kube,"/api/kubernetes/"+family+"?"+urlencode(search),cookie=reader),
                        {status},"filtered dense inventory")
        calls=traced[start:]
        assert len(calls)==1,(family,params,calls)
        code,actions,_,requested,evaluated,exact=calls[0]
        if status!=200:
            assert code==502 and "items" not in data
            return None
        assert code==200 and exact and requested==evaluated==revision==data["revision"]
        assert len(actions)==checks,(family,params,actions,checks)
        assert [row["cluster"] for row in data["items"]]==expected
        return data["next_cursor"]

    # A filtered request must fit even when the equivalent unfiltered
    # node request has too many genuinely project-dependent evaluations.
    revision=edit([*listing,"kubernetes:CordonNode","kubernetes:UncordonNode"])
    pre="inventory-dense-"
    for selected in (False,True):
        node_count=pod_count=2 if selected else 1
        assert filtered("nodes",{"q":"INVENTORY-DENSE-016"},selected,[pre+"016"],node_count) is None
        assert filtered("nodes",{"q":"INVENTORY-DENSE-015"},selected,[],node_count) is None
        assert filtered("nodes",{"q":"INVENTORY-DENSE-%"},selected,[],0) is None
        assert filtered("pods",{"namespace":pre+"016","q":"INVENTORY-DENSE-016"},selected,[pre+"016"],pod_count) is None
        assert filtered("pods",{"namespace":pre+"015"},selected,[],pod_count) is None
        assert filtered("pods",{"namespace":pre+"016","q":"INVENTORY-DENSE-015"},selected,[],0) is None
        # Search matches ten populated owners: the denied owner is
        # skipped without losing the next row, even with an old cursor.
        assert filtered("nodes",{"q":"inventory-dense-01","after":cursor},selected,[pre+"016"],10*node_count)
    with unavailable("policy"):
        for family in ("nodes","pods"):
            filtered(family,{"q":"fixture-never-matches"},True,[],0,status=503)
    for family in ("nodes","pods"):
        assert filtered(family,{"q":"fixture-never-matches"},True,[],0) is None
    if role_revocation:
        # Keep the selected role legitimately usable in two particular projects.
        # Remove only the broad access path, without logging in again.
        retained="inventory-dense-169"
        change({"kind":"grant","scope":f"{account}/{retained}","role":role,
                "subject_kind":"user","subject":identity})
        revision=edit(listing)
        measured_calls=0
        def grant_page(selected,limit,after,required):
            nonlocal measured_calls
            params={"scope":account,"limit":limit}
            if selected: params["role"]=role
            if after: params["after"]=after
            start=len(traced)
            result,_=c.expect(c.request(kube,"/api/kubernetes/nodes?"+urlencode(params),cookie=reader),
                              {200},"role binding and old cursor")
            calls=traced[start:]
            assert len(calls)==1
            measured_calls+=len(calls)
            status,actions,_,wanted,seen,exact=calls[0]
            assert status==200 and "kubernetes:ListNodes" in actions and len(actions)<=512
            assert exact and wanted==seen==required==result["revision"]
            keys=[(row["cluster"],row["id"]) for row in result["items"]]
            assert keys==sorted(set(keys))
            return keys,result["next_cursor"]
        cursors={}
        for selected in (False,True):
            keys,old_cursor=grant_page(selected,16,None,revision)
            assert keys==expected[:16] and old_cursor=="/".join(keys[-1])
            cursors[selected]=(old_cursor,keys[-1])
        binding={"scope":account,"role":role,"subject_kind":"user","subject":identity}
        if group is not None:
            binding={"group":group,"user":identity}
            revoke,restore="remove_group_member","group_member"
        else:
            revoke,restore="revoke","grant"
        if group is None:
            revoked=change(dict(binding,kind=revoke),wait=False)["revision"]
            survivor_keys=[key for key in expected if key[0] in {retained,cluster}]
        else:
            survivor_keys=[key for key in expected if key[0] in {retained,cluster}]
            if product_fixture is not None:
                iam,dns,peer,admin=product_fixture
                zones="/api/dns/zones"
                change({"kind":"grant","scope":account,"role":"system/dns-reader","subject_kind":"group","subject":group})
                for i in range(12):
                    c.expect(c.request(dns,zones+"?"+urlencode({"scope":peer}),method="POST",
                        cookie=admin,intent="dns-mutation",payload={"name":f"group-rollover-{i:02}.test"}),
                        {201},"cross-product fixture zones")
                def dns_read(limit,after=None):
                    query={"scope":peer,"limit":limit}
                    if after is not None: query["after"]=after
                    return c.request(dns,zones+"?"+urlencode(query),cookie=reader)
                dns_baseline,_=c.expect(dns_read(12),{200},"cross-product DNS baseline")
                dns_baseline=dns_baseline["items"]
                assert len(dns_baseline)==12
                first_dns,_=c.expect(dns_read(5),{200},"old DNS cursor")
                assert [row["id"] for row in first_dns["items"]]==[row["id"] for row in dns_baseline[:5]]
                dns_cursor=first_dns["next_after"]
                assert dns_cursor is not None

                # The same group is the only grant for the IAM collection.
                name="Rollover group directory reader"
                iam_policy=change({"kind":"policy","scope":account,"name":name,"document_json":json.dumps({
                    "Version":"2012-10-17","Statement":[
                        {"Effect":"Allow","Action":"iam:ListGroups","Resource":"*"}]})})["id"]
                iam_role=change({"kind":"role","scope":account,"name":name,"policies":[iam_policy]})["id"]
                change({"kind":"grant","scope":account,"role":iam_role,"subject_kind":"group","subject":group})
                group_ids=set()
                for i in range(4):
                    label=f"rollover-project-group-{i}"
                    group_ids.add(change({"kind":"group","scope":peer,"code":label,"name":label})["id"])
                def iam_read(limit,cursor=None):
                    payload={"scope":peer,"project_only":True,"limit":limit}
                    if cursor is not None: payload["cursor"]=cursor
                    return c.request(iam,"/api/scoped/groups-page",method="POST",cookie=reader,payload=payload)

                def groups_at(revision,limit,cursor=None):
                    start=len(traced)
                    data,_=c.expect(iam_read(limit,cursor),{200},"same-session IAM group directory")
                    calls=traced[start:]
                    assert len(calls)==1,calls
                    status,actions,_,requested,evaluated,exact=calls[0]
                    assert status==200 and actions==["iam:ListGroups"] and exact
                    assert requested==evaluated==data["revision"]
                    if revision is not None: assert data["revision"]==revision
                    return [item["id"] for item in data["items"]],data["next_cursor"]

                all_groups,finished=groups_at(None,4)
                assert set(all_groups)==group_ids and len(all_groups)==len(group_ids) and finished is None
                first_groups,iam_cursor=groups_at(None,2)
                assert first_groups==all_groups[:2] and iam_cursor
            ready,release=Barrier(9),Event()
            def concurrent_page(item):
                i,(product,selected,continuation)=item
                if i<8:
                    ready.wait(timeout=10)
                    assert release.wait(timeout=30)
                if product in ("dns","iam"):
                    if product=="dns":
                        status,result,_=dns_read(12,dns_cursor if continuation else None)
                    else:
                        status,result,_=iam_read(4,iam_cursor if continuation else None)
                    assert status==403,(status,continuation)
                    assert not isinstance(result,dict) or not ({"items","next_after","next_cursor"} & result.keys())
                    return
                params={"scope":account,"limit":100}
                old_cursor,last=cursors[selected]
                if selected: params["role"]=role
                if continuation: params["after"]=old_cursor
                status,data,_=c.request(kube,"/api/kubernetes/nodes?"+urlencode(params),cookie=reader)
                assert status==200 and data["revision"]==revoked,(status,selected,continuation)
                wanted=[key for key in survivor_keys if not continuation or key>last]
                assert [(row["cluster"],row["id"]) for row in data["items"]]==wanted
                assert data["next_cursor"] is None
            jobs=[("kube",s,c) for s in (False,True) for c in (False,True)]
            if product_fixture is not None:
                jobs+= [(p,False,c) for p in ("dns","iam") for c in (False,True)]*2
                jobs*=4
            else:
                jobs*=8
            with ThreadPoolExecutor(max_workers=8) as pool:
                results=[pool.submit(concurrent_page,item) for item in enumerate(jobs)]
                ready.wait(timeout=10)
                try:
                    revoked=change(dict(binding,kind=revoke),wait=False)["revision"]
                    concurrent_offset=len(traced)
                finally:
                    release.set()
                for result in results: result.result()
            concurrent_calls=traced[concurrent_offset:]
            assert len(concurrent_calls)==len(jobs)
            counts={"dns:ListZones":0,"iam:ListGroups":0,"kubernetes:ListNodes":0}
            for status,actions,_,requested,evaluated,exact in concurrent_calls:
                assert status==200 and requested==evaluated==revoked and exact
                matches=counts.keys() & set(actions)
                assert len(matches)==1
                action=next(iter(matches))
                if action=="iam:ListGroups": assert actions==["iam:ListGroups"],actions
                counts[action]+=1
            if product_fixture is not None:
                assert counts=={"dns:ListZones":16,"iam:ListGroups":16,"kubernetes:ListNodes":16}
                print(json.dumps({"cross_product_revocation":counts,"policies":policies},sort_keys=True))
            else:
                assert counts=={"dns:ListZones":0,"iam:ListGroups":0,"kubernetes:ListNodes":32}
            print(json.dumps({"group_revocation_first_burst":len(jobs),"policies":policies,
                "observed_policy_calls":len(concurrent_calls),"same_session":True},sort_keys=True))
        for selected in (False,True):
            old_cursor,last=cursors[selected]
            allowed=[key for key in survivor_keys if key>last]
            assert (retained,"dense-node") in allowed and len(allowed)<len(expected)
            assert grant_page(selected,100,after=old_cursor,required=revoked)==(allowed,None)
            assert grant_page(selected,100,None,revoked)==(survivor_keys,None)
        restored=change(dict(binding,kind=restore),wait=False)["revision"]
        for selected in (False,True):
            old_cursor,last=cursors[selected]
            assert grant_page(selected,16,after=old_cursor,required=restored)[0]==[key for key in expected if key>last][:16]
        if product_fixture is not None:
            start=len(traced)
            restored_dns,_=c.expect(dns_read(12,dns_cursor),{200},"cross-product DNS same-session restore")
            assert [row["id"] for row in restored_dns["items"]]==[row["id"] for row in dns_baseline[5:]]
            calls=traced[start:]
            assert len(calls)==1
            status,acts,_,wanted,evaluated,is_exact=calls[0]
            assert status==200 and "dns:ListZones" in acts and wanted==evaluated==restored and is_exact
            assert groups_at(restored,4,iam_cursor)==(all_groups[2:],None)
            assert groups_at(restored,4)==(all_groups,None)

            # All three entrypoints must fail closed on the same outage.
            # Reuse the previously issued cursors and original reader cookie.
            kube_cursor,kube_last=cursors[False]
            def kube_next(cursor):
                params={"scope":account,"limit":100}
                if cursor is not None: params["after"]=cursor
                return c.request(kube,"/api/kubernetes/nodes?"+urlencode(params),cookie=reader)

            outage=[
                ("iam:ListGroups",lambda cursor:iam_read(4,cursor),iam_cursor),
                ("dns:ListZones",lambda cursor:dns_read(12,cursor),dns_cursor),
                ("kubernetes:ListNodes",kube_next,kube_cursor),
            ]
            with unavailable("policy"):
                for action,read,cursor in outage:
                    for value in (None,cursor):
                        start=len(traced)
                        failed,_=c.expect(read(value),{503},"cross-product Policy outage")
                        assert set(failed)=={"error"},failed
                        calls=traced[start:]
                        assert len(calls)==1,calls
                        edge_status,actions,_,requested,evaluated,exact=calls[0]
                        assert edge_status==502 and action in actions and requested==restored
                        assert evaluated is None and not exact

            assert groups_at(restored,4,iam_cursor)==(all_groups[2:],None)
            for action,read,cursor in outage[1:]:
                start=len(traced)
                data,_=c.expect(read(cursor),{200},"same-session recovery after shared Policy outage")
                calls=traced[start:]
                assert len(calls)==1,calls
                status,actions,_,requested,evaluated,exact=calls[0]
                assert status==200 and action in actions and requested==evaluated==restored and exact
                if action=="dns:ListZones":
                    # DNS does not expose revision in its page JSON. The real
                    # Policy request/response already proves exact revision.
                    assert [r["id"] for r in data["items"]]==[r["id"] for r in dns_baseline[5:]]
                else:
                    assert data["revision"]==restored
                    assert [(r["cluster"],r["id"]) for r in data["items"]]==[
                        key for key in expected if key>kube_last][:100]
            print(json.dumps({"cross_product_outage_requests":6,"one_policy_attempt_each":True,
                              "same_session_recovery":3,"policies":policies},sort_keys=True))
        assert measured_calls==8
        print(json.dumps({"same_session_binding_revocation":True,"previous_cursors_rechecked":True,
            "revocation_source":role_revocation,
            "policy_rpcs":measured_calls,"policies":policies,"projects_before":171,"projects_after_revoke":2},sort_keys=True))
    print(json.dumps({"policies":policies,"populated_extra_projects":170,"witnessed_pages":pages,
        "max_programs_per_request":9,"project_condition_rows":len(expected),"write_actions_do_not_expand_list":True,
        "outage_recovery":True,"search_namespace_filters_exact":True},sort_keys=True))



def check_iam_related_lists(c,iam,scope,peer,admin,reader,identity,traced,change,unavailable,policies,baseline,args_grants=False):
    def doc(statements):
        return json.dumps({"Version":"2012-10-17","Statement":statements})
    def rule(action,effect="Allow",resource="*"):
        return {"Effect":effect,"Action":action,"Resource":resource}
    def policy(name,statements):
        return change({"kind":"policy","scope":scope,"name":name,"document_json":doc(statements)})["id"]
    def role(name,policies,grant=False):
        rid=change({"kind":"role","scope":scope,"name":name,"policies":policies})["id"]
        if grant:
            change({"kind":"grant","scope":scope,"role":rid,"subject_kind":"user","subject":identity})
        return rid

    group=change({"kind":"group","scope":scope,"id":"related-legacy-group","name":"Related list group"})["id"]
    old_group,_=c.expect(c.request(iam,"/api/scoped/group-members-page",method="POST",cookie=admin,
                                  payload={"scope":scope,"group":group,"limit":1}),{200},"original group ARN")
    old_arn=old_group["group"]["arn"]
    change({"kind":"edit_group","group":group,"name":"Related list group","code":"related-list-group"})
    for i in range(3):
        username=f"related-member-{i}"
        uid=change({"kind":"user","username":username,"name":username,"password":secrets.token_urlsafe(24)},
                   account_api=True)["id"]
        change({"kind":"add_member","scope":scope,"username":username})
        change({"kind":"group_member","group":group,"user":uid})
    child_policies=[policy(f"Related fixture policy {i}",[rule("dns:ListZones")]) for i in range(3)]
    parent=role("Related policy parent",child_policies)
    actions={"members":("iam:ListUsers","iam:GetGroup"),"policies":("iam:ListPolicies","iam:GetRole")}
    if args_grants:
        actions["grants"]=("iam:ListRoleGrants","iam:GetGroup")
    related_reads=[a for pair in actions.values() for a in pair]
    if args_grants: related_reads+=["iam:ListScopeRoleGrants"]
    selected=role("Selected related reader",[policy("Selected related read",[rule(list(dict.fromkeys(related_reads)))])],True)
    limited=role("Selected parent only",[policy("Parent reads only",[rule(["iam:GetRole","iam:GetGroup"])])],True)
    name="Independent related rule"
    permit=rule(["dns:ListZones","iam:GetProject"])
    guard=policy(name,[permit])
    role(name,[guard],True)
    if args_grants:
        for granted in (selected,limited,parent):
            change({"kind":"grant","scope":scope,"role":granted,"subject_kind":"group","subject":group})

    def request(tag,selection,limit,after=None,target=scope):
        active={"account":"a/default","role":selection} if selection else None
        if tag=="members":
            route="/api/scoped/group-members-page"
            payload={"scope":target,"group":group,"limit":limit,"active_role":active}
            if after is not None: payload["after"]=after
        elif tag=="grants":
            route="/api/scoped/grants-page"
            payload={"scope":target,"group":group,"limit":limit,"active_role":active}
            if after is not None: payload["cursor"]=after
        else:
            route="/api/scoped/catalog-page"
            payload={"workspace":{"scope":target,"active_role":active},"kind":"policy","linked_role":parent,"limit":limit}
            if after is not None: payload["cursor"]=after
        return c.request(iam,route,method="POST",cookie=reader,payload=payload)

    observed={}
    def read(tag,selection,limit,status=200,after=None,revision=None,expected_calls=None):
        start=len(traced)
        body,_=c.expect(request(tag,selection,limit,after),{status},"related directory")
        traces=traced[start:]
        if expected_calls is None: expected_calls=(3 if tag=="grants" else 2) if baseline and selection else 1
        assert len(traces)==expected_calls,(tag,selection,status,traces)
        if status==503:
            assert set(body)=={"error"} and traces[0][0]==502
            assert traces[0][4] is None and not traces[0][5]
            return body
        wanted=set(actions[tag])
        if tag=="grants": wanted.update(("iam:GetProject","iam:ListScopeRoleGrants"))
        assert {action for _,acts,*_ in traces for action in acts}==wanted,traces
        if tag=="grants":
            assert sum(acts.count("iam:GetProject") for _,acts,*_ in traces)==1,traces
        for edge_status,acts,_,requested,evaluated,exact in traces:
            assert edge_status==200 and requested==evaluated and exact,traces
            if revision is not None: assert requested==revision,traces
            if status==200: assert body["revision"]==evaluated
        if status==403:
            assert not ({"items","next_after","next_cursor"} & body.keys())
        elif selection==selected:
            observed[tag]=expected_calls
        return body

    def keys(tag,items):
        return [r["role" if tag=="grants" else "id"] for r in items]

    cursors={}
    expected={}
    for tag in actions:
        for sel in (None,selected):
            full=read(tag,sel,3)
            first=read(tag,sel,1)
            ids=keys(tag,full["items"])
            if tag=="policies": assert set(ids)==set(child_policies)
            elif tag=="members": assert full["group"]["arn"]!=old_arn
            else: assert set(ids)=={selected,limited,parent}
            assert len(ids)==3 and keys(tag,first["items"])==ids[:1]
            cursors[tag,sel]=first["next_after" if tag=="members" else "next_cursor"]
            assert cursors[tag,sel]
            expected[tag]=ids
        read(tag,limited,3,403)
        assert request(tag,selected,3,target=peer)[0]==403
    if baseline:
        print(json.dumps({"iam_related_lists":observed,"policies":policies,
                          "rows_one_vs_three":True,"selected_role_narrows":True},sort_keys=True))
        return

    def edit(statements):
        return change({"kind":"edit_policy","policy":guard,"name":name,"description":"",
                       "document_json":doc([permit,*statements])},wait=False)["revision"]

    for checked in (0,1):
        rev=edit([rule([pair[checked] for pair in actions.values()],"Deny")])
        for (tag,sel),cursor in cursors.items():
            read(tag,sel,3,403,after=cursor,revision=rev,expected_calls=1)
        rev=edit([])
        for (tag,sel),cursor in cursors.items():
            data=read(tag,sel,3,after=cursor,revision=rev)
            assert keys(tag,data["items"])==expected[tag][1:]
    alias_denied=edit([rule("iam:GetGroup","Deny",old_arn)])
    for sel in (None,selected):
        read("members",sel,3,403,after=cursors["members",sel],revision=alias_denied)
        if args_grants:
            read("grants",sel,3,403,after=cursors["grants",sel],revision=alias_denied)
    if args_grants:
        for miss in ("iam:GetProject","iam:ListScopeRoleGrants"):
            missing_rev=edit([rule(miss,"Deny")])
            for sel in (None,selected):
                read("grants",sel,3,403,after=cursors["grants",sel],revision=missing_rev)
    rev=edit([])
    with unavailable("policy"):
        for tag in actions:
            read(tag,selected,3,503,after=cursors[tag,selected],expected_calls=1)
    for tag in actions:
        data=read(tag,selected,3,after=cursors[tag,selected],revision=rev)
        assert keys(tag,data["items"])==expected[tag][1:]
    print(json.dumps({"iam_related_lists":observed,"policies":policies,"rows_one_vs_three":True,
                      "parent_and_list_deny":True,"legacy_arn_deny":True,"selected_role_narrows":True,"old_cursors":True,
                      "outage_fail_closed":True},sort_keys=True))



def seed_sparse_grants(node,count):
    # Only isolated fixture rows. All candidate projects have a real binding.
    prefix="a/default/release-grants-"
    group="a/default/scale-grant-group"
    role="a/default/scale-grant-role"
    node.root(f"INSERT INTO `acloud-iam`.scoped_group VALUES ('{group}','a/default','Scale grant group')")
    node.root(f"INSERT INTO `acloud-iam`.scoped_role VALUES ('{role}','a/default','Scale grant role',TRUE)")
    projects=[(f"{prefix}{i:03}",f"7800000000{i:06d}",f"release-grants-{i:03}") for i in range(count)]
    node.root("INSERT INTO `acloud-iam`.scoped_scope VALUES "+",".join(
        f"('{path}','a/default','project','{slug}','Sparse grant project {i}')" for i,(path,_,slug) in enumerate(projects)))
    node.root("INSERT INTO `acloud-iam`.scoped_workspace_number VALUES "+",".join(
        f"('{number}','{path}')" for path,number,_ in projects))
    node.root("INSERT INTO `acloud-iam`.scoped_grant VALUES "+",".join(
        f"('group','{group}','{role}','{path}')" for path,_,_ in projects))


def check_cross_project_grants(c,iam,scope,peer,reader,user,identity,traced,change,unavailable,policies,sparse=0,
                               race=None,wait_revision=None):
    account="a/default"
    reuse=os.environ.get("ACLOUD_TEST_SPARSE_GRANT_REUSE","1")=="1"
    varied=os.environ.get("ACLOUD_TEST_SPARSE_GRANT_VARIANTS")=="1"
    first_calls=(3 if reuse and not varied else 1+(sparse+22)//21) if sparse else 2
    change({"kind":"add_member","scope":account,"username":user})
    def document(action,effect="Allow"):
        return json.dumps({"Version":"2012-10-17","Statement":[{"Effect":effect,"Action":action,"Resource":"*"}]})
    def make_policy(where,name,action,effect="Allow"):
        return change({"kind":"policy","scope":where,"name":name,"document_json":document(action,effect)})["id"]
    def make_role(where,name,policies):
        return change({"kind":"role","scope":where,"name":name,"policies":policies,"reusable":where==account})["id"]
    def grant(where,role,kind,subject):
        return change({"kind":"grant","scope":where,"role":role,"subject_kind":kind,"subject":subject})
    listed=["iam:ListRoleGrants","iam:ListScopeRoleGrants"]
    allow=make_policy(account,"Cross project grant reader",listed+["iam:GetGroup","iam:GetAccount","iam:GetProject"])
    selected=make_role(account,"Cross project grant reader",[allow])
    grant(account,selected,"user",identity)
    if sparse:
        group="a/default/scale-grant-group"
        name="Sparse project visibility"
        doc=json.dumps({"Version":"2012-10-17","Statement":[{
            "Effect":"Deny","Action":"iam:ListRoleGrants","Resource":"*",
            "Condition":{"StringEquals":{"acloud:workspaceproject":[f"7800000000{i:06d}" for i in range(sparse)]}}}]})
        exclusion=change({"kind":"policy","scope":account,"name":name,"document_json":doc})["id"]
        grant(account,make_role(account,name,[exclusion]),"user",identity)
        if varied:
            # More than four distinct local policy sets must retain the
            # original bounded path. The rules leave grant visibility alone.
            for i,action in enumerate(("iam:GetUser","iam:GetRole","iam:GetPolicy","dns:ListZones","iam:ListGroups")):
                where=f"{account}/release-grants-{i:03}"
                label=f"Local attachment variant {i}"
                local=make_role(where,label,[make_policy(where,label,action)])
                grant(where,local,"user",identity)
    else:
        group=change({"kind":"group","scope":account,"code":"cross-project-grants","name":"Cross project grants"})["id"]
    roles=[make_role(account,f"Cross project listed role {i}",[]) for i in range(3)]
    for where in (scope,peer):
        for role in roles:
            grant(where,role,"group",group)
    guard_name="Cross project deny witness"
    guard=make_policy(peer,guard_name,"dns:ListZones")
    grant(peer,make_role(peer,guard_name,[guard]),"user",identity)

    def request(active,limit,after):
        payload={"scope":account,"all_projects":True,"group":group,"limit":limit}
        if active: payload["active_role"]={"account":account,"role":selected}
        if after is not None: payload["cursor"]=after
        return c.request(iam,"/api/scoped/grants-page",method="POST",cookie=reader,payload=payload)

    def read(active,limit,after=None,revision=None,outage=False,budget=None):
        start=len(traced)
        data,_=c.expect(request(active,limit,after),{503 if outage else 200},"cross project grant list")
        calls=traced[start:]
        if outage:
            assert set(data)=={"error"} and len(calls)==1 and calls[0][0]==502 and calls[0][4] is None,calls
            return None
        expected_calls=budget if budget is not None else (first_calls if after is None else 2)
        assert len(calls)==expected_calls,(active,limit,sparse,len(calls),expected_calls)
        assert set(calls[0][1])==set(listed+["iam:GetAccount","iam:GetGroup"]),calls
        assert all(set(acts)==set(listed+["iam:GetProject"]) for _,acts,*_ in calls[1:]),calls
        for code,_,_,requested,evaluated,exact in calls:
            assert code==200 and requested==evaluated==data["revision"] and exact,calls
            if revision is not None: assert revision==evaluated,calls
        keys=[(row["scope"],row["role"]) for row in data["items"]]
        return keys,data["next_cursor"]

    expected=sorted((where,role) for where in (scope,peer) for role in roles)
    cursors={}
    for active in (False,True):
        assert read(active,6)==(expected,None)
        first,cursor=read(active,1)
        assert first==expected[:1] and cursor
        cursors[active]=cursor
    def update(action,effect):
        return change({"kind":"edit_policy","policy":guard,"name":guard_name,"description":"",
                       "document_json":document(action,effect)},wait=False)["revision"]
    if sparse:
        # Check the dense first window against the same binary before timing
        # sparse pages. It must not compile a proof that this page never uses.
        revision=change({"kind":"edit_policy","policy":exclusion,"name":"Sparse project visibility","description":"",
                         "document_json":document("dns:ListZones")},wait=False)["revision"]
        early={}
        for active in (False,True):
            first,cursor=read(active,1,revision=revision,budget=2)
            assert first==[(f"{account}/release-grants-000",f"{account}/scale-grant-role")] and cursor
            early[active]=cursor
        restored=change({"kind":"edit_policy","policy":exclusion,"name":"Sparse project visibility","description":"",
                         "document_json":doc})["revision"]
        if race is not None:
            for active,early_cursor in early.items():
                assert read(active,6,after=early_cursor,revision=restored,budget=3)==(expected,None)
                mark=len(traced)
                race["skip"]=1
                race["arrived"].clear()
                race["release"].clear()
                race["revision"]=restored
                race["armed"]=True
                with ThreadPoolExecutor(max_workers=1) as pool:
                    pending=pool.submit(request,active,6,early_cursor)
                    try:
                        assert race["arrived"].wait(timeout=3),"shared proof never reached Policy relay"
                        admitted=traced[mark:]
                        assert len(admitted)==2 and all(t[0]==200 and t[3]==t[4]==restored and t[5]
                                                       for t in admitted),admitted
                        revoked=update("iam:ListRoleGrants","Deny")
                        wait_revision(revoked)
                    finally:
                        race["armed"]=False
                        race["release"].set()
                    status,body,_=pending.result(timeout=8)
                assert status==503 and set(body)=={"error"},(status,body)
                assert "权限版本" in body["error"],body
                # The administrator's mutation is audited by the same
                # relay, but is not part of the held list's child checks.
                third=[t for t in traced[mark+2:] if set(t[1])==set(listed+["iam:GetProject"])]
                assert len(third)==1 and third[0][0]==503 and third[0][3]==restored and third[0][4] is None,third
                assert read(active,6,after=early_cursor,revision=revoked,budget=3)==(
                    [key for key in expected if key[0]!=peer],None)
                restored=update("dns:ListZones","Allow")
                assert read(active,6,after=early_cursor,revision=restored,budget=3)==(expected,None)
            print(json.dumps({"pending_shared_proof_denied":2,"stale_policy_http":503,
                              "same_session_old_cursor_rechecks":4,"policies":policies},sort_keys=True))
            return
        update_rounds=int(os.environ.get("ACLOUD_TEST_SPARSE_GRANT_UPDATE_ROUNDS","0"))
        if update_rounds:
            assert 2<=update_rounds<=32 and update_rounds%2==0
            jobs=[]
            for active in (False,True):
                prefix,tail=read(active,2)
                assert prefix==expected[:2]
                assert tail
                jobs.extend(((active,None),(active,tail)))
            allowed=[key for key in expected if key[0]!=peer]
            assert expected[2][0]==peer and allowed[0]!=expected[2]
            def timed(job,expected_rows,revision):
                active,after=job
                start=perf_counter_ns()
                status,data,_=request(active,1,after)
                elapsed=(perf_counter_ns()-start)/1e6
                assert status==200,(active,after is not None,revision,status,data)
                assert data["revision"]==revision,(data["revision"],revision)
                assert [(row["scope"],row["role"]) for row in data["items"]]==expected_rows
                return elapsed
            elapsed={}
            total_calls=0
            write_ms=[]
            with ThreadPoolExecutor(max_workers=8) as pool:
                for index in range(update_rounds):
                    denied=index%2==0
                    start=perf_counter_ns()
                    revision=update("iam:ListRoleGrants","Deny") if denied else update("dns:ListZones","Allow")
                    write_ms.append((perf_counter_ns()-start)/1e6)
                    # Read immediately after the acknowledged write, without
                    # waiting for Policy to catch up or retrying a page.
                    mark=len(traced)
                    futures=[]
                    for active,after in jobs*4:
                        visible=allowed if denied else expected
                        wanted=visible[:1] if after is None else [key for key in visible if key>expected[1]][:1]
                        label=f"{'deny' if denied else 'allow'}_{'selected' if active else 'all'}_{'last' if after else 'first'}"
                        futures.append((label,pool.submit(timed,(active,after),wanted,revision)))
                    for label,future in futures:
                        elapsed.setdefault(label,[]).append(future.result())
                    calls=traced[mark:]
                    assert len(calls)==8*(first_calls+2),(len(calls),first_calls)
                    assert all(code==200 and requested==evaluated==revision and exact
                               for code,_,_,requested,evaluated,exact in calls),calls
                    assert sum("iam:GetAccount" in actions for _,actions,*_ in calls)==16
                    assert all(set(actions) in (set(listed+["iam:GetAccount","iam:GetGroup"]),
                                               set(listed+["iam:GetProject"])) for _,actions,*_ in calls)
                    total_calls+=len(calls)
            def metrics(values):
                values=sorted(values)
                return {"p50_ms":round(median(values),3),
                        "p95_ms":round(values[(len(values)*95+99)//100-1],3)}
            print(json.dumps({"sparse_project_policy_updates":update_rounds,"pages":update_rounds*16,
                "policy_rpcs":total_calls,"policies":policies,"projects":sparse+2,
                "update_ms":metrics(write_ms),"page_ms":{key:metrics(values) for key,values in elapsed.items()}},
                sort_keys=True))
        mixed_rate=int(os.environ.get("ACLOUD_TEST_SPARSE_GRANT_MIXED_RATE","0"))
        if mixed_rate:
            assert 1<=mixed_rate<=384
            # Fixed offered rate, mixed first and last pages under both role
            # modes. Measure from scheduled arrival, including queue time.
            jobs=[]
            for active in (False,True):
                _,tail=read(active,5)
                assert tail
                jobs.extend(((active,None,expected[:1]),(active,tail,expected[-1:])))
            def timed(job,planned):
                active,after,wanted=job
                data,_=c.expect(request(active,1,after),{200},"paced sparse grant page")
                end=perf_counter_ns()
                assert data["revision"]==restored
                assert [(r["scope"],r["role"]) for r in data["items"]]==wanted
                return (active,after is not None),(end-planned)/1e6,end
            pages=4*mixed_rate
            start=len(traced)
            timeline=perf_counter_ns()+50_000_000
            with ThreadPoolExecutor(max_workers=12) as pool:
                futures=[]
                for index in range(pages):
                    planned=timeline+index*1_000_000_000//mixed_rate
                    left=(planned-perf_counter_ns())/1e9
                    if left>0:sleep(left)
                    futures.append(pool.submit(timed,jobs[index%len(jobs)],planned))
                results=[future.result() for future in futures]
            calls=traced[start:]
            assert len(calls)==pages//2*(first_calls+2),(len(calls),pages,first_calls)
            assert all(code==200 and requested==evaluated==restored and exact
                       for code,_,_,requested,evaluated,exact in calls)
            assert sum("iam:GetAccount" in actions for _,actions,*_ in calls)==pages
            assert all(set(actions) in (set(listed+["iam:GetAccount","iam:GetGroup"]),set(listed+["iam:GetProject"]))
                       for _,actions,*_ in calls)
            latency={}
            for active in (False,True):
                for last in (False,True):
                    samples=sorted(duration for cell,duration,_ in results if cell==(active,last))
                    assert len(samples)==mixed_rate
                    label=f"{'selected' if active else 'all'}_{'last' if last else 'first'}"
                    latency[label]={"p50_ms":round(median(samples),3),"p95_ms":round(samples[(len(samples)*95+99)//100-1],3)}
            print(json.dumps({"sparse_project_mixed_rate":mixed_rate,"pages":pages,"policy_rpcs":len(calls),
                 "policies":policies,"projects":sparse+2,"max_concurrent_clients":12,
                 "completion_rate":round(pages*1e9/(max(end for _,_,end in results)-timeline),2),
                 "scheduled_to_complete_ms":latency},sort_keys=True))
        elapsed={}
        for active in (False,True):
            _,tail_cursor=read(active,5)
            assert tail_cursor
            for label,after,wanted in (("first",None,expected[:1]),("last",tail_cursor,expected[-1:])):
                samples=[]
                for _ in range(40):
                    start=perf_counter_ns()
                    rows,_=read(active,1,after=after)
                    samples.append((perf_counter_ns()-start)/1e6)
                    assert rows==wanted
                samples.sort()
                elapsed[f"{'selected' if active else 'all'}_{label}"]={
                    "p50_ms":round(median(samples),3),"p95_ms":round(samples[37],3),
                    "policy_rpcs":2 if after else first_calls}
        print(json.dumps({"sparse_projects":sparse+2,"visible_projects":2,"policies":policies,
                          "samples_per_cell":40,"http_and_trace_ms":elapsed,"local_variants":varied,
                          "dense_first_policy_rpcs":2},sort_keys=True))
    for action in (*listed,"iam:GetProject"):
        revision=update(action,"Deny")
        allowed=[key for key in expected if key[0]!=peer]
        for active,cursor in cursors.items():
            assert read(active,6,revision=revision)==(allowed,None)
            remaining=[key for key in allowed if key>expected[0]]
            assert read(active,6,after=cursor,revision=revision)==(remaining,None)
    revision=update("dns:ListZones","Allow")
    with unavailable("policy"):
        for active,cursor in cursors.items():
            read(active,6,after=cursor,outage=True)
    for active,cursor in cursors.items():
        assert read(active,6,after=cursor,revision=revision)==(expected[1:],None)
    print(json.dumps({"cross_project_grant_first_rpcs":first_calls,
                      "cross_project_grant_tail_rpcs":2,"rows_one_vs_six":True,
                      "independent_project_denies":3,"old_cursors":True,"outage_fail_closed":True,
                      "policies":policies},sort_keys=True))


ACCOUNT_DETAIL_SCOPE="a/default"
ACCOUNT_DETAIL_PROJECT=ACCOUNT_DETAIL_SCOPE+"/default"
ACCOUNT_DETAIL_TERM="Account rollover probe"


def seed_account_detail_people(node):
    """List-only synthetic identities; the real test actor is created via Account."""
    people=[(f"account-rollover-{i:02}",ACCOUNT_DETAIL_SCOPE if i<16 else ACCOUNT_DETAIL_PROJECT)
            for i in range(20)]
    rows=lambda f: ",".join(f(user,scope) for user,scope in people)
    node.root("USE `acloud-iam`; INSERT INTO scoped_user VALUES " +
              rows(lambda user,_: f"('{user}','{ACCOUNT_DETAIL_TERM} {user}')") +
              "; INSERT INTO scoped_user_login VALUES " +
              rows(lambda user,_: f"('{user}','{user}')") +
              "; INSERT INTO scoped_member VALUES " +
              rows(lambda user,scope: f"('{user}','{scope}')") + ";")


def check_account_detail_policy(c,db,account,login,change,traced,unavailable,policies):
    """One account proof plus a child collection only if the page needs it."""
    scope,project=ACCOUNT_DETAIL_SCOPE,ACCOUNT_DETAIL_PROJECT
    direct=[f"account-rollover-{i:02}" for i in range(16)]
    child=[f"account-rollover-{i:02}" for i in range(16,20)]
    owner,passwd="account-rollover-actor",secrets.token_urlsafe(24)
    user=change({"kind":"user","username":owner,"password":passwd},account_api=True)["id"]
    change({"kind":"add_member","scope":scope,"username":owner})
    change({"kind":"grant","scope":"system","role":"system/personal-self-service","subject_kind":"user","subject":user})
    [(number,)]=db["iam"].root(
        f"SELECT public_id FROM `acloud-iam`.scoped_workspace_number WHERE scope_id='{project}';")
    scope_arn="arn:acloud:iam::100000000000:account/100000000000"
    project_arn=f"arn:acloud:iam::100000000000:project/{number}"
    base={"Effect":"Allow","Action":["iam:GetAccount","iam:ViewAccountConsole","iam:ListUsers"],"Resource":"*"}
    def document(deny=None,resource=None):
        statements=[base]
        if deny:
            statements.append({"Effect":"Deny","Action":deny,"Resource":resource})
        return json.dumps({"Version":"2012-10-17","Statement":statements})
    name="Scoped Account rollover test"
    policy=change({"kind":"policy","scope":scope,"name":name,"document_json":document()})["id"]
    role=change({"kind":"role","scope":scope,"name":name,"policies":[policy]})["id"]
    initial=change({"kind":"grant","scope":scope,"role":role,"subject_kind":"user","subject":user})["revision"]
    reader=login(owner,passwd)
    budgets={"account_admission":0,"child_list":0,"outage":0,"reads":0}

    def read(revision,limit=15,cursor=None,*,status=200,child_check=False):
        start=len(traced)
        query={"account":scope,"tab":"users","query":ACCOUNT_DETAIL_TERM,"limit":limit,"cursor":cursor}
        result,_=c.expect(c.request(account,"/api/account/details-page",method="POST",cookie=reader,
                                   intent="account-admin",payload=query),{status},"Account users at current Policy revision")
        calls=traced[start:]
        assert len(calls)==1+child_check,calls
        admitted={"iam:GetAccount","iam:ViewAccountConsole","iam:ListUsers"}
        assert len(calls[0][1])==3 and set(calls[0][1])==admitted,calls
        budgets["reads"]+=1
        if status==503:
            assert calls[0][0]==502 and calls[0][3:]==(revision,None,False),calls
            budgets["outage"]+=1
        else:
            assert all(wire_status==200 and asked==used==revision and exact
                       for wire_status,_,_,asked,used,exact in calls),calls
            budgets["account_admission"]+=1
        if child_check:
            assert calls[1][1]==["iam:ListUsers"],calls
            budgets["child_list"]+=1
        if status!=200:
            assert set(result)=={"error"},result
            return None,None
        assert result["revision"]==revision
        return [row["id"] for row in result["items"]],result["next_cursor"]

    first,cursor=read(initial)
    assert first==direct[:15] and cursor
    assert read(initial,30,child_check=True)==(direct+child,None)
    assert read(initial,15,cursor,child_check=True)==(direct[15:]+child,None)

    def edit(action=None,resource=None):
        # Do not poll Policy before reads. The endpoint must use the exact
        # committed snapshot on the original cookie, including old cursors.
        return change({"kind":"edit_policy","policy":policy,"name":name,"description":"",
                       "document_json":document(action,resource)},wait=False)["revision"]

    filtered=edit("iam:ListUsers",project_arn)
    assert read(filtered,30,child_check=True)==(direct,None)
    assert read(filtered,15,cursor,child_check=True)==(direct[15:],None)
    for action in ("iam:GetAccount","iam:ViewAccountConsole","iam:ListUsers"):
        denied=edit(action,scope_arn)
        read(denied,status=403)
        read(denied,cursor=cursor,status=403)

    restored=edit()
    assert read(restored,15,cursor,child_check=True)==(direct[15:]+child,None)
    with unavailable("policy"):
        read(restored,status=503)
        read(restored,cursor=cursor,status=503)
    assert read(restored)==(first,cursor)
    assert read(restored,15,cursor,child_check=True)==(direct[15:]+child,None)
    print(json.dumps({"account_detail_policy":budgets,"policies":policies,
                      "same_session":True,"previous_cursor_rechecked":True},sort_keys=True))


def check_entry_freshness(c,iam,dns,scope,admin,user,identity,pw,login,change,traced,unavailable,policies):
    label="Entry freshness fixture"
    def document(denied=None):
        rules=[{"Effect":"Allow","Action":"iam:GetProject","Resource":"*"}]
        if denied:
            rules.append({"Effect":"Deny","Action":denied,"Resource":"*"})
        return json.dumps({"Version":"2012-10-17","Statement":rules})

    policy=change({"kind":"policy","scope":"system","name":label,"document_json":document()})["id"]
    role=change({"kind":"role","scope":"system","name":label,"policies":[policy]})["id"]
    change({"kind":"grant","scope":"system","role":role,"subject_kind":"user","subject":identity})
    dns_role="system/dns-reader"
    initial=change({"kind":"grant","scope":scope,"role":dns_role,"subject_kind":"user","subject":identity})["revision"]
    zone_path="/api/dns/zones?"+urlencode({"scope":scope})
    zone,_=c.expect(c.request(dns,zone_path,method="POST",cookie=admin,intent="dns-mutation",
                              payload={"name":"entry-freshness.test"}),{201},"fixture zone")
    cookie=login(user,pw)
    no_role={"scope":scope}
    selected={"scope":scope,"role":dns_role}
    paths={
        "launcher": (iam,"/api/scoped/workspace-context","POST",{"product":"iam",**no_role}),
        "dns-profile": (dns,"/api/dns/profile?"+urlencode(no_role),"GET",None),
        "dns-selected-profile": (dns,"/api/dns/profile?"+urlencode(selected),"GET",None),
        "dns-selected-list": (dns,"/api/dns/zones?"+urlencode(selected),"GET",None),
    }

    def batch(revision,denied=None,*,offline=False):
        offset=len(traced)
        def refresh(key):
            port,path,method,payload=paths[key]
            expected=503 if offline else 403 if denied=="dns:ListZones" and key=="dns-selected-list" else 200
            body,_=c.expect(c.request(port,path,method=method,cookie=cookie,payload=payload),{expected},
                            "same-session entry refresh: "+key)
            if expected!=200:
                assert set(body)=={"error"}, (key,body)
                return
            if key!="dns-selected-list":
                assert body["revision"]==revision, (key,body)
            if key=="launcher":
                visible=denied not in {"iam:ListOwnWorkspaces","iam:GetProject"}
                assert (body["selected"] or {}).get("id")== (scope if visible else None),body
            elif key.endswith("profile"):
                row=body["current"]
                if denied=="dns:ListZones":
                    assert row is None,body
                else:
                    assert row["id"]==scope,body
                    named=key=="dns-profile" and denied!="iam:GetProject"
                    assert bool(row["public_id"])==named,body
            else:
                assert [row["id"] for row in body["items"]]==[zone["id"]],body
        with ThreadPoolExecutor(max_workers=8) as workers:
            keys=list(paths)*(1 if offline else 4)
            list(workers.map(refresh,keys))
        calls=traced[offset:]
        if offline:
            assert len(calls)==len(keys) and all(s==502 and a==revision and u is None and not exact
                                               for s,_,_,a,u,exact in calls), calls
        else:
            expected=len(keys)+(0 if denied=="iam:ListOwnWorkspaces" else 4)
            assert len(calls)==expected and all(s==200 and a==u==revision and exact
                                               for s,_,_,a,u,exact in calls), calls
        return {"reads":len(keys),"policy_calls":len(calls)}

    results={"initial":batch(initial)}
    for action in ("iam:GetProject","dns:ListZones","iam:ListOwnWorkspaces",None):
        # Read immediately after an ordinary committed change; there is no
        # pre-wait for Policy and no new login or old-decision fallback.
        current=change({"kind":"edit_policy","policy":policy,"name":label,
                        "description":"","document_json":document(action)},wait=False)["revision"]
        results[action or "restored"]=batch(current,action)
    with unavailable("policy"):
        results["outage"]=batch(current,offline=True)
    results["recovered"]=batch(current)
    print(json.dumps({"entry_freshness":results,"policies":policies,"exact_revision":True,
                      "same_session":True},sort_keys=True))


def check_iam_audit_freshness(c,iam,scope,peer,user,identity,pw,login,change,traced,unavailable,policies):
    grant_actions=["iam:ListGrantAudit"]
    history_actions=["iam:GetRole","iam:ListRolePolicyAudit"]

    def doc(effect, actions):
        return json.dumps({"Version":"2012-10-17","Statement":[
            {"Effect":effect,"Action":actions,"Resource":"*"}]})

    def role_with_policy(name, actions, effect="Allow"):
        policy=change({"kind":"policy","scope":scope,"name":name,"document_json":doc(effect,actions)})["id"]
        role=change({"kind":"role","scope":scope,"name":name,"policies":[policy]})
        return policy,role["id"],role["revision"]

    def bind(role, kind="grant", *, wait=True):
        return change({"kind":kind,"scope":scope,"role":role,"subject_kind":"user","subject":identity},
                      wait=wait)["revision"]

    policy,role,created=role_with_policy("Audit freshness reader", grant_actions+history_actions)
    first_grant=bind(role)
    detached=change({"kind":"role_policy_delta","role":role,"attach":[],"detach":[policy]})["revision"]
    reattached=change({"kind":"role_policy_delta","role":role,"attach":[policy],"detach":[]})["revision"]
    _,blocker,_=role_with_policy("Audit freshness deny",grant_actions+history_actions,"Deny")
    _,marker,_=role_with_policy("Audit freshness event",["iam:ListGroups"])
    initial=bind(marker)
    cookie=login(user,pw)
    active={"account":"a/default","role":role}
    configs={
        "grant":("grant-audit-page",{"scope":scope,"limit":1,"filter":{"field":"subject","match_kind":"id","value":identity}},
                 grant_actions,initial,first_grant),
        "history":("role-policy-audit-page",{"scope":scope,"role":role,"limit":2},history_actions,None,created),
    }

    def read(key,revision,status=200,*,selected=False,cursor=None,other_scope=False):
        path,payload,actions,_,_=configs[key]
        body=dict(payload)
        if selected: body["active_role"]=active
        if cursor: body["cursor"]=cursor
        if other_scope: body["scope"]=peer
        offset=len(traced)
        data,_=c.expect(c.request(iam,"/api/scoped/"+path,method="POST",cookie=cookie,payload=body),
                        {status},"audit page "+key)
        calls=traced[offset:]
        expected=[action for action in actions for _ in range(2 if selected else 1)]
        if other_scope:
            assert not calls,calls
        elif status==503:
            assert len(calls)==1 and calls[0]==(502,expected,None,revision,None,False),calls
        else:
            assert len(calls)==1,calls
            code,seen,decisions,requested,served,exact=calls[0]
            assert (code,seen,requested,served,exact)==(200,expected,revision,revision,True),calls
            per_action=["allow" if status==200 else "explicit_deny"]+(["allow"] if selected else [])
            assert decisions==per_action*len(actions),calls
        if status!=200:
            assert set(data)=={"error"},data
        else:
            assert data["revision"]==revision,data
            if key=="grant":
                assert all(row["scope"]==scope for row in data["items"]),data
            else:
                assert data["scope"]==scope and data["role"]==role,data
        return data

    cursors={}
    for key,(_,_,_,latest,older) in configs.items():
        for selected in (False,True):
            first=read(key,initial,selected=selected)
            revisions=[row["revision"] for row in first["items"]]
            assert revisions==([latest] if key=="grant" else [reattached,detached]),first
            cursor=first["next_cursor"]
            assert cursor,first
            cursors[key,selected]=cursor
            rows=read(key,initial,selected=selected,cursor=cursor)["items"]
            assert [row["revision"] for row in rows]==[older],rows
    read("history",initial,403,other_scope=True)

    blocked=bind(blocker,wait=False)
    for (key,selected),cursor in cursors.items():
        read(key,blocked,403,selected=selected,cursor=cursor)

    restored=bind(blocker,"revoke",wait=False)
    for (key,selected),cursor in cursors.items():
        rows=read(key,restored,selected=selected,cursor=cursor)["items"]
        assert [row["revision"] for row in rows]==[configs[key][4]],rows

    with unavailable("policy"):
        for (key,selected),cursor in cursors.items():
            read(key,restored,503,selected=selected,cursor=cursor)
    for (key,selected),cursor in cursors.items():
        rows=read(key,restored,selected=selected,cursor=cursor)["items"]
        assert [row["revision"] for row in rows]==[configs[key][4]],rows
    print(json.dumps({"iam_audit_freshness":True,"policies":policies,"exact_revision":True,
                      "policy_requests_per_page":1,"same_session":True,"old_cursor":True},sort_keys=True))


def check_fixed_role_freshness(c,db,iam,scope,peer,user,identity,pw,login,change,traced,unavailable,policies):
    account="a/default"
    target={"kind":"projects","ids":sorted([scope,peer])}
    change({"kind":"add_member","scope":account,"username":user})
    recipients={"user":[],"group":[]}
    for i in range(3):
        name=f"chooser-recipient-{i}"
        member=change({"kind":"user","username":name,"name":name,
                       "password":secrets.token_urlsafe(24)},account_api=True)["id"]
        change({"kind":"add_member","scope":account,"username":name})
        group=change({"kind":"group","scope":account,"code":name,"name":name})["id"]
        recipients["user"].append(member)
        recipients["group"].append(group)
    role=change({"kind":"role","scope":account,"name":"Chooser rollover role",
                 "policies":[],"reusable":True})["id"]
    actions={"user":"iam:ListUsers","group":"iam:ListGrantOptions"}
    allow={"Effect":"Allow","Action":[*actions.values(),"iam:ListRoleSubjects","iam:GrantRole","iam:GetGroup"],
           "Resource":"*"}

    def make_actor_role(name, statement):
        doc=json.dumps({"Version":"2012-10-17","Statement":[statement]})
        policy=change({"kind":"policy","scope":account,"name":name,"document_json":doc})["id"]
        actor_role=change({"kind":"role","scope":account,"name":name,"policies":[policy]})["id"]
        d=change({"kind":"grant","scope":account,"role":actor_role,"subject_kind":"user","subject":identity})
        return policy,actor_role,d["revision"]

    _,authorizer,_=make_actor_role("Chooser rollover operator",allow)
    label="Chooser rollover late Deny"
    blocking,_,initial=make_actor_role(label,{"Effect":"Allow","Action":"iam:GetProject","Resource":"*"})
    [(number,)]=db["iam"].root(
        f"SELECT public_id FROM `acloud-iam`.scoped_workspace_number WHERE scope_id='{peer}';")
    cookie=login(user,pw)
    active={"account":account,"role":authorizer}

    def set_deny(*denied):
        document=[{"Effect":"Allow","Action":"iam:GetProject","Resource":"*"}]
        if denied:
            document.append({"Effect":"Deny","Action":list(denied),"Resource":"*",
                             "Condition":{"StringEquals":{"acloud:workspaceproject":number}}})
        return change({"kind":"edit_policy","policy":blocking,"name":label,"description":"",
                       "document_json":json.dumps({"Version":"2012-10-17","Statement":document})},
                      wait=False)["revision"]

    def read(kind,selected,revision,status=200,cursor=None):
        body={"account":account,"target":target,"limit":1,"query":"chooser-recipient-","cursor":cursor}
        if selected:
            body["active_role"]=active
        if kind=="group":
            path="/api/scoped/grant-options-page"
            body.update(kind="group",fixed_role=role,for_group=True)
        else:
            path="/api/scoped/grant-user-options-page"
            body["role"]=role
        start=len(traced)
        data,_=c.expect(c.request(iam,path,method="POST",cookie=cookie,payload=body),{status},
                        f"{kind} chooser at current revision")
        calls=traced[start:]
        if status==401:
            assert not calls and set(data)=={"error"},(calls,data)
            return data
        [call]=calls
        if status==503:
            assert call[0]==502 and call[3:]==(revision,None,False),call
        else:
            expected=2*(2 if selected else 1)
            assert call[0]==200 and sorted(call[1])==sorted(
                [actions[kind],"iam:ListRoleSubjects"]*expected) and call[3:]==(revision,revision,True),call
            assert call[2].count("explicit_deny")==int(status==403),call
        if status!=200:
            assert set(data)=={"error"},data
        else:
            assert data["revision"]==revision,data
        return data

    def confirmation(kind,subject,selected,revision):
        body={"expected_revision":revision,"change":{"kind":"grant_targets","account":account,
              "target":target,"subject_kind":kind,"subject":subject,"role":role}}
        if selected:
            body["active_role"]=active
        return body

    def confirm(kind,subject,selected,revision,status,*,checked_revision=None):
        body=confirmation(kind,subject,selected,revision)
        offset=len(traced)
        data,_=c.expect(c.request(iam,"/api/scoped/changes",method="POST",cookie=cookie,payload=body),{status},
                        f"{kind} confirmation at current revision")
        calls=traced[offset:]
        if status in (401,409):
            assert not calls,calls
        elif status==503:
            assert len(calls)==1 and calls[0][0]==502 and calls[0][3:]==(revision,None,False),calls
            assert "iam:GrantRole" in calls[0][1],calls
        else:
            assert calls and all(call[0]==200 and call[3:]==(checked_revision,checked_revision,True)
                                 for call in calls),calls
            assert any("iam:GrantRole" in call[1] for call in calls),calls
            if status==403:
                assert any("explicit_deny" in call[2] for call in calls),calls
        if status!=201:
            assert set(data)=={"error"},data
        return data

    def rows():
        role_hex=role.encode().hex()
        raw=db["iam"].root(f"SELECT subject_kind,subject_id,scope_id FROM `acloud-iam`.scoped_grant WHERE role_id=0x{role_hex};")
        return set(raw)

    def no_committed_grants(revision):
        assert rows()==set()
        [(stored,)]=db["iam"].root("SELECT revision FROM `acloud-iam`.scoped_revision WHERE id=1;")
        assert int(stored)==revision,(stored,revision)

    opened={}
    for kind in recipients:
        for selected in (False,True):
            first=read(kind,selected,initial)
            second=read(kind,selected,initial,cursor=first["next_cursor"])
            assert first["next_cursor"] and second["next_cursor"],(first,second)
            ids=[first["items"][0]["id"],second["items"][0]["id"]]
            assert len(set(ids))==2 and set(ids)<set(recipients[kind]),ids
            opened[kind,selected]=(ids[0],first["next_cursor"],ids[1])
    no_committed_grants(initial)

    # Do not wait for Policy to catch up: these are real requests from the
    # already-open chooser against its original cookie and continuation.
    denied=set_deny(*actions.values(),"iam:GrantRole")
    for (kind,selected),(subject,cursor,_) in opened.items():
        read(kind,selected,denied,403,cursor)
        confirm(kind,subject,selected,initial,409)
    no_committed_grants(denied)

    # List rights and grant rights are independent. Reopening the list at
    # the current revision cannot turn a write-only Deny into an Allow.
    write_denied=set_deny("iam:GrantRole")
    for (kind,selected),(subject,cursor,second) in opened.items():
        assert [row["id"] for row in read(kind,selected,write_denied,cursor=cursor)["items"]]==[second]
        confirm(kind,subject,selected,write_denied,403,checked_revision=write_denied)
    no_committed_grants(write_denied)

    with unavailable("policy"):
        for (kind,selected),(subject,cursor,_) in opened.items():
            read(kind,selected,write_denied,503,cursor)
            confirm(kind,subject,selected,write_denied,503)
    no_committed_grants(write_denied)

    current=set_deny()
    committed=set()
    confirmed={}
    role_hex=role.encode().hex()

    def audit_rows(revision=None):
        version="" if revision is None else f" AND revision={revision}"
        return db["iam"].root("SELECT revision,subject_kind,subject_id,scope_id "
                              "FROM `acloud-iam`.scoped_role_grant_audit "
                             f"WHERE operation='grant' AND role_id=0x{role_hex}{version};")

    for kind in recipients:
        subject,_,_=opened[kind,True]
        first=read(kind,True,current)
        assert [row["id"] for row in first["items"]]==[subject]
        # Two real clients share the same valid choice and version. They
        # release the confirmation together, with no retry or relogin.
        start=Barrier(2)
        def send_confirmation():
            start.wait(timeout=6)
            return c.request(iam,"/api/scoped/changes",method="POST",cookie=cookie,
                             payload=confirmation(kind,subject,True,current))

        offset=len(traced)
        with ThreadPoolExecutor(max_workers=2) as executor:
            attempts=[executor.submit(send_confirmation) for _ in range(2)]
            winner,loser=sorted((task.result() for task in attempts),key=lambda response:response[0])
        assert winner[0]==201 and loser[0]==409 and set(loser[1])=={"error"},(winner,loser)
        assert winner[1]["revision"]==current+1,winner
        calls=traced[offset:]
        assert len(calls)==(2 if kind=="group" else 1),calls
        assert all(call[0]==200 and call[3:]==(current,current,True) for call in calls),calls
        assert set(calls[0][1])=={"iam:GrantRole"},calls
        if kind=="group":
            assert set(calls[1][1])=={"iam:GetGroup"},calls
        confirmed[kind]=(subject,current)
        current=winner[1]["revision"]
        committed.update((kind,subject,project) for project in target["ids"])
        assert rows()==committed
        audit=audit_rows(current)
        assert len(audit)==2 and set(audit)=={(str(current),kind,subject,project)
                                             for project in target["ids"]},audit
        assert all(row["id"]!=subject for row in read(kind,True,current)["items"])

    # Stop IAM after MySQL commits, retaining Policy and the old browser
    # cookie. Sessions are process-local: first hard-fail the old cookie,
    # then check that normal login cannot resurrect a stale confirmation.
    revoked=set_deny("iam:GrantRole")
    stored_audit=sorted(audit_rows())
    assert len(stored_audit)==len(committed),stored_audit
    with unavailable("iam"):
        assert rows()==committed

    old_cookie=cookie
    for kind,(subject,original_revision) in confirmed.items():
        read(kind,True,revoked,401)
        confirm(kind,subject,True,original_revision,401)
    cookie=login(user,pw)
    assert cookie!=old_cookie

    for kind,(subject,original_revision) in confirmed.items():
        confirm(kind,subject,True,original_revision,409)
        expected=set(recipients[kind])-{subject}
        for selected in (False,True):
            first=read(kind,selected,revoked)
            cursor=first["next_cursor"]
            assert cursor,first
            second=read(kind,selected,revoked,cursor=cursor)
            assert not second["next_cursor"],second
            assert {row["id"] for data in (first,second) for row in data["items"]}==expected
            fresh=first["items"][0]["id"]
            confirm(kind,fresh,selected,revoked,403,checked_revision=revoked)

    [(durable,)]=db["iam"].root("SELECT revision FROM `acloud-iam`.scoped_revision WHERE id=1;")
    assert int(durable)==revoked and rows()==committed and sorted(audit_rows())==stored_audit
    print(json.dumps({"fixed_role_freshness":True,"policies":policies,"same_session":True,
                      "old_cursor":True,"stale_confirmation_rejected":True,
                      "write_only_deny_keeps_candidates":True,"concurrent_confirmation_single_commit":True,
                      "iam_restart_rejects_old_confirmation":True,"iam_restart_requires_login":True,
                      "committed_bindings":len(committed)},
                     sort_keys=True))


def run(args):
    password = secrets.token_urlsafe(24)
    c, f = console, fixture
    if args.mysql_image:
        database = f.docker_servers(args.mysql_image)
    else:
        database = f.servers(mysqld=args.mysqld, mysql=args.mysql)
    with database as db:
        creds=f.bootstrap(db,admin_hash=f.fixture_argon2id(password))
        BENCH["seed"](db["iam"], "sparse", args.policies, 128, "unbound")
        if args.account_detail_policy:
            seed_account_detail_people(db["iam"])
        sparse=args.iam_cross_project_sparse or (64 if args.iam_cross_project_pending_revoke else 0)
        if sparse: seed_sparse_grants(db["iam"],sparse)
        traced=[]
        race={"arrived":Event(),"release":Event(),"armed":False}
        def pause_shared_proof(body):
            if not (race["armed"] and body.get("revision")==race["revision"] and body.get("workspace_projects")):
                return
            if race["skip"]:
                race["skip"]-=1
                return
            race["armed"]=False
            race["arrived"].set()
            assert race["release"].wait(timeout=8),"did not release captured Policy request"
        proxy_hook=pause_shared_proof if args.iam_cross_project_pending_revoke else None
        with c.serve(args.bin_dir,db,creds,args.out,fixture_password=password,
                     policy_proxy=lambda upstream:c.trace_policy_http(upstream,traced,version_proof=True,before_forward=proxy_hook,
                         listen_backlog=128 if any(os.environ.get(key) for key in ("ACLOUD_TEST_SPARSE_GRANT_MIXED_RATE",
                             "ACLOUD_TEST_SPARSE_GRANT_UPDATE_ROUNDS")) else None)) as (ports,unavailable):
            iam,account,dns,kube,pdp=[ports[x] for x in ("iam","account","dns","kubernetes","policy")]
            def login(username,pw):
                d,h=c.expect(c.request(iam,"/api/login",method="POST",payload={"username":username,"password":pw}),{200},"fixture login")
                assert d["authenticated"]
                return h["set-cookie"].split(";",1)[0]
            admin=login("admin",password)
            def change(payload,*,account_api=False,wait=True):
                revision=c.expect(c.request(iam,"/api/session",cookie=admin),{200},"current revision")[0]["revision"]
                route="/api/account/changes" if account_api else "/api/scoped/changes"
                d,_=c.expect(c.request(account if account_api else iam,route,method="POST",cookie=admin,
                    intent="account-admin" if account_api else None,payload={"change":payload,"expected_revision":revision}),{201},payload["kind"])
                assert d["revision"]==revision+1
                if wait: c.wait_policy_revision(pdp,d["revision"])
                return d
            if args.account_detail_policy:
                check_account_detail_policy(c,db,account,login,change,traced,unavailable,args.policies)
                return
            for code in ("release-rollover","release-neighbor"):
                change({"kind":"project","account":"a/default","code":code,"name":code})
            scope,peer="a/default/release-rollover","a/default/release-neighbor"
            user,pw="rollover-reader",secrets.token_urlsafe(24)
            identity=change({"kind":"user","username":user,"name":"Rollover Reader","password":pw},account_api=True)["id"]
            change({"kind":"add_member","scope":scope,"username":user})
            change({"kind":"grant","scope":"system","role":"system/personal-self-service","subject_kind":"user","subject":identity})
            sides={
                "dns":(dns,"/api/dns/zones","dns:ListZones","system/dns-reader","dns-mutation"),
                "kube":(kube,"/api/kubernetes/clusters","kubernetes:ListClusters","system/kubernetes-reader","cluster-mutation"),
            }
            if args.fixed_role_freshness:
                check_fixed_role_freshness(c,db,iam,scope,peer,user,identity,pw,login,change,traced,unavailable,args.policies)
                return
            if args.iam_audit_freshness:
                check_iam_audit_freshness(c,iam,scope,peer,user,identity,pw,login,change,traced,unavailable,args.policies)
                return
            if args.entry_freshness:
                check_entry_freshness(c,iam,dns,scope,admin,user,identity,pw,login,change,traced,unavailable,args.policies)
                return
            rows=16
            expected={}
            for tag,(port,route,_,role,intent) in sides.items():
                change({"kind":"grant","scope":scope,"role":role,"subject_kind":"user","subject":identity})
                expected[tag]=set()
                for idx in range(rows):
                    name=f"rollover-{idx:02}.test" if tag=="dns" else f"Rollover cluster {idx:02}"
                    d,_=c.expect(c.request(port,route+"?"+urlencode({"scope":scope}),method="POST",cookie=admin,intent=intent,
                                          payload={"name":name}),{201},"fixture resource")
                    expected[tag].add(d["id"])
            def document(effect):
                return json.dumps({"Version":"2012-10-17","Statement":[{"Effect":effect,"Action":[
                    "dns:ListZones","kubernetes:ListClusters","iam:ListGroups"],"Resource":"*"}]})
            n="Product revision gate"
            p=change({"kind":"policy","scope":scope,"name":n,"document_json":document("Allow")})["id"]
            role=change({"kind":"role","scope":scope,"name":n,"policies":[p]})["id"]
            change({"kind":"grant","scope":scope,"role":role,"subject_kind":"user","subject":identity})
            reader=login(user,pw)
            if args.iam_cross_project_grants or sparse:
                check_cross_project_grants(c,iam,scope,peer,reader,user,identity,traced,change,unavailable,args.policies,
                                           sparse,race if proxy_hook else None,lambda revision:c.wait_policy_revision(pdp,revision))
                return
            if args.iam_related_lists or args.iam_related_baseline or args.iam_grant_page or args.iam_grant_baseline:
                check_iam_related_lists(c,iam,scope,peer,admin,reader,identity,traced,change,unavailable,args.policies,
                                        args.iam_related_baseline or args.iam_grant_baseline,args.iam_grant_page or args.iam_grant_baseline)
                return
            if args.kube_dense_inventory or args.kube_inventory_selector_benchmark or args.kube_inventory_role_revocation or args.kube_inventory_group_revocation or args.product_group_revocation:
                cluster=sorted(expected["kube"])[0]
                kube_role=sides["kube"][3]
                check_kube_inventory(c,db,creds,ports,scope,peer,cluster,kube_role,
                                     reader,traced,change,p,n,args.policies,unavailable)
                check_dense_inventory(c,db,creds,kube,scope,cluster,kube_role,reader,identity,user,traced,change,unavailable,args.policies,
                                      benchmark=args.kube_inventory_selector_benchmark,
                                      product_fixture=(iam,dns,peer,admin) if args.product_group_revocation else None,
                                      role_revocation=("group" if args.kube_inventory_group_revocation or args.product_group_revocation else
                                                       "direct" if args.kube_inventory_role_revocation else None))
                return
            if args.kube_inventory:
                cluster=sorted(expected["kube"])[0]
                kube_role=sides["kube"][3]
                check_kube_inventory(c,db,creds,ports,scope,peer,cluster,kube_role,
                                     reader,traced,change,p,n,args.policies,unavailable)
                check_kube_inventory_account(c,db,creds,kube,scope,cluster,kube_role,reader,identity,user,traced,change,unavailable)
                check_kube_whole_account(c,db,creds,kube,scope,cluster,kube_role,reader,admin,identity,traced,change,unavailable)
                return
            if args.dns_list_contract:
                check_dns_list_contract(c,dns,peer,admin,reader,user,identity,traced,change,args.policies)
                return
            if args.dns_records:
                check_dns_records(c,sides,scope,peer,admin,reader,traced,change,p,n,args.policies,unavailable)
                return
            def read(tag,select,limit,target=scope,after=None):
                port,route,action,active,_=sides[tag]
                params={"scope":target,"limit":limit}
                if select: params["role"]=active
                if after is not None: params["after"]=after
                return tag,select,limit,c.request(port,route+"?"+urlencode(params),cookie=reader)
            group_name="Independent group directory reader"
            group_policy=change({"kind":"policy","scope":scope,"name":group_name,"document_json":json.dumps({
                "Version":"2012-10-17","Statement":[{"Effect":"Allow","Action":"iam:ListGroups","Resource":"*"}]})})["id"]
            group_role=change({"kind":"role","scope":scope,"name":group_name,"policies":[group_policy]})["id"]
            change({"kind":"grant","scope":scope,"role":group_role,"subject_kind":"user","subject":identity})
            groups=set()
            for idx in range(4):
                label=f"role-rollover-group-{idx}"
                groups.add(change({"kind":"group","scope":scope,"name":label,"code":label})["id"])

            def read_groups(selected,limit,after=None):
                payload={"scope":scope,"project_only":True,"limit":limit}
                if selected: payload["active_role"]={"account":"a/default","role":group_role}
                if after is not None: payload["cursor"]=after
                return c.request(iam,"/api/scoped/groups-page",method="POST",cookie=reader,payload=payload)

            group_pages={}
            for selected in (False,True):
                full,_=c.expect(read_groups(selected,4),{200},"IAM group baseline")
                first,_=c.expect(read_groups(selected,2),{200},"IAM group old cursor")
                ids=[row["id"] for row in full["items"]]
                assert len(ids)==4 and set(ids)==groups and full["next_cursor"] is None
                assert [row["id"] for row in first["items"]]==ids[:2] and first["next_cursor"]
                group_pages[selected]=(ids,first["next_cursor"])

            def group_job(selected,limit):
                ids,after=group_pages[selected]
                return "iam",selected,limit,read_groups(selected,limit,after if limit==4 else None)

            def list_job(job):
                tag,selected,limit=job
                return group_job(selected,limit) if tag=="iam" else read(tag,selected,limit)

            jobs=[(tag,role,limit) for tag in (*sides,"iam") for role in (False,True)
                  for limit in ((2,4) if tag=="iam" else (1,16))]
            policy_requests=0
            checks_by_action={action:set() for action in ("iam:ListGroups",*(fields[2] for fields in sides.values()))}
            def count_list_checks(action,actions,selected=None):
                # One project collection; selected roles can add a second
                # basis, never one check per item in the SQL page.
                expected_actions={action}
                cap=1 if selected is False else 2
                assert set(actions)==expected_actions and all(1<=actions.count(a)<=cap for a in expected_actions),actions
                checks_by_action[action].add(len(actions))
            with ThreadPoolExecutor(max_workers=8) as pool:
                for effect in ("Deny","Allow")*4:
                    # Acknowledge the mutation, then immediately hit all three products
                    # with the same cookies: don't wait for /ready or retry reads.
                    result=change({"kind":"edit_policy","policy":p,"name":n,"description":"","document_json":document(effect)},wait=False)
                    start=len(traced)
                    batch=list(pool.map(list_job,jobs))
                    rpcs=traced[start:]
                    assert len(rpcs)==len(jobs),(effect,len(rpcs),rpcs)
                    kinds={action:0 for action in checks_by_action}
                    for status,actions,_,requested,evaluated,exact_fingerprint in rpcs:
                        assert status==200 and requested==evaluated==result["revision"] and exact_fingerprint, (effect,rpcs)
                        keys=kinds.keys() & set(actions)
                        assert len(keys)==1,actions
                        action,=keys
                        kinds[action]+=1
                        count_list_checks(action,actions)
                    assert kinds==dict.fromkeys(kinds,4),kinds
                    for tag,select,limit,(status,body,_) in batch:
                        expected_status=403 if tag in ("iam","dns") and effect=="Deny" else 200
                        assert status==expected_status,(tag,select,limit,effect,status,body)
                        if effect=="Allow":
                            found=[x["id"] for x in body["items"]]
                            if tag=="iam":
                                ids,_=group_pages[select]
                                assert found==(ids[:2] if limit==2 else ids[2:]),(select,limit,found)
                                assert body["revision"]==result["revision"]
                            else:
                                assert len(found)==len(set(found))==limit and set(found)<=expected[tag]
                                if tag=="kube": assert body["revision"]==result["revision"]
                        elif tag=="kube":
                            assert body["items"]==[] and body["next_cursor"] is None
                            assert body["revision"]==result["revision"]
                        else:
                            assert not isinstance(body,dict) or not ({"items","next_after","next_cursor"} & body.keys())
                    policy_requests+=len(rpcs)
            for tag in sides:
                answer=read(tag,True,16,peer)[-1]
                assert answer[0]==403 and (not isinstance(answer[1],dict) or "items" not in answer[1]),answer[:2]
            def stop_and_restore_policy():
                with unavailable("policy"):
                    for tag in sides:
                        status,data,_=read(tag,True,16)[-1]
                        assert status==503 and (not isinstance(data,dict) or "items" not in data),(tag,status,data)
                for tag in sides:
                    status,data,_=read(tag,True,16)[-1]
                    assert status==200 and {row["id"] for row in data["items"]}==expected[tag],(tag,status,data)

            if args.partial_after_restore:
                stop_and_restore_policy()
            def page(tag,limit,after=None,selected=True,revision=None):
                start=len(traced)
                data,_=c.expect(read(tag,selected,limit,after=after)[-1],{200},"filtered product page")
                calls=traced[start:]
                assert len(calls)==1,(tag,calls)
                status,actions,_,requested,evaluated,exact=calls[0]
                assert status==200,(tag,calls)
                count_list_checks(sides[tag][2],actions,selected)
                assert type(requested) is int and requested==evaluated and exact,(tag,calls)
                if revision is not None: assert requested==revision,(tag,revision,calls)
                if tag=="kube": assert data["revision"]==requested
                return data

            def cursor(tag,data):
                return data["next_after" if tag=="dns" else "next_cursor"]

            source={tag:page(tag,rows)["items"] for tag in sides}
            assert {tag:{row["id"] for row in items} for tag,items in source.items()}==expected
            # Hide resources at the beginning, across a page boundary, and
            # at the end. The cursor issued before the change will be denied.
            positions=(0,4,5,15)
            targets={tag:{items[i]["id"] for i in positions} for tag,items in source.items()}
            refs={tag:[row["arn"] if tag=="dns" else "arn:acloud:kubernetes:::cluster/"+row["id"]
                      for row in items if row["id"] in targets[tag]] for tag,items in source.items()}
            old_cursors={tag:cursor(tag,page(tag,5)) for tag in sides}
            assert all(old_cursors.values())
            partial_pages=0
            for suppress in (True,False,True,False):
                partial=(json.dumps({"Version":"2012-10-17","Statement":[
                    {"Effect":"Deny","Action":fields[2],"Resource":refs[tag]} for tag,fields in sides.items()
                ]}) if suppress else document("Allow"))
                result=change({"kind":"edit_policy","policy":p,"name":n,"description":"","document_json":partial},wait=False)
                revision=result["revision"]
                for tag in sides:
                    wanted=[row["id"] for row in source[tag] if not suppress or row["id"] not in targets[tag]]
                    for selected,limit in ((True,5),(False,1)):
                        after,seen=None,[]
                        for _ in range(rows+1):
                            data=page(tag,limit,after,selected,revision)
                            partial_pages+=1
                            found=[row["id"] for row in data["items"]]
                            assert len(found)==len(set(found)) and len(found)<=limit
                            seen.extend(found)
                            after=cursor(tag,data)
                            if after is None: break
                            assert len(found)==limit
                        assert after is None and seen==wanted,(tag,selected,suppress,seen,wanted)
                    data=page(tag,5,old_cursors[tag],revision=revision)
                    partial_pages+=1
                    want_after=[row["id"] for row in source[tag][5:]
                                if not suppress or row["id"] not in targets[tag]][:5]
                    assert [row["id"] for row in data["items"]]==want_after,(tag,suppress,want_after,data["items"])

            if not args.partial_after_restore:
                stop_and_restore_policy()
            print(json.dumps({"policies":args.policies,"product_lists_witnessed":len(jobs)*8,"policy_requests_for_lists":policy_requests,
                "same_session_updates":8,"outage_fail_closed":True,"selected_and_unselected":True,"scope_isolation":True,
                "partial_pages":partial_pages,"partial_page_policy_requests":partial_pages,"partial_updates":4,
                "old_cursor_refilters_exact_version":True,"partial_after_restore":args.partial_after_restore,
                "policy_checks_per_request":{action:sorted(counts) for action,counts in checks_by_action.items()}},sort_keys=True))


def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--bin-dir", type=Path, required=True)
    parser.add_argument("--out", type=Path, required=True, help="new output directory for local evidence")
    parser.add_argument("--policies", type=int, default=512, choices=(512, 120000))
    scenario=parser.add_mutually_exclusive_group()
    scenario.add_argument("--fixed-role-freshness", action="store_true",
                          help="verify old chooser cursors and confirmations across committed Policy changes")
    scenario.add_argument("--iam-audit-freshness", action="store_true",
                          help="verify grant and role-policy audit continuations at the current Policy revision")
    scenario.add_argument("--entry-freshness", action="store_true",
                          help="verify concurrent IAM entry and DNS profile/list refresh after Policy changes")
    scenario.add_argument("--account-detail-policy", action="store_true",
                          help="verify Account users page freshness, scoped listing, and request budgets")
    scenario.add_argument("--iam-cross-project-pending-revoke", action="store_true", help="verify an in-flight grant page fails closed after a new Policy revision")
    scenario.add_argument("--iam-cross-project-sparse", type=int, choices=(64,128), help="benchmark sparse grant visibility across project windows")
    scenario.add_argument("--iam-cross-project-grants", action="store_true", help="count account admission and child grant Policy requests")
    scenario.add_argument("--iam-grant-page", action="store_true", help="also exercise exact subject role grant pages")
    scenario.add_argument("--iam-grant-baseline", action="store_true", help="measure previous 3-request selected-role grant pages")
    scenario.add_argument("--iam-related-lists", action="store_true", help="verify parent and list rights in one Policy request")
    scenario.add_argument("--iam-related-baseline", action="store_true", help="measure the previous two-request selected role behavior")
    scenario.add_argument("--kube-dense-inventory", action="store_true", help="verify compact Policy domains in a dense Kubernetes account")
    scenario.add_argument("--kube-inventory-role-revocation", action="store_true",
                          help="verify old cursors after revoking and restoring a broad Kubernetes role")
    scenario.add_argument("--kube-inventory-group-revocation", action="store_true",
                          help="verify old cursors after removing and restoring a Kubernetes role through group membership")
    scenario.add_argument("--product-group-revocation", action="store_true",
                          help="verify concurrent IAM, DNS and Kubernetes lists after group membership revocation")
    scenario.add_argument("--kube-inventory-selector-benchmark", choices=("ordinary","complex"),
                          help="time dense authorized lists with simple or multi-ARN Policy selectors")
    scenario.add_argument("--kube-inventory", action="store_true", help="verify Kubernetes node and Pod list authorization")
    scenario.add_argument("--dns-list-contract", action="store_true",
                          help="verify DNS collection permission and single-zone Deny across pages")
    scenario.add_argument("--dns-records", action="store_true",
                          help="verify DNS record pagination, parent authorization and zone label visibility")
    scenario.add_argument("--partial-after-restore", action="store_true",
                        help="run partial edits immediately after restarting Policy (strict cold-path diagnostic)")
    parser.add_argument("--mysql-image", help="use a disposable MySQL container instead of local binaries")
    parser.add_argument("--mysqld", default=os.environ.get("ACLOUD_REVIEW_MYSQLD") or shutil.which("mysqld"))
    parser.add_argument("--mysql", default=os.environ.get("ACLOUD_REVIEW_MYSQL") or shutil.which("mysql"))
    args=parser.parse_args()
    args.bin_dir, args.out=args.bin_dir.resolve(),args.out.resolve()
    for component in ("iam-api","iam-policy","dns-server"):
        if not os.access(args.bin_dir / ("acloud-"+component), os.X_OK):
            parser.error(f"build acloud-{component} first")
    if not (args.mysql_image or (args.mysql and args.mysqld)):
        parser.error("install MySQL 8.4 or pass --mysql-image=mysql:8.4")
    if args.out.exists():
        parser.error("--out must be a new directory")
    args.out.mkdir(parents=True)
    run(args)


if __name__ == "__main__":
    main()
