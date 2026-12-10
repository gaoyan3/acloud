"""Disposable MySQL fit check for administrator Policy fleet pages."""
import json
import secrets
import urllib.error
import urllib.parse
import urllib.request


def verify(api, env, port, spawn, wait):
    nodes = [f"edge-{i:03}" for i in range(73)]
    admin, sync = secrets.token_hex(32), secrets.token_hex(32)
    cluster = "acloud-dev-1"
    settings = {**env, "POLICY_CLUSTER_ID": cluster, "POLICY_ADMIN_TOKEN": admin,
                "POLICY_SYNC_TOKEN": sync, "POLICY_TARGET_NODES": ",".join(nodes),
                "POLICY_CONTROL_NOTIFY": "poll"}
    spawn([str(api), "policy-control", f"127.0.0.1:{port}"], settings, label="fleet-control")
    base = f"http://127.0.0.1:{port}"
    def call(route, data=None, token=admin, want=200, **params):
        req = urllib.request.Request(base + route + ("?" + urllib.parse.urlencode(params) if params else ""),
            data=json.dumps(data).encode() if data is not None else None,
            headers={"Authorization": "Bearer " + token, "Content-Type": "application/json"})
        try:
            handle = urllib.request.urlopen(req, timeout=5)
        except urllib.error.HTTPError as e:
            handle = e
        with handle:
            if handle.code != want:
                raise AssertionError((route, handle.code, want, handle.read()))
            return json.load(handle) if want == 200 else None

    def ready():
        try:
            return call("/v1/head")
        except AssertionError as e:
            if e.args[0][1] == 503:
                raise OSError("fleet control not ready") from e
            raise
    head = wait(ready)["revision"]
    publish = call("/v1/changes", {"expected_revision": head, "operation_id": "paging-fixture",
        "changes": [{"op": "put", "id": "node-paging-fixture", "kind": "identity", "scope": "node-paging",
          "policy": {"Version": "2012-10-17", "Statement": [{"Action": "docs:Get", "Effect": "Allow",
                      "Resource": "arn:jaco:docs:::bucket/fleet-test"}]}}]})["revision"]
    for node in nodes[:21]:
        call("/v1/ack", {"cluster_id": cluster, "node_id": node, "revision": publish}, sync, 204)
    for node in nodes[14:33] + ["edge-external"]:
        call("/v1/node-status", {"cluster_id": cluster, "node_id": node, "revision": publish}, sync, 204)
    def gather(path, field):
        after = None
        found = []
        while True:
            options = {"limit": 20}
            if after:
                options["after"] = after
            page = call(path, **options)
            assert len(page[field]) <= 20
            if field == "targets":
                assert (page["target_count"], page["applied_count"], page["status"]) == (73, 21, "pending")
            found.extend(page[field])
            after = page["next_cursor"]
            if not after:
                return found
            assert after == found[-1]["node_id"]

    fleet = gather("/v1/nodes", "nodes")
    targets = gather(f"/v1/releases/{publish}", "targets")
    assert [node["node_id"] for node in fleet] == nodes + ["edge-external"]
    assert [node["node_id"] for node in targets] == nodes
    assert fleet[15]["last_ack_revision"] == publish and fleet[15]["last_reported_revision"] == publish
    assert fleet[-1]["last_ack_revision"] is None and fleet[-1]["last_reported_revision"] == publish
    assert len(call("/v1/nodes")["nodes"]) == 50
    call("/v1/nodes", want=400, limit=101)
    call(f"/v1/releases/{publish}", want=400, after="bad cursor")
    call("/v1/nodes", token=sync, want=401, limit=2)
    print("Policy fleet: 74 unique configured/observed/ack nodes, 73 release targets, SQL keyset, stable exact summary, admin token required")
