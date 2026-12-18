#!/usr/bin/env python3
"""Real loopback regression for the read-only workspace role picker."""
import argparse
from concurrent.futures import ThreadPoolExecutor
from contextlib import contextmanager
import http.client
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from importlib.util import module_from_spec, spec_from_file_location
import json
from pathlib import Path
import secrets
import shutil
import threading

spec = spec_from_file_location("console_fixture", Path(__file__).with_name("four-service-console-local.py"))
console = module_from_spec(spec)
spec.loader.exec_module(console)
f = console.fixture
request, expect = console.request, console.expect
PAGE = "/api/scoped/workspace-roles-page"
ACTOR = "picker-race-reader"
HINT = "x-acloud-policy-active-revision"


class Relay:
    def __init__(self, baseline=False, *, trace_actor=ACTOR, include_projected_actions=True):
        self.admission_action = "iam:getrole" if baseline else "iam:getproject"
        self.trace_actor = trace_actor
        self.include_projected_actions = include_projected_actions
        self.pending = []
        self.trace = []
        self.lock = threading.Lock()

    def arm(self, *, skip, account_width=None):
        gate = {"skip": skip, "account_width": account_width, "arrived": threading.Event(), "release": threading.Event()}
        with self.lock:
            self.pending.append(gate)
        return gate

    @contextmanager
    def listen(self, upstream):
        relay = self

        class Handler(BaseHTTPRequestHandler):
            def log_message(self, *_args):
                pass

            def do_POST(self):
                assert self.path == "/v1/scoped/evaluate"
                raw = self.rfile.read(int(self.headers["Content-Length"]))
                doc = json.loads(raw)
                actor = self.headers.get("x-acloud-policy-requester-username") == relay.trace_actor
                actions = [q["action"] for q in doc["checks"]]
                admission = any(action.lower() == relay.admission_action for action in actions)
                gate = None
                if actor:
                    with relay.lock:
                        if relay.pending:
                            pending = relay.pending[0]
                            width = pending["account_width"]
                            matches = admission if width is None else (
                                doc.get("account_collections") and len(doc["checks"]) == width
                            )
                            if matches:
                                if pending["skip"]:
                                    pending["skip"] -= 1
                                else:
                                    gate = relay.pending.pop(0)
                    if gate:
                        gate["arrived"].set()
                        assert gate["release"].wait(2), "test failed to release loopback request"
                conn = http.client.HTTPConnection("127.0.0.1", upstream, timeout=4)
                try:
                    headers = {k: v for k, v in self.headers.items() if k.lower() not in {"host", "connection"}}
                    conn.request("POST", self.path, raw, headers)
                    upstream_response = conn.getresponse()
                    status, payload = upstream_response.status, upstream_response.read()
                    hint = upstream_response.getheader(HINT)
                    kind = upstream_response.getheader("content-type")
                except OSError:
                    # A real stopped edge, not a synthetic allow or revision response.
                    status, payload, hint, kind = 502, b"", None, None
                finally:
                    conn.close()
                if actor:
                    with relay.lock:
                        # Collection projection accepts input actions, but
                        # they are not ordinary named Policy decisions.
                        traced = [] if doc.get("account_collections") and not relay.include_projected_actions else actions
                        relay.trace.append((doc["revision"], traced, status, hint))
                self.send_response(status)
                if hint:
                    self.send_header(HINT, hint)
                if kind:
                    self.send_header("Content-Type", kind)
                self.send_header("Content-Length", str(len(payload)))
                self.end_headers()
                self.wfile.write(payload)

        with ThreadingHTTPServer(("127.0.0.1", 0), Handler) as server:
            thread = threading.Thread(target=server.serve_forever, daemon=True)
            thread.start()
            try:
                yield f"http://127.0.0.1:{server.server_port}"
            finally:
                server.shutdown()
                thread.join()


def run(ports, unavailable, password, relay, baseline):
    iam, policy = ports["iam"], ports["policy"]

    def login(username, pw):
        _, headers = expect(request(iam, "/api/login", method="POST",
                           payload={"username": username, "password": pw}), {200}, "login")
        return headers["set-cookie"].split(";", 1)[0]

    admin = login("admin", password)

    def change(value, account_api=False):
        doc, _ = expect(request(iam, "/api/session", cookie=admin), {200}, "revision")
        target = ports["account"] if account_api else iam
        route = "/api/account/changes" if account_api else "/api/scoped/changes"
        saved, _ = expect(request(target, route, method="POST", cookie=admin,
                                   intent="account-admin" if account_api else None,
                                   payload={"change": value, "expected_revision": doc["revision"]}),
                          {201}, value["kind"])
        console.wait_policy_revision(policy, saved["revision"])
        return saved

    account, project = "a/picker-race", "a/picker-race/work"
    change({"kind": "account", "code": "picker-race", "name": "Picker race", "owner_user": "admin"})
    change({"kind": "project", "account": account, "code": "work", "name": "Work"})
    pw = secrets.token_urlsafe(24)
    change({"kind": "user", "username": ACTOR, "name": "Picker reader", "password": pw}, True)
    own_policy = change({"kind": "policy", "scope": "system", "name": "Picker personal entry",
                         "document_json": json.dumps({"Version":"2012-10-17","Statement":[{
                             "Effect":"Allow","Action":["iam:GetOwnSession","iam:ListOwnWorkspaces"],
                             "Resource":"arn:acloud:iam:::user/*",
                         }]})})["id"]
    own_role = change({"kind":"role","scope":"system","name":"Picker personal entry",
                       "policies":[own_policy]})["id"]
    change({"kind":"grant","scope":"system","subject_kind":"user","subject":ACTOR,"role":own_role})
    change({"kind": "add_member", "scope": project, "username": ACTOR})
    roles = []
    for suffix in "abc":
        role = change({"kind": "role", "scope": project, "id": f"pager-{suffix}", "name": f"pager-{suffix}"})["id"]
        roles.append(role)
        change({"kind": "grant", "scope": project, "subject_kind": "user", "subject": ACTOR, "role": role})
    allow = ["iam:GetProject", "iam:GetRole"]
    policy_id = change({"kind": "policy", "scope": project, "id": "picker-read", "name": "Picker read",
                        "document_json": json.dumps({"Version": "2012-10-17", "Statement": [
                            {"Effect": "Allow", "Action": allow, "Resource": "*"}]})})["id"]
    readrole = change({"kind": "role", "scope": project, "id": "picker-read", "name": "Picker read",
                       "policies": [policy_id]})["id"]
    change({"kind": "grant", "scope": project, "subject_kind": "user", "subject": ACTOR, "role": readrole})
    deny = change({"kind": "policy", "scope": project, "id": "block-picker", "name": "Block picker",
                   "document_json": json.dumps({"Version": "2012-10-17", "Statement": [
                       {"Effect": "Deny", "Action": ["iam:GetProject"], "Resource": "*"}]})})["id"]
    denyrole = change({"kind": "role", "scope": project, "id": "block-picker", "name": "Block picker",
                       "policies": [deny]})["id"]
    cookie = login(ACTOR, pw)
    q = {"account": account, "scope": project, "query": "pager-", "limit": 1, "selected_role": roles[0]}

    def page(**fields):
        return request(iam, PAGE, method="POST", payload=q | fields, cookie=cookie)

    def hit(mutation, *, second=None):
        first = relay.arm(skip=1 if baseline else 0)
        with ThreadPoolExecutor(max_workers=1) as pool:
            future = pool.submit(page)
            try:
                assert first["arrived"].wait(2), ("did not reach held admission check", relay.trace)
                if second:
                    follow = relay.arm(skip=0)
                rev = change(mutation)["revision"]
            finally:
                first["release"].set()
            if second:
                try:
                    assert follow["arrived"].wait(2), ("did not reach retry check", relay.trace)
                    change(second)
                finally:
                    follow["release"].set()
            return future.result(timeout=8), rev

    def binding(kind, role):
        return {"kind": kind, "scope": project, "subject_kind": "user", "subject": ACTOR, "role": role}

    offset = len(relay.trace)
    initial, _ = expect(page(), {200}, "initial role page")
    if not baseline:
        proof = [acts for _, acts, _, _ in relay.trace[offset:]]
        assert proof == [["iam:ListOwnWorkspaces"], ["iam:GetProject"]], relay.trace[offset:]
        offset = len(relay.trace)
        wide, _ = expect(page(limit=3), {200}, "all own role choices")
        assert [row["id"] for row in wide["items"]] == roles
        assert [acts for _, acts, _, _ in relay.trace[offset:]] == proof, relay.trace[offset:]
        print("Own role choice: 1 or 3 rows, exactly one own collection check and one workspace admission check.", flush=True)
    assert [x["id"] for x in initial["items"]] == [roles[0]]
    assert initial["selected_role"]["id"] == roles[0] and initial["next_cursor"]
    cursor2, _ = expect(page(cursor=initial["next_cursor"]), {200}, "initial page 2")
    assert cursor2["items"][0]["id"] == roles[1]
    offset = len(relay.trace)
    response, revision = hit(binding("revoke", roles[0]))
    snapshot = relay.trace[offset:]
    prior = "iam:getrole" if baseline else "iam:listownworkspaces"
    assert any(status == 200 and old < revision and any(a.lower() == prior for a in acts)
               for old, acts, status, _ in snapshot), snapshot
    if not baseline:
        assert all(a.lower()!="iam:getrole" for _,acts,_,_ in snapshot for a in acts), snapshot
    stale = [(old, hint) for old, _, status, hint in snapshot if status == 503]
    assert stale == [(revision - 1, None if baseline else str(revision))], snapshot
    if baseline:
        expect(response, {503}, "old implementation aborts pending picker")
    else:
        corrected, _ = expect(response, {200}, "retried picker")
        assert corrected == page()[1], (corrected, page()[1])
        assert corrected["revision"] == revision and corrected["selected_role"] is None
        assert [x["id"] for x in corrected["items"]] == [roles[1]]
        assert corrected["next_cursor"] != initial["next_cursor"]
        assert page(cursor=corrected["next_cursor"])[1]["items"][0]["id"] == roles[2]
        assert page(cursor=corrected["next_cursor"], query="different")[0] == 400

    if baseline:
        return {"overtaken_picker": response[0], "policy_conflicts": stale}
    change(binding("grant", roles[0]))
    denied, _ = hit(binding("grant", denyrole))
    expect(denied, {403}, "workspace deny remains deny after retry")
    expect(page(), {403}, "workspace deny is stable")
    change(binding("revoke", denyrole))
    offset = len(relay.trace)
    failed, _ = hit(binding("revoke", roles[0]), second=binding("revoke", roles[1]))
    expect(failed, {503}, "two successive publications exhaust one retry")
    assert sum(row[2] == 503 and row[3] is not None for row in relay.trace[offset:]) == 2
    offset = len(relay.trace)
    with unavailable("policy"):
        expect(page(), {503}, "ordinary Policy outage")
    assert len(relay.trace[offset:]) == 1 and relay.trace[offset][2:] == (502, None)
    resumed, _ = expect(page(), {200}, "Policy recovery")
    assert resumed["selected_role"] is None and [x["id"] for x in resumed["items"]] == [roles[2]]
    assert page(account="a/foreign")[0] == 403
    return {"overtaken_picker": response[0], "policy_conflicts": stale,
            "selected_role_and_cursor_rebuilt": True, "post_revoke_deny": denied[0],
            "second_overtake": failed[0], "outage_no_retry": True,
            "same_session_revocation": True, "wrong_account": 403}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--bin-dir", type=Path, required=True)
    parser.add_argument("--out", type=Path, required=True)
    parser.add_argument("--baseline", action="store_true")
    args = parser.parse_args()
    args.out.mkdir(parents=True, exist_ok=True)
    pw = secrets.token_urlsafe(24)
    relay = Relay(baseline=args.baseline)
    with f.servers(mysqld=shutil.which("mysqld"), mysql=shutil.which("mysql")) as db:
        users = f.bootstrap(db, admin_hash=f.fixture_argon2id(pw))
        with console.serve(args.bin_dir.resolve(), db, users, args.out, fixture_password=pw,
                           policy_proxy=relay.listen) as (ports, unavailable):
            result = run(ports, unavailable, pw, relay, args.baseline)
    (args.out / "result.json").write_text(json.dumps(result, indent=2) + "\n")
    print(json.dumps(result))


if __name__ == "__main__":
    main()
