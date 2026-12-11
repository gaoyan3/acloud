#!/usr/bin/env python3
"""Exercise both Policy HTTP servers and their redacted JSON access logs."""
import contextlib
import hashlib
import copy
import http.client
import http.server
import json
import os
import secrets
import socket
import subprocess
import sys
import tempfile
import threading
import time
from pathlib import Path

binary = Path(sys.argv[1]).resolve()
fixtures = Path(__file__).resolve().parents[1] / "server/acloud-iam/core/examples"
default = json.loads((fixtures / "trusted-check.json").read_text())
registry = json.loads((fixtures / "initial.jsonl").read_text().splitlines()[0])
revision = registry["revision"]
check_token, sync_token = (secrets.token_hex(24) for _ in range(2))
private_resource = "arn:jaco:docs:::bucket/private-resource-marker"
private_query = "private-query-marker"
private_body = "private-body-marker"
policies = {
    "alice": json.dumps({
        "Version": "2012-10-17",
        "Statement": [
            {"Effect": "Allow", "Action": "docs:Get", "Resource": default["checks"][0]["resource"]},
            {"Effect": "Deny", "Action": "docs:Get", "Resource": private_resource},
        ],
    }),
}
bundle = json.dumps({"revision": revision, "registry": registry, "policies": policies}).encode()
fingerprint = hashlib.sha256(bundle).hexdigest()


class Control(http.server.BaseHTTPRequestHandler):
    def log_message(self, *_args):
        pass

    def do_GET(self):
        assert self.headers.get("Authorization") == "Bearer " + sync_token
        if self.path == "/internal/policy/bundle/0":
            self.send_response(200)
            self.send_header("Content-Length", str(len(bundle)))
            self.end_headers()
            self.wfile.write(bundle)
        elif modes := getattr(self.server, "sync_modes", None):
            assert self.path == f"/internal/policy/bundle/{revision}?fingerprint={fingerprint}"
            mode = modes.pop(0)
            if mode == "before_headers":
                self.close_connection = True
                return
            if mode == "http_error":
                self.send_response(401)
                data = private_body.encode()
            elif mode == "truncated":
                self.send_response(200)
                data = b"incomplete"
            else:
                self.send_response(200)
                candidate = json.loads(bundle)
                if mode == "invalid":
                    candidate["policies"]["alice"] = private_body
                elif mode == "regressed":
                    candidate["revision"] -= 1
                else:
                    assert mode == "recovery"
                    self.server.recovery_pending.set()
                    assert self.server.recovery_allowed.wait(timeout=8)
                    candidate["revision"] += 1
                data = json.dumps(candidate).encode()
            self.send_header("Content-Length", str(len(data) + (100 if mode == "truncated" else 0)))
            self.end_headers()
            self.wfile.write(data)
        else:
            # Avoid a spin and mirror the production server's long poll.
            time.sleep(0.05)
            self.send_response(204)
            self.end_headers()


def address():
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        return sock.getsockname()[1]


def call(port, path, data=None, token=None, extra=None):
    conn = http.client.HTTPConnection("127.0.0.1", port, timeout=5)
    try:
        headers = {} if token is None else {"Authorization": "Bearer " + token}
        headers.update(extra or {})
        if data is not None:
            headers["Content-Type"] = "application/json"
        conn.request("GET" if data is None else "POST", path, data, headers)
        response = conn.getresponse()
        return response.status, response.read()
    finally:
        conn.close()


def until(callable_):
    deadline = time.monotonic() + 10
    while time.monotonic() < deadline:
        try:
            result = callable_()
            if result:
                return result
        except (OSError, http.client.HTTPException):
            pass
        time.sleep(0.05)
    raise AssertionError("Policy readiness or access-log deadline")


def start(stack, args, env, path):
    output = stack.enter_context(path.open("wb"))
    child = subprocess.Popen([str(binary), *map(str, args)], env={**os.environ, **env},
                             stderr=output, stdout=subprocess.DEVNULL)
    def stop():
        if child.poll() is None:
            child.terminate()
            try:
                child.wait(timeout=3)
            except subprocess.TimeoutExpired:
                child.kill()
                child.wait()
    stack.callback(stop)


def logs(path):
    records = []
    for line in path.read_text().splitlines():
        try:
            entry = json.loads(line)
        except ValueError:
            continue
        if entry.get("service") == "acloud-iam-policy" and "route" in entry:
            assert {"method", "route", "status", "duration_us"} <= entry.keys()
            assert isinstance(entry["duration_us"], int) and entry["duration_us"] >= 0
            records.append(entry)
    return records


def assert_redacted(path, detailed=False):
    log = path.read_text()
    private_fields = (private_query, private_body, check_token, sync_token, fingerprint, "private-attribute-marker")
    if not detailed:
        private_fields += (private_resource, default["caller"]["id"], default["checks"][0]["resource"])
    for private in private_fields:
        assert private not in log, "Private input leaked into an access log"
    assert not any(log["route"] == "/ready" and log["status"] == 200 for log in logs(path))


with tempfile.TemporaryDirectory() as tmp, contextlib.ExitStack() as stack:
    tmp = Path(tmp)
    control = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Control)
    stack.callback(control.server_close)
    threading.Thread(target=control.serve_forever, daemon=True).start()
    stack.callback(control.shutdown)
    scoped = address()
    scoped_log = tmp / "scoped.log"
    start(stack, ["scoped-policy", f"127.0.0.1:{scoped}",
                  f"http://127.0.0.1:{control.server_port}", tmp / "cache.sqlite"],
          {"ACLOUD_SCOPED_SYNC_TOKEN": sync_token, "ACLOUD_SCOPED_CHECK_TOKEN": check_token}, scoped_log)
    until(lambda: call(scoped, "/ready")[0] == 200)
    evaluate = "/v1/scoped/evaluate"
    assert call(scoped, evaluate, b"{}", extra={"X-ACloud-Policy-Requester": "forged-actor-marker"})[0] == 401
    assert call(scoped, evaluate, private_body.encode(), check_token)[0] == 400
    assert call(scoped, f"/{private_body}?x={private_query}")[0] == 404
    explicit = copy.deepcopy(default)
    explicit["checks"][0]["resource"] = private_resource
    implicit = copy.deepcopy(default)
    implicit["checks"][0]["resource"] = "arn:jaco:docs:::bucket/no-match"
    default["checks"][0].setdefault("attributes", {})["test:secret"] = ["private-attribute-marker"]
    checks = {"revision": revision, "fingerprint": fingerprint, "checks": [default, explicit, implicit]}
    hints = {"X-ACloud-Policy-Caller-Service": "acloud-iam-server",
             "X-ACloud-Policy-Requester": "synthetic-viewer",
             "X-ACloud-Policy-Entry-Service": "acloud-dns-server",
             "X-ACloud-Policy-Requester-Username": "viewer",
             "X-ACloud-Policy-Selected-Role": "a/demo/role-a",
             "X-ACloud-Policy-Bases": "aas"}
    status, body = call(scoped, evaluate, json.dumps(checks).encode(), check_token, hints)
    assert status == 200 and json.loads(body)["decisions"] == ["allow", "explicit_deny", "implicit_deny"], body
    verdict = until(lambda: next((e for e in logs(scoped_log) if e["route"] == evaluate and e["status"] == 200), None))
    assert verdict["revision"] == revision
    def rows_for(event):
        rows = []
        for line in scoped_log.read_text().splitlines():
            if not line.startswith("{"):
                continue
            try:
                row = json.loads(line)
            except ValueError:
                continue
            if row.get("event") == "policy_decision" and row["policy_request_id"] == event["policy_request_id"]:
                rows.append(row)
        return rows if len(rows) == 3 else None
    rows = until(lambda: rows_for(verdict))
    assert [row["decision"] for row in rows] == ["allow", "explicit_deny", "implicit_deny"]
    assert [row["resource"] for row in rows] == [q["checks"][0]["resource"] for q in checks["checks"]]
    assert [row["policy_basis"] for row in rows] == ["all_roles", "all_roles", "selected_role"]
    for row in rows:
        assert row["caller_service"] == "acloud-iam-server"
        assert row["target_service"] == "docs" and row["entry_service"] == "acloud-dns-server"
        assert row["requester"] == "synthetic-viewer" and row["username"] == "viewer"
        assert row["principal"] == default["caller"]["id"]
        assert row["action"] == "docs:Get" and row["selected_role"] == "a/demo/role-a"
        assert row["revision"] == revision and row["outcome"] == "evaluated"
    assert "forged-actor-marker" not in scoped_log.read_text()
    assert [verdict[k] for k in ("allow", "explicit_deny", "implicit_deny", "indeterminate")] == [1, 1, 1, 0]
    outdated = {**checks, "revision": revision - 1}
    assert call(scoped, evaluate, json.dumps(outdated).encode(), check_token)[0] == 503
    stale = until(lambda: next((e for e in logs(scoped_log) if e["route"] == evaluate and e["status"] == 503), None))
    assert stale["revision"] == revision and stale["allow"] == 0
    assert stale["policy_failure_reason"] == "snapshot_ahead" and stale["requested_revision"] == revision - 1
    stale_rows = until(lambda: rows_for(stale))
    assert all(row["outcome"] == "not_evaluated" and row["decision"] is None and
               row["requested_revision"] == revision - 1 and row["selected_role"] is None for row in stale_rows)
    access = [e for e in logs(scoped_log) if e["route"] == evaluate]
    assert sorted(e["status"] for e in access) == [200, 400, 401, 503], access
    assert all("revision" not in e and "allow" not in e for e in access if e["status"] in (400, 401))
    assert sum(e["status"] == 404 and e["route"] == "unmatched" for e in logs(scoped_log)) == 1
    assert_redacted(scoped_log, detailed=True)

    quiet_edge = address()
    quiet_log = tmp / "scoped-summary-only.log"
    start(stack, ["scoped-policy", f"127.0.0.1:{quiet_edge}",
                  f"http://127.0.0.1:{control.server_port}", tmp / "cache-summary.sqlite"],
          {"ACLOUD_SCOPED_SYNC_TOKEN": sync_token, "ACLOUD_SCOPED_CHECK_TOKEN": check_token,
           "ACLOUD_POLICY_DECISION_LOG": "0"}, quiet_log)
    until(lambda: call(quiet_edge, "/ready")[0] == 200)
    status, body = call(quiet_edge, evaluate, json.dumps(checks).encode(), check_token, hints)
    assert status == 200 and json.loads(body)["decisions"] == ["allow", "explicit_deny", "implicit_deny"]
    quiet = until(lambda: next((e for e in logs(quiet_log) if e["route"] == evaluate), None))
    assert "policy_request_id" not in quiet and "policy_decision" not in quiet_log.read_text()
    alternate_fingerprint = hashlib.sha256(bundle + b" ").hexdigest()
    for changes, reason in [
        ({"fingerprint": alternate_fingerprint}, "snapshot_fingerprint_mismatch"),
        ({"revision": revision + 1}, "snapshot_behind"),
    ]:
        request = {**checks, **changes}
        status, body = call(quiet_edge, evaluate, json.dumps(request).encode(), check_token, hints)
        assert (status, body) == (503, b"")
        failure = until(lambda: next((e for e in logs(quiet_log)
                                      if e.get("policy_failure_reason") == reason), None))
        assert failure["route"] == evaluate and failure["status"] == 503
        assert failure["revision"] == revision and failure["requested_revision"] == request["revision"]
        assert failure["allow"] == 0 and "policy_request_id" not in failure
    assert "policy_decision" not in quiet_log.read_text() and alternate_fingerprint not in quiet_log.read_text()
    assert_redacted(quiet_log)

    sync_control = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Control)
    sync_control.sync_modes = ["http_error", "truncated", "invalid", "regressed", "before_headers", "recovery"]
    sync_control.recovery_pending = threading.Event()
    sync_control.recovery_allowed = threading.Event()
    stack.callback(sync_control.server_close)
    threading.Thread(target=sync_control.serve_forever, daemon=True).start()
    stack.callback(sync_control.shutdown)
    sync_edge = address()
    sync_log = tmp / "scoped-sync.log"
    start(stack, ["scoped-policy", f"127.0.0.1:{sync_edge}",
                  f"http://127.0.0.1:{sync_control.server_port}", tmp / "cache-sync.sqlite"],
          {"ACLOUD_SCOPED_SYNC_TOKEN": sync_token, "ACLOUD_SCOPED_CHECK_TOKEN": check_token,
           "ACLOUD_POLICY_DECISION_LOG": "0"}, sync_log)

    def active_revision():
        code, data = call(sync_edge, "/ready")
        return json.loads(data)["revision"] if code == 200 else None

    until(lambda: active_revision() == revision)
    assert sync_control.recovery_pending.wait(timeout=8)
    assert active_revision() == revision
    assert call(sync_edge, evaluate, json.dumps(checks).encode(), check_token)[0] == 200
    sync_control.recovery_allowed.set()
    until(lambda: active_revision() == revision + 1)
    recovered = json.loads(bundle)
    recovered["revision"] += 1
    after = {**checks, "revision": revision + 1,
             "fingerprint": hashlib.sha256(json.dumps(recovered).encode()).hexdigest()}
    status, data = call(sync_edge, evaluate, json.dumps(after).encode(), check_token)
    assert status == 200 and json.loads(data)["decisions"] == ["allow", "explicit_deny", "implicit_deny"]

    sync_failures = [json.loads(line) for line in sync_log.read_text().splitlines() if line.startswith("{")]
    sync_failures = [event for event in sync_failures if event["event"] == "policy_sync"]
    assert [(event["phase"], event["reason"], event["http_status"]) for event in sync_failures] == [
        ("headers", "upstream_http_error", 401),
        ("body", "io_error", None),
        ("validate", "invalid_snapshot", None),
        ("validate", "revision_regressed", None),
        ("request", "io_error", None),
    ], sync_failures
    assert all(event["active_revision"] == revision and event["status"] == "unavailable" for event in sync_failures)
    assert all(set(event) == {"event", "service", "status", "phase", "reason", "http_status", "active_revision"}
               for event in sync_failures)
    assert after["fingerprint"] not in sync_log.read_text() and "/internal/policy/bundle/" not in sync_log.read_text()
    assert_redacted(sync_log)

    legacy = address()
    legacy_log = tmp / "legacy.log"
    start(stack, ["iam-serve", fixtures / "initial.jsonl", f"127.0.0.1:{legacy}"],
          {"IAM_CHECK_TOKEN": check_token}, legacy_log)
    until(lambda: call(legacy, "/ready")[0] == 200)
    route = "/v1/iam/check"
    status, _ = call(legacy, route + "?x=" + private_query, json.dumps(default).encode(), check_token)
    assert status == 200
    entry = until(lambda: next((e for e in logs(legacy_log) if e["route"] == route and e["status"] == 200), None))
    assert entry["revision"] == revision and entry["allow"] == 1, entry
    assert_redacted(legacy_log)

print("Scoped and legacy Policy logs: service, identity, role, ARN, verdict, revision and fingerprint mismatch reasons, redaction, summary-only opt-out, health silence and sync failure/recovery passed")
