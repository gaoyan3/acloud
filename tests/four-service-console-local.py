#!/usr/bin/env python3
"""Run freshly built ACloud services and verify isolation and authorization locally.

Requires MySQL 8.4 client/server and argon2-cffi (or ACLOUD_TEST_ARGON_HASHER).
See four-service-isolation-local.py for MySQL environment overrides.
"""
import argparse
import hashlib
from contextlib import ExitStack, contextmanager
import http.client
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
import os
from pathlib import Path
import re
import secrets
import shutil
import sqlite3
import subprocess
import sys
import tempfile
import threading
import time
from urllib.parse import urlencode

from importlib.util import module_from_spec, spec_from_file_location

spec = spec_from_file_location("four_service_fixture", Path(__file__).with_name("four-service-isolation-local.py"))
fixture = module_from_spec(spec)
spec.loader.exec_module(fixture)
ROOT = fixture.ROOT


def request(port, path, *, method="GET", payload=None, cookie=None, intent=None, session_view=None):
    headers = {"Origin": f"http://127.0.0.1:{port}"}
    if cookie:
        headers["Cookie"] = cookie
    if intent:
        headers["X-ACloud-Intent"] = intent
    if session_view:
        headers["X-ACloud-Session-View"] = session_view
    data = None
    if payload is not None:
        headers["Content-Type"] = "application/json"
        data = json.dumps(payload)
    conn = http.client.HTTPConnection("127.0.0.1", port, timeout=20)
    try:
        conn.request(method, path, body=data, headers=headers)
        response = conn.getresponse()
        raw_body = response.read()
        try:
            obj = json.loads(raw_body) if raw_body else None
        except ValueError:
            obj = None
        return response.status, obj, {k.lower(): v for k, v in response.getheaders()}
    finally:
        conn.close()


def expect(actual, statuses, message):
    status, data, headers = actual
    fixture.need(status in statuses, f"{message}: expected {sorted(statuses)}, got HTTP {status}")
    return data, headers


def wait_policy_revision(port, expected, *, timeout=8):
    """Wait for edge publication, never retry a write or accept an old decision."""
    deadline = time.monotonic() + timeout
    last = None
    while True:
        try:
            status, doc, _ = request(port, "/ready")
        except (OSError, http.client.HTTPException):
            status, doc = 503, None
        fixture.need(status in (200, 503), f"unexpected Policy readiness status: {status}")
        if status == 200:
            fixture.need(isinstance(doc, dict) and doc.get("mode") == "scoped-policy",
                         "invalid Policy readiness response")
            last = doc.get("revision")
            fixture.need(type(last) is int and last <= expected,
                         f"unexpected Policy revision {last!r}; expected {expected}")
            if last == expected:
                return
        if time.monotonic() >= deadline:
            raise AssertionError(f"Policy did not activate revision {expected}; last active: {last}")
        time.sleep(.05)


def registry_file(path):
    server = (ROOT / "deploy/k3s/server/acloud-iam-server.yaml").read_text()
    item = re.search(r"(?m)^  initial\.jsonl: \|\s*\n    (\{[^\n]+\})", server)
    fixture.need(item is not None, "IAM action registry not found in deployment")
    path.write_text(json.dumps(json.loads(item[1]), ensure_ascii=False) + "\n")
    return path


def emit_failure_evidence(output, names, secrets_to_redact, stream=None):
    """Container teardown removes files, so surface a bounded diagnostic first."""
    stream = sys.stderr if stream is None else stream
    for service in names:
        log = output / (service + ".log")
        try:
            with log.open("rb") as source:
                end = source.seek(0, os.SEEK_END)
                # Read enough extra bytes to detect a secret that crosses the
                # truncation boundary before limiting the sanitized output.
                overlap = max((len(token.encode()) for token in secrets_to_redact), default=0)
                source.seek(max(end - 8192 - overlap, 0))
                tail = source.read().decode("utf-8", "replace")
        except FileNotFoundError:
            continue
        for token in secrets_to_redact:
            if token:
                tail = tail.replace(token, "[redacted]")
        text = "\n".join(tail[-8192:].splitlines()[-30:])
        if text:
            print(f"--- {service} log ---\n{text}", file=stream)


@contextmanager
def registry_proxy(old, new):
    """A loopback-only fixture router for Policy's read-only snapshot fetch."""
    active = old

    class Handler(BaseHTTPRequestHandler):
        def log_message(self, *_):
            pass

        def do_GET(self):
            if not self.path.startswith("/internal/policy/bundle/"):
                self.send_error(404)
                return
            auth = self.headers.get_all("Authorization", [])
            if len(auth) != 1:
                self.send_error(401)
                return
            connection = http.client.HTTPConnection("127.0.0.1", active, timeout=22)
            try:
                connection.request("GET", self.path, headers={"Authorization": auth[0]})
                reply = connection.getresponse()
                body = reply.read()
                self.send_response(reply.status)
                self.send_header("Content-Type", reply.getheader("Content-Type", "application/json"))
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)
            except (OSError, http.client.HTTPException):
                # The sync worker may abandon a long poll while a replica exits.
                self.close_connection = True
            finally:
                connection.close()

    def choose(next_replica):
        nonlocal active
        active = {"old": old, "new": new}[next_replica]

    with ThreadingHTTPServer(("127.0.0.1", 0), Handler) as server:
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        try:
            yield f"http://127.0.0.1:{server.server_port}", choose
        finally:
            server.shutdown()
            thread.join()


@contextmanager
def trace_policy_http(upstream, traces, *, version_proof=False, before_forward=None, listen_backlog=None):
    """Record completed requests before returning their real Policy response."""
    class Handler(BaseHTTPRequestHandler):
        def log_message(self, *_args):
            pass

        def do_POST(self):
            raw = self.rfile.read(int(self.headers["Content-Length"]))
            headers = {k: v for k, v in self.headers.items() if k.lower() not in {"host", "connection"}}
            if before_forward is not None and self.path == "/v1/scoped/evaluate":
                before_forward(json.loads(raw))
            conn = http.client.HTTPConnection("127.0.0.1", upstream, timeout=8)
            try:
                conn.request("POST", self.path, raw, headers)
                response = conn.getresponse()
                status, payload = response.status, response.read()
                response_headers = response.getheaders()
            except OSError:
                status, payload, response_headers = 502, b"", []
            finally:
                conn.close()
            if self.path == "/v1/scoped/evaluate":
                request_body = json.loads(raw)
                actions = [check["action"] for check in request_body.get("checks", [])]
                evaluated = json.loads(payload) if status == 200 else {}
                trace = (status, actions, evaluated.get("decisions"))
                if version_proof:
                    # Keep only numeric versions and exact-match evidence, not fingerprints.
                    trace += (request_body.get("revision"), evaluated.get("revision"),
                              isinstance(request_body.get("fingerprint"), str)
                              and request_body["fingerprint"] == evaluated.get("fingerprint"))
                traces.append(trace)
            self.send_response(status)
            for key, value in response_headers:
                if key.lower() not in {"connection", "transfer-encoding", "content-length", "server", "date"}:
                    self.send_header(key, value)
            self.send_header("Content-Length", str(len(payload)))
            self.end_headers()
            self.wfile.write(payload)

    class Relay(ThreadingHTTPServer):
        request_queue_size = listen_backlog or ThreadingHTTPServer.request_queue_size

    with Relay(("127.0.0.1", 0), Handler) as proxy:
        thread = threading.Thread(target=proxy.serve_forever, daemon=True)
        thread.start()
        try:
            yield f"http://127.0.0.1:{proxy.server_port}"
        finally:
            proxy.shutdown()
            thread.join()


@contextmanager
def serve(binaries, dbs, credentials, output, *, fixture_password, policy_proxy=None, previous_binaries=None, overlap=None,
          iam_malloc_arenas=None, iam_started=None, check_base_catalog=None):
    names = ("iam", "account", "dns", "kubernetes", "policy")
    if overlap is not None:
        fixture.need(previous_binaries is not None, "mixed replica fixture needs the previous binaries")
        names += ("iam_next",)
    port = dict(zip(names, fixture.ports(len(names))))
    addr = {name: f"127.0.0.1:{number}" for name, number in port.items()}
    origin = {name: "http://" + listen for name, listen in addr.items()}
    tokens = {f"ACLOUD_{label}_TOKEN": secrets.token_hex(32) for label in (
        "ACCOUNT_IAM", "DNS_IAM", "DNS_LIFECYCLE", "KUBE_IAM", "KUBE_LIFECYCLE", "SCOPED_SYNC", "SCOPED_CHECK")}
    health = {"iam": "/api/session", "account": "/api/account/health", "dns": "/api/dns/health",
              "kubernetes": "/api/kubernetes/health", "policy": "/ready"}
    with tempfile.TemporaryDirectory(prefix="acloud-four-web-") as temp, ExitStack() as stack:
        directory = Path(temp)
        registry = registry_file(directory / "actions.jsonl")
        api = str(binaries / "acloud-iam-api")
        command = {
            "iam": [str((previous_binaries or binaries) / "acloud-iam-api"),
                    "scoped-console", addr["iam"], str(registry)],
            "account": [api, "account-console", addr["account"], origin["iam"]],
            "dns": [str(binaries / "acloud-dns-server")],
            "kubernetes": [api, "kubernetes-console", addr["kubernetes"], origin["iam"]],
            "policy": [str((previous_binaries or binaries) / "acloud-iam-policy"),
                       "scoped-policy", addr["policy"],
                       origin["iam"], str(directory / "policy.sqlite")],
        }
        if overlap is not None:
            upstream, choose = stack.enter_context(registry_proxy(port["iam"],port["iam_next"]))
            command["iam_next"] = [api,"scoped-console",addr["iam_next"],str(registry)]
            command["policy"][3] = upstream
            health["iam_next"] = "/api/health"
        tls = ("ACLOUD_SCOPED_COOKIE_SECURE", "POLICY_MYSQL_SOCKET", "POLICY_MYSQL_TLS_MODE",
               "POLICY_MYSQL_SSL_MODE", "POLICY_MYSQL_SSL_CA")
        environment = {}
        for service in names:
            env = {key: value for key, value in os.environ.items()
                   if not key.startswith(("ACLOUD_", "POLICY_MYSQL_")) and key not in tls}
            if service in dbs:
                user, password = credentials[service]
                env.update(POLICY_MYSQL_HOST="127.0.0.1", POLICY_MYSQL_PORT=str(dbs[service].port),
                           POLICY_MYSQL_DB=fixture.SCHEMAS[service], POLICY_MYSQL_USER=user,
                           POLICY_MYSQL_PASSWORD=password)
            environment[service] = env
        if iam_malloc_arenas is not None:
            environment["iam"].pop("MALLOC_ARENA_MAX", None)
            if iam_malloc_arenas != "default":
                environment["iam"]["MALLOC_ARENA_MAX"] = iam_malloc_arenas
        evaluation_origin = (stack.enter_context(policy_proxy(port["policy"])) if policy_proxy
                             else origin["policy"])
        environment["iam"].update(tokens, ACLOUD_SCOPED_POLICY_URL=evaluation_origin,
                                  ACLOUD_ACCOUNT_ORIGIN=origin["account"],
                                  ACLOUD_DNS_ORIGIN=origin["dns"], ACLOUD_KUBE_ORIGIN=origin["kubernetes"])
        if overlap is not None:
            environment["iam_next"] = environment["iam"].copy()
        environment["account"]["ACLOUD_ACCOUNT_IAM_TOKEN"] = tokens["ACLOUD_ACCOUNT_IAM_TOKEN"]
        environment["dns"].update(ACLOUD_DNS_LISTEN=addr["dns"], ACLOUD_DNS_IAM_ORIGIN=origin["iam"],
                                  **{key: value for key, value in tokens.items() if key.startswith("ACLOUD_DNS_")})
        environment["kubernetes"].update({key: value for key, value in tokens.items() if key.startswith("ACLOUD_KUBE_")})
        environment["policy"].update({key: value for key, value in tokens.items() if key.startswith("ACLOUD_SCOPED_")})
        processes, logs = {}, {}
        for service in names:
            logs[service] = stack.enter_context((output / (service + ".log")).open("wb"))

        def start(service):
            child = subprocess.Popen(command[service], env=environment[service],
                                     stdout=logs[service], stderr=logs[service], cwd=ROOT)
            stack.callback(fixture.stop, child)
            processes[service] = child

        def wait(service):
            statuses = {200, 401} if service == "iam" else {200}
            end = time.monotonic() + 45
            while time.monotonic() < end:
                if processes[service].poll() is not None:
                    break
                try:
                    if request(port[service], health[service])[0] in statuses:
                        return
                except (OSError, http.client.HTTPException):
                    pass
                time.sleep(.1)
            raise RuntimeError(f"{service}: not ready; see its local fixture log")

        def cached_bundle():
            with sqlite3.connect((directory / "policy.sqlite").as_uri()+"?mode=ro",uri=True) as connection:
                version, document = connection.execute(
                    "SELECT version,document FROM scoped_review_cache WHERE id=1").fetchone()
            bundle = json.loads(document)
            fixture.need(bundle["revision"] == version, "cached revision and bundle differ")
            return version, hashlib.sha256(document.encode()).hexdigest(), bundle

        @contextmanager
        def unavailable(service, *, upgrade_iam=False):
            if upgrade_iam:
                fixture.need(service == "iam" and previous_binaries is not None, "upgrade needs a previous IAM binary")
                edge = processes["policy"]
                revision, old_fingerprint, old_bundle = cached_bundle()
                fixture.need("iam:ListRolePolicyAudit" not in old_bundle["registry"]["actions"],
                             "previous Policy bundle already knows the new history action")
            fixture.stop(processes[service])
            yield
            if upgrade_iam:
                command[service][0] = api
            start(service)
            wait(service)
            if upgrade_iam:
                deadline = time.monotonic()+30
                while True:
                    new_revision, new_fingerprint, new_bundle = cached_bundle()
                    fixture.need(new_revision == revision, "registry-only update advanced the database revision")
                    if new_fingerprint != old_fingerprint:
                        fixture.need("iam:ListRolePolicyAudit" in new_bundle["registry"]["actions"],
                                     "new bundle lacks the expected history action")
                        fixture.need(new_bundle["policies"] == old_bundle["policies"],
                                     "registry-only update changed policy documents")
                        break
                    if time.monotonic() >= deadline:
                        raise AssertionError("Policy did not persist the new fingerprint at the same revision")
                    time.sleep(.1)
                fixture.need(processes["policy"] is edge and edge.poll() is None,
                             "Policy was restarted during the IAM-only upgrade")

        if overlap is not None:
            def start_next():
                start("iam_next")
                wait("iam_next")
            overlap.update(choose=choose,cached=cached_bundle,start_next=start_next,
                           stop_old=lambda:fixture.stop(processes["iam"]),
                           edge=lambda:processes["policy"])
        try:
            for service in ("account", "dns", "kubernetes", "iam", "policy"):
                start(service)
            for service in ("account", "dns", "kubernetes", "policy", "iam"):
                wait(service)
            if check_base_catalog is not None:
                check_base_catalog(cached_bundle)
            if iam_started is not None:
                iam_started(processes["iam"].pid)
            yield port, unavailable
        except Exception:
            private = [*tokens.values(), *(pair[1] for pair in credentials.values()), fixture_password]
            emit_failure_evidence(output, names, private)
            raise


def role_policy_operation_batches(ports, password, policy_log):
    iam = ports["iam"]
    _, _, headers = request(iam, "/api/login", method="POST",
                            payload={"username": "admin", "password": password})
    admin = headers["set-cookie"].split(";", 1)[0]
    current = expect(request(iam, "/api/session", cookie=admin), {200}, "role batch session")[0]["revision"]

    def write(change):
        nonlocal current
        data = expect(request(iam, "/api/scoped/changes", method="POST", cookie=admin,
                              payload={"expected_revision": current, "change": change}),
                      {201}, "role batch fixture write")[0]
        current = data["revision"]
        return data

    scope = "a/default"
    role = write({"kind": "role", "scope": scope, "name": "Batched policy-change fixture"})["id"]
    doc = json.dumps({"Version": "2012-10-17", "Statement": [
        {"Effect": "Allow", "Action": "docs:Get", "Resource": "*"}]})
    ids = [write({"kind": "policy", "scope": scope, "name": f"Batched change {n:02}",
                  "document_json": doc})["id"] for n in range(16)]
    def picker_rpc(search, expected, parent):
        offset = policy_log.stat().st_size
        data = expect(request(iam, "/api/scoped/catalog-page", method="POST", cookie=admin,
                              payload={"workspace": {"scope": scope}, "kind": "policy", "assignable": True,
                                       "search": search, "limit": 30,
                                       **({"exclude_linked_role": role} if parent else {})}),
                      {200}, "collection-only policy picker")[0]
        fixture.need({row["id"] for row in data["items"]} == set(expected), "picker lost collection rows")
        deadline = time.monotonic() + 5
        while time.monotonic() < deadline:
            with policy_log.open() as log:
                log.seek(offset)
                events = [json.loads(line) for line in log
                          if line.startswith("{") and line.rstrip().endswith("}")]
            actions = ("iam:ListPolicies", "iam:GetRole", "iam:GetPolicy", "iam:AttachPolicy", "iam:AttachRolePolicy", "iam:CreateRole")
            rows = [r for r in events if r.get("event") == "policy_decision"
                    and r.get("username") == "admin" and r.get("action") in actions]
            expected_counts = {"iam:ListPolicies": 1}
            if parent:
                expected_counts["iam:GetRole"] = 1
            counted = {action: sum(r["action"] == action for r in rows) for action in {r["action"] for r in rows}}
            if any(counted.get(action, 0) < count for action, count in expected_counts.items()):
                time.sleep(.05)
                continue
            batches = {r["policy_request_id"] for r in rows}
            fixture.need(counted == expected_counts and len(batches) == 1,
                         f"picker must not authorize candidate rows: {counted}, {batches}")
            return len(batches)
        raise AssertionError("collection-only picker decisions missing from Policy log")

    picker = {str(len(expected)): {"draft_rpc": picker_rpc(search, expected, False),
                                 "selected_role_target_rpc": picker_rpc(search, expected, True)}
              for search, expected in (("Batched change 00", ids[:1]), ("Batched change", ids))}
    role_read_start = policy_log.stat().st_size
    role_arn = expect(request(iam, "/api/scoped/catalog-item", method="POST", cookie=admin,
                              payload={"workspace": {"scope": scope}, "kind": "role", "id": role}),
                      {200}, "role batch fixture ARN")[0]["item"]["arn"]
    # The logger writes asynchronously. Finish the standalone detail event
    # before measuring the subsequent preview's required role read.
    deadline = time.monotonic() + 5
    while time.monotonic() < deadline:
        with policy_log.open() as log:
            log.seek(role_read_start)
            events = [json.loads(line) for line in log
                      if line.startswith("{") and line.rstrip().endswith("}")]
        if any(row.get("event") == "policy_decision" and row.get("username") == "admin"
               and row.get("action") == "iam:GetRole" and row.get("resource") == role_arn for row in events):
            break
        time.sleep(.05)
    else:
        raise AssertionError("standalone role detail missing from Policy log")

    def verify(start, width):
        expected = {"iam:AttachRolePolicy": 1, "iam:GetRole": 1, "iam:GetPolicy": width, "iam:AttachPolicy": width}
        deadline = time.monotonic() + 5
        while time.monotonic() < deadline:
            with policy_log.open() as log:
                log.seek(start)
                events = [json.loads(line) for line in log
                          if line.startswith("{") and line.rstrip().endswith("}")]
            rows = [row for row in events if row.get("event") == "policy_decision" and row.get("username") == "admin"]
            actions = {row["action"] for row in rows}
            counted = {action: sum(row["action"] == action for row in rows) for action in expected}
            if all(counted[action] >= expected[action] for action in expected):
                cohort = [row for row in rows if row["action"] in expected]
                batches = {row["policy_request_id"] for row in cohort}
                fixture.need(counted == expected and len(batches) == 1 and
                             any(row["action"] == "iam:AttachRolePolicy" and row["resource"] == role_arn for row in cohort),
                             f"role-policy {width} targets need one exact batch, observed {counted} across {len(batches)}")
                return len(batches)
            time.sleep(.05)
        raise AssertionError(f"role-policy batch decisions missing from Policy log: {width}, {actions}, {counted}")

    observed = {}
    preview_path = "/api/scoped/role-policy-preview"
    for width, targets in ((1, ids[:1]), (15, ids[1:])):
        change = {"kind": "role_policy_delta", "role": role, "attach": targets, "detach": []}
        before = policy_log.stat().st_size
        preview = expect(request(iam, preview_path, method="POST", cookie=admin,
                                 payload={"expected_revision": current, "change": change}),
                         {200}, "batched link preview")[0]
        fixture.need([item["id"] for item in preview["attach"]] == targets and preview["revision"] == current,
                     "preview must preserve exact targets and revision")
        preview_count = verify(before, width)
        before = policy_log.stat().st_size
        write(change)
        observed[str(width)] = {"preview_rpc": preview_count, "write_rpc": verify(before, width)}
    return observed | {"picker": picker}


def account_people_picker_batches(ports, password, policy_log):
    iam, account = ports["iam"], ports["account"]
    _, _, headers = request(iam, "/api/login", method="POST",
                            payload={"username": "admin", "password": password})
    cookie = headers["set-cookie"].split(";", 1)[0]
    revision = expect(request(iam, "/api/session", cookie=cookie), {200}, "people picker session")[0]["revision"]
    names = [f"account-people-fixture-{n:02}" for n in range(16)]
    for username in names:
        revision = expect(request(account, "/api/account/changes", method="POST", cookie=cookie, intent="account-admin",
                                  payload={"expected_revision": revision, "change": {
                                      "kind": "user", "username": username, "password": password}}),
                          {201}, "people picker fixture")[0]["revision"]
    expected_checks = {
        "owners": {"iam:ViewAccountConsole": 1, "iam:ListPersonalUsers": 1},
        "people": {"iam:ListPersonalUsers": 1},
    }
    included = set(expected_checks["owners"]) | {"iam:GetRole", "iam:GrantRole", "iam:ListRoleGrants", "iam:GetUser", "iam:DelegateWorkspaceAdmin", "iam:CreateAccount"}
    result = {}
    for kind, path, args, field in (
        ("owners", "/owner-options-page", {}, "users"),
        ("people", "/users-page", {}, "users"),
    ):
        for query, expected in ((names[0], names[:1]), ("account-people-fixture-", names)):
            start = policy_log.stat().st_size
            data = expect(request(account, "/api/account" + path, method="POST", cookie=cookie, intent="account-admin",
                                  payload=dict(args, query=query, limit=30)), {200}, "collection-only picker")[0]
            fixture.need({row["username"] for row in data[field]} == set(expected), f"{kind} picker lost collection rows")
            deadline = time.monotonic() + 5
            while time.monotonic() < deadline:
                with policy_log.open() as log:
                    log.seek(start)
                    events = [json.loads(line) for line in log if line.startswith("{") and line.rstrip().endswith("}")]
                rows = [row for row in events if row.get("event") == "policy_decision"
                        and row.get("username") == "admin" and row.get("action") in included]
                counts = {a: sum(row["action"] == a for row in rows) for a in {row["action"] for row in rows}}
                if any(counts.get(a, 0) < count for a, count in expected_checks[kind].items()):
                    time.sleep(.05)
                    continue
                rpcs = {row["policy_request_id"] for row in rows}
                fixture.need(counts == expected_checks[kind] and len(rpcs) == sum(expected_checks[kind].values()),
                             f"{kind} picker should use fixed-size request plans, observed {counts} across {rpcs}")
                result[f"{kind}_{len(expected)}_rpcs"] = len(rpcs)
                break
            else:
                raise AssertionError(f"missing {kind} Policy log: {counts}")
    return result


def workflows(ports, unavailable, nodes, password, *, policy_log, audit_policy_traces, role_policy_details=True):
    iam, account, dns, kube = (ports[key] for key in ("iam", "account", "dns", "kubernetes"))

    def login(username, pw):
        doc, headers = expect(request(iam, "/api/login", method="POST",
                                      payload={"username": username, "password": pw}), {200}, "password login")
        cookie = headers.get("set-cookie", "").split(";", 1)[0]
        fixture.need(doc["authenticated"] and cookie, "login produced no authenticated session")
        return cookie

    admin = login("admin", password)
    expect(request(iam, "/api/login", method="POST", payload={"username": "admin", "password": "fixture-wrong-password"}),
           {401}, "invalid password")
    expect(request(account, "/internal/account/verify-password", method="POST",
                   payload={"username": "admin", "password": password}), {401, 403}, "Account private authentication")
    profile, _ = expect(request(account, "/api/account/summary", cookie=admin), {200}, "shared Account session")
    fixture.need("platform_admin" not in profile["user"] and "owner_candidates" not in profile
                 and "scopes" not in profile,
                 "Account summary cannot classify people or return the account directory")
    def account_read(path, payload, cookie=admin):
        return request(account, "/api/account"+path, method="POST", cookie=cookie,
                       intent="account-admin", payload=payload)

    for service, prefix in ((account, "/api/account"), (iam, "/api/scoped/account-admin")):
        for path, method, body in (("/profile","GET",None),("/users","GET",None),("/user-accounts","POST",{"user":"admin"})):
            expect(request(service, prefix+path, method=method, cookie=admin, intent="account-admin", payload=body),
                   {404}, "retired unpaged personal directory")

    account_reads = (("/users-page", {"limit":15}), ("/user-accounts-page", {"user":"admin","page":{"limit":15}}),
                     *(("/user-relations-page", {"user":"admin","tab":tab,"page":{"limit":15}})
                       for tab in ("roles","groups")),
                     ("/system-role-options-page", {"user":"admin","page":{"limit":15}}),
                     ("/system-role-directory-page", {"limit":15}),
                     ("/system-role-members-page", {"role":"system/builtin-project-reader","limit":15}),
                     ("/details-page", {"account":"a/default","tab":"users","limit":15}),
                     *(("/details-page", {"account":"a/default","tab":tab,"limit":15})
                       for tab in ("projects","groups","roles","policies")))
    for path, body in account_reads:
        expect(account_read(path, body, None), {401}, "anonymous account directory")
    people, _ = expect(account_read(*account_reads[0]), {200}, "Account people page")
    fixture.need(any(user["username"]=="admin" for user in people["users"])
                 and all("platform_admin" not in user for user in people["users"]),
                 "a person listing must not infer an administrator badge from unrelated management privileges")
    admin_row = next(user for user in people["users"] if user["username"] == "admin")
    account_reads += (("/users-page", {"user":admin_row["id"],"limit":15}),)
    expect(account_read(*account_reads[-1], None), {401}, "anonymous personal editor profile")

    def change(payload, statuses=frozenset({201}), *, account_api=False, actor=admin, active_role=None):
        doc, _ = expect(request(iam, "/api/session", cookie=admin), {200}, "IAM session revision")
        route = "/api/account/changes" if account_api else "/api/scoped/changes"
        target = account if account_api else iam
        response = request(target, route, method="POST", cookie=actor,
                           intent="account-admin" if account_api else None,
                           payload={"change": payload, "expected_revision": doc["revision"],
                                    **({"active_role": active_role} if active_role else {})})
        result = expect(response, statuses, payload["kind"])
        if response[0] == 201:
            revision = result[0]["revision"]
            fixture.need(revision == doc["revision"] + 1, "unexpected IAM revision after mutation")
            wait_policy_revision(ports["policy"], revision)
        return result

    def grant_fixture_session(subject):
        change({"kind": "grant", "scope": "system", "role": "system/personal-self-service",
                "subject_kind": "user", "subject": subject})

    # The default account administrator is an ordinary account-owned role,
    # not the protected system template or a grant inferred from "admin".
    default = "a/default"
    owned = default + "/account-admin"
    selected = {"account": default, "role": owned}
    workspace = {"scope": default, "active_role": selected}
    for kind, edit in (("role", "edit_role"), ("policy", "edit_policy")):
        item, _ = expect(request(iam, "/api/scoped/catalog-item", method="POST", cookie=admin,
                                 payload={"workspace": workspace, "kind": kind, "id": owned}),
                         {200}, f"read account-owned {kind}")
        fixture.need(not item["item"]["metadata_protected"], f"protected default {kind}")
        fixture.need(item["item"]["ownership"]["level"] == "account"
                     and "required_grant_level" not in item["item"],
                     f"default {kind} must not be mislabeled as a template")
        body = {"kind": edit, kind: owned, "name": "Fixture account admin " + kind,
                "description": "Edited using the ordinary IAM endpoint"}
        if kind == "policy":
            body["document_json"] = json.dumps({"Version": "2012-10-17", "Statement": [
                {"Effect": "Allow", "Action": "*", "Resource": "*"}]})
        change(body, active_role=selected)
    for kind in ("role", "policy"):
        for template in ("system/builtin-project-admin", "system/builtin-account-admin"):
            doc, _ = expect(request(iam, "/api/scoped/catalog-item", method="POST", cookie=admin,
                                    payload={"workspace": {"scope": default}, "kind": kind, "id": template}),
                            {200}, f"read template {kind}")
            item = doc["item"]
            fixture.need(item["ownership"]["level"] == "system" and "required_grant_level" not in item,
                         f"stored template misclassified by role ID: {item}")
    identities = []
    for suffix in ("user", "group"):
        username = f"fixture-owned-admin-{suffix}"
        person, _ = change({"kind": "user", "username": username, "name": username, "password": password},
                           account_api=True)
        change({"kind": "add_member", "scope": default, "username": username}, active_role=selected)
        grant_fixture_session(person["id"])
        identities.append((person["id"], login(username, password)))
    group, _ = change({"kind": "group", "scope": default, "name": "Fixture account admin group", "code": "fixture-owned-admin"}, active_role=selected)
    change({"kind": "group_member", "group": group["id"], "user": identities[1][0]}, active_role=selected)
    for (user, cookie), kind, subject in zip(identities, ("user", "group"), (identities[0][0], group["id"])):
        grant = {"kind": "grant", "scope": default, "role": owned, "subject_kind": kind, "subject": subject}
        change(grant, active_role=selected)
        payload = {"user": user, "scope": default, "collection": "roles", "limit": 30}
        result, _ = expect(request(iam, "/api/scoped/user-permissions-page", method="POST",
                                   cookie=cookie, payload=payload), {200}, "account-owned role binding")
        fixture.need(any(r["role"] == owned and r["source"] == kind and r["scope"] == default
                         for r in result["items"]), f"missing {kind} account grant")
        change({"kind": "project", "account": default, "code": f"owned-admin-{kind}", "name": kind}, actor=cookie)
        change({"kind": "account", "code": f"owned-outside-{kind}", "name": kind, "owner_user": user},
               {403}, account_api=True, actor=cookie)
        change(dict(grant, kind="revoke"), active_role=selected)
        change({"kind": "project", "account": default, "code": f"owned-denied-{kind}", "name": kind},
               {403}, actor=cookie)

    scope = "a/isolation-fixture"
    project, peer = scope + "/work", scope + "/peer"
    change({"kind": "account", "code": "isolation-fixture", "name": "Isolation fixture", "owner_user": "admin"})
    for code in ("work", "peer"):
        change({"kind": "project", "account": scope, "code": code, "name": code})
    def member_page(actor, target, statuses, **options):
        return expect(request(iam, "/api/scoped/workspace-members-page", method="POST", cookie=actor,
                              payload={"scope": target, "limit": 30} | options),
                      statuses, f"IAM member list at {target}")[0]

    def account_role_ids(user_id):
        return nodes["iam"].root("SELECT role_id FROM `acloud-iam`.scoped_grant "
                                 f"WHERE subject_kind='user' AND subject_id='{user_id}' AND scope_id='{scope}' "
                                 "ORDER BY role_id;")

    member_name = "membership-without-grant"
    joined, _ = change({"kind": "user", "username": member_name, "name": "Fixture Ångström",
                        "password": password}, account_api=True)
    member_id = joined["id"]
    change({"kind": "add_member", "scope": scope, "username": member_name})
    for term in ("ÅNGSTRÖM", "MEMBERSHIP-WITHOUT-GRANT"):
        page = member_page(admin, scope, {200}, query=term, limit=1)
        fixture.need([row["id"] for row in page["items"]] == [member_id] and not page["next_cursor"],
                     f"member directory search lost its case-insensitive match: {term}")
        outside = member_page(admin, default, {200}, query=term)
        fixture.need(not outside["items"], "member directory search crossed account membership")
    # Ordinary Policy bindings, not the built-in role identity, decide which
    # own-session actions the person may perform. Keep this separate from workspace grants.
    own_arn = "arn:acloud:iam:::user/" + member_id
    def own_policy(effect, name, resource):
        policy, _ = change({"kind":"policy","scope":"system","name":name,
                            "document_json":json.dumps({"Version":"2012-10-17","Statement":[
                                {"Effect":effect,"Action":"iam:GetOwnSession","Resource":resource}
                            ]})})
        role, _ = change({"kind":"role","scope":"system","name":name,"policies":[policy["id"]]})
        return {"scope":"system","role":role["id"],"subject_kind":"user","subject":member_id}

    exact = own_policy("Allow", "Fixture own session exact identity", own_arn)
    other = own_policy("Allow", "Fixture own session unrelated identity",
                       "arn:acloud:iam:::user/" + identities[0][0])
    blocked = own_policy("Deny", "Fixture deny own session", own_arn)
    def login_without_grant():
        for compact in (False, True):
            response = request(iam, "/api/login", method="POST",
                session_view="home-v1" if compact else None,
                payload={"username": member_name, "password": password})
            _, headers = expect(response, {403}, "valid credentials without own-session Allow")
            fixture.need(not headers.get("set-cookie"), "denied login issued a session cookie")

    login_without_grant()
    change(dict(other,kind="grant"))
    login_without_grant()
    change(dict(exact,kind="grant"))
    member = login(member_name, password)
    fixture.need(account_role_ids(member_id) == [], "account membership minted a role")
    # A system-directory reader gets the exact user action.
    # The same exact Allow must not substitute for target membership in a tenant.
    foreign_user = identities[0][0]
    foreign_arn = "arn:acloud:iam:::user/" + foreign_user
    read_allow = {"Effect":"Allow","Action":"iam:GetUser","Resource":[own_arn, foreign_arn]}
    read_deny = {"Effect":"Deny","Action":"iam:GetUser","Resource":foreign_arn}
    read_name = "Exact global directory user read"
    def read_document(*statements):
        return json.dumps({"Version":"2012-10-17","Statement":statements})
    exact_read_policy = change({"kind":"policy","scope":"system","name":read_name,
        "document_json":read_document(read_allow)})[0]["id"]
    exact_read_role = change({"kind":"role","scope":"system","name":read_name,"policies":[exact_read_policy]})[0]["id"]
    read_binding = {"kind":"grant","scope":"system","role":exact_read_role,"subject_kind":"user","subject":member_id}
    def read_person(workspace, arn, status):
        return expect(request(iam,"/api/scoped/identity/read",method="POST",cookie=member,
            payload={"scope":workspace,"arn":arn}),{status},"exact ARN directory read")[0]
    change(read_binding)
    fixture.need(read_person("system",foreign_arn,200)["id"]==foreign_user,"exact system GetUser needs no workspace management")
    read_person("system","arn:acloud:iam:::user/"+identities[1][0],403)
    fixture.need(read_person(scope,own_arn,200)["id"]==member_id,"tenant member read must still work")
    read_person(scope,foreign_arn,403)
    with unavailable("policy"):
        read_person("system",foreign_arn,503)
    read_person("system",foreign_arn,200)
    change({"kind":"edit_policy","policy":exact_read_policy,"name":read_name,"description":"Local fixture",
        "document_json":read_document(read_allow,read_deny)})
    read_person("system",foreign_arn,403)
    change(dict(read_binding,kind="revoke"))
    read_person("system",foreign_arn,403)
    fixture.need(any(x["id"] == member_id for x in member_page(admin, scope, {200})["items"]),
                 "administrator cannot see the membership before any role was granted")
    for target in (scope, project, peer):
        member_page(member, target, {403})
        for port, path in ((dns, "/api/dns/zones?"), (kube, "/api/kubernetes/clusters?")):
            status, data, _ = request(port, path + urlencode({"scope": target}), cookie=member)
            fixture.need(status == 403 or (status == 200 and data["items"] == []),
                         "membership alone exposed product resources")
    own_session, _ = expect(request(iam,"/api/session",cookie=member),{200},"custom role allowed own session")
    fixture.need(own_session["user"]["id"]==member_id and own_session["session_view"]=="home-v1"
                 and not {"scopes","roles_by_account","default_scope"}.intersection(own_session),
                 "own session permission alone exposed workspace selection")
    member_page(member,scope,{403})
    change({"kind":"grant","scope":scope,"role":"system/personal-self-service",
            "subject_kind":"user","subject":member_id},{403})
    # System-defined project reader is ordinary authorization data. At a
    # wider binding scope its own Policy cannot read the account's resources.
    scope_role={"kind":"grant","scope":scope,"role":"system/builtin-project-reader",
                "subject_kind":"user","subject":member_id}
    change(scope_role)
    member_page(member,scope,{403})
    member_page(member,project,{200})
    def own_workspace_rule(effect):
        name = f"Fixture {effect} own workspace listing"
        document = json.dumps({"Version": "2012-10-17", "Statement": [
            {"Effect": effect, "Action": "iam:ListOwnWorkspaces", "Resource": own_arn}
        ]})
        policy, _ = change({"kind": "policy", "scope": "system", "name": name, "document_json": document})
        role, _ = change({"kind": "role", "scope": "system", "name": name, "policies": [policy["id"]]})
        binding = {"scope": "system", "subject_kind": "user", "subject": member_id, "role": role["id"]}
        change(dict(binding, kind="grant"))
        return binding
    list_allow = own_workspace_rule("Allow")
    default_entry, _ = expect(request(iam,"/api/scoped/workspace-context",method="POST",cookie=member,
                                      payload={"product":"kubernetes"}),{200},"default project selection")
    fixture.need(default_entry["selected"]["id"] in (project,peer,scope+"/default"),
                 "default scope must be a readable project, not its navigation-only parent")
    parent = default_entry["account"]
    fixture.need(parent["access"] is False and parent["name"] == "isolation-fixture"
                 and parent["public_id"] is None and parent["arn"] is None,
                 "project navigation exposed account detail without GetAccount")
    picked, _ = expect(request(iam,"/api/scoped/workspace-context",method="POST",cookie=member,
                               payload={"product":"iam","scope":project}),{200},"readable project entry")
    fixture.need(picked["selected"]["id"] == project and picked["account"] == parent,
                 "exact project entry and default entry returned different parent fields")
    private_match, _ = expect(request(iam,"/api/scoped/workspace-accounts-page",method="POST",cookie=member,
                                      payload={"query":"Isolation fixture","limit":1}),{200},"search visible account fields")
    fixture.need(private_match["items"] == [] and private_match["next_cursor"] is None,
                 "navigation search matched a hidden account display name")
    exact_account = "arn:acloud:iam::100000000000:account/100000000000"
    system_document=read_document(
        {"Effect":"Allow","Action":"iam:GetAccount","Resource":exact_account},
        {"Effect":"Deny","Action":"iam:ListWorkspace","Resource":"*"},
    )
    extra_policy=change({"kind":"policy","scope":"system","name":"Fixture scoped system entry",
                         "document_json":system_document})[0]["id"]
    extra_role=change({"kind":"role","scope":"system","name":"Fixture scoped system entry",
                       "policies":[extra_policy]})[0]["id"]
    extra_binding={"scope":"system","subject_kind":"user","subject":member_id,"role":extra_role}
    change(dict(extra_binding,kind="grant"))
    for product in ("iam","kubernetes"):
        system_entry, _ = expect(request(iam,"/api/scoped/workspace-context",method="POST",cookie=member,
                               payload={"product":product}),{200},"exact system workspace entry")
        fixture.need(system_entry["selected"]["id"] == default and not system_entry.get("system_available"),
                     "system ListWorkspace denial masked an exact account Allow")
    change(dict(extra_binding,kind="revoke"))
    list_deny = own_workspace_rule("Deny")
    session, _ = expect(request(iam, "/api/session", cookie=member), {200}, "own identity with denied workspace discovery")
    fixture.need(session["user"]["id"] == member_id
                 and not {"scopes","roles_by_account","default_scope"}.intersection(session),
                 "session leaked workspace data")
    denied_entry, _ = expect(request(iam,"/api/scoped/workspace-context",method="POST",cookie=member,
                                     payload={"product":"iam"}),{200},"identity without workspace access")
    fixture.need(denied_entry["selected"] is None, "entry leaked a default workspace under explicit denial")
    member_page(member,project,{200})
    for binding in (list_deny, list_allow):
        change(dict(binding, kind="revoke"))
    change(dict(scope_role,kind="revoke"))
    member_page(member,project,{403})

    # A custom system role allows login but is not membership in another tenant.
    binding_role, _ = change({"kind":"role","scope":default,"name":"Membership boundary fixture","reusable":True})
    binding_group, _ = change({"kind":"group","scope":default,"name":"Membership boundary fixture",
                              "code":"membership-boundary-fixture"})
    account_binding = {"kind":"grant","scope":default,"subject_kind":"user","subject":member_id,
                       "role":binding_role["id"]}
    project_binding = {"kind":"grant_targets","account":default,"subject_kind":"user","subject":member_id,
                       "role":binding_role["id"],"target":{"kind":"all_projects"}}
    group_join = {"kind":"group_member","group":binding_group["id"],"user":member_id}
    group_batch = {"kind":"group_members","group":binding_group["id"],"users":[member_id]}
    for target in ({"kind":"account"},{"kind":"all_projects"}):
        expect(request(iam,"/api/scoped/grant-options-page",method="POST",cookie=admin,payload={
            "account":default,"target":target,"kind":"role","limit":30,"user":member_id,
        }),{403},"binding picker requires actual tenant membership")
    for operation in (account_binding,project_binding,group_join,group_batch):
        change(operation,{403})
    expect(request(iam,"/api/scoped/user-permissions-page",method="POST",cookie=admin,payload={
        "scope":default,"user":member_id,"collection":"roles","limit":30,
    }),{403},"membership inspection must not treat login as tenant membership")
    change({"kind":"add_member","scope":default,"username":member_name})
    change(account_binding)
    change(project_binding)
    change(group_batch)
    change({"kind":"remove_account_access","account":default,"user":member_id})
    member_page(member,default,{403})

    change(dict(blocked,kind="grant"))
    expect(request(iam,"/api/session",cookie=member),{403},"explicit own session Deny overrides Allow")
    change(dict(blocked,kind="revoke"))
    expect(request(iam,"/api/session",cookie=member),{200},"revoking Deny restores the same session")
    for binding in (other, exact):
        change(dict(binding,kind="revoke"))
    expect(request(iam,"/api/session",cookie=member),{403},"revoked own-session Allow")
    grant_fixture_session(member_id)

    read_grant = {"subject_kind": "user", "subject": member_id, "scope": scope,
                  "role": "system/builtin-account-reader"}
    change(dict(read_grant, kind="grant"))
    audit = "/api/scoped/grant-audit-page"

    audit_request_budgets={}

    def audited_list(label, read, actions):
        """Measure a completed local list request, not the number of rows it returned."""
        offset=len(audit_policy_traces)
        value=read()
        calls=audit_policy_traces[offset:]
        fixture.need(len(calls)==1 and calls[0][0]==200 and sorted(calls[0][1])==sorted(actions)
                     and calls[0][2]==["allow"]*len(actions),
                     f"audit list {label}: expected one allowed Policy RPC with {actions}, got {calls}")
        audit_request_budgets[label]={"rows":len(value["items"]),"policy_rpcs":len(calls),"actions":sorted(calls[0][1])}
        return value


    def by_actor(value, *, operation="grant", at=scope, who=admin, active_role=None, statuses=frozenset({200})):
        payload = {"scope": at, "operation": operation, "limit": 3, "filter": {"field": "actor", "value": value}}
        if active_role:
            payload["active_role"] = active_role
        doc, _ = expect(request(iam, audit, method="POST", cookie=who, payload=payload), statuses,
                        "exact actor grant audit")
        return doc

    events = audited_list("grants_nonempty", lambda: by_actor("  admin  "), ["iam:ListGrantAudit"])["items"]
    fixture.need(any(event["subject"] == member_id for event in events)
                 and all(event["scope"] == scope and event["actor_username"] == "admin"
                         and event["operation"] == "grant" for event in events), "exact filtered grant missing")
    fixture.need(audited_list("grants_empty", lambda: by_actor("fixture-absent"), ["iam:ListGrantAudit"])["items"]==[],
                 "empty grant history still needs the collection permission")
    for name in ("ADMIN", "管理员"):
        fixture.need(by_actor(name)["items"] == [], "actor matching lost exact byte semantics")
    fixture.need(by_actor("admin", at=project)["items"] == [], "audit inherited another scope's events")
    by_actor("admin", active_role=selected, statuses={403})
    by_actor("admin", who=member, statuses={403})
    member_page(member, scope, {200})
    member_page(member, project, {200})

    # Suspension blocks use, not management of the stored bindings.
    detail = "/api/scoped/user-permissions-page"
    detail_groups, _ = change({"kind": "group", "scope": project, "name": "Suspension group",
                               "code": "suspension-group"})
    change({"kind": "group_member", "group": detail_groups["id"], "user": member_id})
    group_grant = {"kind": "grant", "subject_kind": "group", "subject": detail_groups["id"],
                   "scope": project, "role": "system/builtin-project-reader"}
    change(group_grant)
    view = {"user": member_id, "scope": scope, "collection": "roles", "all_projects": True}
    def inspect(payload, who=admin, statuses=frozenset({200}), route=detail):
        return expect(request(iam, route, method="POST", cookie=who, payload=payload),
                      statuses, "suspended user relation visibility")[0]

    before = inspect(view)
    fixture.need(before["user"].get("suspended", False) is False, "enabled member flagged suspended")
    fixture.need(any(r["role"] == read_grant["role"] and r["source"] == "user" for r in before["items"]),
                 "missing account role")
    fixture.need(any(r["role"] == group_grant["role"] and r["source"] == "group" for r in before["items"]),
                 "missing inherited project role")
    suspension = {"kind": "set_account_access", "account": scope, "user": member_id}
    change(dict(suspension, disabled=True))
    disabled = inspect(view)
    fixture.need(disabled["user"]["suspended"] and disabled["items"] == before["items"],
                 "suspended user's direct or inherited role disappeared")
    inspect({"user": member_id, "scope": project, "collection": "roles"})
    groups = inspect({"user": member_id, "scope": project, "collection": "groups"})
    fixture.need([row["id"] for row in groups["items"]] == [detail_groups["id"]], "group missing")
    grant_key = next(row["grant"] for row in disabled["items"] if row["source"]=="user")
    policies = inspect({"user": member_id, "scope": scope, "collection": "policies", "grant": grant_key})
    fixture.need(any(row["id"] == "system/builtin-account-reader" for row in policies["items"]),
                 "retained role policy missing")
    expect(request(iam, "/api/scoped/catalog/" + scope, cookie=admin), {404}, "retired IAM full catalog")
    expect(request(iam, "/api/scoped/scopes", cookie=admin), {404}, "retired IAM workspace directory")
    for retired in ("/api/scoped/permissions", "/api/scoped/grant-options"):
        expect(request(iam, retired, method="POST", cookie=admin, payload={}), {404}, "retired IAM aggregate API")
    inspect(view, who=member, statuses={403})
    inspect(dict(view, scope=default), statuses={403})
    inspect(view, who=identities[0][1], statuses={403})
    member_page(member, scope, {403})
    member_page(member, project, {403})
    change(dict(suspension, disabled=False))
    enabled = inspect(view)
    fixture.need(not enabled["user"]["suspended"] and enabled["items"] == before["items"],
                 "reenabling changed retained bindings")
    member_page(member, project, {200})
    change(dict(group_grant, kind="revoke"))
    change({"kind": "remove_group_member", "group": detail_groups["id"], "user": member_id})
    change({"kind": "delete_group", "group": detail_groups["id"]})
    explicit_admin = {"kind":"grant","scope":scope,"subject_kind":"user","subject":member_id,
                      "role":"system/builtin-account-admin"}
    for target in (scope,project):
        for val in (True,False,None):
            change({"kind":"add_member","scope":target,"username":member_name,"admin":val},{400})
    fixture.need(account_role_ids(member_id) == [("system/builtin-account-reader",)],
                 "legacy admin fields must not change the stored grants")
    change(explicit_admin)
    fixture.need(account_role_ids(member_id) == [("system/builtin-account-admin",), ("system/builtin-account-reader",)],
                 "explicit admin grant silently replaced reader")
    # No compatibility endpoint or payload can create a different kind of membership.
    before_retired = nodes["iam"].root("SELECT revision FROM `acloud-iam`.scoped_revision;")
    change({"kind":"member","scope":scope,"user":member_id},{400})
    change({"kind":"add_member","scope":scope,"username":member_name},{409})
    fixture.need(nodes["iam"].root("SELECT revision FROM `acloud-iam`.scoped_revision;")==before_retired,
                 "retired or duplicate membership write advanced the revision")
    fixture.need(len(account_role_ids(member_id)) == 2, "membership rejection changed grants")
    change(dict(explicit_admin,kind="revoke"))
    fixture.need(account_role_ids(member_id) == [("system/builtin-account-reader",)],
                 "revoking the explicit admin binding did not preserve the existing reader")
    change(dict(read_grant, kind="revoke"))
    member_page(member, scope, {403})
    reader_name, reader_password = "isolation-reader", secrets.token_urlsafe(24)
    change({"kind": "user", "username": reader_name, "name": "Isolation Reader", "password": reader_password},
           account_api=True)
    change({"kind": "add_member", "scope": project, "username": reader_name})
    grant_fixture_session(reader_name)
    reader = login(reader_name, reader_password)
    member_page(reader, project, {403})
    expect(request(account, "/api/account/summary", cookie=reader), {403},
           "a project-only reader cannot open Account Management")
    probe_arn = "arn:jaco:docs:::bucket/policy-metadata-fixture/report"
    change({"kind": "resource", "scope": project, "id": probe_arn,
            "name": "Policy metadata fixture", "resource_type": "object"})

    def simulation_binding(name, effect, action, grant_scope=project):
        arn = probe_arn if action == "docs:Get" else "*"
        policy, _ = change({"kind": "policy", "scope": grant_scope, "name": name, "document_json": json.dumps({
            "Version": "2012-10-17", "Statement": [{"Effect": effect, "Action": action, "Resource": arn}]
        })})
        role, _ = change({"kind": "role", "scope": grant_scope, "name": name, "policies": [policy["id"]]})
        grant = {"role": role["id"], "scope": grant_scope, "subject_kind": "user", "subject": reader_name}
        change(dict(grant, kind="grant"))
        return grant

    def simulation_result(cookie=reader, role=None, resources=None):
        payload = {"action": "docs:Get", "resources": resources or [probe_arn]}
        if role:
            payload["active_role"] = {"account": scope, "role": role}
        result, _ = expect(request(iam, "/api/scoped/check", method="POST", cookie=cookie,
                                   payload=payload), {200}, "browser simulation metadata")
        return [(row["decision"], row["scope"]) for row in result["checks"]]

    fixture.need(simulation_result() == [("implicit_deny", None)],
                 "simulation alone exposed resource ownership")
    use = simulation_binding("Use synthetic document without metadata", "Allow", "docs:Get")
    fixture.need(simulation_result() == [("allow", None)], "use permission was treated as metadata permission")
    metadata = simulation_binding("Read synthetic project resource metadata", "Allow", "iam:GetResource")
    fixture.need(simulation_result() == [("allow", project)], "exact metadata policy did not restore project scope")
    fixture.need(simulation_result(role=use["role"]) == [("allow", None)], "selected role borrowed metadata permissions")
    fixture.need(simulation_result(role=metadata["role"]) == [("implicit_deny", project)],
                 "metadata permission must not confer a business action")
    deny = simulation_binding("Deny synthetic project resource metadata", "Deny", "iam:GetResource")
    fixture.need(simulation_result() == [("allow", None)], "explicit metadata deny did not hide scope")
    fixture.need(simulation_result(role=metadata["role"]) == [("implicit_deny", None)],
                 "selected metadata role bypassed global explicit deny")
    fixture.need(simulation_result(admin) == [("allow", project)], "metadata deny escaped the subject")
    expect(request(iam, "/api/scoped/check", method="POST", cookie=reader,
                   payload={"action": "docs:Get", "resources": [probe_arn], "user": "admin"}),
           {403}, "simulation permission does not grant permission to impersonate")
    delegated, _ = expect(request(iam, "/api/scoped/check", method="POST", cookie=admin,
                                  payload={"action": "docs:Get", "resources": [probe_arn], "user": reader_name}),
                          {200}, "explicitly authorized delegated simulation")
    fixture.need([(r["decision"],r["scope"]) for r in delegated["checks"]] == [("allow",project)],
                 "delegated simulation must project metadata using the viewer, not the subject")
    for grant in (deny, metadata, use):
        change(dict(grant, kind="revoke"))
    zone_path = "/api/dns/zones?" + urlencode({"scope": project})
    cluster_path = "/api/kubernetes/clusters?" + urlencode({"scope": project})

    def empty_or_denied(port, path, actor=reader):
        status, data, _ = request(port, path, cookie=actor)
        fixture.need(status == 403 or (status == 200 and data["items"] == []), "unauthorized product data visible")

    zone, _ = expect(request(dns, zone_path, method="POST", cookie=admin, intent="dns-mutation",
                            payload={"name": "isolation-fixture.test"}), {201}, "create DNS zone")
    cluster, _ = expect(request(kube, cluster_path, method="POST", cookie=admin, intent="cluster-mutation",
                               payload={"name": "Isolation cluster"}), {201}, "register Kubernetes cluster")
    empty_or_denied(dns, zone_path, member)
    empty_or_denied(kube, cluster_path, member)
    empty_or_denied(dns, zone_path)
    empty_or_denied(kube, cluster_path)
    for role in ("system/dns-reader", "system/kubernetes-reader"):
        change({"kind": "grant", "subject_kind": "user", "subject": reader_name, "role": role, "scope": project})
    selected_dns = {"role": "system/dns-reader"}
    exact_dns, _ = expect(request(dns, "/api/dns/profile?" + urlencode({
        "scope": project, **selected_dns}), cookie=reader), {200}, "DNS-only project profile")
    fixture.need(exact_dns["current"] is not None and exact_dns["current"]["id"] == project,
                 "DNS-only reader could list zones but could not select the project")
    fixture.need(exact_dns["current"]["name"] == project.rsplit("/", 1)[1]
                 and exact_dns["current"]["public_id"] is None,
                 "product scope discovery exposed IAM project metadata")
    fixture.need(set(exact_dns)=={"authenticated","revision","current","user"},
                 "DNS profile must not return full scope or role catalogs")
    expect(request(dns, "/api/dns/profile?compact=true", cookie=reader), {400}, "obsolete DNS profile mode rejected")
    metadata_rule, _ = change({"kind":"policy","scope":project,"name":"DNS project metadata fixture",
        "document_json":json.dumps({"Version":"2012-10-17","Statement":[
            {"Effect":"Allow","Action":"iam:GetProject","Resource":"*"}]})})
    metadata_role, _ = change({"kind":"role","scope":project,"name":"DNS project metadata fixture",
                               "policies":[metadata_rule["id"]]})
    metadata_binding={"scope":project,"subject_kind":"user","subject":reader_name,"role":metadata_role["id"]}
    change(dict(metadata_binding,kind="grant"))
    for selection in ({}, selected_dns):
        has_selected_dns_role = bool(selection)
        profile_path = "/api/dns/profile?" + urlencode({"scope":project, **selection})
        profile, _ = expect(request(dns, profile_path, cookie=reader), {200}, "DNS metadata respects selected role")
        choices, _ = expect(request(dns,"/api/dns/scopes?" + urlencode({"kind":"projects","scope":project,**selection}),
                                    cookie=reader), {200}, "DNS picker metadata respects selected role")
        choices_project = next(row for row in choices["items"] if row["id"]==project)
        fixture.need(bool(profile["current"]["public_id"]) is not has_selected_dns_role and
                     choices_project==profile["current"], "chosen DNS role borrowed project metadata")
    change(dict(metadata_binding,kind="revoke"))
    account_entry, _ = expect(request(dns, "/api/dns/profile?" + urlencode({
        "scope": scope, **selected_dns}), cookie=reader), {200}, "DNS account entry")
    fixture.need(account_entry["current"] == exact_dns["current"], "account entry lost the authorized DNS project")
    dns_scopes, _ = expect(request(dns, "/api/dns/scopes?" + urlencode({
        "scope": scope, **selected_dns}), cookie=reader), {200}, "DNS-only scope options")
    fixture.need([item["id"] for item in dns_scopes["items"]] == [project],
                 "selected DNS role must show only its projects and no account-level resources")
    dns_projects, _ = expect(request(dns, "/api/dns/scopes?" + urlencode({
        "kind": "projects", "scope": scope, **selected_dns}), cookie=reader), {200}, "DNS project-only directory")
    fixture.need([item["id"] for item in dns_projects["items"]] == [project],
                 "project picker escaped the selected account/role")
    dns_accounts, _ = expect(request(dns, "/api/dns/scopes?kind=accounts", cookie=reader),
                             {200}, "DNS parent account directory")
    fixture.need([(item["id"], item["public_id"]) for item in dns_accounts["items"]] == [(scope, None)],
                 "discovering a DNS child must not expose other accounts or private parent metadata")
    expect(request(dns, "/api/dns/scopes?" + urlencode({
        "kind": "accounts", "scope": project, **selected_dns}), cookie=reader), {400},
        "account picker must not reuse role selection from the old account")
    no_peer, _ = expect(request(dns, "/api/dns/profile?" + urlencode({
        "scope": peer, **selected_dns}), cookie=reader), {200}, "explicit peer DNS profile")
    fixture.need(no_peer["current"] is None, "explicit peer was auto-routed or exposed")
    expect(request(dns, "/api/dns/zones?" + urlencode({"scope": scope, **selected_dns}), cookie=reader),
           {403}, "project DNS role cannot read the account zone list")
    expect(request(dns, zone_path + "&" + urlencode(selected_dns), method="POST", cookie=reader,
                   intent="dns-mutation", payload={"name": "still-denied.test"}), {403}, "DNS-only role cannot write")
    member_page(reader, project, {403})
    for port, path, resource in ((dns, zone_path, zone), (kube, cluster_path, cluster)):
        doc, _ = expect(request(port, path, cookie=reader), {200}, "product reader list")
        fixture.need([row["id"] for row in doc["items"]] == [resource["id"]], "reader scope filtered unexpectedly")
        expect(request(port, path.split("?")[0] + "?" + urlencode({"scope": peer}), cookie=reader),
               {403}, "peer project access")
    expect(request(dns, zone_path, method="POST", cookie=reader, intent="dns-mutation",
                   payload={"name": "denied.test"}), {403}, "read-only write")

    # Actual document updates transition explicit Deny / Allow in a
    # preexisting session, including when its active role is narrower.
    def dns_rule(effect):
        return json.dumps({"Version":"2012-10-17","Statement":[
            {"Effect":effect,"Action":"dns:ListZones","Resource":"*"}]})
    update_policy, _ = change({"kind":"policy","scope":project,"name":"DNS revision policy","document_json":dns_rule("Deny")})
    policy_id=update_policy["id"]
    update_role, _ = change({"kind":"role","scope":project,"name":"DNS revision role","policies":[policy_id]})
    link_policy={"subject_kind":"user","subject":reader_name,"scope":project,"role":update_role["id"]}
    change(dict(link_policy,kind="grant"))
    narrowed=zone_path+"&"+urlencode(selected_dns)
    expect(request(dns,narrowed,cookie=reader),{403},"explicit deny applies across role selection")

    denied_profile, _ = expect(request(dns, "/api/dns/profile?" + urlencode({"scope":project, **selected_dns}),
                                       cookie=reader), {200}, "DNS workspace profile under explicit deny")
    fixture.need(denied_profile["current"] is None, "denied project remained visible in DNS profile")

    # Policy links change what a granted role can do; they are not grants
    # or revocations of the role itself. Verify both audit surfaces.
    role_id = update_role["id"]
    iam_db = nodes["iam"]
    role_literal = "0x" + role_id.encode("ascii").hex()
    def role_policy_audit():
        return iam_db.root("SELECT revision, actor, operation, target FROM `acloud-iam`.scoped_audit "
                           f"WHERE target={role_literal} AND operation='role_policies' ORDER BY revision;")
    def role_policy_detail():
        rows = iam_db.root("SELECT revision, scope_id, role_id, role_arn, attached, detached "
                           "FROM `acloud-iam`.scoped_role_policy_audit "
                           f"WHERE role_id={role_literal} ORDER BY revision;")
        return [(int(rev), owner, role, arn, json.loads(added), json.loads(removed))
                for rev, owner, role, arn, added, removed in rows]
    def policy_links():
        return iam_db.root("SELECT policy_id FROM `acloud-iam`.scoped_role_policy "
                           f"WHERE role_id={role_literal} ORDER BY policy_id;")
    def grant_history():
        return expect(request(iam, audit, method="POST", cookie=admin, payload={
            "scope": project, "limit": 10, "filter": {"field": "role", "value": role_id, "match_kind": "id"},
        }), {200}, "role grant history")[0]["items"]

    actor_id = iam_db.root("SELECT user_id FROM `acloud-iam`.scoped_user_login WHERE username='admin'")[0][0]
    prior_events = grant_history()
    fixture.need(len(prior_events) == 1 and prior_events[0]["operation"] == "grant",
                 "fixture needs one real subject-to-role grant")
    detach = {"kind": "role_policy_delta", "role": role_id, "attach": [], "detach": [policy_id]}
    reattach = {"kind": "role_policies", "role": role_id, "policies": [policy_id]}
    pre_revision = expect(request(iam, "/api/session", cookie=admin), {200}, "pre-link revision")[0]["revision"]
    expect(request(iam, "/api/scoped/role-policy-preview", method="POST", cookie=admin,
                   payload={"change": detach, "expected_revision": pre_revision}), {200}, "preview policy detachment")
    change(detach, {403}, actor=reader)
    fixture.need(role_policy_audit() == [] and policy_links() == [(policy_id,)] and grant_history() == prior_events,
                 "preview or denied update changed policy links or audit history")
    if role_policy_details:
        initial = role_policy_detail()
        fixture.need(len(initial) == 1, "initial role policies need one detail row")
        created, owner, recorded_role, arn, added, removed = initial[0]
        fixture.need((created, owner, recorded_role) == (update_role["revision"], project, role_id)
                     and arn.startswith("arn:acloud:iam:") and removed == []
                     and len(added) == 1 and added[0]["id"] == policy_id
                     and added[0]["arn"].startswith("arn:acloud:iam:"),
                     "role-policy detail must use the actual owner and resource identities")
        iam_db.root("ALTER TABLE `acloud-iam`.scoped_role_policy_audit "
                    "ADD CONSTRAINT fixture_refuse_detach CHECK (JSON_LENGTH(detached)=0);")
        try:
            change(detach, {503})
            fixture.need(role_policy_detail() == initial and role_policy_audit() == []
                         and policy_links() == [(policy_id,)] and grant_history() == prior_events,
                         "failed detail insert did not roll back the entire business transaction")
            fixture.need(request(ports["policy"], "/ready")[1]["revision"] == pre_revision,
                         "failed detail insert advanced the Policy edge")
        finally:
            iam_db.root("ALTER TABLE `acloud-iam`.scoped_role_policy_audit DROP CHECK fixture_refuse_detach;")
    removed, _ = change(detach)
    expect(request(dns,narrowed,cookie=reader), {200}, "same-session detach removes the Deny")
    restored, _ = change(reattach)
    expect(request(dns,narrowed,cookie=reader), {403}, "same-session reattach restores the Deny")
    expect(request(iam, "/api/scoped/changes", method="POST", cookie=admin,
                   payload={"change": detach, "expected_revision": removed["revision"]}),
           {409}, "stale policy detachment")
    fixture.need(role_policy_audit() == [(str(rev), actor_id, "role_policies", role_id)
                 for rev in (removed["revision"], restored["revision"])],
                 "successful link changes must record exact actor, role and revision exactly once")
    fixture.need(policy_links() == [(policy_id,)] and grant_history() == prior_events,
                 "policy changes or stale write changed the binding history")
    for effect,status in (("Allow",200),("Deny",403),("Allow",200)):
        change({"kind":"edit_policy","policy":policy_id,"name":"DNS revision policy","description":"fixture","document_json":dns_rule(effect)})
        doc, _ = expect(request(dns,narrowed,cookie=reader),{status},f"same-session policy document {effect}")
        if status==200:
            fixture.need([x["id"] for x in doc["items"]]==[zone["id"]],"policy document edit changed DNS row identity")
    change(dict(link_policy,kind="revoke"))

    if role_policy_details:
        change(reattach)
        fixture.need(role_policy_detail() == initial + [
            (removed["revision"], project, role_id, arn, [], added),
            (restored["revision"], project, role_id, arn, added, []),
        ], "only real deltas should be recorded using exact historical resource identities")

    history_path = "/api/scoped/role-policy-audit-page"
    def history(payload=None, *, who=admin, status=200):
        return expect(request(iam, history_path, method="POST", cookie=who,
                              payload={"scope": project, "role": role_id, "limit": 2, **(payload or {})}),
                      {status}, "role-policy audit page")[0]

    expect(request(iam, history_path, method="POST", payload={"scope": project, "role": role_id, "limit": 1}),
           {401}, "role policy audit requires a session")
    history({"scope": scope}, status=403)
    history({"scope": peer}, status=403)
    history({"limit": 31}, status=400)
    history(who=reader, status=403)
    history(who=member, status=403)
    history_actions=["iam:GetRole","iam:ListRolePolicyAudit"]
    first = audited_list("role_policy_first", history, history_actions)
    fixture.need(first["available"] == role_policy_details and first["scope"] == project
                 and first["role"] == role_id, "history must report only the exact queried role")
    if role_policy_details:
        fixture.need([event["revision"] for event in first["items"]] == [restored["revision"], removed["revision"]]
                     and first["items"][0]["attached"] == added and first["items"][1]["detached"] == added
                     and all(event["actor"] == actor_id and event["created_at_ms"] > 0 for event in first["items"]),
                     "history page mismatched committed deltas")
        cursor = first["next_cursor"]
        parsed = audited_list("role_policy_continuation", lambda: history({"cursor": cursor}), history_actions)
        fixture.need([event["revision"] for event in parsed["items"]] == [created] and not parsed["next_cursor"],
                     "history continuation started at the wrong revision")
        history({"cursor": "invalid"}, status=400)
        extra_role = change({"kind": "role", "scope": project, "name": "Audit unrelated role", "policies": []})[0]["id"]
        history({"role": extra_role, "cursor": cursor}, status=400)
        parent_policy = change({"kind": "policy", "scope": scope, "name": "Reusable parent",
                                "reusable": True, "document_json": dns_rule("Allow")})[0]["id"]
        changed = change({"kind": "role_policy_delta", "role": role_id,
                          "attach": [parent_policy], "detach": []})[0]
        redacted = history({"limit": 1})["items"][0]
        fixture.need(redacted["revision"] == changed["revision"] and redacted["details_omitted"]
                     and redacted["attached"] == [] and redacted["detached"] == []
                     and parent_policy not in json.dumps(redacted),
                     "audit must not disclose a different scope's policy reference")

        # Verify a dedicated permission, independent of GetRole, and that
        # narrowing to an assigned role cannot borrow GetRole from another.
        def grant_history_action(action, suffix):
            payload = json.dumps({"Version": "2012-10-17", "Statement": [
                {"Effect": "Allow", "Action": action, "Resource": first["role_arn"]}]})
            policy = change({"kind": "policy", "scope": project, "name": "History " + suffix,
                             "document_json": payload})[0]["id"]
            role = change({"kind": "role", "scope": project, "name": "History " + suffix,
                           "policies": [policy]})[0]["id"]
            change({"kind": "grant", "subject_kind": "user", "subject": reader_name,
                    "scope": project, "role": role})
            return role
        audit_role = grant_history_action("iam:ListRolePolicyAudit", "auditor")
        history(who=reader, status=403)
        get_role = grant_history_action("iam:GetRole", "role reader")
        allowed = history(who=reader)
        fixture.need(allowed["items"] == history()["items"], "authorized history scope should be consistent")
        history({"active_role": {"account": scope, "role": audit_role}}, who=reader, status=403)
        history({"active_role": {"account": scope, "role": get_role}}, who=reader, status=403)
        history({"role": extra_role}, who=reader, status=403)
        history({"cursor": cursor}, who=reader, status=400)
        with unavailable("policy"):
            history(status=503)
    else:
        fixture.need(first["items"] == [] and first["next_cursor"] is None,
                     "legacy schema must be distinguished from recorded events")

    # The existing authenticated session must lose product rights after revoke.
    # Restore them separately so the remainder can test Account/Policy outages.
    for role in ("system/dns-reader", "system/kubernetes-reader"):
        change({"kind": "revoke", "subject_kind": "user", "subject": reader_name,
                "role": role, "scope": project})
    empty_or_denied(dns, zone_path)
    empty_or_denied(kube, cluster_path)
    for role in ("system/dns-reader", "system/kubernetes-reader"):
        change({"kind": "grant", "subject_kind": "user", "subject": reader_name,
                "role": role, "scope": project})

    statements = {
        "dns": "SELECT name,scope FROM `acloud-dns`.acloud_dns_zone ORDER BY name;",
        "kubernetes": "SELECT name,scope FROM `acloud-kubernetes`.kubernetes_cluster_directory ORDER BY name;",
    }
    snapshot = {key: nodes[key].root(sql) for key, sql in statements.items()}
    fixture.need(snapshot == {"dns": [("isolation-fixture.test", project)], "kubernetes": [("Isolation cluster", project)]},
                 "product resources did not persist in the owning databases")

    with unavailable("account"):
        _, headers = expect(request(iam, "/api/login", method="POST",
                                    payload={"username": reader_name, "password": reader_password}),
                            {502, 503, 504}, "Account outage credentials must not fall back")
        fixture.need("set-cookie" not in headers, "local credential fallback during Account outage")
    preserved_session = login(reader_name, reader_password)
    for path, body in account_reads:
        expect(account_read(path, body), {200}, "account directory before Policy outage")
    def read_group_profile(status, cookie=admin):
        result, _ = expect(request(iam, "/api/scoped/group-item", method="POST",
                                   cookie=cookie, payload={"scope":default,"group":group["id"]}),
                           {status}, "exact group metadata fail-closed boundary")
        if status == 200:
            fixture.need(result["group"]["id"] == group["id"], "wrong group profile returned")
        else:
            fixture.need("group" not in result, "group metadata returned without authorization")
    read_group_profile(401, cookie=None)
    read_group_profile(200)
    with unavailable("policy"):
        read_group_profile(503)
        _, headers = expect(request(iam, "/api/login", method="POST", cookie=preserved_session,
                                    payload={"username": reader_name, "password": reader_password}),
                            {503}, "Policy outage prevents session replacement")
        fixture.need("set-cookie" not in headers, "failed login emitted a new session cookie")
        expect(request(account, "/api/account/summary", cookie=admin), {503},
               "unavailable Policy must not look like an account permission denial")
        for path, body in account_reads:
            data, _ = expect(account_read(path, body), {503}, "unavailable Policy cannot return a partial account directory")
            fixture.need(not {"users","accounts","items"}.intersection(data), "outage returned directory rows")
        for port, path, intent, body in (
            (dns, zone_path, "dns-mutation", {"name": "policy-offline.test"}),
            (kube, cluster_path, "cluster-mutation", {"name": "Offline Policy"}),
        ):
            expect(request(port, path, cookie=admin), {502, 503, 504}, "Policy outage read must fail closed")
            expect(request(port, path, method="POST", cookie=admin, intent=intent, payload=body),
                   {502, 503, 504}, "Policy outage write must fail closed")
        fixture.need(snapshot == {key: nodes[key].root(sql) for key, sql in statements.items()},
                     "Policy outage changed product data")
    session, _ = expect(request(iam, "/api/session", cookie=preserved_session), {200},
                        "failed login must preserve the previous cookie")
    fixture.need(session["authenticated"] and session["user"]["username"] == reader_name,
                 "Policy recovery did not restore the existing authorized session")
    read_group_profile(200)
    for path, body in account_reads:
        expect(account_read(path, body), {200}, "account directory recovered without relogin")
    for suffix in ("dns-occupied", "kube-occupied", "dependency-down"):
        change({"kind": "project", "account": scope, "code": suffix, "name": suffix})
    dns_busy, kube_busy, dependency_down = (scope + "/" + name for name in
                                           ("dns-occupied", "kube-occupied", "dependency-down"))
    expect(request(dns, "/api/dns/zones?" + urlencode({"scope": dns_busy}), method="POST",
                   cookie=admin, intent="dns-mutation", payload={"name": "occupied.test"}),
           {201}, "DNS occupancy fixture")
    expect(request(kube, "/api/kubernetes/clusters?" + urlencode({"scope": kube_busy}), method="POST",
                   cookie=admin, intent="cluster-mutation", payload={"name": "Occupied cluster"}),
           {201}, "Kubernetes occupancy fixture")
    for busy in (dns_busy, kube_busy):
        change({"kind": "remove_workspace", "id": busy}, {409})
    with unavailable("dns"):
        change({"kind": "remove_workspace", "id": dependency_down}, {502, 503, 504})
        persisted = nodes["iam"].root("SELECT id FROM `acloud-iam`.scoped_scope "
                                     "WHERE id='a/isolation-fixture/dependency-down';")
        fixture.need(persisted == [(dependency_down,)], "DNS outage deleted a workspace")
    for empty in (peer, dependency_down):
        change({"kind": "remove_workspace", "id": empty})
    # A direct SQL edit of an unrelated stored document must not acquire
    # validation merely because its ID existed in the previous graph.
    db=nodes["iam"]
    sql="USE `acloud-iam`; "
    before=db.root(sql+"SELECT revision FROM scoped_revision WHERE id=1;")
    prior_policy=db.root(sql+"SELECT doc FROM scoped_policy WHERE id='system/dns-reader';")[0][0]
    malformed=json.dumps({"Version":"2012-10-17","Statement":[{"Effect":"Broken","Action":"dns:ListZones","Resource":"*"}]})
    def edit_stored_document(value):
        return db.root(sql+"UPDATE scoped_policy SET doc=CONVERT(0x"+value.encode().hex()+" USING utf8mb4) "
                        "WHERE id='system/dns-reader';")
    audit_before=db.root(sql+"SELECT COUNT(*) FROM scoped_audit;")
    operation={"kind":"project","account":scope,"code":"validator-atomic","name":"Validator atomic"}
    # Malformed JSON exits while traversing rows; a valid JSON document with
    # an invalid Effect fails after traversal. Both must roll back fully.
    for document in ("{", malformed):
        edit_stored_document(document)
        try:
            page=change(operation,{400})
            fixture.need("回滚" in page[0]["error"],"wrong failure from unrelated changed document")
            fixture.need(db.root(sql+"SELECT revision FROM scoped_revision WHERE id=1;")==before,
                         "validation failure changed stored revision")
            fixture.need(db.root(sql+"SELECT COUNT(*) FROM scoped_audit;")==audit_before,
                         "validation failure leaked its audit change")
            fixture.need(not db.root(sql+"SELECT id FROM scoped_scope WHERE slug='validator-atomic';"),
                         "validation failure leaked project")
            fixture.need(request(ports["policy"],"/ready")[1]["revision"]==int(before[0][0]),
                         "validation failure advanced policy revision")
        finally:
            edit_stored_document(prior_policy)
    change(operation)
    # Capability flags use the same Policy decisions as the actual mutation.
    capability_scope = "a/policy-capability-fixture"
    change({"kind":"account","code":"policy-capability-fixture","name":"Policy capability fixture",
            "owner_user":"admin"})
    grant_projects = [change({"kind":"project","account":capability_scope,
        "code":f"delegation-{index}","name":f"Delegation target {index}"})[0]["id"] for index in range(2)]
    allowed_project, denied_project = grant_projects
    for name in ("capability-operator","capability-subject"):
        change({"kind":"user","username":name,"password":password}, account_api=True)
        if name=="capability-subject":
            change({"kind":"add_member","scope":allowed_project,"username":name})
        change({"kind":"add_member","scope":capability_scope,"username":name})
    grant_fixture_session("capability-operator")
    operator = login("capability-operator",password)
    def capability_role(name, statements):
        policy = change({"kind":"policy","scope":capability_scope,"name":name,
            "document_json":json.dumps({"Version":"2012-10-17","Statement":statements})})[0]["id"]
        return change({"kind":"role","scope":capability_scope,"name":name,"policies":[policy]})[0]["id"]
    read_actions = ["iam:GetAccount","iam:GetUser","iam:GetRole","iam:ListWorkspace",
                    "iam:ListRoleGrants","iam:ListScopeRoleGrants","iam:ListUsers"]
    action_role = capability_role("Exact capability actions", [
        {"Effect":"Allow","Action":read_actions+["iam:SetAccountMemberAccess"],"Resource":"*"},
        {"Effect":"Deny","Action":["iam:RevokeRole","iam:RemoveAccountMember"],"Resource":"*"},
    ])
    action_grant = {"kind":"grant","scope":capability_scope,"role":action_role,
                    "subject_kind":"user","subject":"capability-operator"}
    change(action_grant)
    def capability_member():
        return next(r for r in member_page(operator,capability_scope,{200})["items"]
                    if r["username"]=="capability-subject")
    def member_actions(scope, user, active=None):
        result,_=expect(request(iam,"/api/scoped/workspace-member-actions",method="POST",cookie=operator,
            payload={"scope":scope,"user":user,"active_role":active}),{200},"member action capabilities")
        return result
    relation_role=change({"kind":"role","scope":capability_scope,"name":"Exact relation target"})[0]["id"]
    other_relation_role=change({"kind":"role","scope":capability_scope,"name":"Unlisted relation target"})[0]["id"]
    relation_group=change({"kind":"group","scope":capability_scope,"name":"Relation group","code":"relation-probe"})[0]["id"]
    change(dict(action_grant,role=relation_role,subject="capability-subject"))
    change(dict(action_grant,role=relation_role,subject_kind="group",subject=relation_group))
    relation_scope={"scope":capability_scope}
    relation_path="/api/scoped/catalog-relations-page"
    def relation_rows(role,relation,status=200,active=None):
        return expect(request(iam,relation_path,method="POST",cookie=operator,payload={
            "workspace":dict(relation_scope,**({"active_role":active} if active else {})),
            "kind":"role","id":role,"relation":relation,"limit":15}),{status},"exact role subject list")[0]
    relation_read=expect(request(iam,"/api/scoped/catalog-item",method="POST",cookie=operator,
        payload={"workspace":relation_scope,"kind":"role","id":relation_role}),{200},"exact target role ARN")[0]
    relation_arn=relation_read["item"]["arn"]
    relation_rows(relation_role,"users",403)  # ListRoleGrants alone is not enough.
    observer_name="Exact role subject reader"
    observer_policy={"Effect":"Allow","Action":"iam:ListRoleSubjects","Resource":relation_arn}
    observer=capability_role(observer_name,[observer_policy])
    observer_binding=dict(action_grant,role=observer)
    change(observer_binding)
    change(dict(action_grant,kind="revoke"))
    selected_observer={"account":capability_scope,"role":observer}
    for relation in ("users","groups"):
        items=relation_rows(relation_role,relation,active=selected_observer)["items"]
        fixture.need(len(items)==1 and "can_revoke" not in items[0],"role subject list evaluated a write")
        preview,_=expect(request(iam,"/api/scoped/grant-revoke-capability",method="POST",cookie=operator,payload={
            "scope":items[0]["scope"],"role":relation_role,"all_projects":items[0]["all_projects"],
            "active_role":selected_observer,
        }),{200},"on-demand role subject revoke check")
        fixture.need(preview["allowed"] is False,"exact role subject viewer is not read-only")
    relation_rows(other_relation_role,"users",403,active=selected_observer)
    deny_observer=capability_role("Exact role list denied",[
        {"Effect":"Deny","Action":"iam:ListRoleSubjects","Resource":relation_arn}])
    deny_observer_binding=dict(action_grant,role=deny_observer)
    change(deny_observer_binding)
    relation_rows(relation_role,"users",403,active=selected_observer)
    change(dict(deny_observer_binding,kind="revoke"))
    relation_rows(relation_role,"users",active=selected_observer)
    # Keep the narrow observer isolated from the other read scenarios.
    change(dict(observer_binding,kind="revoke"))
    observer=capability_role("Personal binding reader",[
        {"Effect":"Allow","Action":[a for a in read_actions if a!="iam:ListScopeRoleGrants"]+["iam:GetGroup"],"Resource":"*"},
        observer_policy])
    observer_binding=dict(action_grant,role=observer)
    change(observer_binding)
    other_subject = nodes["iam"].root("SELECT user_id FROM `acloud-iam`.scoped_user_login "
                                    "WHERE username='capability-subject';")[0][0]
    operator_id = nodes["iam"].root("SELECT user_id FROM `acloud-iam`.scoped_user_login "
                                 "WHERE username='capability-operator';")[0][0]
    personal_policy=change({"kind":"policy","scope":"system","name":"Personal directory without membership inspection",
        "document_json":json.dumps({"Version":"2012-10-17","Statement":[
            {"Effect":"Allow","Action":["iam:ListPersonalUsers","iam:GetUser"],"Resource":"*"}]})})[0]["id"]
    personal_role=change({"kind":"role","scope":"system","name":"Personal directory without membership inspection",
                          "policies":[personal_policy]})[0]["id"]
    personal_binding=dict(action_grant,scope="system",role=personal_role)
    change(personal_binding)
    def person_accounts():
        data, _ = expect(account_read("/user-accounts-page", {"user":other_subject,"page":{"limit":15}}, operator),
                         {200}, "personal account relation policy")
        return [r["id"] for r in data["accounts"]]
    fixture.need(person_accounts()==[],"directory visibility conferred account-membership inspection")
    exact_person_arn="arn:acloud:iam:::user/"+other_subject
    person_allow=capability_role("Exact target account membership read",[
        {"Effect":"Allow","Action":"iam:ViewMemberPermissions","Resource":exact_person_arn}])
    person_grant=dict(action_grant,role=person_allow)
    change(person_grant)
    fixture.need(person_accounts()==[capability_scope],"exact membership read did not work")
    person_deny=capability_role("Exact target account membership denied",[
        {"Effect":"Deny","Action":"iam:ViewMemberPermissions","Resource":exact_person_arn}])
    person_denial=dict(action_grant,role=person_deny)
    change(person_denial)
    fixture.need(person_accounts()==[],"explicit membership deny was bypassed")
    change(dict(person_denial,kind="revoke"))
    fixture.need(person_accounts()==[capability_scope],"removing deny did not restore membership read")
    change(dict(person_grant,kind="revoke"))
    fixture.need(person_accounts()==[],"revoked membership read remained effective in the same session")
    change(dict(personal_binding,kind="revoke"))
    def grants_for(active, status=200, **filters):
        return expect(request(iam,"/api/scoped/grants-page",method="POST",cookie=operator,payload={
            "scope":capability_scope,"active_role":{"account":capability_scope,"role":active},
            "limit":30,**filters}),{status},"exact grant list")[0].get("items",[])
    def revoke_hint(row, active=None):
        result,_=expect(request(iam,"/api/scoped/grant-revoke-capability",method="POST",cookie=operator,payload={
            "scope":row["scope"],"role":row["role"],"all_projects":row["all_projects"],
            "active_role":active,
        }),{200},"on-demand Policy revoke capability")
        return result["allowed"]
    own_rows=grants_for(observer)
    fixture.need(own_rows and all(r["subject"]==operator_id and "can_revoke" not in r and not revoke_hint(r,{"account":capability_scope,"role":observer}) for r in own_rows),
                 "personal grant-list permission exposed other grants or writes")
    grants_for(observer,403,user=other_subject)
    grants_for(observer,403,group=relation_group)
    scope_auditor=capability_role("Scope bindings reader without workspace management",[
        {"Effect":"Allow","Action":read_actions+["iam:GetGroup"],"Resource":"*"}])
    scope_auditor_binding=dict(action_grant,role=scope_auditor)
    change(scope_auditor_binding)
    fixture.need(any(r["role"]==relation_role and not revoke_hint(r,{"account":capability_scope,"role":scope_auditor}) for r in grants_for(scope_auditor,user=other_subject)),
                 "scope grant read incorrectly required workspace management")
    fixture.need(any(r["role"]==relation_role and not revoke_hint(r,{"account":capability_scope,"role":scope_auditor}) for r in grants_for(scope_auditor,group=relation_group)),
                 "group grant read incorrectly required workspace management")
    fixture.need(any(r["role"]==relation_role and r["subject"]==other_subject for r in grants_for(scope_auditor)),
                 "workspace grant listing failed to include allowed subjects")
    grants_for(observer,403,user=other_subject)
    deny_scope_auditor=capability_role("Scope bindings explicit deny",[
        {"Effect":"Deny","Action":"iam:ListScopeRoleGrants","Resource":"*"}])
    deny_scope_binding=dict(action_grant,role=deny_scope_auditor)
    change(deny_scope_binding)
    grants_for(scope_auditor,403,user=other_subject)
    fixture.need(bool(grants_for(scope_auditor,user=operator_id)),"scope enumeration deny blocked own list")
    change(dict(deny_scope_binding,kind="revoke"))
    fixture.need(bool(grants_for(scope_auditor,user=other_subject)),"same session did not recover scoped reads")
    change(dict(scope_auditor_binding,kind="revoke"))
    grants_for(observer,403,user=other_subject)
    change(dict(observer_binding,kind="revoke"))
    change(action_grant)
    relation_rows(relation_role,"users",403)
    change(dict(action_grant,kind="revoke",role=relation_role,subject="capability-subject"))
    change(dict(action_grant,kind="revoke",role=relation_role,subject_kind="group",subject=relation_group))
    row = member_actions(capability_scope,capability_member()['id'])
    fixture.need(row["can_set_account_access"] and not row["can_remove_account_member"],
                 "member menu authorization must not infer remove from toggle")
    toggle = {"kind":"set_account_access","account":capability_scope,"user":"capability-subject","disabled":True}
    change(toggle, actor=operator)
    fixture.need(capability_member()["disabled"], "toggle was granted but did not take effect")
    change(dict(toggle,disabled=False), actor=operator)
    change({"kind":"remove_account_access","account":capability_scope,"user":"capability-subject"},
           {403}, actor=operator)
    grant_payload = {"scope":capability_scope,"limit":30}
    def capability_grant():
        page = expect(request(iam,"/api/scoped/grants-page",method="POST",cookie=operator,payload=grant_payload),
                      {200},"Policy-based revoke capability")[0]
        return next(row for row in page["items"] if row["role"]==action_role)
    fixture.need(not revoke_hint(capability_grant()),"explicit revoke Deny must suppress the action")
    change(dict(action_grant,kind="revoke"),{403},actor=operator)
    def selected_rows(role):
        page,_=expect(request(iam,"/api/scoped/grants-page",method="POST",cookie=operator,payload={
            **grant_payload,"active_role":{"account":capability_scope,"role":role},
        }),{200},"selected role current-scope grant list")
        return page["items"]
    fixture.need(any(r["role"]==action_role and not revoke_hint(r,{"account":capability_scope,"role":action_role}) for r in selected_rows(action_role)),
                 "selected role could not read its current-scope grant list")
    no_grants=capability_role("Current-scope grant list denied", [
        {"Effect":"Allow","Action":["iam:GetUser","iam:GetRole"],"Resource":"*"},
        {"Effect":"Deny","Action":"iam:ListRoleGrants","Resource":"*"},
    ])
    no_grants_binding=dict(action_grant,role=no_grants)
    change(no_grants_binding)
    fixture.need(selected_rows(no_grants)==[],"grant list ignored selected-role denial")
    fixture.need(selected_rows(action_role)==[],"another active binding's explicit denial was ignored")
    change(dict(no_grants_binding,kind="revoke"))
    fixture.need(any(r["role"]==action_role for r in selected_rows(action_role)),
                 "current-scope reads did not recover after deny binding was revoked")
    # Change the attached policy document, not the person or their session.
    policy_id = nodes["iam"].root("SELECT policy_id FROM `acloud-iam`.scoped_role_policy "
                                  f"WHERE role_id='{action_role}';")[0][0]
    change({"kind":"edit_policy","policy":policy_id,"name":"Exact capability actions","description":"fixture",
            "document_json":json.dumps({"Version":"2012-10-17","Statement":[
                {"Effect":"Allow","Action":read_actions+["iam:RevokeRole"],"Resource":"*"}]})})
    fixture.need(revoke_hint(capability_grant()),"updated exact revoke Allow did not reach the same session")
    fixture.need(not member_actions(capability_scope,capability_member()['id'])["can_set_account_access"],"old account toggle Allow is still visible")
    change(dict(action_grant,kind="revoke"),actor=operator)
    member_page(operator,capability_scope,{403})
    # Membership removal must not silently revoke a custom role that this
    # operator cannot revoke explicitly. Verify both user-directory surfaces.
    removable_role = change({"kind":"role","scope":allowed_project,
        "name":"Membership lifecycle test role"})[0]["id"]
    removal = {"kind":"remove_member","scope":allowed_project,"user":"capability-subject"}
    attached = {"kind":"grant","scope":allowed_project,"role":removable_role,
        "subject_kind":"user","subject":"capability-subject"}
    change(attached)
    removal_allow = {"Effect":"Allow",
        "Action":read_actions+["iam:GetProject","iam:RemoveMember","iam:RevokeRole"],"Resource":"*"}
    removal_deny = {"Effect":"Deny","Action":"iam:RevokeRole","Resource":"*"}
    removal_role = capability_role("Membership lifecycle operator",[removal_allow,removal_deny])
    removal_binding = dict(action_grant,role=removal_role)
    change(removal_binding)
    removal_selection = {"account":capability_scope,"role":removal_role}
    def removal_hint():
        page,_=expect(request(iam,"/api/scoped/workspace-members-page",method="POST",cookie=operator,
            payload={"scope":allowed_project,"limit":30,"active_role":removal_selection}),{200},"member removal hint")
        [member]=[row for row in page["items"] if row["username"]=="capability-subject"]
        return member_actions(allowed_project,member["id"],removal_selection)["can_remove_project_member"]
    fixture.need(removal_hint() is False,"member removal action ignored the revoke denial")
    before_remove=nodes["iam"].root("SELECT revision FROM `acloud-iam`.scoped_revision;")
    change(removal,{403},actor=operator,active_role=removal_selection)
    fixture.need(nodes["iam"].root("SELECT revision FROM `acloud-iam`.scoped_revision;")==before_remove,
                 "denied member removal changed the revision")
    removal_policy = nodes["iam"].root("SELECT policy_id FROM `acloud-iam`.scoped_role_policy "
                                       f"WHERE role_id='{removal_role}';")[0][0]
    change({"kind":"edit_policy","policy":removal_policy,"name":"Membership lifecycle operator",
            "description":"fixture","document_json":json.dumps(
                {"Version":"2012-10-17","Statement":[removal_allow]})})
    fixture.need(removal_hint() is True,"same session did not receive the revised revoke permission")
    change(removal,actor=operator,active_role=removal_selection)
    change(dict(attached,kind="revoke"),{404})
    change(dict(removal_binding,kind="revoke"))
    # Exact SetMember is sufficient; no additional system authorization.
    new_login="exact-membership-subject"
    new_person=change({"kind":"user","username":new_login,"password":password},account_api=True)[0]["id"]
    member_arn="arn:acloud:iam:::user/"+new_person
    scoped_add={"kind":"add_member","scope":allowed_project,"username":new_login}
    allowed_number=nodes["iam"].root("SELECT public_id FROM `acloud-iam`.scoped_workspace_number "
                                    f"WHERE scope_id='{allowed_project}';")[0][0]
    member_statement={"Effect":"Allow","Action":"iam:SetMember","Resource":member_arn,
                      "Condition":{"StringEquals":{"acloud:workspaceproject":allowed_number}}}
    member_writer=capability_role("Exact membership writer",[member_statement])
    member_binding=dict(action_grant,role=member_writer)
    member_active={"account":capability_scope,"role":member_writer}
    change(member_binding)
    blocking_role=capability_role("Exact membership deny",[dict(member_statement,Effect="Deny")])
    blocking_binding=dict(action_grant,role=blocking_role)
    change(blocking_binding)
    before_add=nodes["iam"].root("SELECT revision FROM `acloud-iam`.scoped_revision;")
    change(scoped_add,{403},actor=operator,active_role=member_active)
    fixture.need(nodes["iam"].root("SELECT revision FROM `acloud-iam`.scoped_revision;")==before_add,
                 "denied membership creation changed revision")
    change(dict(blocking_binding,kind="revoke"))
    change(dict(scoped_add,scope=denied_project),{403},actor=operator,active_role=member_active)
    change(scoped_add,actor=operator,active_role=member_active)
    fixture.need(nodes["iam"].root("SELECT scope_id FROM `acloud-iam`.scoped_member "
                 f"WHERE user_id='{new_person}';")==[(allowed_project,)],
                 "exact scoped SetMember did not create exactly one membership")
    fixture.need(not nodes["iam"].root("SELECT role_id FROM `acloud-iam`.scoped_grant "
                                      f"WHERE subject_kind='user' AND subject_id='{new_person}';"),
                 "membership automatically granted a role")
    change(dict(member_binding,kind="revoke"))
    # A Deny in one project must prevent the whole request, and must survive
    # selection of the otherwise allowed role. Test the ordinary and both
    # explicit-scope batch forms against the same real Policy and audit revision.
    delegation_role = capability_role("Delegation fixture writer", [
        {"Effect":"Allow","Action":read_actions+["iam:GetGroup","iam:GetProject","iam:GrantRole","iam:RevokeRole"],
         "Resource":"*"}
    ])
    change(dict(action_grant,role=delegation_role))
    selected_delegate={"account":capability_scope,"role":delegation_role}
    project_deny=change({"kind":"policy","scope":denied_project,"name":"Project delegation deny",
        "document_json":json.dumps({"Version":"2012-10-17","Statement":[
            {"Effect":"Deny","Action":["iam:GrantRole","iam:RevokeRole"],"Resource":"*"}]})})[0]["id"]
    deny_role=change({"kind":"role","scope":denied_project,"name":"Project denial","policies":[project_deny]})[0]["id"]
    deny_binding=dict(action_grant,scope=denied_project,role=deny_role)
    change(deny_binding)
    target_roles=[change({"kind":"role","scope":capability_scope,"reusable":True,
        "name":f"Delegation target role {index}"})[0]["id"] for index in range(2)]
    target_group=change({"kind":"group","scope":capability_scope,"code":"delegation-target",
                         "name":"Delegation subject group"})[0]["id"]
    direct={"kind":"grant","scope":denied_project,"role":target_roles[0],
            "subject_kind":"user","subject":"capability-subject"}
    targets={"kind":"projects","ids":grant_projects}
    bulk={"kind":"grant_targets","account":capability_scope,"target":targets,
          "role":direct["role"],"subject_kind":direct["subject_kind"],"subject":direct["subject"]}
    group_bulk={"kind":"group_role_grants","account":capability_scope,"target":targets,
                "roles":target_roles,"group":target_group}
    # Listing roles is distinct from reading details or granting a role.
    # Collection membership must not depend on either per-object decision.
    picker_role = capability_role("Group grant-options observer", [{
        "Effect":"Allow","Action":["iam:GetGroup","iam:ListGrantOptions","iam:ListRoleGrants"],
        "Resource":"*",
    }])
    picker_binding = dict(action_grant,role=picker_role)
    change(picker_binding)
    picker_selection={"account":capability_scope,"role":picker_role}
    picker_query={"account":capability_scope,"group":target_group,"kind":"role",
                  "for_group":True,"limit":20,"active_role":picker_selection,"query":"Delegation target role"}
    wildcard_target={"kind":"all_projects"}
    account_target={"kind":"account"}
    def picker(target, statuses=frozenset({200}), **extra):
        result,_=expect(request(iam,"/api/scoped/grant-options-page",method="POST",cookie=operator,
            payload=dict(picker_query,target=target,**extra)),statuses,"group grant-options Policy")
        return {row["id"] for row in result.get("items", [])}
    for selected_target in (account_target,targets,wildcard_target):
        fixture.need(picker(selected_target)==set(target_roles),"ListGrantOptions must not require GetRole or GrantRole")
    picker(account_target,{403},group="a/default/not-this-account")
    change(dict(group_bulk,target=account_target),{403},actor=operator,active_role=picker_selection)
    def enable_picker_grant(role, extra_actions):
        [policy]=nodes["iam"].root("SELECT policy_id FROM `acloud-iam`.scoped_role_policy "
                                   f"WHERE role_id=0x{role.encode('ascii').hex()};")
        change({"kind":"edit_policy","policy":policy[0],"name":"Authorized grant-options fixture","description":"",
                "document_json":json.dumps({"Version":"2012-10-17","Statement":[{
                    "Effect":"Allow","Action":extra_actions+["iam:ListGrantOptions",
                                                           "iam:ListRoleGrants","iam:GrantRole"],"Resource":"*",
                }, {"Effect":"Deny","Action":"iam:GetRole","Resource":"*"}]})})
    enable_picker_grant(picker_role,["iam:GetGroup"])
    fixture.need(picker(targets)==set(target_roles),"GrantRole Deny must not filter a list")
    change(group_bulk,{403},actor=operator,active_role=picker_selection)
    fixture.need(picker({"kind":"projects","ids":[allowed_project]})==set(target_roles),
                 "explicit GrantRole Deny in one project affected a sibling")
    change(dict(deny_binding,kind="revoke"))
    for selected_target in (account_target,targets,wildcard_target):
        fixture.need(picker(selected_target)==set(target_roles),"permitted role cannot list matching group options")
    # Two projects and two rows: the selected group's preflight is one
    # batch. No GetRole or GrantRole checks belong to candidate enumeration.
    offset=policy_log.stat().st_size
    fixture.need(picker(targets,active_role=None)==set(target_roles),"unselected group grant options differ")
    preflight={"iam:ListGrantOptions":2,"iam:ListRoleGrants":2,"iam:GetGroup":2}
    expected_actions=preflight|{"iam:GetRole":0,"iam:GrantRole":0}
    deadline=time.monotonic()+5
    while time.monotonic()<deadline:
        with policy_log.open() as stream:
            stream.seek(offset)
            events=[json.loads(line) for line in stream
                    if line.startswith("{") and line.rstrip().endswith("}")]
        rows=[row for row in events if row.get("event")=="policy_decision" and
              row.get("username")=="capability-operator" and row.get("selected_role") is None and
              row.get("action") in expected_actions]
        counts={action:sum(row["action"]==action for row in rows) for action in expected_actions}
        if all(counts[action]>=count for action,count in expected_actions.items()):
            batches={row["policy_request_id"] for row in rows}
            fixture.need(counts==expected_actions and len(batches)==1,
                         f"group picker should use a single preflight and no role checks: {counts}, {batches}")
            break
        time.sleep(.05)
    else:
        raise AssertionError(f"missing group-picker Policy decisions: {counts}")
    temporary_wildcard={"kind":"grant_targets","account":capability_scope,"target":wildcard_target,
                        "role":target_roles[0],"subject_kind":"group","subject":target_group}
    change(temporary_wildcard)
    fixture.need(picker(wildcard_target)=={target_roles[1]},"existing group wildcard was offered again")
    change({"kind":"revoke_all_projects","account":capability_scope,"role":target_roles[0],
            "subject_kind":"group","subject":target_group})
    temporary_group=dict(temporary_wildcard,target={"kind":"projects","ids":[allowed_project]})
    change(temporary_group)
    fixture.need(picker(targets)=={target_roles[1]},"existing group grant in one target was offered again")
    change({"kind":"revoke","scope":allowed_project,"role":target_roles[0],
            "subject_kind":"group","subject":target_group})
    picker_deny_policy=change({"kind":"policy","scope":denied_project,"name":"Deny listing group grants",
        "document_json":json.dumps({"Version":"2012-10-17","Statement":[{
            "Effect":"Deny","Action":"iam:ListRoleGrants","Resource":"*"}]})})[0]["id"]
    picker_deny_role=change({"kind":"role","scope":denied_project,"name":"Deny listing group grants",
                            "policies":[picker_deny_policy]})[0]["id"]
    picker_deny=dict(action_grant,scope=denied_project,role=picker_deny_role)
    change(picker_deny)
    picker(targets,{403})
    fixture.need(picker({"kind":"projects","ids":[allowed_project]})==set(target_roles),
                 "project-level deny affected a sibling")
    change(dict(picker_deny,kind="revoke"))
    with unavailable("policy"):
        picker(account_target,{503})
    fixture.need(picker(account_target)==set(target_roles),"picker did not recover after Policy restart")
    user_picker_role=capability_role("Exact user grant-options observer", [{
        "Effect":"Allow","Action":["iam:GetUser","iam:ListGrantOptions","iam:ListRoleGrants"],
        "Resource":"*",
    }])
    user_picker_binding=dict(action_grant,role=user_picker_role)
    change(user_picker_binding)
    subject="capability-subject"
    wanted={"kind":"grant","scope":capability_scope,"role":target_roles[0],"subject_kind":"user","subject":subject}
    def user_options(username, selection, status=200):
        result,_=expect(request(iam,"/api/scoped/grant-options-page",method="POST",cookie=operator,payload={
            "account":capability_scope,"target":account_target,"kind":"role","limit":20,
            "user":username,"active_role":selection,"query":"Delegation target role",
        }),{status},"single-user picker Policy")
        return {row["id"] for row in result.get("items", [])}
    selected_user_picker={"account":capability_scope,"role":user_picker_role}
    fixture.need(user_options(subject,selected_user_picker)==set(target_roles),"user picker must follow collection permission")
    change(dict(wanted,role=target_roles[1]),{403},actor=operator,active_role=selected_user_picker)
    enable_picker_grant(user_picker_role,["iam:GetUser"])
    fixture.need(user_options(subject,selected_user_picker)==set(target_roles),"authorized role options missing")
    change(wanted,actor=operator,active_role=selected_user_picker)
    fixture.need(user_options(subject,selected_user_picker)=={target_roles[1]},"existing binding reappeared with exact list permissions alone")
    user_options(subject,picker_selection,403)  # Group-only role cannot borrow GetUser from other roles.
    change({"kind":"user","username":"picker-unrelated-user","password":password}, account_api=True)
    user_options("picker-unrelated-user",selected_user_picker,403)  # No target membership.
    change(dict(wanted,kind="revoke"))
    fixture.need(user_options(subject,selected_user_picker)==set(target_roles),"revoked binding still hidden")
    change(dict(user_picker_binding,kind="revoke"))
    change(dict(picker_binding,kind="revoke"))
    change(deny_binding)

    def delegation_revision():
        return expect(request(iam,"/api/session",cookie=admin),{200},"delegation revision")[0]["revision"]
    # Selection must narrow the actual write's checks. GetRole does not
    # confer GrantRole or substitute for access to the submitted group.
    group_selected_wildcard={"kind":"grant_targets","account":capability_scope,
        "target":{"kind":"all_projects"},"role":target_roles[0],"subject_kind":"group","subject":target_group}
    group_selected_project=dict(group_selected_wildcard,target={"kind":"projects","ids":[allowed_project]},
                                role=target_roles[1])
    narrow=capability_role("Selected grant with no group read", [{
        "Effect":"Allow","Action":["iam:GrantRole","iam:GetRole"],"Resource":"*",
    }])
    binding=dict(action_grant,role=narrow)
    change(binding)
    at={"account":capability_scope,"role":narrow}
    before=delegation_revision()
    for grant in (group_selected_wildcard,group_selected_project):
        change(grant,{403},actor=operator,active_role=at)
    fixture.need(delegation_revision()==before,"failed selected group visibility changed the revision")
    change(dict(binding,kind="revoke"))
    # Use a distinct group to exercise successful direct and all-projects writes
    # without changing the later role/read fixture bindings in this account.
    checked_group=change({"kind":"group","scope":capability_scope,"code":"delegate-selected-regression",
                          "name":"Delegate using selected role"})[0]["id"]
    change(picker_binding)
    change(dict(group_selected_wildcard,subject=checked_group),actor=operator,active_role=picker_selection)
    change(dict(group_selected_project,subject=checked_group),actor=operator,active_role=picker_selection)
    change(dict(picker_binding,kind="revoke"))
    change({"kind":"revoke_all_projects","account":capability_scope,"role":target_roles[0],
            "subject_kind":"group","subject":checked_group},actor=operator,active_role=selected_delegate)
    change({"kind":"revoke","scope":allowed_project,"role":target_roles[1],"subject_kind":"group",
            "subject":checked_group},actor=operator,active_role=selected_delegate)

    before_denials=delegation_revision()
    for operation in (direct,bulk,group_bulk):
        change(operation,{403},actor=operator,active_role=selected_delegate)
    fixture.need(delegation_revision()==before_denials,"denial left a partial grant or audit revision")
    # An allowed grant and revoke elsewhere must remain possible.
    change(dict(direct,scope=allowed_project),actor=operator,active_role=selected_delegate)
    change(dict(direct,kind="revoke",scope=allowed_project),actor=operator,active_role=selected_delegate)
    change(direct)
    change(dict(direct,kind="revoke"),{403},actor=operator,active_role=selected_delegate)
    change(dict(direct,kind="revoke"))
    change(dict(deny_binding,kind="revoke"))
    change(bulk,actor=operator,active_role=selected_delegate)
    change(group_bulk,actor=operator,active_role=selected_delegate)
    for scope in grant_projects:
        change(dict(direct,kind="revoke",scope=scope),actor=operator,active_role=selected_delegate)
    # A custom delegator can distinguish the role's owner, the grant target
    # and the binding mode. Write and read-side revoke capabilities share facts.
    bound_policy = [
        {"Effect":"Allow","Action":read_actions+["iam:GetProject","iam:GetGroup"],"Resource":"*"},
        {"Effect":"Allow","Action":["iam:GrantRole","iam:RevokeRole"],"Resource":"*",
         "Condition":{"StringEquals":{"acloud:roleownerkind":"account","acloud:bindingtargetkind":"project",
                                      "acloud:bindingmode":"direct"}}},
        {"Effect":"Deny","Action":["iam:GrantRole","iam:RevokeRole"],"Resource":"*",
         "Condition":{"StringEquals":{"acloud:bindingmode":"all_projects"}}},
    ]
    conditional_role=capability_role("Custom conditional delegation",bound_policy)
    conditional_binding=dict(action_grant,role=conditional_role)
    change(conditional_binding)
    conditional_selection={"account":capability_scope,"role":conditional_role}
    contextual_project=dict(direct,scope=allowed_project,role=target_roles[0])
    contextual_account=dict(contextual_project,scope=capability_scope)
    contextual_wild={"kind":"grant_targets","account":capability_scope,"target":{"kind":"all_projects"},
                     "role":target_roles[0],"subject_kind":"user","subject":"capability-subject"}
    contextual_wild_revoke={"kind":"revoke_all_projects","account":capability_scope,"role":target_roles[0],
                            "subject_kind":"user","subject":"capability-subject"}
    local_role=change({"kind":"role","scope":allowed_project,"name":"Project-owned allocation"})[0]["id"]
    change(dict(contextual_project,role=local_role),{403},actor=operator,active_role=conditional_selection)
    change(contextual_account,{403},actor=operator,active_role=conditional_selection)
    change(contextual_wild,{403},actor=operator)
    change(contextual_project,actor=operator,active_role=conditional_selection)
    change(contextual_wild)
    conditional_subject=nodes["iam"].root("SELECT user_id FROM `acloud-iam`.scoped_user_login "
                                           "WHERE username='capability-subject';")[0][0]
    def contextual_hint(scope, all_projects):
        result,_=expect(request(iam,"/api/scoped/grants-page",method="POST",cookie=operator,payload={
              "scope":scope,"user":conditional_subject,"limit":30,"active_role":conditional_selection}),
              {200},"same Policy revoke hint")
        row=next(row for row in result["items"]
                 if row["role"]==target_roles[0] and row["kind"]=="user" and row["all_projects"]==all_projects)
        return revoke_hint(row,conditional_selection)
    fixture.need(contextual_hint(allowed_project,False),"direct project revoke hint should match custom condition")
    fixture.need(not contextual_hint(capability_scope,True),"wildcard revoke hint diverged from Policy denial")
    change(contextual_wild_revoke,{403},actor=operator,active_role=conditional_selection)
    change(dict(contextual_project,kind="revoke"),actor=operator,active_role=conditional_selection)
    change(contextual_wild_revoke)
    change(dict(conditional_binding,kind="revoke"))

    # A custom auditor can inspect configured grants without any workspace
    # management permission, including when selecting the account role. In
    # all-roles mode a project-level Deny still hides that project's relations.
    auditor_role = capability_role("Read configured user relations", [{
        "Effect":"Allow","Action":["iam:GetAccount","iam:GetProject","iam:GetUser","iam:GetGroup",
                                  "iam:GetRole","iam:GetPolicy","iam:ViewMemberPermissions","iam:ListGroups","iam:ListRoles"],"Resource":"*",
    }])
    auditor_grant = dict(action_grant, role=auditor_role)
    change(auditor_grant)
    audit_groups = []
    for boundary in grant_projects:
        audit_group = change({"kind":"group","scope":boundary,"code":"relation-audit-fixture",
                              "name":"Relation audit fixture"})[0]["id"]
        audit_groups.append(audit_group)
        change({"kind":"group_member","group":audit_group,"user":"capability-subject"})
    change(dict(direct,scope=allowed_project))
    change(direct)
    inspector = {"account":capability_scope,"role":auditor_role}
    account_view = {"user":"capability-subject","scope":capability_scope,"all_projects":True,
                    "active_role":inspector}
    def relation_rows(collection, *, scope=capability_scope, all_projects=True, statuses=frozenset({200})):
        return inspect(dict(account_view,collection=collection,scope=scope,all_projects=all_projects),
                       who=operator,statuses=statuses).get("items",[])
    fixture.need({r["scope"] for r in relation_rows("roles")}==set(grant_projects),
                 "read-only auditor could not inspect both project role bindings")
    fixture.need({r["id"] for r in relation_rows("groups")}==set(audit_groups),
                 "read-only auditor could not inspect both project groups")
    change(dict(direct,kind="revoke"),{403},actor=operator,active_role=inspector)
    hidden_policy = change({"kind":"policy","scope":denied_project,"name":"Deny relation inspection",
        "document_json":json.dumps({"Version":"2012-10-17","Statement":[
            {"Effect":"Deny","Action":"iam:ViewMemberPermissions","Resource":"*"}]})})[0]["id"]
    hidden_role = change({"kind":"role","scope":denied_project,"name":"Deny relation inspection",
                          "policies":[hidden_policy]})[0]["id"]
    hidden_binding = dict(auditor_grant,scope=denied_project,role=hidden_role)
    change(hidden_binding)
    # In all-roles mode that deny contributes alongside the account grant.
    account_view.pop("active_role")
    fixture.need({r["scope"] for r in relation_rows("roles")}=={allowed_project},
                 "explicit Deny did not hide the project's role binding")
    fixture.need({r["id"] for r in relation_rows("groups")}=={audit_groups[0]},
                 "explicit Deny did not hide the project's group")
    relation_rows("roles",scope=denied_project,all_projects=False,statuses={403})
    change(dict(hidden_binding,kind="revoke"))
    group_list_deny = change({"kind":"policy","scope":denied_project,"name":"Deny group collection only",
        "document_json":json.dumps({"Version":"2012-10-17","Statement":[
            {"Effect":"Deny","Action":"iam:ListGroups","Resource":"*"}]})})[0]["id"]
    group_list_role = change({"kind":"role","scope":denied_project,"name":"Deny group collection only",
                             "policies":[group_list_deny]})[0]["id"]
    group_list_binding = dict(auditor_grant,scope=denied_project,role=group_list_role)
    change(group_list_binding)
    fixture.need({r["id"] for r in relation_rows("groups")}=={audit_groups[0]},
                 "denying ListGroups in one project hid unrelated groups or leaked that project")
    fixture.need({r["scope"] for r in relation_rows("roles")}==set(grant_projects),
                 "denying ListGroups changed the separate role list")
    change(dict(group_list_binding,kind="revoke"))
    change(dict(auditor_grant,kind="revoke"))
    relation_rows("roles",statuses={403})
    owner_scope = "a/policy-owner-fixture"
    change({"kind":"account","code":"policy-owner-fixture","name":"Policy owner fixture",
            "owner_user":"capability-subject"})
    grant_fixture_session("capability-subject")
    scoped_owner = login("capability-subject",password)
    fixture.need(not nodes["iam"].root("SELECT role_id FROM `acloud-iam`.scoped_grant "
                 "WHERE scope_id='a/policy-owner-fixture';"),
                 "creating an account must not implicitly bind an owner role")
    member_page(scoped_owner,owner_scope,{403})
    owner_policy = change({"kind":"policy","scope":owner_scope,"name":"Owner fixture read policy",
        "document_json":json.dumps({"Version":"2012-10-17","Statement":[{
            "Effect":"Allow","Action":["iam:GetAccount","iam:ListUsers"],"Resource":"*"}]})})[0]["id"]
    owner_role = change({"kind":"role","scope":owner_scope,"name":"Owner fixture limited role","policies":[owner_policy]})[0]["id"]
    owner_grant = {"kind":"grant","scope":owner_scope,"role":owner_role,
                   "subject_kind":"user","subject":"capability-subject"}
    change(owner_grant)
    member_page(scoped_owner,owner_scope,{200})
    change(dict(owner_grant,kind="revoke"))
    member_page(scoped_owner,owner_scope,{403})
    change(owner_grant)
    suspend_owner = {"kind":"set_account_access","account":owner_scope,
                     "user":"capability-subject","disabled":True}
    change(suspend_owner)
    member_page(scoped_owner,owner_scope,{403})
    change({"kind":"remove_account_access","account":owner_scope,"user":"capability-subject"},{409})
    change(dict(suspend_owner,disabled=False))
    member_page(scoped_owner,owner_scope,{200})
    # Seeded names do not confer either authority or immutability.
    seeded_role = "system/iam-reader"
    seeded_policy = "system/iam-reader"
    seed_doc = json.dumps({"Version":"2012-10-17","Statement":[{
        "Effect":"Allow","Action":["iam:GetAccount","iam:GetProject","iam:GetUser","iam:GetGroup",
                                  "iam:GetRole","iam:GetPolicy","iam:ListUsers"],"Resource":"*"}]})
    edit_seed_role = {"kind":"edit_role","role":seeded_role,"name":"Fixture IAM reader","description":"Policy authorized"}
    edit_seed_policy = {"kind":"edit_policy","policy":seeded_policy,"name":"Fixture IAM reader",
                        "description":"Policy authorized","document_json":seed_doc}
    change(edit_seed_role,{403},active_role=selected)
    change(edit_seed_policy,{403},active_role=selected)
    change(edit_seed_role)
    change(edit_seed_policy)
    change({"kind":"delete_policy","policy":seeded_policy},{409})
    change({"kind":"delete_role","role":seeded_role},{409})
    change({"kind":"role_policy_delta","role":seeded_role,"attach":[],"detach":[seeded_policy]})
    change({"kind":"delete_role","role":seeded_role})
    change({"kind":"delete_policy","policy":seeded_policy})
    template = "system/builtin-project-admin"
    detach_template = {"kind":"role_policy_delta","role":template,"attach":[],"detach":[template]}
    change(detach_template,{403},active_role=selected)
    change({"kind":"delete_role","role":template},{409})
    change(detach_template)
    # Zero policies are valid even for a seeded role. No starter role is a
    # dependency of the runtime; the actor must still be allowed to delete it.
    change({"kind":"delete_role","role":template},{403},active_role=selected)
    change({"kind":"delete_role","role":template})
    change({"kind":"delete_policy","policy":template})
    with unavailable("iam"):
        pass
    admin = login("admin",password)
    member_page(admin,default,{200})
    fixture.need(nodes["iam"].root("SELECT COUNT(*) FROM `acloud-iam`.scoped_role "
                 "WHERE id='system/builtin-project-admin';")==[("0",)],
                 "restart reinstated a deleted starter role")
    return {"five_processes_started": True, "account_login": "passed", "scoped_reader": "passed",
            "unrelated_invalid_policy_edit_rolled_back": True, "same_session_document_deny_allow": True, "exact_action_capabilities": True, "seeded_role_policy_lifecycle": True, "missing_starter_role_restart": True,
            "role_policy_link_audit": "commit and revision verified; preview, denial and stale write leave grant history unchanged",
            "role_policy_audit_details": ("exact create/detach/attach; no-op omitted; audit failure rolls back"
                                          if role_policy_details else "legacy schema keeps generic audit"),
            "role_policy_audit_page": "permission, scope, cursor and reference boundary verified",
            "audit_list_policy_budget": audit_request_budgets,
            "selected_grant_object_policy": True, "role_binding_policy_context": True, "group_picker_exact_policy": True, "member_relation_policy_read": True, "binding_authorization_parity": True, "real_owner_persistence": True, "same_session_revoke": "passed",
            "membership_without_implicit_roles": "account/project joins denied resource reads; explicit grant and revoke verified",
            "default_account_owned_role": "editable, grants to user and group, scoped and revocable",
            "policy_revision_barrier": "passed", "account_and_policy_outages_fail_closed": True,
            "workspace_removal": "occupied denied; empty removed; DNS outage denied then recovered"}


def group_batch_atomicity(ports, nodes, password, *, capacity=False):
    """Inject an audit write failure only in this harness's disposable MySQL."""
    iam, policy = ports["iam"], ports["policy"]
    db = nodes["iam"]
    sql = "USE `acloud-iam`; "
    workspace = "a/default"
    _, headers = expect(request(iam, "/api/login", method="POST",
                                   payload={"username": "admin", "password": password}),
                            {200}, "batch fixture login")
    cookie = headers["set-cookie"].split(";", 1)[0]

    def revision():
        doc, _ = expect(request(iam, "/api/session", cookie=cookie), {200}, "batch fixture revision")
        return doc["revision"]

    def mutate(change, expected, status):
        response = request(iam, "/api/scoped/changes", method="POST", cookie=cookie,
                           payload={"expected_revision": expected, "change": change})
        return expect(response, {status}, change["kind"])[0]

    def create(change):
        return mutate(change, revision(), 201)

    def read(path, data):
        return expect(request(iam, "/api/scoped/" + path, method="POST", cookie=cookie,
                              payload=data), {200}, path)[0]

    def literal(value):
        # Fixture IDs are still quoted as data, never interpolated as SQL syntax.
        return "CONVERT(0x" + value.encode("ascii").hex() + " USING ascii)"

    group = create({"kind": "group", "scope": workspace, "code": "batch-atomicity",
                    "name": "Synthetic atomic grant group"})["id"]
    role_count, scope_count = (20, 50) if capacity else (9, 9)
    roles = [create({"kind": "role", "scope": workspace, "reusable": True, "policies": [],
                     "name": f"Synthetic batch role {index}"})["id"] for index in range(role_count)]
    scopes = [create({"kind": "project", "account": workspace, "code": f"batch-atomic-{index}",
                      "name": f"Synthetic batch target {index}"})["id"] for index in range(scope_count)]
    planned = {(role, scope) for role in roles for scope in scopes}
    fixture.need(len(planned) > 64 and (role_count - 1) * scope_count >= 64,
                 "audit failure must occur after at least one completed SQL chunk")
    change = {"kind": "group_role_grants", "account": workspace, "group": group, "roles": roles,
              "target": {"kind": "projects", "ids": scopes}}
    before = revision()
    wait_policy_revision(policy, before)
    # A row in an earlier chunk may already have been inserted in the
    # transaction when the last role's audit row hits the constraint.
    check = "batch_fixture_reject_final_role"
    db.root(sql + f"ALTER TABLE scoped_role_grant_audit ADD CONSTRAINT {check} "
            f"CHECK (role_id <> {literal(roles[-1])});")
    grants_sql = ("SELECT role_id,scope_id FROM scoped_grant WHERE subject_kind='group'"
                  f" AND subject_id={literal(group)};")
    audit_sql = ("SELECT role_id,scope_id,revision FROM scoped_role_grant_audit WHERE subject_kind='group'"
                 f" AND subject_id={literal(group)};")
    history_sql = f"SELECT operation FROM scoped_audit WHERE revision={before + 1};"
    batch_sql = f"SELECT details FROM scoped_grant_batch_log WHERE revision={before + 1};"
    started = time.perf_counter()
    try:
        refused = mutate(change, before, 503)
        failed_ms = round((time.perf_counter() - started) * 1_000, 1)
        fixture.need(refused["error"] == "数据暂不可用", "expected the write-side database failure")
        for query in (grants_sql, audit_sql, history_sql, batch_sql):
            fixture.need(db.root(sql + query) == [], "failed batch left a binding or audit record")
        fixture.need(db.root(sql + "SELECT revision FROM scoped_revision WHERE id=1;") == [(str(before),)]
                     and revision() == before, "failed batch changed database or live revision")
        wait_policy_revision(policy, before)
        page = read("grants-page", {"scope": workspace, "group": group, "all_projects": True, "limit": 30})
        fixture.need(page["items"] == [], "failed batch reached the read API")
    finally:
        db.root(sql + f"ALTER TABLE scoped_role_grant_audit DROP CHECK {check};")

    started = time.perf_counter()
    committed = mutate(change, before, 201)["revision"]
    committed_ms = round((time.perf_counter() - started) * 1_000, 1)
    fixture.need(committed == before + 1 and revision() == committed, "a batch must publish exactly one revision")
    wait_policy_revision(policy, committed)
    grants = db.root(sql + grants_sql)
    rows = db.root(sql + audit_sql)
    fixture.need(len(grants) == len(planned) and set(grants) == planned, "unexpected committed binding set")
    fixture.need(len(rows) == len(planned) and set(rows) == {(r, s, str(committed)) for r, s in planned},
                 "unexpected committed audit set")
    fixture.need(db.root(sql + history_sql) == [("group_role_grants",)], "expected one mutation audit")
    batch = json.loads(db.root(sql + batch_sql)[0][0])
    fixture.need(batch["subject"] == group and set(batch["roles"]) == set(roles)
                 and set(batch["scopes"]) == set(scopes), "batch summary does not describe the committed bindings")
    # A continuation in one project advances the composite audit cursor inside the
    # same revision. The second page must not skip the remaining roles.
    for scope in (scopes[0], scopes[-1]):
        seen = []
        cursor = None
        while True:
            page = read("grant-audit-page", {"scope": scope, "limit": 4, "cursor": cursor,
                                              "filter": {"field": "subject", "match_kind": "id", "value": group}})
            fixture.need(0 < len(page["items"]) <= 4, "invalid audit continuation size")
            fixture.need(all(r["revision"] == committed and r["scope"] == scope for r in page["items"]),
                         "invalid audit scope or revision")
            seen.extend(r["role"] for r in page["items"])
            fixture.need(len(seen) <= len(roles), "audit continuation duplicated a role")
            cursor = page["next_cursor"]
            if not cursor:
                break
        fixture.need(len(seen) == len(roles) and set(seen) == set(roles), "audit pagination lost a role")
    return {"roles": role_count, "projects": scope_count, "bindings": len(planned),
            "failed_write_ms": failed_ms, "successful_write_ms": committed_ms,
            "rolled_back": "no bindings, no audit records, no revision or Policy advance"}


def role_policy_registry_upgrade(ports, unavailable, nodes, password, *, overlap=None):
    """Upgrade IAM only while the previous Policy binary and SQLite keep running."""
    iam = ports["iam"]
    history = "/api/scoped/role-policy-audit-page"
    scope = "a/default"
    reader = "system/builtin-account-reader"

    def login(server=iam):
        data, headers = expect(request(server, "/api/login", method="POST",
                                       payload={"username":"admin","password":password}),
                               {200}, "admin login")
        fixture.need(data["authenticated"], "missing temporary admin session")
        return headers["set-cookie"].split(";",1)[0]

    admin = login()
    revision = expect(request(iam,"/api/session",cookie=admin),{200},"old IAM session")[0]["revision"]

    def change(payload):
        nonlocal revision
        data, _ = expect(request(iam, "/api/scoped/changes", method="POST", cookie=admin,
                                 payload={"expected_revision":revision,"change":payload}),
                         {201}, "old IAM fixture change")
        revision = data["revision"]
        wait_policy_revision(ports["policy"], revision)
        return data.get("id")

    change({"kind":"grant","scope":scope,"subject_kind":"user","subject":"admin","role":reader})
    policy = change({"kind":"policy","scope":scope,"name":"Upgrade fixture policy",
                     "document_json":json.dumps({"Version":"2012-10-17","Statement":[
                         {"Effect":"Allow","Action":"docs:Get","Resource":"*"}]})})
    role = change({"kind":"role","scope":scope,"name":"Upgrade fixture role","policies":[policy]})
    payload = {"scope":scope,"role":role,"limit":1}
    expect(request(iam, history, method="POST", cookie=admin, payload=payload),
           {404}, "old IAM should not have role-policy history")
    sql = "SELECT revision FROM `acloud-iam`.scoped_revision WHERE id=1;"
    before = nodes["iam"].root(sql)
    if overlap is not None:
        peer = ports["iam_next"]
        original_edge = overlap["edge"]()
        original_revision, old_hash, original = overlap["cached"]()
        fixture.need(original_revision == revision and "iam:ListRolePolicyAudit" not in original["registry"]["actions"],
                     "old bundle is not the expected baseline")
        overlap["start_next"]()
        old_cookie = admin
        def select(replica):
            overlap["choose"](replica)
            deadline = time.monotonic()+32
            while True:
                rev, fingerprint, bundle = overlap["cached"]()
                fixture.need(rev == revision and original["policies"] == bundle["policies"],
                             "replica overlap altered revision or policy documents")
                if (fingerprint == old_hash) == (replica == "old"):
                    has_history = "iam:ListRolePolicyAudit" in bundle["registry"]["actions"]
                    fixture.need(has_history == (replica == "new"), "unexpected registry for selected replica")
                    return
                if time.monotonic() >= deadline:
                    raise AssertionError(f"Policy did not switch to {replica} registry")
                time.sleep(.1)
        def probe(server, route, cookie, body, status, label):
            data, _ = expect(request(server,route,method="POST",cookie=cookie,payload=body),{status},label)
            if status != 200:
                fixture.need(isinstance(data,dict) and set(data) == {"error"},
                             "an unsuccessful read must not contain history or catalogue rows")
            return data
        ordinary = {"workspace":{"scope":scope},"kind":"role","id":role}
        narrowed = {**payload,"active_role":{"account":scope,"role":reader}}
        probe(iam,"/api/scoped/catalog-item",old_cookie,ordinary,200,"old catalogue at old fingerprint")
        select("new")
        new_cookie = login(peer)
        probe(peer,history,new_cookie,payload,200,"history at matching new fingerprint")
        probe(peer,history,new_cookie,narrowed,403,"narrowed history at matching new fingerprint")
        probe(iam,"/api/scoped/catalog-item",old_cookie,ordinary,503,"old catalogue at new fingerprint")
        select("old")
        probe(iam,"/api/scoped/catalog-item",old_cookie,ordinary,200,"old catalogue after source returns to old")
        probe(peer,history,new_cookie,payload,503,"new history at old fingerprint")
        probe(peer,history,new_cookie,narrowed,503,"narrowed new history at old fingerprint")
        overlap["stop_old"]()
        select("new")
        restored = probe(peer,history,new_cookie,payload,200,"history once all serving replicas are new")
        fixture.need(restored["items"][0]["attached"][0]["id"] == policy, "recovery did not return committed history")
        probe(peer,history,new_cookie,narrowed,403,"narrowed history after recovery")
        fixture.need(overlap["edge"]() is original_edge and original_edge.poll() is None,
                     "mixed rollout restarted the Policy edge")
        fixture.need(nodes["iam"].root(sql)==before, "mixed version test changed the IAM revision")
        return {"same_revision":revision,"policy_restarted":False,
                "old_catalogue_new_snapshot_status":503,"new_history_old_snapshot_status":503,
                "history_recovered_status":200,"history_selected_reader_status":403}
    start = time.monotonic()
    with unavailable("iam",upgrade_iam=True):
        pass
    elapsed_ms = round((time.monotonic()-start)*1000)
    admin = login()
    page, _ = expect(request(iam, history, method="POST", cookie=admin, payload=payload),
                     {200}, "new history through the old Policy edge")
    fixture.need(page["revision"] == revision and page["available"] and len(page["items"]) == 1
                 and page["items"][0]["attached"][0]["id"] == policy,
                 "the new history endpoint did not return the pre-upgrade change")
    expect(request(iam, history, method="POST", cookie=admin,
                   payload={**payload,"active_role":{"account":scope,"role":reader}}),
           {403}, "the selected read-only role must still be denied after the update")
    fixture.need(nodes["iam"].root(sql) == before, "read or registry update wrote a revision")
    return {"registry_update_same_revision": revision, "policy_restarted":False,
            "history_admin_status":200,"history_selected_reader_status":403,
            "local_restart_and_sync_ms":elapsed_ms}



def external_action_base_catalog(cached_bundle):
    """Check preflight against the installed base directory, not the seed file."""
    spec = spec_from_file_location("external_action_catalog", ROOT / "tools/check-external-action-catalog.py")
    catalog = module_from_spec(spec)
    spec.loader.exec_module(catalog)
    revision, fingerprint, installed = cached_bundle()
    registry = installed["registry"]
    empty = {"actions": []}
    allocation = {"scope": "project", "namespace": "external-fixture", "reservedNamespaces": []}
    candidate = {"actions": [{"name": "external-fixture:ListFixtures", "resourceType": "project"}]}
    fixture.need("dns:ListRecords" in registry["actions"], "base catalog omitted runtime DNS actions")
    report = catalog.check(allocation, empty, candidate, registry)
    fixture.need(report["newActions"] == ["external-fixture:ListFixtures"] and not report["applied"],
                 "preflight did not describe the project Action without applying it")
    for namespace in ("iam", "dns", "kubernetes"):
        try:
            catalog.check(dict(allocation, namespace=namespace), empty, empty, registry)
        except ValueError as exc:
            fixture.need(str(exc) == "allocation uses a reserved namespace",
                         "base catalog rejected the allocation for the wrong reason")
        else:
            raise AssertionError(f"preflight accepted a base namespace: {namespace}")
    fixture.need(cached_bundle()[:2] == (revision, fingerprint), "preflight changed Policy snapshot")
    return {"base_actions": len(registry["actions"]), "conflicts_rejected": 3, "snapshot_unchanged": True}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--bin-dir", type=Path, required=True)
    parser.add_argument("--out", type=Path, required=True)
    parser.add_argument("--mysqld", default=os.environ.get("ACLOUD_REVIEW_MYSQLD") or shutil.which("mysqld"))
    parser.add_argument("--mysql", default=os.environ.get("ACLOUD_REVIEW_MYSQL") or shutil.which("mysql"))
    mysql_mode = parser.add_mutually_exclusive_group()
    mysql_mode.add_argument("--mysql-image", help="Use one disposable Docker MySQL container with four schemas")
    mysql_mode.add_argument("--compose-mysql", action="store_true", help=argparse.SUPPRESS)
    parser.add_argument("--group-batch-capacity", action="store_true",
                        help="Run the bulk-write rollback case at the 20-role × 50-project limit")
    parser.add_argument("--without-role-policy-audit", action="store_true",
                        help="Test compatibility with a disposable pre-detail IAM schema")
    parser.add_argument("--previous-bin-dir", type=Path,
                        help="Run only the IAM upgrade check with previous IAM API and Policy binaries")
    parser.add_argument("--mixed-iam-replicas", action="store_true",
                        help="Exercise simultaneous old/new IAM replicas; needs --previous-bin-dir")
    args = parser.parse_args()
    if args.mixed_iam_replicas and not args.previous_bin_dir:
        parser.error("--mixed-iam-replicas requires --previous-bin-dir")
    if not (args.mysql_image or args.compose_mysql) and (not args.mysql or not args.mysqld):
        parser.error("install MySQL 8.4 client and server or set ACLOUD_REVIEW_MYSQL{,D}")
    args.bin_dir, args.out = args.bin_dir.resolve(), args.out.resolve()
    for name in ("acloud-iam-api", "acloud-iam-policy", "acloud-dns-server"):
        if not os.access(args.bin_dir / name, os.X_OK):
            parser.error(f"build {name} first")
    if args.previous_bin_dir:
        args.previous_bin_dir = args.previous_bin_dir.resolve()
        if any(not os.access(args.previous_bin_dir / name,os.X_OK)
               for name in ("acloud-iam-api","acloud-iam-policy")):
            parser.error("build previous IAM API and Policy binaries first")
        if args.without_role_policy_audit:
            parser.error("the IAM upgrade fixture needs the role-policy audit table")
    args.out.mkdir(parents=True, exist_ok=True)
    password = secrets.token_urlsafe(24)
    if args.compose_mysql:
        database = fixture.compose_mysql()
    elif args.mysql_image:
        database = fixture.docker_servers(args.mysql_image)
    else:
        database = fixture.servers(mysqld=args.mysqld, mysql=args.mysql)
    with database as nodes:
        credentials = fixture.bootstrap(nodes, admin_hash=fixture.fixture_argon2id(password))
        admin_ids = []
        for product in ("account", "iam"):
            rows = nodes[product].root(f"""SELECT u.name, l.username, u.id
                FROM `acloud-{product}`.scoped_user AS u
                JOIN `acloud-{product}`.scoped_user_login AS l ON l.user_id=u.id
                WHERE l.username='admin';""")
            fixture.need(len(rows)==1 and rows[0][:2]==("admin", "admin")
                         and re.fullmatch(r"u_[0-9a-f]{32}", rows[0][2]), f"{product}: incorrect bootstrap user")
            admin_ids.append(rows[0][2])
        fixture.need(admin_ids[0]==admin_ids[1], "Account and IAM generated different admin IDs")
        rows = nodes["iam"].root(f"""SELECT role_id,scope_id FROM `acloud-iam`.scoped_grant
            WHERE subject_kind='user' AND subject_id='{admin_ids[0]}';""")
        fixture.need(set(rows)=={("system/platform-admin","system"),("system/personal-self-service","system"),
                                 ("a/default/account-admin","a/default")}, "initial grants did not follow the generated ID")
        rows = nodes["iam"].root("""SELECT s.name, n.public_id
            FROM `acloud-iam`.scoped_scope AS s
            JOIN `acloud-iam`.scoped_workspace_number AS n ON n.scope_id=s.id
            WHERE s.id='a/default';""")
        fixture.need(rows == [("default", "100000000000")], "incorrect bootstrap account name or ID")
        # Force the edge past the small-bundle threshold before serving.
        # The same-session edit/revoke/outage assertions below then
        # exercise actual authorization on a sharded installed snapshot.
        rows = []
        for i in range(300):
            doc = json.dumps({"Version": "2012-10-17", "Statement": [
                {"Effect": "Allow", "Action": "dns:ListZones", "Resource": "*"}]})
            rows.append(f"('a/default/shard-fixture-{i}','a/default','Synthetic {i}',FALSE,'{doc}')")
        nodes['iam'].root("INSERT INTO `acloud-iam`.scoped_policy (id,owner,name,reusable,doc) VALUES " + ",".join(rows) + ";")
        summary = fixture.audit(nodes, credentials)
        if args.without_role_policy_audit:
            nodes["iam"].root("DROP TABLE `acloud-iam`.scoped_role_policy_audit;")
        overlap = {} if args.mixed_iam_replicas else None
        audit_policy_traces = []
        policy_proxy = None if args.previous_bin_dir else lambda port: trace_policy_http(port, audit_policy_traces)
        def check_base_catalog(cached_bundle):
            summary["external_action_base_catalog"] = external_action_base_catalog(cached_bundle)

        with serve(args.bin_dir, nodes, credentials, args.out, fixture_password=password,
                   check_base_catalog=None if args.previous_bin_dir else check_base_catalog,
                   policy_proxy=policy_proxy, previous_binaries=args.previous_bin_dir,overlap=overlap) as (ports, unavailable):
            if args.previous_bin_dir:
                summary.update(role_policy_registry_upgrade(ports, unavailable, nodes, password, overlap=overlap))
            else:
                summary.update(workflows(ports, unavailable, nodes, password, policy_log=args.out / "policy.log", audit_policy_traces=audit_policy_traces,
                                         role_policy_details=not args.without_role_policy_audit))
                if not args.without_role_policy_audit:
                    summary["account_people_picker_batches"] = account_people_picker_batches(ports, password, args.out / "policy.log")
                    summary["role_policy_operation_batches"] = role_policy_operation_batches(ports, password, args.out / "policy.log")
                    summary["group_role_batch_atomicity"] = group_batch_atomicity(
                        ports, nodes, password, capacity=args.group_batch_capacity)
    (args.out / "summary.json").write_text(json.dumps(summary, indent=2, sort_keys=True) + "\n")
    print(json.dumps(summary, sort_keys=True))


if __name__ == "__main__":
    main()
