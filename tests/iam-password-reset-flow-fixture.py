"""Private two-service reset recovery on disposable localhost processes."""
from contextlib import contextmanager
from http.client import HTTPConnection
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
from pathlib import Path
import runpy
from secrets import token_hex
from threading import Event, Thread

KIT = runpy.run_path(str(Path(__file__).with_name("iam-replica-baseline-fixture.py")))
request = KIT["request"]
wait_policy_revision = KIT["wait_policy_revision"]
DNS = KIT["dns"]
IAM_RESET = "/internal/iam/account-admin/reset-password"
STATUS = "/internal/iam/account-admin/reset-password-status"
ACCOUNT_RESET = "/internal/account/reset-password"


@contextmanager
def account_relay(port, upstream):
    drop = Event()
    resets = []

    class Gate(BaseHTTPRequestHandler):
        def log_message(self, *_args):
            pass

        def do_POST(self):
            if self.path not in (ACCOUNT_RESET, "/internal/account/verify-password"):
                self.send_error(404)
                return
            target = HTTPConnection("127.0.0.1", upstream, timeout=4)
            try:
                target.request("POST", self.path, self.rfile.read(int(self.headers["Content-Length"])),
                               {"Authorization": self.headers["Authorization"],
                                "Content-Type": self.headers["Content-Type"]})
                response = target.getresponse()
                data = response.read()
                if self.path == ACCOUNT_RESET:
                    resets.append(response.status)
                    if drop.is_set() and response.status == 201:
                        drop.clear()
                        self.close_connection = True
                        return
                self.send_response(response.status)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(data)))
                self.end_headers()
                self.wfile.write(data)
            finally:
                target.close()

    with ThreadingHTTPServer(("127.0.0.1", port), Gate) as server:
        worker = Thread(target=server.serve_forever, daemon=True)
        worker.start()
        try:
            yield drop, resets
        finally:
            server.shutdown()
            worker.join()


def seed_denied_operator(cur):
    role = "system/reset-denied-fixture"
    document = {"Version": "2012-10-17", "Statement": [
        {"Effect": "Allow", "Action": ["iam:ViewAccountConsole", "iam:ResetPersonalPassword"], "Resource": "*"},
        {"Effect": "Deny", "Action": "iam:ResetPersonalPassword", "Resource": "arn:acloud:iam:::user/" + DNS["ACTOR"]},
        {"Effect": "Allow", "Action": "iam:ViewPersonalPasswordReset", "Resource": "arn:acloud:iam:::user/" + DNS["ACTOR"]},
    ]}
    cur.execute("INSERT INTO scoped_role VALUES(%s,'system','Reset denied fixture',0)", (role,))
    cur.execute("INSERT INTO scoped_policy VALUES(%s,'system','Reset denied fixture',0,%s)",
                (role, json.dumps(document)))
    cur.execute("INSERT INTO scoped_role_policy VALUES(%s,%s)", (role, role))
    cur.execute("INSERT INTO scoped_grant VALUES('user',%s,%s,'system')", (DNS["RELATION_READER"], role))


def verify(a, b, edge_a, edge_b, account, pw, token, relay, read_state, restart_a):
    target, unrelated = DNS["ACTOR"], DNS["FULL"]
    operation, new, wrong = token_hex(16), token_hex(24), token_hex(24)
    drop, resets = relay

    def login(port, user, password=pw, expected=200):
        status, data, headers = request(port, "/api/login", method="POST",
                                        payload={"username": user, "password": password})
        assert status == expected, (port, status, expected)
        if expected != 200:
            assert "set-cookie" not in headers and "user" not in data
            return None
        return headers["set-cookie"].split(";", 1)[0]

    def session(port, cookie):
        status, data, _ = request(port, "/api/session", cookie=cookie)
        assert status == 200
        return data

    owner = login(a, "gaoyan")
    denied = login(a, DNS["RELATION_READER"])
    tokens = [login(a, target), login(b, target)]
    other = login(b, unrelated)

    def current():
        return session(a, owner)["revision"]

    def revision_ready(revision):
        wait_policy_revision(edge_a, revision)
        wait_policy_revision(edge_b, revision)

    def reset(expected, *, port=a, actor=owner, credential=token, candidate=new,
              op=operation, subject=target, revision=None, extra=None):
        body = {"user": subject, "operation_id": op, "password": candidate,
                "expected_revision": current() if revision is None else revision}
        if extra:
            body.update(extra)
        return internal_post(port, IAM_RESET, expected, body, actor, credential)

    def lookup(expected=200, *, port=a, actor=owner, credential=token, subject=target, op=None, extra=None):
        body = {"user": subject}
        if op is not None:
            body["operation_id"] = op
        if extra:
            body.update(extra)
        return internal_post(port, STATUS, expected, body, actor, credential)

    def internal_post(port, path, expected, body, actor, credential):
        headers = {"Content-Type": "application/json"}
        if actor is not None:
            headers["Cookie"] = actor
        if credential is not None:
            headers["Authorization"] = "Bearer " + credential
        conn = HTTPConnection("127.0.0.1", port, timeout=12)
        try:
            conn.request("POST", path, body=json.dumps(body), headers=headers)
            response = conn.getresponse()
            data = json.loads(response.read())
            assert response.status == expected, (response.status, expected)
            assert response.getheader("Cache-Control") == "no-store"
            assert "password" not in data and "password_hash" not in data
            return data
        finally:
            conn.close()

    before = current()
    revision_ready(before)
    reset(404, port=b)
    reset(401, credential=None)
    reset(401, actor=None)
    reset(403, actor=denied)
    reset(403, actor=other)
    reset(403, extra={"active_role": {"account": DNS["ACCOUNT"], "role": DNS["READER"]}})
    reset(400, candidate="short")
    reset(400, extra={"unrecognized": True})
    reset(409, revision=before - 1)
    assert request(account, "/api/account/reset-password", method="POST", cookie=owner,
                   intent="account-admin", payload={})[0] == 404
    assert request(a, "/api/scoped/account-admin/reset-password", method="POST", cookie=owner,
                   payload={})[0] == 404
    assert read_state(target, operation) == (None, 2, [], 0)
    assert resets == []
    lookup(404, port=b)
    lookup(401, credential=None)
    lookup(401, actor=None)
    lookup(403, actor=other)
    lookup(403, actor=denied, subject=unrelated)
    lookup(403, extra={"active_role": {"account": DNS["ACCOUNT"], "role": DNS["READER"]}})
    lookup(400, extra={"password": "not-accepted"})
    lookup(400, op="malformed")
    assert lookup(actor=denied) == {"state": "none", "revision": before}
    assert request(account, "/api/account/reset-password-status", method="POST", cookie=owner,
                   intent="account-admin", payload={})[0] == 404
    assert resets == [] and read_state(target, operation) == (None, 2, [], 0)

    # The real Account commits; the transport closes before IAM can read
    # any success response. IAM must keep the durable hold.
    drop.set()
    reset(503)
    assert resets == [201] and not drop.is_set()
    started = before + 1
    assert read_state(target, operation) == ((started, None, True), 0,
                                              ["begin_person_password_reset"], 1)
    for port in (a, b):
        assert not any(session(port, t)["authenticated"] for t in tokens)
        assert session(port, other)["authenticated"]
        login(port, target, new, expected=401)

    restart_a()
    revision_ready(current())
    pending = {"state": "iam_pending", "revision": started,
               "operation_id": operation, "started_revision": started}
    assert lookup(actor=denied) == pending  # independently authorized read, no reset permission
    assert lookup(op=operation) == pending
    assert lookup(op=operation, subject=unrelated) == {"state": "none", "revision": started}
    assert lookup(op=token_hex(16)) == {"state": "none", "revision": started}
    lookup(401, actor=tokens[0])
    assert resets == [201] and read_state(target, operation) == ((started, None, True), 0,
                                                                 ["begin_person_password_reset"], 1)
    reset(409, candidate=wrong)
    assert resets == [201, 409]
    assert read_state(target, operation)[0] == (started, None, True)
    reset(409, op=token_hex(16))
    assert resets == [201, 409]

    result = reset(200)
    finished = result["revision"]
    assert result == {"state": "completed", "revision": finished, "operation_id": operation}
    assert resets == [201, 409, 200]
    revision_ready(finished)
    assert lookup(actor=denied, op=operation) == {"state": "iam_completed", "revision": finished,
        "operation_id": operation, "started_revision": started, "completed_revision": finished}
    assert lookup() == {"state": "none", "revision": finished}
    assert resets == [201, 409, 200]
    assert read_state(target, operation) == ((started, finished, False), 0,
                                              ["begin_person_password_reset", "finish_person_password_reset"], 1)
    for port in (a, b):
        login(port, target, expected=401)
        assert not any(session(port, t)["authenticated"] for t in tokens)
    fresh = login(b, target, new)
    assert session(a, fresh)["authenticated"]
    assert reset(200, candidate=wrong) == {**result, "state": "already_completed"}
    assert resets == [201, 409, 200]
    assert session(b, fresh)["authenticated"]
    assert read_state(target, operation)[1] == 1
    return {"iam_replicas": 2, "missing_service_status": 401, "missing_actor_status": 401,
            "explicit_deny_status": 403, "implicit_deny_status": 403, "selected_role_status": 403,
            "default_off_status": 404, "public_account_status": 404, "public_iam_status": 404,
            "lost_reply_status": 503, "hold_persisted_after_restart": True,
            "wrong_retry_status": 409, "account_receipts": 1, "old_sessions_remain_revoked": True,
            "fresh_login_with_updated_credential": True, "completed_replay_no_account_request": True,
            "status_recovers_lost_operation_id": True, "read_policy_distinct_from_write": True,
            "status_hides_other_subject_operation": True, "status_read_preserves_state": True}
