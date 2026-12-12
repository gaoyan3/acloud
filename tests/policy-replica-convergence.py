#!/usr/bin/env python3
"""Verify independent scoped Policy replicas converge after brief update bursts."""
from concurrent.futures import ThreadPoolExecutor
from contextlib import ExitStack, contextmanager
import hashlib
import http.client
import http.server
import json
import os
from pathlib import Path
import runpy
import secrets
import socket
import subprocess
import sys
import tempfile
import threading
import time

ROOT = Path(__file__).resolve().parents[1]
BENCH = runpy.run_path(str(ROOT / "benchmarks/console-policy/logging-bench.py"))
request = BENCH["request"]
until = BENCH["await_call"]


def snapshots():
    revision, template, body, _ = BENCH["fixture"](3)
    seed, request_body = json.loads(template), json.loads(body)
    result = {}
    for offset in range(14):
        rev = revision + offset
        seed["revision"] = rev
        policy = json.loads(seed["policies"]["alice"])
        policy["Statement"][0]["Effect"] = "Deny" if offset % 2 else "Allow"
        seed["policies"]["alice"] = json.dumps(policy)
        payload = json.dumps(seed).encode()
        digest = hashlib.sha256(payload).hexdigest()
        check = json.dumps({**request_body, "revision": rev, "fingerprint": digest}).encode()
        result[rev] = (payload, check, {"revision": rev, "fingerprint": digest,
            "decisions": ["explicit_deny" if offset % 2 else "allow", "explicit_deny", "implicit_deny"]})
    return revision, result


@contextmanager
def bundle_server(bundles, desired, offline, token):
    class Handler(http.server.BaseHTTPRequestHandler):
        def log_message(self, *_):
            pass

        def do_GET(self):
            if self.headers.get("Authorization") != "Bearer " + token:
                self.send_response(401)
                self.end_headers()
                return
            if offline.is_set():
                self.send_response(503)
                self.end_headers()
                return
            revision = desired[0]
            payload, _, expected = bundles[revision]
            current = f"/internal/policy/bundle/{revision}?fingerprint={expected['fingerprint']}"
            if self.path == current:
                time.sleep(0.025)
                self.send_response(204)
                self.end_headers()
                return
            self.send_response(200)
            self.send_header("Content-Length", str(len(payload)))
            self.end_headers()
            self.wfile.write(payload)

    with http.server.ThreadingHTTPServer(("127.0.0.1", 0), Handler) as server:
        worker = threading.Thread(target=server.serve_forever, daemon=True)
        worker.start()
        try:
            yield server.server_port
        finally:
            server.shutdown()
            worker.join()


def port():
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        return sock.getsockname()[1]


@contextmanager
def replica(binary, folder, name, upstream, check, sync):
    listener = port()
    with (folder / f"{name}.log").open("ab") as log:
        child = subprocess.Popen([binary, "scoped-policy", f"127.0.0.1:{listener}",
                                  f"http://127.0.0.1:{upstream}", folder / f"{name}.sqlite"],
                                 stdout=subprocess.DEVNULL, stderr=log,
                                 env={**os.environ, "ACLOUD_SCOPED_CHECK_TOKEN": check,
                                      "ACLOUD_SCOPED_SYNC_TOKEN": sync, "ACLOUD_POLICY_DECISION_LOG": "0"})
        try:
            yield listener
        finally:
            if child.poll() is None:
                child.terminate()
                try:
                    child.wait(timeout=3)
                except subprocess.TimeoutExpired:
                    child.kill()
                    child.wait()


def run(binary):
    first, bundles = snapshots()
    current, lagged = [first], [first]
    a_offline, b_offline = threading.Event(), threading.Event()
    check, sync_a, sync_b = (secrets.token_hex(24) for _ in range(3))
    headers = {"Authorization": "Bearer " + check, "Content-Type": "application/json"}

    def call(addr, method, path, payload=None):
        conn = http.client.HTTPConnection("127.0.0.1", addr, timeout=4)
        try:
            return request(conn, method, path, payload, headers if payload else {})
        finally:
            conn.close()

    def ready(addr, rev):
        status, raw = call(addr, "GET", "/ready")
        return status == 200 and json.loads(raw)["revision"] == rev

    def evaluate(addr, rev, allowed=True):
        _, payload, expectation = bundles[rev]
        status, body = call(addr, "POST", BENCH["EVALUATE"], payload)
        if allowed:
            assert status == 200 and json.loads(body) == expectation, (rev, status, body)
        else:
            assert (status, body) == (503, b""), (rev, status, body)
        return time.monotonic()

    with tempfile.TemporaryDirectory(prefix="policy-replicas-") as tmp, ExitStack() as scope:
        db = Path(tmp)
        a_url = scope.enter_context(bundle_server(bundles, current, a_offline, sync_a))
        b_url = scope.enter_context(bundle_server(bundles, lagged, b_offline, sync_b))
        with replica(binary, db, "a", a_url, check, sync_a) as a, replica(binary, db, "b", b_url, check, sync_b) as b:
            until(lambda: ready(a, first))
            until(lambda: ready(b, first))
            milliseconds = []
            with ThreadPoolExecutor(max_workers=16) as executor:
                rev = first
                for size in (3, 3, 3, 4):
                    # Intermediate versions may coalesce; all reads requesting
                    # the final published version must use that exact payload.
                    for _ in range(size - 1):
                        rev += 1
                        current[0] = rev
                        time.sleep(0.01)
                    rev += 1
                    start = time.monotonic()
                    current[0] = rev
                    fresh = [executor.submit(evaluate, a, rev) for _ in range(8)]
                    last_good = [executor.submit(evaluate, b, first) for _ in range(8)]
                    milliseconds.append(round((min(job.result() for job in fresh)-start)*1000, 2))
                    for job in last_good:
                        job.result()
            assert ready(a, rev) and ready(b, first)
            evaluate(b, rev, allowed=False)
            evaluate(a, first, allowed=False)
            lagged[0] = rev
            until(lambda: ready(b, rev))
            evaluate(a, rev)
            evaluate(b, rev)
            evaluate(b, first, allowed=False)
        a_offline.set()
        b_offline.set()
        with replica(binary, db, "a", a_url, check, sync_a) as a, replica(binary, db, "b", b_url, check, sync_b) as b:
            until(lambda: ready(a, rev))
            until(lambda: ready(b, rev))
            evaluate(a, rev)
            evaluate(b, rev)
            evaluate(a, first, allowed=False)
            evaluate(b, first, allowed=False)
        return {"replicas": 2, "published_revisions": rev-first, "exact_responses": 68,
                "expected_unavailable": 5, "restored_latest_without_upstream": True,
                "local_ms_to_first_fresh_check": milliseconds}


if __name__ == "__main__":
    print(json.dumps(run(str(Path(sys.argv[1]).resolve(strict=True))), sort_keys=True))
