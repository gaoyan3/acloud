#!/usr/bin/env python3
"""Check snapshot recovery while the local diagnostics collector is paused."""
import argparse
from contextlib import contextmanager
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
import tempfile
import threading
import time

bench = runpy.run_path(str(Path(__file__).with_name("logging-bench.py")))
request, poll = bench["request"], bench["await_call"]
log_output, drain = bench["log_output"], bench["drain"]


@contextmanager
def origin(old, new, token):
    unavailable_mode, publish, unavailable = (threading.Event() for _ in range(3))

    class Handler(http.server.BaseHTTPRequestHandler):
        def log_message(self, *_):
            pass

        def do_GET(self):
            payload = None
            if self.headers.get("Authorization") != "Bearer " + token:
                self.send_response(401)
            elif self.path == "/internal/policy/bundle/0":
                self.send_response(200)
                payload = old
            elif publish.is_set() and hashlib.sha256(old).hexdigest() in self.path:
                self.send_response(200)
                payload = new
            elif unavailable_mode.is_set() and not publish.is_set():
                self.send_response(503)
                unavailable.set()
            else:
                time.sleep(0.04)
                self.send_response(204)
            if payload:
                self.send_header("Content-Length", str(len(payload)))
            self.end_headers()
            if payload:
                self.wfile.write(payload)

    with http.server.ThreadingHTTPServer(("127.0.0.1", 0), Handler) as server:
        worker = threading.Thread(target=server.serve_forever, daemon=True)
        worker.start()
        try:
            yield server.server_port, unavailable_mode, publish, unavailable
        finally:
            server.shutdown()
            worker.join()


def run(binary):
    rev, old, body, expected = bench["fixture"](30)
    newer = json.loads(old)
    newer["revision"] += 1
    policy = json.loads(newer["policies"]["alice"])
    policy["Statement"][0]["Effect"] = "Deny"
    newer["policies"]["alice"] = json.dumps(policy)
    new = json.dumps(newer).encode()
    want = {**expected, "revision": rev + 1, "fingerprint": hashlib.sha256(new).hexdigest(),
            "decisions": ["explicit_deny" if d == "allow" else d for d in expected["decisions"]]}
    new_body = json.dumps({**json.loads(body), "revision": rev + 1,
                           "fingerprint": want["fingerprint"]}).encode()
    sync_token, check_token = (secrets.token_hex(24) for _ in range(2))
    headers = {"Authorization": "Bearer " + check_token, "Content-Type": "application/json"}
    with tempfile.TemporaryDirectory(prefix="policy-sync-log-") as tmp, origin(old, new, sync_token) as fixture:
        upstream, unavailable_mode, publish, unavailable = fixture
        with socket.socket() as sock:
            sock.bind(("127.0.0.1", 0))
            port = sock.getsockname()[1]
        path = Path(tmp) / "stderr"
        with path.open("wb", buffering=0) as logs, log_output(logs, True) as (stderr, (reader, capacity)):
            proc = subprocess.Popen([binary, "scoped-policy", f"127.0.0.1:{port}", f"http://127.0.0.1:{upstream}",
                                    Path(tmp) / "policy.sqlite"], stderr=stderr, stdout=subprocess.DEVNULL,
                                    env={**os.environ, "ACLOUD_SCOPED_SYNC_TOKEN": sync_token,
                                         "ACLOUD_SCOPED_CHECK_TOKEN": check_token, "ACLOUD_POLICY_DECISION_LOG": "1"})
            stderr.close()
            collector = None
            conn = http.client.HTTPConnection("127.0.0.1", port, timeout=2)
            def installed(revision):
                status, data = request(conn, "GET", "/ready")
                return status == 200 and json.loads(data)["revision"] == revision
            def exact(data, verdict):
                status, raw = request(conn, "POST", bench["EVALUATE"], data, headers)
                assert status == 200 and json.loads(raw) == verdict, (status, raw)
            try:
                poll(lambda: installed(rev))
                # Use ordinary successful evaluations to verify the log writer
                # is backpressured, not a simulated application executor pause.
                for _ in range(12):
                    exact(body, expected)
                assert 0 < bench["pipe_pending"](reader) <= capacity and path.stat().st_size == 0
                unavailable_mode.set()
                assert unavailable.wait(3), "Policy did not poll the fixture"
                exact(body, expected)
                assert request(conn, "POST", bench["EVALUATE"], new_body, headers)[0] == 503
                publish.set()
                poll(lambda: installed(rev + 1), seconds=3)
                exact(new_body, want)
                assert request(conn, "POST", bench["EVALUATE"], body, headers)[0] == 503
                assert path.stat().st_size == 0
                collector = threading.Thread(target=drain, args=(reader, logs), daemon=True)
                collector.start()
                exact(new_body, want)
                def sync_diagnostic():
                    for line in path.read_bytes().splitlines(keepends=True):
                        if line.endswith(b"\n") and b'"policy_sync"' in line:
                            record = json.loads(line)
                            assert record["phase"] == "headers" and record["reason"] == "upstream_http_error"
                            assert record["http_status"] == 503 and record["active_revision"] == rev
                            return True
                poll(sync_diagnostic)

                def timing_diagnostics():
                    records = [json.loads(line) for line in path.read_bytes().splitlines(keepends=True)
                               if line.endswith(b"\n")]
                    installs = [x["timings"] for x in records if x["event"] == "policy_snapshot_install"]
                    evaluations = [x for x in records if x.get("route") == bench["EVALUATE"]]
                    lagged = [x for x in evaluations if x.get("policy_failure_reason") == "snapshot_behind"]
                    current = [x for x in evaluations if x["status"] == 200 and x.get("revision") == rev + 1]
                    if len(installs) < 2 or not lagged or not current:
                        return False
                    assert [(x["revision"], x["bundle_bytes"]) for x in installs] == [
                        (rev, len(old)), (rev + 1, len(new))]
                    compile_phases = {"hash_us", "predecessor_us", "incoming_decode_us", "snapshot_build_us"}
                    phases = {"body_read_us", "worker_queue_us", "verify_compile_us", "persist_activate_us", *compile_phases}
                    for item in installs:
                        assert set(item) == {"revision", "bundle_bytes", *phases}
                        assert all(type(item[key]) is int and item[key] >= 0 for key in phases)
                        assert sum(item[key] for key in compile_phases) <= item["verify_compile_us"]
                    assert len(lagged) == 1 and lagged[0]["status"] == 503
                    assert lagged[0]["requested_revision"] == rev + 1
                    assert 0 < lagged[0]["snapshot_wait_us"] <= lagged[0]["duration_us"]
                    assert all("snapshot_wait_us" not in x for x in current)
                    return True

                poll(timing_diagnostics)
                emitted = path.read_bytes()
                for private in (check_token, sync_token, expected["fingerprint"], want["fingerprint"]):
                    assert private.encode() not in emitted
                return {"recovered_before_collector_resumed": True, "old_revision": rev,
                        "new_revision": rev + 1, "exact_evaluations": 15, "stale_or_future_rejected": 2,
                        "install_and_wait_metrics_verified": True}
            finally:
                conn.close()
                if proc.poll() is None:
                    proc.terminate()
                    try:
                        proc.wait(timeout=3)
                    except subprocess.TimeoutExpired:
                        proc.kill()
                        proc.wait()
                if collector:
                    collector.join(timeout=3)
                    assert not collector.is_alive(), "log collector did not reach EOF"


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("binary", type=lambda p: str(Path(p).resolve(strict=True)))
    args = parser.parse_args()
    print(json.dumps(run(args.binary), sort_keys=True))
