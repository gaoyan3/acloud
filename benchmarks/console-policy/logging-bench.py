#!/usr/bin/env python3
"""Compare scoped Policy request logging with one isolated release binary."""
import argparse
from collections import Counter
from concurrent.futures import ThreadPoolExecutor
from contextlib import contextmanager
import hashlib
import http.client
import http.server
import json
import math
import os
from pathlib import Path
import secrets
import socket
import subprocess
import tempfile
import threading
import time

ROOT = Path(__file__).resolve().parents[2]
FIXTURES = ROOT / "server/acloud-iam/core/examples"
EVALUATE = "/v1/scoped/evaluate"


def fixture(width):
    sample = (FIXTURES / "trusted-check.json").read_text()
    registry = json.loads((FIXTURES / "initial.jsonl").read_text().splitlines()[0])
    allow, deny, miss = (json.loads(sample) for _ in range(3))
    base = allow["checks"][0]["resource"]
    deny["checks"][0]["resource"] = "arn:jaco:docs:::bucket/log-bench-deny"
    miss["checks"][0]["resource"] = "arn:jaco:docs:::bucket/log-bench-miss"
    statements = [{"Effect": effect, "Action": "docs:Get", "Resource": resource}
                  for effect, resource in [("Allow", base), ("Deny", deny["checks"][0]["resource"])]]
    rev = registry["revision"]
    bundle = json.dumps({"revision": rev, "registry": registry, "policies": {
        "alice": json.dumps({"Version": "2012-10-17", "Statement": statements})
    }}).encode()
    digest = hashlib.sha256(bundle).hexdigest()
    inputs = ([allow, deny, miss] * math.ceil(width/3))[:width]
    expected = (["allow", "explicit_deny", "implicit_deny"] * math.ceil(width/3))[:width]
    return rev, bundle, json.dumps({"revision": rev, "fingerprint": digest, "checks": inputs}).encode(), {
        "revision": rev, "fingerprint": digest, "decisions": expected,
    }


@contextmanager
def bundle_origin(bundle, sync_token):
    class Origin(http.server.BaseHTTPRequestHandler):
        def log_message(self, *_):
            pass

        def do_GET(self):
            if self.headers.get("Authorization") != "Bearer " + sync_token:
                self.send_response(401)
                self.end_headers()
            elif self.path == "/internal/policy/bundle/0":
                self.send_response(200)
                self.send_header("Content-Length", str(len(bundle)))
                self.end_headers()
                self.wfile.write(bundle)
            else:
                time.sleep(0.2)
                self.send_response(204)
                self.end_headers()

    with http.server.ThreadingHTTPServer(("127.0.0.1", 0), Origin) as server:
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        try:
            yield server.server_port
        finally:
            server.shutdown()
            thread.join()


def request(conn, method, path, body=None, headers=None):
    try:
        conn.request(method, path, body, headers or {})
        response = conn.getresponse()
        return response.status, response.read()
    except (OSError, http.client.HTTPException):
        # Failed connect/send leaves HTTPConnection in a request-in-flight state.
        conn.close()
        raise


def await_call(operation, seconds=8):
    deadline = time.monotonic() + seconds
    while time.monotonic() < deadline:
        try:
            result = operation()
            if result:
                return result
        except (OSError, http.client.HTTPException):
            pass
        time.sleep(0.02)
    raise RuntimeError("Policy startup or log drain timed out")


def percentiles(values):
    if not values:
        return None
    values = sorted(values)
    return {f"p{p}": round(values[math.ceil(len(values)*p/100)-1], 3) for p in (50, 95, 99)}


def load(port, body, headers, expected, count, clients, rate):
    barrier = threading.Barrier(clients + 1)
    launch = []

    def worker(slot):
        conn = http.client.HTTPConnection("127.0.0.1", port, timeout=5)
        latencies, delays = [], []
        outcomes = Counter()
        try:
            try:
                conn.connect()
            finally:
                barrier.wait(timeout=8)
            for index in range(slot, count, clients):
                should = launch[0] + index/rate if rate else launch[0]
                wait = should - time.monotonic()
                if wait > 0:
                    time.sleep(wait)
                started = time.monotonic()
                if rate:
                    delays.append(max(0, started - should)*1000)
                try:
                    status, raw = request(conn, "POST", EVALUATE, body, headers)
                    outcomes["correct" if status == 200 and json.loads(raw) == expected else f"wrong_{status}"] += 1
                except (OSError, http.client.HTTPException, ValueError):
                    outcomes["client_error"] += 1
                    conn.close()
                latencies.append((time.monotonic() - started)*1000)
        finally:
            conn.close()
        return outcomes, latencies, delays

    with ThreadPoolExecutor(max_workers=clients) as workers:
        jobs = [workers.submit(worker, slot) for slot in range(clients)]
        launch.append(time.monotonic() + 0.1)
        barrier.wait(timeout=8)
        results = [job.result() for job in jobs]
    counts = sum((r[0] for r in results), Counter())
    return {"requests": count, "outcomes": counts, "throughput_rps": round(count/(time.monotonic()-launch[0]), 2),
            "client_ms": percentiles([v for r in results for v in r[1]]),
            "dispatch_lag_ms": percentiles([v for r in results for v in r[2]])}


def metrics(path, flush=False):
    events, latencies = Counter(), []
    data = path.read_bytes().splitlines(keepends=True)
    for line in data:
        if not line.endswith(b"\n") or not line.startswith(b"{"):
            continue
        e = json.loads(line)
        events["messages_dropped"] += e.get("dropped_before", 0)
        if e["event"] == "policy_decision":
            events["decision_rows"] += 1
        elif e["event"] == "policy_log_truncated":
            events["reported_omitted_rows"] += e["omitted_checks"]
        elif e["event"] == "http_request" and e["route"] == EVALUATE and e["status"] == 200:
            latencies.append(e["duration_us"]/1_000)
    if flush and not any(b'"route":"unmatched"' in line and line.endswith(b"\n") for line in data):
        return None
    return {"http_summaries": len(latencies), "summary_ms": percentiles(latencies), "bytes": path.stat().st_size,
            "decision_rows": events["decision_rows"], "reported_omitted_rows": events["reported_omitted_rows"],
            "messages_dropped": events["messages_dropped"]}


def sample(binary, detail, width, clients, count, rate):
    rev, bundle, body, expected = fixture(width)
    check_token, sync_token = (secrets.token_hex(24) for _ in range(2))
    headers = {"Authorization": "Bearer " + check_token, "Content-Type": "application/json",
               "X-ACloud-Policy-Caller-Service": "acloud-iam-server",
               "X-ACloud-Policy-Entry-Service": "acloud-iam-server",
               "X-ACloud-Policy-Requester": "bench-alice",
               "X-ACloud-Policy-Requester-Username": "alice",
               "X-ACloud-Policy-Bases": "a" * width}
    with tempfile.TemporaryDirectory(prefix="acloud-policy-logging-") as directory, bundle_origin(bundle, sync_token) as origin:
        folder = Path(directory)
        with socket.socket() as sock:
            sock.bind(("127.0.0.1", 0))
            port = sock.getsockname()[1]
        path = folder / "policy.jsonl"
        with path.open("wb") as logs:
            env = {**os.environ, "ACLOUD_SCOPED_SYNC_TOKEN": sync_token, "ACLOUD_SCOPED_CHECK_TOKEN": check_token,
                   "ACLOUD_POLICY_DECISION_LOG": str(int(detail))}
            proc = subprocess.Popen([binary, "scoped-policy", f"127.0.0.1:{port}", f"http://127.0.0.1:{origin}",
                                     folder / "policy.sqlite"], env=env, stderr=logs, stdout=subprocess.DEVNULL)
            conn = http.client.HTTPConnection("127.0.0.1", port, timeout=3)
            try:
                def ready():
                    if proc.poll() is not None:
                        raise RuntimeError(f"Policy exited during startup ({proc.returncode}); use the current build")
                    code, raw = request(conn, "GET", "/ready")
                    return code == 200 and json.loads(raw)["revision"] == rev

                await_call(ready)
                results = load(port, body, headers, expected, count, clients, rate)
                # All producers finished; a logged probe confirms the FIFO writer
                # passed the measured requests (including reported drops).
                def drained():
                    request(conn, "GET", "/logging-benchmark-finished")
                    return metrics(path, flush=True)

                records = await_call(drained)
                assert results["outcomes"]["correct"] == count, results
                assert records["http_summaries"] <= count, records
                if not detail:
                    assert records["decision_rows"] == 0, records
                return {"detailed": detail, "scenario": "steady" if rate else "burst", "clients": clients,
                        "target_rps": rate or None, "checks_per_request": width, **results,
                        "logs": {**records, "missing_summaries": count-records["http_summaries"],
                                 "missing_decision_rows": (count*width-records["decision_rows"]) if detail else None}}
            finally:
                conn.close()
                proc.terminate()
                try:
                    proc.wait(timeout=3)
                except subprocess.TimeoutExpired:
                    proc.kill()
                    proc.wait()


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("binary", type=Path)
    parser.add_argument("--checks", type=int, default=3)
    parser.add_argument("--rounds", type=int, default=2)
    parser.add_argument("--rate", type=int, default=400)
    parser.add_argument("--requests", type=int, default=1600)
    args = parser.parse_args()
    if not (1 <= args.checks <= 64 and 1 <= args.rounds <= 6 and 20 <= args.rate <= 3000
            and 32 <= args.requests <= 10000 and args.requests/args.rate <= 30):
        parser.error("checks: 1–64; rounds: 1–6; rate: 20–3000; requests: 32–10000; steady run at most 30s")
    binary = args.binary.resolve()
    for run in range(args.rounds):
        for clients, rate in [(8, args.rate), (32, None)]:
            for detail in ([False, True] if run % 2 == 0 else [True, False]):
                print(json.dumps({"round": run+1, **sample(binary, detail, args.checks, clients, args.requests, rate)}), flush=True)


if __name__ == "__main__":
    main()
