#!/usr/bin/env python3
"""Compare scoped Policy request logging with one isolated release binary."""
import argparse
from collections import Counter
from concurrent.futures import ThreadPoolExecutor
from contextlib import ExitStack, contextmanager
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


@contextmanager
def log_output(logs, stalled):
    if not stalled:
        yield logs, None
        return
    import fcntl
    read_fd, write_fd = os.pipe()
    with ExitStack() as stack:
        reader = stack.enter_context(os.fdopen(read_fd, "rb", buffering=0))
        writer = stack.enter_context(os.fdopen(write_fd, "wb", buffering=0))
        # A deliberately small pipe makes the stall repeatable across hosts.
        capacity = fcntl.fcntl(writer, fcntl.F_SETPIPE_SZ, 4096)
        yield writer, (reader, capacity)


def drain(reader, file):
    while chunk := reader.read(65536):
        file.write(chunk)


def pipe_pending(reader):
    import array
    import fcntl
    import termios
    available = array.array("i", [0])
    fcntl.ioctl(reader, termios.FIONREAD, available, True)
    return available[0]


def sample(binary, detail, width, clients, count, rate, stalled=False):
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
        with path.open("wb", buffering=0) as logs, log_output(logs, stalled) as (stderr, pipe):
            env = {**os.environ, "ACLOUD_SCOPED_SYNC_TOKEN": sync_token, "ACLOUD_SCOPED_CHECK_TOKEN": check_token,
                   "ACLOUD_POLICY_DECISION_LOG": str(int(detail))}
            proc = subprocess.Popen([binary, "scoped-policy", f"127.0.0.1:{port}", f"http://127.0.0.1:{origin}",
                                     folder / "policy.sqlite"], env=env, stderr=stderr, stdout=subprocess.DEVNULL)
            drainer = None
            if pipe:
                stderr.close()  # Let EOF reach the collector when Policy exits.
            conn = http.client.HTTPConnection("127.0.0.1", port, timeout=3)
            try:
                def ready():
                    if proc.poll() is not None:
                        raise RuntimeError(f"Policy exited during startup ({proc.returncode}); use the current build")
                    code, raw = request(conn, "GET", "/ready")
                    return code == 200 and json.loads(raw)["revision"] == rev

                await_call(ready)
                results = load(port, body, headers, expected, count, clients, rate)
                stall_stats = None
                if pipe:
                    reader, capacity = pipe
                    queued_bytes = pipe_pending(reader)
                    assert queued_bytes > 0 and path.stat().st_size == 0
                    # Do not resume the collector until every authorization returned.
                    drainer = threading.Thread(target=drain, args=(reader, logs), daemon=True)
                    drainer.start()
                    stall_stats = {"pipe_capacity_bytes": capacity, "bytes_before_resume": queued_bytes}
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
                if pipe:
                    missing = count-records["http_summaries"]
                    assert missing > 0 and records["messages_dropped"] >= missing, records
                    code, data = request(conn, "POST", EVALUATE, body, headers)
                    assert code == 200 and json.loads(data) == expected

                    def recovered():
                        logs_now = metrics(path)
                        return (logs_now["http_summaries"] == records["http_summaries"] + 1
                                and logs_now["decision_rows"] == records["decision_rows"] + (width if detail else 0))
                    await_call(recovered)
                    stall_stats["collector_recovered"] = True
                return {"detailed": detail, "scenario": "stalled" if pipe else "steady" if rate else "burst", "clients": clients,
                        **({"stall": stall_stats} if pipe else {}),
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
                if drainer:
                    drainer.join(timeout=3)
                    if drainer.is_alive():
                        raise RuntimeError("Policy log collector did not reach EOF")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("binary", type=Path)
    parser.add_argument("--checks", type=int, default=3)
    parser.add_argument("--rounds", type=int, default=2)
    parser.add_argument("--rate", type=int, default=400)
    parser.add_argument("--requests", type=int, default=1600)
    parser.add_argument("--stall-log-reader", action="store_true",
                        help="Linux-only: pause a bounded stderr reader until all burst requests finish")
    args = parser.parse_args()
    if not (1 <= args.checks <= 64 and 1 <= args.rounds <= 6 and 20 <= args.rate <= 3000
            and 32 <= args.requests <= 10000 and args.requests/args.rate <= 30):
        parser.error("checks: 1–64; rounds: 1–6; rate: 20–3000; requests: 32–10000; steady run at most 30s")
    if args.stall_log_reader and args.requests < 1200:
        parser.error("the stalled-reader test needs at least 1200 requests to exceed the event queue")
    binary = args.binary.resolve()
    cases = [(32, None)] if args.stall_log_reader else [(8, args.rate), (32, None)]
    for run in range(args.rounds):
        for clients, rate in cases:
            for detail in ([False, True] if run % 2 == 0 else [True, False]):
                result = sample(binary, detail, args.checks, clients, args.requests, rate, args.stall_log_reader)
                print(json.dumps({"round": run+1, **result}), flush=True)


if __name__ == "__main__":
    main()
