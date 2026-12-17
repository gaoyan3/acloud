"""Opt-in Policy latency replay through the real IAM console on disposable data."""
import argparse
from collections import Counter
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass
from http.client import HTTPConnection
import importlib.util
import json
import math
import os
from pathlib import Path
import platform
import secrets
import shutil
import time

ROOT = Path(__file__).resolve().parents[2]
SPEC = importlib.util.spec_from_file_location("console_fixture", ROOT / "tests/four-service-console-local.py")
console = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(console)
fixture = console.fixture
SCOPE = "a/default"
ROLE = {"account": SCOPE, "role": SCOPE + "/account-admin"}
ENDPOINT = "/api/scoped/workspace-members-page"
DOCUMENTS = 5_015
MAX_DOCUMENTS = 120_000
ATTACHED = 2_000
DEFAULT_READ_RATE = 36
WRITE_INTERVAL = 2
WARM_EPOCHS = 4


def policy_doc(statement):
    return json.dumps({"Version": "2012-10-17", "Statement": [statement]}, separators=(",", ":"))


def unrelated(i):
    return policy_doc({"Effect": "Allow", "Action": "dns:ListZones",
                       "Resource": f"arn:acloud:dns::*:zone/bench-{i}"})


def identity_doc(i):
    target = f"arn:acloud:iam::100000000000:user/bench-not-matching-{i}"
    variants = {
        0: {"Action": "iam:List*", "Effect": "Allow", "Resource": "*"},
        1: {"Action": "iam:ListUsers", "Effect": "Allow", "NotResource": target},
        2: {"Action": "iam:ListUsers", "Effect": "Deny", "Resource": target + "*",
            "Condition": {"StringEquals": {"acloud:workspaceaccount": "100000000000"}}},
    }
    return policy_doc(variants.get(i % 20, {"Action": "iam:ListUsers", "Resource": target,
                                           "Effect": "Deny" if i % 2 == 0 else "Allow"}))


def target_policy(documents, attached):
    return f"{SCOPE}/bench-{max(attached, min(documents - 1, 5000))}"


def seed(node, profile, documents, attached, mode):
    # SQL uses only fixed fixture templates and bounded integer counters.
    for start in range(0, documents, 250):
        rows = []
        for i in range(start, min(documents, start + 250)):
            doc = identity_doc(i) if i < attached else unrelated(i)
            rows.append(f"('{SCOPE}/bench-{i}','{SCOPE}','Synthetic {i}',FALSE,'{doc}')")
        node.root("INSERT INTO `acloud-iam`.scoped_policy (id,owner,name,reusable,doc) VALUES " + ",".join(rows))
    if mode == "list-access":
        policy = target_policy(documents, attached)
        node.root(f"INSERT INTO `acloud-iam`.scoped_role_policy(role_id,policy_id) VALUES "
                  f"('{ROLE['role']}','{policy}')")
    if profile == "dense":
        for start in range(0, attached, 250):
            rows = [f"('{ROLE['role']}','{SCOPE}/bench-{i}')" for i in range(start, min(attached, start + 250))]
            node.root("INSERT INTO `acloud-iam`.scoped_role_policy(role_id,policy_id) VALUES " + ",".join(rows))


def until(deadline):
    while (delay := deadline - time.monotonic()) > 0:
        time.sleep(delay)


def percentiles(sequence):
    ordered = sorted(sequence)
    if not ordered:
        return {}
    return {f"p{int(q * 100)}": round(ordered[math.ceil(len(ordered) * q) - 1] * 1000, 3)
            for q in (.50, .95, .99)}


@dataclass(frozen=True)
class Sample:
    phase: str
    dispatch: float
    sent: float
    status: int
    correct: bool
    revision: int | None


def measurement(samples):
    return {
        "requests": len(samples), "correct": sum(s.correct for s in samples),
        "statuses": dict(sorted(Counter(s.status for s in samples).items())),
        "from_schedule_ms": percentiles(s.dispatch + s.sent for s in samples),
        "from_send_ms": percentiles(s.sent for s in samples),
        "dispatch_ms": percentiles(s.dispatch for s in samples),
    }


def session(port, cookie):
    connection = HTTPConnection("127.0.0.1", port, timeout=8)
    headers = {"Content-Type": "application/json", "Cookie": cookie, "Origin": f"http://127.0.0.1:{port}"}

    def send(path, payload):
        connection.request("POST", path, body=json.dumps(payload), headers=headers)
        response = connection.getresponse()
        raw = response.read()
        try:
            body = json.loads(raw)
        except ValueError:
            body = None
        return response.status, body if isinstance(body, dict) else {}

    return connection, send


def sample_run(port, password, changes, profile, reader_role, documents, attached, mode, policy_log, read_rate):
    target = target_policy(documents, attached)
    login = console.request(port, "/api/login", method="POST", payload={"username": "admin", "password": password})
    if login[0] != 200 or "set-cookie" not in login[2]:
        raise RuntimeError(f"synthetic admin login failed (HTTP {login[0]})")
    cookie = login[2]["set-cookie"].split(";", 1)[0]
    options = {"scope": SCOPE, "limit": 30}
    if reader_role == "selected":
        options["active_role"] = ROLE
    first, _ = console.expect(console.request(port, ENDPOINT, method="POST", payload=options, cookie=cookie),
                                   {200}, "synthetic baseline list")
    initial, expected = first.get("revision"), first.get("items")
    if type(initial) is not int or not isinstance(expected, list) or not any(
        item.get("username") == "admin" and item.get("id", "").startswith("u_") for item in expected
    ):
        raise RuntimeError("initial list did not include the seeded ordinary administrator")

    if mode == "list-access":
        return list_access_run(port, cookie, options, expected, initial, target,
                               changes, profile, reader_role, documents, attached, policy_log, read_rate)

    per_epoch = read_rate * WRITE_INTERVAL
    epochs = changes + 2 * WARM_EPOCHS
    start = time.monotonic() + 1.5

    def reader(lane):
        connection, send = session(port, cookie)
        try:
            if send(ENDPOINT, options)[0] != 200:
                raise RuntimeError("could not warm the synthetic reader")
            rows = []
            for slot in range(lane, epochs * per_epoch, read_rate):
                epoch = slot // per_epoch
                phase = "before" if epoch < WARM_EPOCHS else "after" if epoch >= WARM_EPOCHS + changes else "updates"
                due = start + slot / read_rate
                until(due)
                dispatch = time.monotonic()
                status, body = send(ENDPOINT, options)
                sent = time.monotonic() - dispatch
                rev = body.get("revision")
                minimum = initial + changes if phase == "after" else initial
                maximum = initial if phase == "before" else initial + changes
                correct = status == 200 and body.get("items") == expected and type(rev) is int and minimum <= rev <= maximum
                rows.append(Sample(phase, dispatch - due, sent, status, correct, rev if type(rev) is int else None))
            return rows
        finally:
            connection.close()

    def writer():
        connection, send = session(port, cookie)
        try:
            rows = []
            for i in range(changes):
                due = start + (WARM_EPOCHS + i) * WRITE_INTERVAL
                until(due)
                sent = time.monotonic()
                status, body = send("/api/scoped/changes", {
                    "expected_revision": initial + i, "active_role": ROLE,
                    "change": {"kind": "edit_policy", "policy": target, "name": "Synthetic edited",
                               "description": "Synthetic unrelated policy", "document_json": unrelated(documents + i)},
                })
                elapsed = time.monotonic() - sent
                result = body.get("revision")
                rows.append((sent - due, elapsed, status, result))
                if status != 201 or result != initial + i + 1:
                    break
            return rows
        finally:
            connection.close()

    with ThreadPoolExecutor(max_workers=read_rate + 1) as pool:
        readers = [pool.submit(reader, lane) for lane in range(read_rate)]
        writes = pool.submit(writer)
        rows = [sample for job in readers for sample in job.result()]
        updates = writes.result()
    final = initial + changes
    expected_revisions = set(range(initial + 1, final + 1))
    observed = {r.revision for r in rows if r.correct} & expected_revisions
    # The existing list authorization path uses the requested exact revision,
    # so a successful list at each new revision is our non-polling witness.
    good = (len(rows) == epochs * per_epoch and all(r.correct for r in rows)
            and len(updates) == changes and len(observed) == changes
            and all(s == 201 and rev == initial + i + 1 for i, (_, _, s, rev) in enumerate(updates)))
    return {
        "profile": profile, "reader_role": reader_role, "passed": good, "reads_per_second_offered": read_rate,
        "policies_added": documents, "synthetic_role_attachments": attached if profile == "dense" else 0,
        "updates_planned": changes, "updates_committed": sum(s == 201 for _, _, s, _ in updates),
        "updates_observed_in_authorized_list": len(observed), "unobserved_revisions": sorted(expected_revisions - observed),
        "write_dispatch_ms": percentiles(r[0] for r in updates), "write_latency_ms": percentiles(r[1] for r in updates),
        "request_count": len(rows), "correct_responses": sum(r.correct for r in rows),
        "window": {kind: measurement([x for x in rows if x.phase == kind])
                   for kind in ("before", "updates", "after")},
    }


def observed_list_outcomes(path, expected_requests):
    # Wait for async telemetry only after all latency samples have completed.
    deadline = time.monotonic() + 3
    while True:
        outcomes, requests = {}, set()
        with path.open() as log:
            for line in log:
                try:
                    entry = json.loads(line)
                except ValueError:
                    continue
                if entry.get("event") != "policy_decision" or entry.get("action") != "iam:ListUsers":
                    continue
                revision, request_id = entry.get("revision"), entry.get("policy_request_id")
                if type(revision) is int and type(request_id) is int:
                    requests.add(request_id)
                    decision = entry.get("decision") if entry.get("requested_revision") == revision else "wrong_revision"
                    outcomes.setdefault(revision, set()).add(decision or "missing")
        if len(requests) >= expected_requests or time.monotonic() >= deadline:
            return outcomes, len(requests)
        time.sleep(0.05)


def list_access_run(port, cookie, options, expected, initial, target,
                    changes, profile, reader_role, documents, attached, policy_log, read_rate):
    per_epoch = read_rate * WRITE_INTERVAL
    epochs = changes + 2 * WARM_EPOCHS
    start = time.monotonic() + 1.5

    timeline=[]
    def verdict(status, body, rev):
        if (rev-initial)%2:
            return status==403 and "items" not in body
        return status==200 and body.get("revision")==rev and body.get("items")==expected

    def reader(lane):
        connection, send=session(port, cookie)
        try:
            if send(ENDPOINT, options)[0] != 200:
                raise RuntimeError("could not warm the synthetic reader")
            rows=[]
            for slot in range(lane, epochs*per_epoch, read_rate):
                epoch=slot//per_epoch
                phase="before" if epoch<WARM_EPOCHS else "after" if epoch>=WARM_EPOCHS+changes else "updates"
                due=start+slot/read_rate
                until(due)
                sent=time.monotonic()
                status, body=send(ENDPOINT, options)
                rows.append((phase, due, sent, time.monotonic(), status, body))
            return rows
        finally:
            connection.close()

    def writer():
        connection, send=session(port, cookie)
        witness_connection, witness=session(port, cookie)
        try:
            rows=[]
            for i in range(changes):
                due=start+(WARM_EPOCHS+i)*WRITE_INTERVAL
                until(due)
                effect="Deny" if i%2==0 else "Allow"
                document=policy_doc(
                    {"Effect":effect, "Action":"iam:ListUsers", "Resource":"*"})
                sent=time.monotonic()
                status, body=send("/api/scoped/changes",{"expected_revision":initial+i, "active_role":ROLE,
                    "change":{"kind":"edit_policy", "policy":target, "name":"Synthetic live edit",
                              "description":"Synthetic list authorization", "document_json":document}})
                ack=time.monotonic()
                result=body.get("revision")
                if status!=201 or result!=initial+i+1:
                    raise RuntimeError(f"revision {initial+i+1} write failed (HTTP {status})")
                timeline.append((sent, ack, result))
                observed_body_status, observed_body=witness(ENDPOINT, options)
                if not verdict(observed_body_status, observed_body, result):
                    raise RuntimeError(f"same-session witness revision {result}: HTTP {observed_body_status}, expected {effect}")
                rows.append((sent-due, ack-sent, status, result))
            return rows
        finally:
            connection.close()
            witness_connection.close()

    with ThreadPoolExecutor(max_workers=read_rate+1) as pool:
        readers=[pool.submit(reader, lane) for lane in range(read_rate)]
        writes=pool.submit(writer)
        raw_rows=[sample for job in readers for sample in job.result()]
        updates=writes.result()
    final=initial+changes
    rows=[]
    stable=0
    for phase, due, sent, ended, status, body in raw_rows:
        low=max([initial]+[rev for _, ack, rev in timeline if ack<=sent])
        high=max([initial]+[rev for writing, _, rev in timeline if writing<=ended])
        stable+=low==high
        # An overlapping read may be evaluated on either legitimately active
        # revision, but may never use a revision before an acknowledged write.
        correct=any(verdict(status, body, rev) for rev in range(low, high+1))
        rev=body.get("revision")
        rows.append(Sample(phase, sent-due, ended-sent, status, correct, rev if type(rev)is int else None))
    observed={rev for *_, rev in updates}
    expected_revisions=set(range(initial+1, final+1))
    # One baseline, one warm read per lane, all concurrent samples, and
    # one post-ack witness per update. Selected-role checks may emit multiple
    # decision rows for the same Policy HTTP request.
    expected_requests = 1 + read_rate + epochs * per_epoch + changes
    policy_outcomes, policy_requests = observed_list_outcomes(policy_log, expected_requests)
    good = (len(rows) == epochs * per_epoch and all(r.correct for r in rows)
            and observed == expected_revisions and stable > len(rows) // 2
            and policy_requests == expected_requests
            and policy_outcomes == {rev: {"explicit_deny" if (rev-initial) % 2 else "allow"}
                                    for rev in range(initial, final + 1)})
    return {
        "profile": profile, "reader_role": reader_role, "passed": good, "reads_per_second_offered": read_rate,
        "policies_added": documents, "synthetic_role_attachments": (attached if profile == "dense" else 0)+1,
        "updates_planned": changes, "updates_committed": sum(s == 201 for _, _, s, _ in updates),
        "updates_observed_in_same_session": len(observed), "stable_window_requests": stable,
        "list_policy_requests": policy_requests,
        "policy_outcomes_by_revision": {rev: sorted(outcomes) for rev, outcomes in sorted(policy_outcomes.items())}, "unobserved_revisions": sorted(expected_revisions - observed),
        "write_dispatch_ms": percentiles(r[0] for r in updates), "write_latency_ms": percentiles(r[1] for r in updates),
        "request_count": len(rows), "correct_responses": sum(r.correct for r in rows),
        "window": {kind: measurement([x for x in rows if x.phase == kind])
                   for kind in ("before", "updates", "after")},
    }


def iam_rss_kib(pid):
    fields = {}
    for line in Path(f"/proc/{pid}/status").read_text().splitlines():
        key, _, value = line.partition(":")
        if key in ("VmRSS", "VmHWM"):
            amount, unit = value.split()
            if unit != "kB":
                raise RuntimeError(f"unexpected /proc {key} unit: {unit}")
            fields[key] = int(amount)
    return fields["VmRSS"], fields["VmHWM"]


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--bin-dir", type=Path, required=True)
    parser.add_argument("--out", type=Path, required=True, help="new or empty directory for local evidence")
    parser.add_argument("--mysql-image", help="run a disposable Docker MySQL image instead of local binaries")
    parser.add_argument("--order", choices=("sparse-dense", "dense-sparse"), default="sparse-dense")
    parser.add_argument("--writes", type=int, default=16, choices=range(2, 33), metavar="2–32")
    parser.add_argument("--reader-role", choices=("selected", "unselected"), default="selected",
                        help="role selection on list reads only; writes keep the same explicit role")
    parser.add_argument("--policies", type=int, default=DOCUMENTS, metavar=f"2–{MAX_DOCUMENTS}",
                        help="number of synthetic policy documents per profile (default: %(default)s)")
    parser.add_argument("--attachments", type=int, default=ATTACHED, metavar="1–2000",
                        help="number bound to the dense reader role (default: %(default)s)")
    parser.add_argument("--edit-mode", choices=("unbound", "list-access"), default="unbound",
                        help="edit an unrelated policy, or toggle the list permission and verify both decisions")
    parser.add_argument("--reads-per-second", type=int, choices=range(1, 129), metavar="1–128",
                        default=DEFAULT_READ_RATE, help="offered list requests/sec (default: %(default)s)")
    parser.add_argument("--iam-malloc-arenas", choices=("default", "1", "2", "4", "8"),
                        help="Linux/glibc only: compare the IAM allocator default with a process-local cap")
    args = parser.parse_args()
    if args.iam_malloc_arenas is not None:
        libc = platform.libc_ver()
        if platform.system() != "Linux" or libc[0] != "glibc":
            parser.error("--iam-malloc-arenas requires Linux with glibc")
        if any(t.partition("=")[0] == "glibc.malloc.arena_max"
               for t in os.environ.get("GLIBC_TUNABLES", "").split(":")):
            parser.error("remove glibc.malloc.arena_max from GLIBC_TUNABLES for this comparison")
    if not 2 <= args.policies <= MAX_DOCUMENTS:
        parser.error(f"--policies must be between 2 and {MAX_DOCUMENTS}")
    if not 1 <= args.attachments <= 2000 or args.attachments >= args.policies:
        parser.error("--attachments must be between 1 and 2000 and leave at least one policy unattached")
    binaries, out = args.bin_dir.resolve(), args.out.resolve()
    for name in ("acloud-iam-api", "acloud-iam-policy", "acloud-dns-server"):
        if not os.access(binaries / name, os.X_OK):
            parser.error(f"build {name} first")
    if out.exists() and (not out.is_dir() or any(out.iterdir())):
        parser.error("--out must be a new or empty directory")
    out.mkdir(parents=True, exist_ok=True)
    mysql, mysqld = shutil.which("mysql"), shutil.which("mysqld")
    if not args.mysql_image and not (mysql and mysqld):
        parser.error("install MySQL 8.4 or pass --mysql-image=mysql:8.4")
    results = []
    for profile in args.order.split("-"):
        path = out / profile
        path.mkdir()
        database = fixture.docker_servers(args.mysql_image) if args.mysql_image else fixture.servers(mysqld=mysqld, mysql=mysql)
        password = secrets.token_urlsafe(24)
        with database as nodes:
            creds = fixture.bootstrap(nodes, admin_hash=fixture.fixture_argon2id(password))
            seed(nodes["iam"], profile, args.policies, args.attachments, args.edit_mode)
            memory = {}
            def iam_started(pid):
                memory.update(pid=pid, ready_rss_kib=iam_rss_kib(pid)[0])

            with console.serve(
                binaries, nodes, creds, path, fixture_password=password,
                iam_malloc_arenas=args.iam_malloc_arenas,
                iam_started=iam_started if args.iam_malloc_arenas is not None else None,
            ) as (ports, _):
                result = sample_run(ports["iam"], password, args.writes, profile, args.reader_role,
                                    args.policies, args.attachments, args.edit_mode, path / "policy.log",
                                    args.reads_per_second)
                if memory:
                    end, peak = iam_rss_kib(memory["pid"])
                    result["iam_allocator"] = {
                        "libc": " ".join(libc), "arenas": args.iam_malloc_arenas,
                        "ready_rss_kib": memory["ready_rss_kib"], "end_rss_kib": end,
                        "peak_rss_kib": peak,
                    }
        results.append(result)
        print(json.dumps(result, sort_keys=True), flush=True)
        if not result["passed"]:
            break
    (out / "summary.json").write_text(json.dumps({"scenario": "iam-console-policy-v1" if args.edit_mode == "unbound" else "iam-console-list-access-v1",
        "architecture": platform.machine(), "write_interval_seconds": WRITE_INTERVAL,
        "order": args.order, "results": results}, indent=2, sort_keys=True) + "\n")
    if len(results) != 2 or not all(r["passed"] for r in results):
        raise SystemExit("replay did not preserve all expected list responses and revisions")


if __name__ == "__main__":
    main()
