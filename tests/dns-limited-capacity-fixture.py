"""Compare identical sparse and whole-project DNS pages in disposable MySQL."""
import json
import math
import os
from pathlib import Path
import platform
import re
import statistics
import time
from urllib.parse import urlencode
from urllib.request import Request, urlopen

SCOPE = "a/dns-limited/prod"
OWNER = "7845000000000001"
ROLE = SCOPE + "/reader"
ACCOUNT = "784500000001"
USERS = {"sparse": "dns-limited-reader", "full": "dns-all-reader"}
PREFIX = "visible-capacity-"
SQL_PREFIX = "SELECT id,name,scope,description,version FROM acloud_dns_zone"
DENY = SCOPE + "/capacity-deny"


def ident(n):
    return f"{n:032x}"


def candidate_numbers(scale):
    return [i * scale // 11 for i in range(1, 12)]


def seed(iam, dns, scale):
    assert 10_000 <= scale <= 1_000_000
    numbers = set(candidate_numbers(scale))
    hidden = max(numbers)
    for start in range(5, scale + 1, 1000):
        dns.executemany(
            "INSERT INTO acloud_dns_zone (id,name,scope,owner_id,description,version) VALUES (%s,%s,%s,%s,'',1)",
            [(ident(n), f"{PREFIX if n in numbers else 'noise-capacity-'}{n:07d}.scope.test", SCOPE, OWNER)
             for n in range(start, min(scale + 1, start + 1000))],
        )
    # Three applicable restricted bindings deliberately overlap. The selected
    # reader can see ten distinct zones after another role explicitly denies one.
    all_ids = sorted(map(ident, numbers))
    for index, ids in ((1, all_ids), (3, all_ids[::2]), (5, all_ids[:3])):
        grant = ident(index)
        iam.execute("DELETE FROM scoped_limited_grant_resource WHERE grant_id=%s", (grant,))
        iam.executemany("INSERT INTO scoped_limited_grant_resource VALUES (%s,%s)", [(grant, item) for item in ids])
    doc = json.dumps({"Version": "2012-10-17", "Statement": [{
        "Effect": "Deny", "Action": "dns:ListZones",
        "Resource": f"arn:acloud:dns::{ACCOUNT}:scope/project/{OWNER}/zone/{ident(hidden)}",
    }]})
    iam.execute("INSERT INTO scoped_role VALUES (%s,%s,%s,FALSE)", (DENY, SCOPE, "Capacity denial"))
    iam.execute("INSERT INTO scoped_policy VALUES (%s,%s,%s,FALSE,%s)", (DENY, SCOPE, "Capacity denial", doc))
    iam.execute("INSERT INTO scoped_role_policy VALUES (%s,%s)", (DENY, DENY))
    iam.executemany("INSERT INTO scoped_grant VALUES ('user',%s,%s,%s)",
                    [(user, DENY, SCOPE) for user in USERS.values()])


def enable_statements(sql):
    sql.execute("SELECT @@performance_schema")
    assert sql.fetchone()[0] == 1, "MySQL performance_schema is required for the scan acceptance"
    sql.execute("UPDATE performance_schema.setup_consumers SET ENABLED='YES' WHERE NAME IN "
                "('global_instrumentation','thread_instrumentation','events_statements_current','events_statements_history_long')")
    sql.execute("UPDATE performance_schema.setup_instruments SET ENABLED='YES', TIMED='YES' WHERE NAME='statement/sql/select'")


def marks(sql, after):
    sql.execute("SELECT TIMER_START, SQL_TEXT, ROWS_EXAMINED, ROWS_SENT "
                "FROM performance_schema.events_statements_history_long WHERE CURRENT_SCHEMA='acloud-dns' "
                "AND SQL_TEXT LIKE %s AND TIMER_START>%s ORDER BY TIMER_START", (SQL_PREFIX + "%", after))
    return sql.fetchall()


def call(url, cookie=None, args=None, body=None):
    headers = {"Cookie": cookie} if cookie else {}
    if body is not None:
        headers["Content-Type"] = "application/json"
    req = Request(url + ("?" + urlencode(args) if args else ""), headers=headers,
                  data=json.dumps(body).encode() if body is not None else None)
    with urlopen(req, timeout=12) as response:
        return json.load(response), response.headers


def trace_lines(path):
    return [json.loads(line) for line in path.read_text().splitlines() if line.startswith("{")]


def percentile(values, p):
    return round(sorted(values)[math.ceil(p * len(values)) - 1], 3)


def memory_kib(processes):
    values = {}
    for service, pid in processes.items():
        try:
            status = Path(f"/proc/{pid}/status").read_text()
        except OSError:
            continue
        values[service] = {key.lower() + "_kib": int(value)
                           for key, value in re.findall(r"^(VmRSS|VmHWM):\s+(\d+) kB$", status, re.M)}
    return values


def local_host():
    cgroup = {}
    for key in ("cpu.max", "memory.max"):
        try:
            cgroup[key] = (Path("/sys/fs/cgroup") / key).read_text().strip()
        except OSError:
            pass
    return {
        "system": platform.system(), "architecture": platform.machine(),
        "visible_cpu_threads": len(os.sched_getaffinity(0)) if hasattr(os, "sched_getaffinity") else os.cpu_count(),
        "cgroup_limits": cgroup,
    }


def verify(iam, dns, password, sql, policy_trace, iam_log, output, scale, build, rounds=30, processes=None):
    assert 10 <= rounds <= 300
    processes = processes or {}
    enable_statements(sql)
    sql.execute("SELECT VERSION(), @@innodb_buffer_pool_size")
    mysql_version, innodb_pool = sql.fetchone()
    sql.execute("SELECT COUNT(*) FROM acloud_dns_zone WHERE scope=%s AND owner_id=%s", (SCOPE, OWNER))
    assert sql.fetchone()[0] == scale
    chosen = candidate_numbers(scale)
    expected = {ident(n) for n in chosen[:-1]}
    # Reference: scan the real, isolated project table in sort order and
    # intersect with the independent configured/denied fixture expectation.
    sql.execute("SELECT id,name FROM acloud_dns_zone WHERE scope=%s AND owner_id=%s ORDER BY name", (SCOPE, OWNER))
    reference = [(zone, name) for zone, name in sql.fetchall() if zone in expected]
    assert len(reference) == 10
    sent = {}
    for label, user in USERS.items():
        _, headers = call(iam + "/api/login", body={"username": user, "password": password})
        sent[label] = headers["Set-Cookie"].split(";", 1)[0]
    args = {"scope": SCOPE, "role": ROLE, "limit": 20}
    endpoint = dns + "/api/dns/zones"
    before_memory = memory_kib(processes)
    baseline = call(endpoint, sent["full"], args=args)[0]
    assert len(baseline["items"]) == 20 and baseline["next_after"]
    for label in USERS:
        for _ in range(3):
            call(endpoint, sent[label], args={**args, "q": PREFIX})
    old = marks(sql, 0)
    assert old
    last = old[-1][0]
    first = len(trace_lines(policy_trace))
    iam_before = sum(x.get("route") == "/api/scoped/dns/authorize" for x in trace_lines(iam_log))
    latency = {label: [] for label in USERS}
    rows = {label: [] for label in USERS}
    rpcs = {label: [] for label in USERS}
    checks = {label: [] for label in USERS}
    analyzable = {}
    for _ in range(rounds):
        for label in USERS:
            started = time.perf_counter()
            payload = call(endpoint, sent[label], args={**args, "q": PREFIX})[0]
            latency[label].append((time.perf_counter() - started) * 1000)
            assert [(item["id"], item["name"]) for item in payload["items"]] == reference
            assert payload["next_after"] is None
            statements = marks(sql, last)
            assert len(statements) == 1, statements
            last, statement, examined, returned = statements[0]
            assert returned == len(reference)
            assert ("FORCE INDEX (PRIMARY)" in statement) == (label == "sparse"), statement
            rows[label].append(examined)
            analyzable[label] = statement
            trace = trace_lines(policy_trace)
            latest = trace[first:]
            first = len(trace)
            assert len(latest) == (2 if label == "sparse" else 1), latest
            assert all(x["status"] == 200 and x["version_matches"] and set(x["actions"]) == {"dns:ListZones"}
                       for x in latest), latest
            rpcs[label].append(len(latest))
            checks[label].append(sum(len(x["actions"]) for x in latest))
    # A SQL range seek can account for rows at more than one execution
    # iterator. The separate plan below isolates the physical point range.
    assert max(rows["sparse"]) <= 20 and min(rows["full"]) > scale // 2, rows
    for _ in range(40):
        iam_total = sum(x.get("route") == "/api/scoped/dns/authorize" for x in trace_lines(iam_log)) - iam_before
        if iam_total >= 2 * rounds:
            break
        time.sleep(.025)
    assert iam_total == 2 * rounds, iam_total
    plans = {}
    for label, statement in analyzable.items():
        assert statement.startswith(SQL_PREFIX) and ";" not in statement and not statement.endswith("...")
        sql.execute("EXPLAIN ANALYZE " + statement)
        plans[label] = sql.fetchone()[0]
    primary = next((line for line in plans["sparse"].splitlines() if "using PRIMARY" in line), "")
    actual = re.search(r"\(actual time=[^)]* rows=(\d+) loops=1\)$", primary)
    assert actual and int(actual.group(1)) == len(reference), plans["sparse"]
    count = 0
    page_ids = []
    cursor = None
    while True:
        payload = call(endpoint, sent["sparse"], args={**args, "limit": 3, **({"after": cursor} if cursor else {})})[0]
        count += 1
        page_ids.extend((row["id"], row["name"]) for row in payload["items"])
        cursor = payload["next_after"]
        if cursor is None:
            break
        assert count < 5
    assert count == 4 and page_ids == reference
    result = {
        "zone_rows": scale, "allowed_zones": len(reference), "serial_rounds_per_shape": rounds,
        "concurrency": 1, "build": build, "iam_requests_per_page": iam_total // (2 * rounds),
        "comparison": "same filter and result; full scans by name, sparse seeks configured IDs",
        "sparse_pagination_pages": count, "sparse_primary_actual_rows": int(actual.group(1)),
        "host": local_host(),
        "mysql_version": mysql_version, "mysql_buffer_pool_bytes": innodb_pool,
        "service_memory": {"before": before_memory, "after": memory_kib(processes)},
    }
    for label in USERS:
        result[label] = {
            "ms_p50": round(statistics.median(latency[label]), 3), "ms_p95": percentile(latency[label], .95),
            "ms_p99": percentile(latency[label], .99), "max_rows_examined": max(rows[label]),
            "policy_requests_per_page": max(rpcs[label]), "policy_checks_per_page": max(checks[label]),
            "explain_analyze": plans[label],
        }
    output.write_text(json.dumps(result, indent=2) + "\n")
    print(json.dumps({**result, **{k: {m: v for m, v in result[k].items() if m != "explain_analyze"} for k in USERS}}),
          flush=True)
