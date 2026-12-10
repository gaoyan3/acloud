"""Multi-project grant options against disposable MySQL and the real Policy edge."""
import concurrent.futures
import contextlib
from http.client import HTTPConnection
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import hashlib
import json
import os
from pathlib import Path
import runpy
import statistics
from threading import Event, Thread
import time
from urllib.error import HTTPError
from urllib.request import Request, urlopen

base = runpy.run_path(str(Path(__file__).with_name("grant-scope-batch-fixture.py")))
ACCOUNT, PROJECTS, ADMIN_ROLE, USER = (base[k] for k in ("ACCOUNT", "PROJECTS", "ADMIN_ROLE", "USER"))
LIST_ROLE = ACCOUNT + "/options-only"
ROLE = ACCOUNT + "/fixture-picker"


def seed(cur):
    base["seed"](cur)
    cur.execute("SELECT doc FROM scoped_policy WHERE id=%s", (ADMIN_ROLE,))
    doc = json.loads(cur.fetchone()[0])
    doc["Statement"][0]["Action"].append("iam:ListGrantOptions")
    cur.execute("UPDATE scoped_policy SET doc=%s WHERE id=%s", (json.dumps(doc), ADMIN_ROLE))
    cur.execute("INSERT INTO scoped_role VALUES (%s,%s,'PickerFixture',TRUE)", (ROLE, ACCOUNT))
    cur.execute("INSERT INTO scoped_role VALUES (%s,%s,'Options collection only',TRUE)", (LIST_ROLE, ACCOUNT))
    cur.execute("INSERT INTO scoped_group VALUES (%s,%s,'PickerFixture group')", (ACCOUNT+"/fixture-group", ACCOUNT))
    body = {"Version":"2012-10-17", "Statement":[{"Effect":"Allow", "Action":"iam:ListGrantOptions", "Resource":"*"}]}
    cur.execute("INSERT INTO scoped_policy VALUES (%s,%s,'Options collection only',TRUE,%s)",
                (LIST_ROLE, ACCOUNT, json.dumps(body)))
    cur.execute("INSERT INTO scoped_role_policy VALUES (%s,%s)", (LIST_ROLE, LIST_ROLE))
    cur.execute("INSERT INTO scoped_grant VALUES ('user',%s,%s,%s)", (USER, LIST_ROLE, ACCOUNT))


@contextlib.contextmanager
def row_failure_proxy(policy_port):
    """Pass through real decisions; inject a temporary GetRole transport failure."""
    fail = Event()
    row_failed = Event()
    gate_confirmed = Event()
    class Handler(BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.1"

        def log_message(self, *_):
            pass

        def do_POST(self):
            assert self.path == "/v1/scoped/evaluate"
            body = self.rfile.read(int(self.headers["Content-Length"]))
            actions = {c["action"].lower() for c in json.loads(body)["checks"]}
            if fail.is_set() and "iam:getrole" in actions:
                row_failed.set()
                status, result = 503, b"{}"
            else:
                headers = {k:v for k,v in self.headers.items() if k.lower() not in ("host","connection")}
                with contextlib.closing(HTTPConnection("127.0.0.1",policy_port,timeout=8)) as peer:
                    peer.request("POST",self.path,body,headers)
                    res = peer.getresponse()
                    status, result = res.status, res.read()
                if fail.is_set() and status == 200 and actions == {"iam:listgrantoptions"}:
                    gate_confirmed.set()
            self.send_response(status)
            self.send_header("Content-Type","application/json")
            self.send_header("Content-Length",str(len(result)))
            self.end_headers()
            self.wfile.write(result)

    with ThreadingHTTPServer(("127.0.0.1",0), Handler) as server:
        thread = Thread(target=server.serve_forever, daemon=True)
        thread.start()
        try:
            yield server.server_port, fail, row_failed, gate_confirmed
        finally:
            server.shutdown()
            thread.join()


def verify(backend,password,log,wait,fault):
    def call(route,params,cookie=None,status=200):
        headers = {"Content-Type":"application/json"}
        if cookie: headers["Cookie"] = cookie
        try:
            with urlopen(Request(backend+route,data=json.dumps(params).encode(),headers=headers),timeout=12) as res:
                assert res.status == status, (route,res.status,status)
                return json.load(res), res.headers.get("Set-Cookie")
        except HTTPError as err:
            assert err.code == status, (route,err.code,status,err.read())
            return None,None
    cookie = call("/api/login",{"username":USER,"password":password})[1].split(";",1)[0]
    page_route = "/api/scoped/grant-options-page"
    legacy_route = "/api/scoped/grant-options"
    args = {"account":ACCOUNT,"target":{"kind":"projects","ids":[p for p,_ in PROJECTS]}}
    page = args|{"kind":"role","query":"PickerFixture","limit":15}
    first = call(page_route,page,cookie)[0]
    assert first["items"] == [{"id":ROLE,"name":"PickerFixture"}]
    legacy = call(legacy_route,args,cookie)[0]
    assert {"id":ROLE,"name":"PickerFixture"} in legacy["roles"]
    assert {"id":ACCOUNT+"/fixture-group","name":"PickerFixture group"} in legacy["groups"]
    assert call(page_route,page|{"active_role":{"account":ACCOUNT,"role":LIST_ROLE}},cookie)[0]["items"] == []
    call(page_route,page|{"active_role":{"account":ACCOUNT,"role":ACCOUNT+"/unbound"}},cookie,403)
    print("Grant options identical payload SHA256:",
          hashlib.sha256(json.dumps([first,legacy],sort_keys=True,separators=(",",":")).encode()).hexdigest(),flush=True)
    if fault:
        _, fail, row_failed, gate_confirmed = fault
        for route,payload,expected in ((page_route,page,first),(legacy_route,args,legacy)):
            row_failed.clear(); gate_confirmed.clear()
            fail.set()
            try:
                status = 200 if route == legacy_route and os.getenv("ACLOUD_TEST_GRANT_OPTIONS_BASELINE")=="1" else 503
                response,_ = call(route,payload,cookie,status)
                assert row_failed.is_set() and gate_confirmed.is_set()
                if status == 200: assert response["roles"] == [] and response["groups"] == expected["groups"]
            finally:
                fail.clear()
            assert call(route,payload,cookie)[0] == expected
            print(f"{route}: collection reached Policy, required role read failed; HTTP {status}, recovered",flush=True)
        return

    baseline = os.getenv("ACLOUD_TEST_GRANT_OPTIONS_BASELINE")=="1"
    def measure(route,params,expected,minimum,maximum):
        time.sleep(.15)
        offset=log.stat().st_size
        def one(_):
            start=time.perf_counter()
            assert call(route,params,cookie)[0]==expected
            return (time.perf_counter()-start)*1000
        n=25
        serial=[one(i) for i in range(n)]
        def counts():
            with log.open() as stream:
                stream.seek(offset)
                rows=[json.loads(line) for line in stream if line.startswith("{") and line.rstrip().endswith("}")]
            details=[r for r in rows if r.get("event")=="policy_decision" and r.get("username")==USER]
            gates=[r for r in details if r["action"].lower()=="iam:listgrantoptions"]
            if len(gates)<n*len(PROJECTS): raise OSError("waiting for Policy logs")
            ids={r["policy_request_id"] for r in details}
            gate_ids={r["policy_request_id"] for r in gates}
            if len(ids)%n or len(gate_ids)%n: raise OSError("waiting for remaining Policy logs")
            return len(ids)//n,len(gate_ids)//n
        count,gates=wait(counts)
        assert minimum<=count<=maximum and gates==(36 if baseline else 1),(count,gates)
        with concurrent.futures.ThreadPoolExecutor(max_workers=16) as pool:
            burst=list(pool.map(one,range(160)))
        p95=lambda x: sorted(x)[(len(x)*95+99)//100-1]
        print(f"{route}: 36 projects, Policy RPCs {count} (collection {gates}), 25/25 serial, 160/160 concurrent; "
              f"serial P50 {statistics.median(serial):.2f} ms, concurrent P95 {p95(burst):.2f} ms",flush=True)
    measure(page_route,page,first,37 if baseline else 2,38 if baseline else 3)
    measure(legacy_route,args,legacy,80 if baseline else 2,900 if baseline else 25)
