"""Local-only MySQL/Policy trace for the grant project option collection."""
import argparse
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
import runpy
import secrets
import shutil
import time
import json

console = runpy.run_path(str(Path(__file__).with_name("four-service-console-local.py")))
fixture, request, expect, serve = (console[k] for k in ("fixture", "request", "expect", "serve"))
ACCOUNT = "a/default"
ROUTE = "/api/scoped/grant-project-options-page"


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--bin-dir", type=Path, required=True)
    parser.add_argument("--out", type=Path, required=True)
    args = parser.parse_args()
    args.out.mkdir(parents=True, exist_ok=True)
    mysql, mysqld = shutil.which("mysql"), shutil.which("mysqld")
    if not (mysql and mysqld):
        parser.error("MySQL 8.4 client and server are required")
    password = secrets.token_urlsafe(24)
    with fixture.servers(mysqld=mysqld, mysql=mysql) as nodes:
        credentials = fixture.bootstrap(nodes, admin_hash=fixture.fixture_argon2id(password))
        rows = [(ACCOUNT + f"/grant-proj-{i:02}", f"grant-proj-{i:02}") for i in range(36)]
        nodes["iam"].root("USE `acloud-iam`; INSERT INTO scoped_scope VALUES " + ",".join(
            f"('{project}','{ACCOUNT}','project','{slug}','Option {i:02}')"
            for i, (project, slug) in enumerate(rows)
        ) + "; INSERT INTO scoped_workspace_number VALUES " + ",".join(
            f"('10000000000011{i:02}','{project}')" for i, (project, _) in enumerate(rows)
        ) + ";")
        with serve(args.bin_dir.resolve(), nodes, credentials, args.out.resolve(), fixture_password=password) as (ports, unavailable):
            _, headers = expect(request(ports["iam"], "/api/login", method="POST",
                                        payload={"username":"admin","password":password}), {200}, "fixture login")
            cookie = headers["set-cookie"].split(";", 1)[0]
            log = args.out / "policy.log"
            def page(limit, **other):
                payload = {"account":ACCOUNT,"limit":limit,"query":"Option",**other}
                return request(ports["iam"], ROUTE, method="POST", cookie=cookie, payload=payload)
            for active in (None, {"account":ACCOUNT,"role":ACCOUNT+"/account-admin"}):
                for limit in (1, 15, 30):
                    offset = log.stat().st_size
                    data, _ = expect(page(limit,active_role=active), {200}, "grant project search")
                    assert [(p["id"], p["slug"]) for p in data["items"]] == rows[:limit] and data["next_cursor"]
                    deadline = time.monotonic() + 5
                    expected_bases = {"all_roles","selected_role"} if active else {"all_roles"}
                    while True:
                        with log.open() as stream:
                            stream.seek(offset)
                            events = [json.loads(s) for s in stream if s.startswith("{") and s.rstrip().endswith("}")]
                        trace = [e for e in events if e.get("event")=="policy_decision" and e.get("username")=="admin"]
                        if len(trace) >= len(expected_bases) or time.monotonic() > deadline:
                            break
                        time.sleep(.05)
                    assert {e["policy_basis"] for e in trace} == expected_bases, trace
                    assert len(trace) == len(expected_bases) and len({e["policy_request_id"] for e in trace}) == 1, trace
                    assert {(e["action"],e["resource"]) for e in trace} == {
                        ("iam:ListProjects","arn:acloud:iam::100000000000:account/100000000000")}, trace
                    print(f"{limit} rows, selected role={bool(active)}: one scope-only Policy RPC", flush=True)
            def burst(_):
                data, _ = expect(page(15), {200}, "concurrent grant project search")
                assert [(p["id"],p["slug"]) for p in data["items"]] == rows[:15]
            with ThreadPoolExecutor(max_workers=16) as pool:
                assert len(list(pool.map(burst, range(160)))) == 160
            print("16 concurrent, 160/160 correct", flush=True)
            data, _ = expect(page(30,active_role=active,cursor=data["next_cursor"]), {200}, "continuation")
            assert [(p["id"],p["slug"]) for p in data["items"]] == rows[30:]
            expect(page(15,account="a/other"), {403}, "foreign account")
            expect(page(15,account=None), {400}, "no grant account")
            with unavailable("policy"):
                expect(page(15), {503}, "disconnected Policy")
            expect(page(15), {200}, "restored Policy")
            print("Cursor, foreign account, mandatory account, Policy outage and recovery passed.", flush=True)


if __name__ == "__main__":
    main()
