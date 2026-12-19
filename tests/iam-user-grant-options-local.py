"""Real collection-only Policy transport for a named user's role chooser."""
import argparse
from collections import Counter
import json
from pathlib import Path
import os
import runpy
import secrets

fixture_source = runpy.run_path(str(Path(__file__).with_name("workspace-role-version-local.py")))
console, fixture, Relay = (fixture_source[k] for k in ("console", "f", "Relay"))
ACCOUNT = "a/default"
ROUTE = "/api/scoped/grant-options-page"


def run(args):
    relay = Relay(trace_actor="admin")
    password = secrets.token_urlsafe(24)
    stats = []
    args.out.mkdir(parents=True, exist_ok=True)
    with fixture.servers(mysqld=os.environ["ACLOUD_REVIEW_MYSQLD"], mysql=os.environ["ACLOUD_REVIEW_MYSQL"]) as nodes:
        credentials = fixture.bootstrap(nodes, admin_hash=fixture.fixture_argon2id(password))
        with console.serve(args.bin_dir.resolve(), nodes, credentials, args.out.resolve(),
                           fixture_password=password, policy_proxy=relay.listen) as (ports, unavailable):
            iam = ports["iam"]
            _, headers = console.expect(console.request(iam, "/api/login", method="POST",
                payload={"username": "admin", "password": password}), {200}, "fixture login")
            cookie = headers["set-cookie"].split(";", 1)[0]
            selected = {"account": ACCOUNT, "role": ACCOUNT + "/account-admin"}

            def change(**change):
                session, _ = console.expect(console.request(iam, "/api/session", cookie=cookie), {200}, "read revision")
                data, _ = console.expect(console.request(iam, "/api/scoped/changes", method="POST", cookie=cookie,
                    payload={"expected_revision": session["revision"], "change": change}), {201}, change["kind"])
                console.wait_policy_revision(ports["policy"], data["revision"])
                return data.get("id")

            roles = [change(kind="role", scope=ACCOUNT, name=f"OptionsProbe {i:02}", policies=[], reusable=True)
                     for i in range(4)]
            project = change(kind="project", account=ACCOUNT, code="options-probe-project")
            targets = ({"kind": "account"}, {"kind": "all_projects"}, {"kind": "projects", "ids": [project]})
            change(kind="grant", scope=ACCOUNT, role=roles[0], subject_kind="user", subject="admin")
            change(kind="grant_targets", account=ACCOUNT, target=targets[1], role=roles[1], subject_kind="user", subject="admin")
            change(kind="grant", scope=project, role=roles[2], subject_kind="user", subject="admin")

            def page(target, role=None, *, limit=15, cursor=None, status=200, check_trace=False):
                offset = len(relay.trace)
                data, _ = console.expect(console.request(iam, ROUTE, method="POST", cookie=cookie,
                    payload={"account": ACCOUNT, "target": target, "kind": "role", "query": "OptionsProbe",
                             "user": "admin", "limit": limit, "active_role": role, "cursor": cursor}),
                    {status}, f"{target['kind']} chooser")
                if check_trace:
                    trace = relay.trace[offset:]
                    actions = Counter(action for request in trace for action in request[1])
                    assert all(t[0] == data["revision"] and t[2] == 200 for t in trace), trace
                    expected = {"iam:ListGrantOptions", "iam:GetUser", "iam:ListRoleGrants"}
                    assert actions == {action: 2 if role else 1 for action in expected}, actions
                    expected_requests = (4 if role else 3) if args.baseline else 1
                    assert len(trace) == expected_requests, trace
                    stats.append((target["kind"], bool(role), limit, len(trace), dict(actions)))
                return data

            for target, excluded in zip(targets, roles):
                for active in (None, selected):
                    full = page(target, active, check_trace=True)
                    expected = sorted(set(roles) - {excluded})
                    assert [item["id"] for item in full["items"]] == expected, full
                    one = page(target, active, limit=1, check_trace=True)
                    assert one["next_cursor"] and [item["id"] for item in one["items"]] == expected[:1]
                    rest = page(target, active, cursor=one["next_cursor"], check_trace=True)
                    assert [item["id"] for item in rest["items"]] == expected[1:] and not rest["next_cursor"]

            picker_only = change(kind="policy", scope=ACCOUNT, name="Options picker only",
                document_json=json.dumps({"Version": "2012-10-17", "Statement": [
                    {"Effect": "Allow", "Action": "iam:ListGrantOptions", "Resource": "*"}]}))
            picker_role = change(kind="role", scope=ACCOUNT, name="Options picker only", policies=[picker_only])
            change(kind="grant", scope=ACCOUNT, role=picker_role, subject_kind="user", subject="admin")
            page(targets[0], {"account": ACCOUNT, "role": picker_role}, status=403)

            def guard(action):
                return json.dumps({"Version": "2012-10-17", "Statement": [
                    {"Effect": "Deny", "Action": action, "Resource": "*"}]})

            policy = change(kind="policy", scope=ACCOUNT, name="Options independent deny",
                            document_json=guard("iam:GrantRole"))
            role = change(kind="role", scope=ACCOUNT, name="Options independent deny", policies=[policy])
            change(kind="grant", scope=ACCOUNT, role=role, subject_kind="user", subject="admin")
            # A write deny must not be evaluated just to show the picker.
            page(targets[0], selected, check_trace=True)

            def deny(action):
                change(kind="edit_policy", policy=policy, name="Options independent deny",
                       description="", document_json=guard(action))

            deny("iam:ListRoleGrants")
            full = page(targets[0], selected, check_trace=True)
            assert sorted(item["id"] for item in full["items"]) == sorted(roles), full
            page(targets[1], selected, status=403)
            deny("iam:GetUser")
            for target in targets:
                page(target, selected, status=403)
            deny("iam:ListGrantOptions")
            for target in targets:
                page(target, selected, status=403)
            deny("iam:GrantRole")
            with unavailable("policy"):
                page(targets[0], selected, status=503)
            page(targets[0], selected, check_trace=True)
    print(json.dumps(stats, sort_keys=True))


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--bin-dir", type=Path, required=True)
    parser.add_argument("--out", type=Path, required=True)
    parser.add_argument("--baseline", action="store_true")
    run(parser.parse_args())
