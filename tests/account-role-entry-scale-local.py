"""Measure Account system-role read admission through a narrow account witness."""
import argparse
import json
import os
from pathlib import Path
import runpy
import secrets
import shutil

HERE = Path(__file__).resolve().parent
console = runpy.run_path(str(HERE / "four-service-console-local.py"))
fixture = console["fixture"]
request = console["request"]
expect = console["expect"]


def run(binaries, out, mysqld, mysql):
    password = secrets.token_urlsafe(24)
    actor = "account-entry-scale-reader"
    log = out / "policy.log"
    with fixture.servers(mysqld=mysqld, mysql=mysql) as nodes:
        credentials = fixture.bootstrap(nodes, admin_hash=fixture.fixture_argon2id(password))
        with console["serve"](binaries, nodes, credentials, out, fixture_password=password) as (ports, unavailable):
            iam, account = ports["iam"], ports["account"]

            def login(username):
                _, headers = expect(request(iam, "/api/login", method="POST",
                    payload={"username":username,"password":password}), {200}, "fixture login")
                cookie = headers["set-cookie"].split(";", 1)[0]
                fixture.need(bool(cookie), "login did not provide a session")
                return cookie

            admin = login("admin")

            def change(value, account_api=False):
                session, _ = expect(request(iam, "/api/session", cookie=admin), {200}, "fixture revision")
                path = "/api/account/changes" if account_api else "/api/scoped/changes"
                doc, _ = expect(request(account if account_api else iam, path, method="POST", cookie=admin,
                    intent="account-admin" if account_api else None,
                    payload={"expected_revision":session["revision"],"change":value}), {201}, value["kind"])
                console["wait_policy_revision"](ports["policy"], doc["revision"])
                return doc["id"] if "id" in doc else None

            owner = change({"kind":"user","username":actor,"password":password}, account_api=True)
            change({"kind":"grant","scope":"system","role":"system/personal-self-service","subject_kind":"user","subject":owner})
            change({"kind":"account","code":"zz-entry-witness","name":"Console witness","owner_user":"admin"}, account_api=True)
            public = nodes["iam"].root("SELECT public_id FROM `acloud-iam`.scoped_workspace_number WHERE scope_id='a/zz-entry-witness';")
            fixture.need(len(public)==1, "no account witness fixture")
            accepted = f"arn:acloud:iam::{public[0][0]}:account/{public[0][0]}"
            directory = "arn:acloud:iam:::workspace/system"
            # Account-local product entry is sufficient: metadata access
            # and permission to list system roles are independent decisions.
            rules = [
                {"Effect":"Allow","Action":["iam:GetRole","iam:ListRoleGrants","iam:ListPersonalUsers",
                    "iam:GetUser","iam:ListGrantOptions","iam:ViewMemberPermissions","iam:RevokeRole"],"Resource":"*"},
                {"Effect":"Allow","Action":"iam:ListRoles","Resource":directory},
                {"Effect":"Deny","Action":"iam:ViewAccountConsole","Resource":directory},
                {"Effect":"Deny","Action":"iam:GetAccount","Resource":"*"},
            ]
            allow = {"Effect":"Allow","Action":"iam:ViewAccountConsole","Resource":accepted}
            def doc(entries):
                return json.dumps({"Version":"2012-10-17","Statement":entries})
            name = "System directory with account-local Console admission"
            policy = change({"kind":"policy","scope":"system","name":name,"document_json":doc(rules+[allow])})
            role = change({"kind":"role","scope":"system","name":name,"policies":[policy]})
            change({"kind":"grant","scope":"system","role":role,"subject_kind":"user","subject":owner})
            observer = login(actor)

            def measure(kind, status):
                revision = 0
                if kind == "preview" and status != 503:
                    session,_=expect(request(iam,"/api/session",cookie=admin),{200},"current fixture revision")
                    revision = session["revision"]
                offset = log.stat().st_size
                url,payload,expected = {
                    "directory": ("system-role-directory-page", {"limit":15,"query":name}, [role]),
                    "members": ("system-role-members-page", {"limit":15,"role":role}, [owner]),
                    "preview": ("user-role-revoke-preview", {
                        "user":owner,"role":role,"expected_revision":revision-(status==409)}, {"revision":revision}),
                    "options": ("system-role-options-page", {"user":"admin","page":{"limit":15,"query":name}}, [role]),
                }[kind]
                data, _ = expect(request(account,"/api/account/"+url,method="POST",
                    cookie=observer,intent="account-admin",payload=payload), {status}, kind)
                with log.open("rb") as stream:
                    stream.seek(offset)
                    events=[json.loads(line) for line in stream if line.startswith(b"{") and line.rstrip().endswith(b"}")]
                decisions=[event for event in events if event.get("event")=="policy_decision" and event.get("username")==actor]
                ids={event["policy_request_id"] for event in decisions}
                actual=[event for event in events if event.get("event")=="http_request"
                    and event.get("route")=="/v1/scoped/evaluate" and event.get("method")=="POST"]
                # This fixture has no browser refresh or concurrent API user.
                fixture.need(status==503 or {event.get("policy_request_id") for event in actual}>=ids, "missing Policy HTTP trace")
                if status==200:
                    result=data if kind=="preview" else [item["id"] for item in data["items"]]
                    fixture.need(result==expected, f"{kind} result changed")
                else:
                    fixture.need(set(data)=={"error"}, "rejection returned authorization data")
                return {"http":len(actual),"view_console_named":sum(e["action"]=="iam:ViewAccountConsole" for e in decisions)}

            def all_reads(status):
                return {kind:measure(kind,status) for kind in ("directory","members","options","preview")}

            before = all_reads(200)
            for i in range(12):
                change({"kind":"account","code":f"aa-entry-distractor-{i:02}","name":f"Other account {i:02}",
                    "owner_user":"admin"}, account_api=True)
            after = all_reads(200)
            blocked = {"Effect":"Deny","Action":"iam:ViewAccountConsole","Resource":accepted}
            def set_policy(entries):
                change({"kind":"edit_policy","policy":policy,"name":name,"description":"","document_json":doc(entries)})
            set_policy(rules+[allow,blocked])
            denied = all_reads(403)
            second = {"Effect":"Allow","Action":"iam:ViewAccountConsole","Resource":"*",
                "Condition":{"StringEquals":{"acloud:workspaceaccount":"100000000000"}}}
            set_policy(rules+[allow,blocked,second])
            other_account = all_reads(200)
            set_policy(rules+[allow])
            restored = all_reads(200)
            with unavailable("policy"):
                all_reads(503)
            recovered = all_reads(200)
            first = nodes["iam"].root("SELECT public_id FROM `acloud-iam`.scoped_workspace_number "
                "WHERE scope_id='a/aa-entry-distractor-00';")
            fixture.need(len(first)==1,"missing unrelated account")
            account_number = first[0][0]
            unrelated = f"arn:acloud:iam::{account_number}:account/{account_number}"
            unknown = {"Effect":"Deny","Action":"iam:ViewAccountConsole","Resource":unrelated,
                "Condition":{"StringEquals":{"aws:username":"${acloud:missing-test-value}"}}}
            set_policy(rules+[allow,unknown])
            still_available = all_reads(200)
            set_policy(rules+[allow,blocked,unknown])
            unresolved = all_reads(503)
            set_policy(rules+[allow])
            fixture.need(still_available==restored==all_reads(200),"unrelated unknown hid a verified allow")
            fixture.need(unresolved==denied,"unknown fallback made an unexpected extra exact check")

            # Independent action denies must not be replaced by product admission.
            for action, endpoint in (("iam:ListRoles","directory"),("iam:GetRole","members"),
                    ("iam:ListRoleGrants","members"),("iam:GetUser","options"),
                    ("iam:ListPersonalUsers","options"),("iam:ListGrantOptions","options")):
                set_policy(rules+[allow,{"Effect":"Deny","Action":action,"Resource":"*"}])
                measure(endpoint,403)
            for action in ("iam:GetUser","iam:GetRole","iam:ListPersonalUsers","iam:ViewMemberPermissions","iam:RevokeRole"):
                set_policy(rules+[allow,{"Effect":"Deny","Action":action,"Resource":"*"}])
                measure("preview",403)
            set_policy(rules+[allow])
            measure("preview",409)
            fixture.need(all_reads(200)==restored,"independent denies did not recover in the same session")

            success = {kind:{"http":calls,"view_console_named":1}
                for kind,calls in (("directory",3),("members",4),("options",3),("preview",6))}
            fixture.need(before==after==other_account==restored==recovered==success,
                         "console witness must not create per-account Policy requests")
            fixture.need(denied=={kind:{"http":3 if kind=="preview" else 2,"view_console_named":1} for kind in success}, "deny checked role rows or ignored the witness")
            print(json.dumps({"before":before,"after_12":after,"denied":denied,"other_account":other_account,
                "restored":restored,"recovered":recovered,
                "indeterminate_with_other_allow":still_available,
                "indeterminate_without_allow":unresolved},sort_keys=True))



if __name__=="__main__":
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--bin-dir",type=Path,required=True)
    parser.add_argument("--out",type=Path,required=True)
    parser.add_argument("--mysqld", default=os.environ.get("ACLOUD_REVIEW_MYSQLD") or shutil.which("mysqld"))
    parser.add_argument("--mysql", default=os.environ.get("ACLOUD_REVIEW_MYSQL") or shutil.which("mysql"))
    args = parser.parse_args()
    if not args.mysqld or not args.mysql:
        parser.error("mysqld and mysql must be on PATH or configured with --mysqld and --mysql")
    args.out.mkdir(parents=True,exist_ok=True)
    run(args.bin_dir.resolve(), args.out.resolve(), args.mysqld, args.mysql)
