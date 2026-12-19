"""Two real IAM processes against one disposable DB, and two Policy processes.

This intentionally pins both Policy publishers to IAM A. It is a regression
for the current single-writer design, not a multi-writer readiness claim.
"""
from pathlib import Path
import runpy
from urllib.parse import urlencode

KIT = runpy.run_path(str(Path(__file__).with_name("four-service-console-local.py")))
dns = runpy.run_path(str(Path(__file__).with_name("dns-limited-scope-fixture.py")))
request = KIT["request"]
wait_policy_revision = KIT["wait_policy_revision"]


def verify(a, b, policy_a, policy_b, dns_port, password, restart_peer):
    def read(port, path, expected=200, **params):
        status, data, headers = request(port, path, **params)
        assert status == expected, (path, status, expected, data)
        return data, headers

    def login(port, user):
        data, headers = read(port, "/api/login", method="POST",
            payload={"username":user,"password":password})
        assert data["authenticated"] is True
        return headers["set-cookie"].split(";",1)[0], data["revision"]

    def view(port, cookie, expected=200):
        data, _ = read(port, "/api/scoped/restricted-grants-page", expected, method="POST",cookie=cookie,
            payload={"scope":dns["PROJECT"],"limit":15,"filter":{"kind":"inherited_user","id":dns["ACTOR"]}})
        if expected != 200:
            assert "items" not in data and "next_cursor" not in data
        return data

    dns_path="/api/dns/zones?"+urlencode({"scope":dns["PROJECT"],"role":dns["READER"]})
    def zone_names(cookie):
        body,_=read(dns_port,dns_path,cookie=cookie)
        return {row["name"] for row in body["items"]}

    admin_a, before = login(a,"gaoyan")
    viewer_a, _ = login(a,dns["ACTOR"])
    wait_policy_revision(policy_a,before)
    wait_policy_revision(policy_b,before)
    for cookie in (admin_a,viewer_a):
        assert read(b,"/api/session",cookie=cookie)[0]["authenticated"] is False
    view(b,admin_a,401)
    admin_b, at_b = login(b,"gaoyan")
    assert at_b==before
    assert read(a,"/api/session",cookie=admin_b)[0]["authenticated"] is False
    assert read(b,"/api/session",cookie=admin_b)[0]["authenticated"] is True
    groups={dns["GROUP"],dns["SECOND_GROUP"]}
    for port,cookie in ((a,admin_a),(b,admin_b)):
        data=view(port,cookie)
        assert data["revision"]==before and {row["subject"] for row in data["items"]}==groups
    assert zone_names(viewer_a)=={"a.scope.test","b.scope.test","c.scope.test"}

    # Exercise logout at the issuing replica before the scope change.
    read(b,"/api/logout",204,cookie=admin_b,method="POST")
    view(b,admin_b,401)
    assert read(a,"/api/session",cookie=admin_a)[0]["authenticated"] is True
    admin_b,_=login(b,"gaoyan")

    change,_=read(a,"/api/scoped/changes",201,cookie=admin_a,method="POST",
        payload={"expected_revision":before,
                 "change":{"kind":"remove_group_member","group":dns["GROUP"],"user":dns["ACTOR"]}})
    latest=change["revision"]
    assert latest==before+1
    wait_policy_revision(policy_a,latest)
    wait_policy_revision(policy_b,latest)
    current=view(a,admin_a)
    assert current["revision"]==latest and {row["subject"] for row in current["items"]}=={dns["SECOND_GROUP"]}
    assert zone_names(viewer_a)=={"a.scope.test","b.scope.test"}
    # IAM replicas do not currently reload a peer's MySQL commit. An advanced
    # Policy must not authorize the tested read on B's older local graph.
    assert read(b,"/api/health")[0]=={"status":"ok"}
    view(b,admin_b,503)

    restart_peer()
    view(b,admin_b,401)
    fresh_b, reloaded=login(b,"gaoyan")
    assert reloaded==latest
    assert view(b,fresh_b)==current
    assert read(a,"/api/session",cookie=viewer_a)[0]["authenticated"] is True
    return {"iam":2,"policy":2,"policy_publishers":1,"before_revision":before,
        "after_revision":latest,"cross_replica_cookie":"signed_out","stale_process_health_status":200,"stale_protected_read_status":503,
        "post_restart_old_cookie_status":401,"restart_reloaded_revision":reloaded,
        "revoked_group_visible_after_recovery":False,"writer_session_survived_peer_restart":True}
