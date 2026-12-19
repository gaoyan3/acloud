#!/usr/bin/env python3
"""Offline Policy conformance only: synthetic identities, no token creation or live service."""
from copy import deepcopy
import json
from pathlib import Path
import subprocess
import sys
import tempfile

A, B = "111111111111", "222222222222"
P1, P2 = "1111111111110001", "1111111111110002"
ROLE = f"arn:aws:iam::{A}:role/release-fixture"
SERVICE = "ci.fixture.example"
ASSUME, PUBLISH = "sts:AssumeRole", "release:PublishFixture"
PROJECT = f"arn:acloud:release::{A}:project/{P1}"
OTHER = f"arn:acloud:release::{A}:project/{P2}"
CLAIMS = {"fixture:issuer": "https://ci.fixture.example", "fixture:audience": "acloud-fixture",
          "fixture:subject": "repo:example/release:ref:refs/heads/main"}


def binding(kind, scope, *statements):
    return {"kind": kind, "scope": scope, "policy": {"Version": "2012-10-17", "Statement": statements}}


def run(binary):
    header = {"revision": 7, "actions": {
        ASSUME: {"resource_types": {"role": "arn:aws:iam::*:role/*"}, "required_types": ["role"], "mode": "trust"},
        PUBLISH: {"resource_types": {"project": "arn:acloud:release::*:project/*"}, "required_types": ["project"]},
    }}
    trust = {"Effect": "Allow", "Action": ASSUME, "Principal": {"Service": SERVICE},
             "Condition": {"StringEquals": CLAIMS}}
    publish = {"Effect": "Allow", "Action": PUBLISH, "Resource": [PROJECT, OTHER]}
    limit = {**publish, "Resource": PROJECT}
    denied = {**limit, "Effect": "Deny"}
    with tempfile.TemporaryDirectory(prefix="acloud-workload-trust-") as tmp:
        snap = Path(tmp) / "snapshot.jsonl"
        snap.write_text("\n".join(json.dumps(row) for row in [
            header, binding("trust", "release-trust", trust),
            binding("trust", "release-denied", trust, {**trust, "Effect": "Deny"}),
            binding("identity", "release-grants", publish),
            binding("identity", "assume-only", {"Effect":"Allow", "Action":ASSUME, "Resource": ROLE}),
            binding("identity", "release-denied-grants", publish, denied),
            binding("session", "release-project-only", limit),
        ]) + "\n")
        assume = {"action": ASSUME, "caller": {"id": SERVICE, "kind": "service", "attributes": CLAIMS},
                  "checks": [{"action": ASSUME, "resource": ROLE, "resource_type": "role",
                              "resource_account": A, "resource_policy": "release-trust"}]}
        execute = {"action": PUBLISH, "caller": {"id": f"arn:aws:sts::{A}:assumed-role/release-fixture/one",
                   "kind": "assumed_role", "account": A, "role_arn": ROLE,
                   "identity_scopes": ["release-grants"], "session_scope": "release-project-only"},
                   "checks": [{"action": PUBLISH, "resource": PROJECT, "resource_type": "project",
                               "resource_account": A}]}
        results = {}

        def check(label, request, expected, invalid=False):
            result = subprocess.run([str(binary), "iam-check", str(snap)], input=json.dumps(request),
                                    text=True, capture_output=True, timeout=8)
            if invalid:
                assert result.returncode != 0 and not result.stdout and expected in result.stderr, label
                results[label] = "rejected_shape"
            else:
                assert result.returncode == 0, (label, result.stderr)
                decision = json.loads(result.stdout)["decision"]
                assert decision == expected, (label, decision, expected)
                results[label] = decision

        check("matching_trust", assume, "allow")
        for key, suffix in [("issuer", "/other"), ("audience", "-other"), ("subject", "-other")]:
            query = deepcopy(assume)
            field = "fixture:" + key
            query["caller"]["attributes"][field] += suffix
            check("wrong_" + key, query, "implicit_deny")
        query = deepcopy(assume)
        query["caller"]["attributes"].pop("fixture:audience")
        check("missing_audience", query, "implicit_deny")
        query = deepcopy(assume)
        query["caller"]["id"] = "other.fixture.example"
        check("other_service", query, "implicit_deny")
        query = deepcopy(assume)
        query["checks"][0]["resource_policy"] = "release-denied"
        check("explicit_trust_deny", query, "explicit_deny")
        query = deepcopy(assume)
        query["checks"][0].pop("resource_policy")
        check("no_role_trust", query, "implicit_deny")
        query["caller"] = {"id": f"arn:aws:iam::{A}:user/automation-fixture", "kind": "user",
                           "account": A, "identity_scopes": ["assume-only"], "attributes": CLAIMS}
        check("identity_allow_cannot_replace_role_trust", query, "implicit_deny")
        query = deepcopy(assume)
        query["caller"]["identity_scopes"] = ["release-grants"]
        check("no_product_scope_attached_to_machine_assertion", query,
              "non-IAM caller cannot use IAM attachment scopes", invalid=True)

        # Trust and use are separate decisions. The fixture does not exchange,
        # validate, sign, or issue a bearer token.
        query = deepcopy(execute)
        query["caller"] = deepcopy(assume["caller"])
        check("machine_trust_does_not_grant_publish", query, "implicit_deny")
        check("assumed_role_with_matching_session_scope", execute, "allow")
        query = deepcopy(execute)
        query["checks"][0]["resource"] = OTHER
        check("session_cannot_widen_to_peer_project", query, "implicit_deny")
        query = deepcopy(execute)
        query["checks"][0].update(resource=f"arn:acloud:release::{B}:project/2222222222220001", resource_account=B)
        check("no_cross_account_publish", query, "implicit_deny")
        query = deepcopy(execute)
        query["caller"]["identity_scopes"] = ["release-denied-grants"]
        check("explicit_use_deny_beats_session_allow", query, "explicit_deny")
        query = deepcopy(execute)
        query["revision_floor"] = 8
        check("stale_version_is_not_allow", query, "stale")
        return results


if __name__ == "__main__":
    if len(sys.argv) != 2:
        raise SystemExit("usage: workload-trust-baseline.py <acloud-iam-policy binary>")
    print(json.dumps(run(Path(sys.argv[1]).resolve()), sort_keys=True))
