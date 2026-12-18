#!/usr/bin/env python3
"""Run a generated candidate registry on a disposable loopback Policy process."""

from contextlib import ExitStack
import hashlib
import http.client
import json
from pathlib import Path
import runpy
import secrets
import subprocess
import sys
import tempfile
import threading

ROOT = Path(__file__).resolve().parents[1]
KIT = runpy.run_path(str(ROOT / "tests/policy-replica-convergence.py"))
EVALUATE = KIT["BENCH"]["EVALUATE"]


def candidate(snapshot, directory, binary):
    registry = snapshot["registry"]
    examples = ROOT / "docs/examples/gateway-registration/offline-review"
    base = directory / "base.json"
    base.write_text(json.dumps(registry), encoding="utf-8")
    tool = [
        sys.executable, "-B", str(ROOT / "tools/prepare-external-action-release.py"),
        "--allocation", str(examples / "allocation.json"),
        "--published", str(examples / "published.json"),
        "--base-registry", str(base), "--candidate", str(examples / "candidate.json"),
    ]
    report = json.loads(subprocess.check_output(tool))
    digest = report["reviewDigest"]
    rejected = subprocess.run(tool + ["--candidate-registry-for-review", "0" * 64], capture_output=True)
    assert rejected.returncode == 2 and not rejected.stdout
    generated = json.loads(subprocess.check_output(tool + ["--candidate-registry-for-review", digest]))
    assert not generated["applied"] and generated["reviewDigest"] == digest
    assert generated["kind"] == "disposable-policy-registry"
    # Bind the installed Policy view and native diagnostic to the same review.
    stored = directory / "review-snapshot.json"
    snapshot = dict(snapshot, policies={"review-only": json.dumps({
        "Version": "2012-10-17", "Statement": [
            {"Effect": "Allow", "Action": "billing:*", "Resource": "*"}]})})
    raw = json.dumps(snapshot).encode()
    stored.write_bytes(raw)
    digest = hashlib.sha256(raw).hexdigest()
    assessment = ["--policy-snapshot", str(stored), "--policy-fingerprint", digest,
                  "--policy-binary", str(binary)]
    pinned = json.loads(subprocess.check_output(tool + assessment))
    impact = pinned["review"]["policyImpact"]
    assert impact["snapshotFingerprint"] == digest
    assert impact["reviewedActions"] == ["billing:ListInvoices"]
    assert impact["diagnostic"] == {"diagnostic_only": True, "selector_matches": [{
        "policy": "review-only", "action": "billing:ListInvoices", "statement_index": 0,
        "statement_effect": "Allow", "selector": "wildcard"}]}
    pinned_args = tool + assessment + ["--candidate-registry-for-review", pinned["reviewDigest"]]
    assert json.loads(subprocess.check_output(pinned_args))["registry"] == generated["registry"]
    omitted = subprocess.run(tool + ["--candidate-registry-for-review", pinned["reviewDigest"]],
                             capture_output=True)
    assert omitted.returncode == 2 and not omitted.stdout and b"review digest changed" in omitted.stderr
    incompatible_base = directory / "incompatible-base.json"
    incompatible_base.write_text(json.dumps({"actions":{"catalog:Unrelated": {}}}), encoding="utf-8")
    wrong_base = (tool + assessment).copy()
    wrong_base[wrong_base.index("--base-registry") + 1] = str(incompatible_base)
    rejected = subprocess.run(wrong_base, capture_output=True)
    assert rejected.returncode == 2 and not rejected.stdout and b"platform base registry" in rejected.stderr
    stored.write_bytes(raw + b" ")
    rejected = subprocess.run(pinned_args, capture_output=True)
    assert rejected.returncode == 2 and not rejected.stdout and b"fingerprint changed" in rejected.stderr
    mutated = pinned_args.copy()
    mutated[mutated.index("--policy-fingerprint") + 1] = hashlib.sha256(raw + b" ").hexdigest()
    rejected = subprocess.run(mutated, capture_output=True)
    assert rejected.returncode == 2 and not rejected.stdout and b"review digest changed" in rejected.stderr
    return generated["registry"], report["review"]["newActions"]


def run(binary):
    initial, bundled, sample_request, _ = KIT["BENCH"]["fixture"](1)
    base = json.loads(bundled)
    caller = json.loads(sample_request)["checks"][0]["caller"]
    account = "111111111111"
    other = "222222222222"
    targets = [(account, "1111111111110001"), (account, "1111111111110002"), (other, "2222222222220001")]
    arns = [f"arn:acloud:billing::{a}:project/{p}" for a, p in targets]

    with tempfile.TemporaryDirectory(prefix="acloud-external-candidate-") as tmp, ExitStack() as stack:
        directory = Path(tmp)
        registry, (action,) = candidate(base, directory, binary)
        assert all(registry["actions"][name] == spec for name, spec in base["registry"]["actions"].items())

        def snapshot(revision, enabled, statements=None):
            policies = base["policies"] if statements is None else {
                "alice": json.dumps({"Version": "2012-10-17", "Statement": statements})}
            data = json.dumps({"revision": revision, "registry": registry if enabled else base["registry"],
                               "policies": policies}).encode()
            return data, None, {"fingerprint": hashlib.sha256(data).hexdigest()}

        allow = {"Effect": "Allow", "Action": action, "Resource": arns[0]}
        deny = {**allow, "Effect": "Deny"}
        wildcard = {**allow, "Action": "billing:*"}
        versions = {
            initial: snapshot(initial, False),
            initial + 1: snapshot(initial + 1, True),
            initial + 2: snapshot(initial + 2, True, [allow]),
            initial + 3: snapshot(initial + 3, True, [allow, deny]),
            initial + 4: snapshot(initial + 4, True, [wildcard]),
        }
        desired = [initial]
        producer, evaluator = (secrets.token_hex(32) for _ in range(2))
        origin = stack.enter_context(KIT["bundle_server"](versions, desired, threading.Event(), producer))
        address = stack.enter_context(KIT["replica"](str(binary), directory, "generated", origin, evaluator, producer))
        headers = {"Authorization": "Bearer " + evaluator, "Content-Type": "application/json"}

        def call(method, path, payload=None, *, authenticated=True):
            conn = http.client.HTTPConnection("127.0.0.1", address, timeout=5)
            try:
                return KIT["request"](conn, method, path, payload, headers if authenticated else {})
            finally:
                conn.close()

        def await_version(revision):
            desired[0] = revision
            def ready():
                status, payload = call("GET", "/ready")
                return status == 200 and json.loads(payload)["revision"] == revision
            KIT["until"](ready)

        def check(revision, fingerprint=None, authenticated=True):
            checks = [{"action": action, "caller": caller, "checks": [
                {"action": action, "resource": arn, "resource_type": "project", "resource_account": pair[0]}]}
                      for pair, arn in zip(targets, arns)]
            request = json.dumps({"revision": revision,
                                  "fingerprint": fingerprint or versions[revision][2]["fingerprint"],
                                  "checks": checks}).encode()
            return call("POST", EVALUATE, request, authenticated=authenticated)

        await_version(initial)
        status, payload = check(initial)
        assert status == 400, (status, payload)
        expected = [
            ["implicit_deny"] * 3,
            ["allow", "implicit_deny", "implicit_deny"],
            ["explicit_deny", "implicit_deny", "implicit_deny"],
            ["allow", "implicit_deny", "implicit_deny"],
        ]
        for revision, decisions in enumerate(expected, initial + 1):
            await_version(revision)
            status, payload = check(revision)
            assert status == 200 and json.loads(payload) == {
                "revision": revision, "fingerprint": versions[revision][2]["fingerprint"],
                "decisions": decisions,
            }, (status, payload)
        assert check(initial + 3) == (503, b"")
        assert check(initial + 4, "0" * 64) == (503, b"")
        assert check(initial + 4, authenticated=False)[0] == 401
    print("candidate Policy: baseline/ungiven/allow/deny/wildcard, exact scope/revision, and stale refusal passed")


if __name__ == "__main__":
    if len(sys.argv) != 2:
        sys.exit("usage: external-action-candidate-policy.py /path/to/acloud-iam-policy")
    run(Path(sys.argv[1]).resolve(strict=True))
