#!/usr/bin/env python3
"""Compile a read-only project route proposal into an offline review record."""

import argparse
from copy import deepcopy
import hmac
import hashlib
import importlib.util
import json
from pathlib import Path
import re
import subprocess

MODULE = importlib.util.spec_from_file_location(
    "external_action_catalog", Path(__file__).with_name("check-external-action-catalog.py"))
catalog = importlib.util.module_from_spec(MODULE)
MODULE.loader.exec_module(catalog)

SEGMENT = re.compile(r"[a-z][a-z0-9-]{0,47}", re.ASCII)
HOST_LABEL = re.compile(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?", re.ASCII)
SLOT = "{projectId}"
MAX_GENERATION = 2**53 - 1
MAX_SNAPSHOT_BYTES = 32 * 1024 * 1024
HEX = re.compile(r"[0-9a-f]{64}", re.ASCII)


def canonical(value):
    return json.dumps(value, ensure_ascii=True, allow_nan=False, sort_keys=True, separators=(",", ":")).encode("ascii")


def sha(value):
    return hashlib.sha256(canonical(value)).hexdigest()


def generation(value, *, allow_zero=False):
    if type(value) is not int or not (0 if allow_zero else 1) <= value <= MAX_GENERATION:
        raise ValueError("invalid generation")
    return value


def project_path(value):
    if not isinstance(value, str) or not value.startswith("/") or len(value) > 160:
        raise ValueError("invalid project route path")
    parts = tuple(value[1:].split("/"))
    if len(parts) < 3 or parts[:2] != ("projects", SLOT) or not all(
        SEGMENT.fullmatch(part) for part in parts[2:]
    ):
        raise ValueError("unsupported project route path")
    return parts


def host_name(value):
    if (not isinstance(value, str) or len(value) > 253 or "." not in value
            or any(not HOST_LABEL.fullmatch(label) for label in value.split("."))):
        raise ValueError("invalid platform host")
    return value


def review(allocation, published, base, proposal, *, policy_assessment=None):
    catalog.exact(allocation, ("catalog", "host", "upstream", "pathPrefix"), "platform allocation")
    catalog.exact(published, ("generation", "catalog", "occupiedRoutes"), "published release")
    catalog.exact(proposal, ("generation", "catalog", "routes"), "candidate release")
    previous = generation(published["generation"], allow_zero=True)
    revision = generation(proposal["generation"])
    if revision <= previous:
        raise ValueError("candidate generation must advance")
    result = catalog.check(allocation["catalog"], published["catalog"], proposal["catalog"], base)
    host = host_name(allocation["host"])
    upstream = catalog.name(allocation["upstream"], SEGMENT, "platform upstream")
    prefix = project_path(allocation["pathPrefix"])

    # This is a platform-produced index of protected project route keys owned by
    # other releases, not a general Gateway API parser. Existing gateway rules
    # must still be checked by the publisher.
    if not isinstance(published["occupiedRoutes"], list) or len(published["occupiedRoutes"]) > 4096:
        raise ValueError("invalid occupied route index")
    occupied = set()
    for row in published["occupiedRoutes"]:
        catalog.exact(row, ("host", "method", "path"), "occupied route")
        if row["method"] != "GET":
            raise ValueError("unsupported occupied route method")
        key = host_name(row["host"]), row["method"], project_path(row["path"])
        if key in occupied:
            raise ValueError("duplicate occupied route")
        occupied.add(key)
    if not isinstance(proposal["routes"], list) or not 1 <= len(proposal["routes"]) <= 64:
        raise ValueError("invalid route count")
    active_actions = {record["name"] for record in proposal["catalog"]["actions"]}
    routes = []
    keys = set()
    for route in proposal["routes"]:
        catalog.exact(route, ("method", "path", "action"), "candidate route")
        parts = project_path(route["path"])
        if (route["method"] != "GET" or parts[:len(prefix)] != prefix
                or not isinstance(route["action"], str) or route["action"] not in active_actions):
            raise ValueError("route outside allocation or Action catalog")
        key = host, "GET", parts
        if key in occupied or key in keys:
            raise ValueError("route already assigned")
        keys.add(key)
        routes.append({"host": host, "method": "GET", "preRewritePath": route["path"],
                       "upstream": upstream, "action": route["action"], "scope": "project"})
    plan = {
        "format": "acloud.ext-action-review.v1",
        "namespace": result["namespace"],
        "previousGeneration": previous,
        "candidateGeneration": revision,
        "newActions": result["newActions"],
        "preRewriteRoutes": sorted(routes, key=lambda r: r["preRewritePath"]),
        "inputDigests": {
            "platformAllocation": sha(allocation), "publishedRelease": sha(published),
            "baseRegistry": sha(base), "candidateRelease": sha(proposal),
        },
    }
    if policy_assessment is not None:
        plan["policyImpact"] = policy_impact(plan, base, *policy_assessment)
    return {"review": plan, "reviewDigest": sha(plan), "applied": False}


def policy_impact(plan, base, raw, expected_fingerprint, inspect):
    """Bind an offline, potential-impact diagnostic to a platform-pinned snapshot."""
    if type(raw) is not bytes or not 0 < len(raw) <= MAX_SNAPSHOT_BYTES:
        raise ValueError("invalid Policy snapshot length")
    fingerprint = hashlib.sha256(raw).hexdigest()
    if (not isinstance(expected_fingerprint, str) or not HEX.fullmatch(expected_fingerprint)
            or not hmac.compare_digest(expected_fingerprint, fingerprint)):
        raise ValueError("Policy snapshot fingerprint changed; refresh platform review")
    snapshot = json.loads(raw.decode("utf-8"), object_pairs_hook=catalog.unique_keys)
    catalog.exact(snapshot, ("revision", "registry", "policies"), "Policy snapshot")
    revision = generation(snapshot["revision"])
    installed = snapshot["registry"]
    if not isinstance(installed, dict) or not isinstance(installed.get("actions"), dict):
        raise ValueError("invalid Policy snapshot registry")
    if any(installed["actions"].get(action) != spec for action, spec in base["actions"].items()):
        raise ValueError("Policy snapshot does not match the platform base registry")
    policies = snapshot["policies"]
    if not isinstance(policies, dict) or any(not isinstance(v, str) for v in policies.values()):
        raise ValueError("invalid Policy snapshot documents")
    actions = sorted({route["action"] for route in plan["preRewriteRoutes"]})
    diagnostic = inspect({"actions": actions, "policies": policies})
    catalog.exact(diagnostic, ("diagnostic_only", "selector_matches"), "Policy impact report")
    if diagnostic["diagnostic_only"] is not True or not isinstance(diagnostic["selector_matches"], list):
        raise ValueError("invalid Policy impact report")
    return {"snapshotRevision": revision, "snapshotFingerprint": fingerprint,
            "reviewedActions": actions, "diagnostic": diagnostic}


def run_impact(binary, request):
    # The executable is selected by the platform CLI operator, never by a manifest.
    executable = str(Path(binary).resolve(strict=True))
    try:
        result = subprocess.run([executable, "iam-action-impact"],
                                input=canonical(request), capture_output=True, timeout=60)
    except subprocess.TimeoutExpired:
        raise ValueError("Policy impact evaluation timed out; no review was produced") from None
    if result.returncode != 0:
        # Policy diagnostics may contain data from the bundle. Do not echo
        # native stdout or stderr into a review or a release log.
        raise ValueError("Policy impact evaluation did not complete; verify the Policy binary was built "
                         "from the intended release and supports iam-action-impact")
    return json.loads(result.stdout, object_pairs_hook=catalog.unique_keys)


def candidate_registry(allocation, published, base, proposal, expected_digest, *, policy_assessment=None):
    """Assemble a disposable registry, not a publication or approval operation."""
    latest = review(allocation, published, base, proposal, policy_assessment=policy_assessment)
    # The caller obtains the expected digest from the trusted platform workflow;
    # a digest supplied by a service does not prove review took place.
    if (not isinstance(expected_digest, str)
            or not re.fullmatch(r"[0-9a-f]{64}", expected_digest, re.ASCII)
            or not hmac.compare_digest(latest["reviewDigest"], expected_digest)):
        raise ValueError("review digest changed; regenerate platform review")
    plan = latest["review"]
    namespace = plan["namespace"]
    registry = deepcopy(base)
    referenced = sorted({row["action"] for row in plan["preRewriteRoutes"]})
    for action in referenced:
        registry["actions"][action] = {
            "resource_types": {"project": f"arn:acloud:{namespace}::*:project/*"},
            "required_types": ["project"],
        }
    return {"kind": "disposable-policy-registry", "registry": registry,
            "reviewDigest": latest["reviewDigest"], "registryDigest": sha(registry),
            "applied": False}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for label in ("allocation", "published", "base-registry", "candidate"):
        parser.add_argument("--" + label, required=True)
    parser.add_argument("--candidate-registry-for-review",
                        help="assemble a disposable Policy registry after matching the trusted review digest")
    parser.add_argument("--policy-snapshot", help="isolated export of the complete current Policy bundle")
    parser.add_argument("--policy-fingerprint", help="trusted SHA-256 of the exact Policy snapshot bytes")
    parser.add_argument("--policy-binary", help="platform-selected native Policy CLI")
    args = parser.parse_args()
    assessment = None
    supplied = (args.policy_snapshot, args.policy_fingerprint, args.policy_binary)
    if any(x is not None for x in supplied) and not all(supplied):
        parser.error("policy snapshot, fingerprint and binary must be supplied together")
    try:
        inputs = tuple(catalog.read(path) for path in
                       (args.allocation, args.published, args.base_registry, args.candidate))
        if args.policy_snapshot:
            with Path(args.policy_snapshot).open("rb") as data:
                raw = data.read(MAX_SNAPSHOT_BYTES + 1)
            assessment = raw, args.policy_fingerprint, lambda req: run_impact(args.policy_binary, req)
        if args.candidate_registry_for_review is None:
            report = review(*inputs, policy_assessment=assessment)
        else:
            report = candidate_registry(*inputs, args.candidate_registry_for_review,
                                        policy_assessment=assessment)
    except (OSError, ValueError, RecursionError, subprocess.TimeoutExpired) as err:
        parser.exit(2, f"proposal rejected: {err}\n")
    print(json.dumps(report, sort_keys=True))


if __name__ == "__main__":
    main()
