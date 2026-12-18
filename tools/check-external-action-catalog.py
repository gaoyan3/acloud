#!/usr/bin/env python3
"""Preflight a complete external Action catalog. No registration or network I/O."""

import argparse
import json
import re
from pathlib import Path

MAX_BYTES = 4 * 1024 * 1024
MAX_ACTIONS = 1024
SERVICE = re.compile(r"[a-z][a-z0-9-]{0,31}", re.ASCII)
ACTION = re.compile(r"([a-z][a-z0-9-]{0,31}):[A-Za-z][A-Za-z0-9]{0,63}", re.ASCII)


def unique_keys(pairs):
    obj = {}
    for key, value in pairs:
        if key in obj:
            raise ValueError("duplicate JSON key")
        obj[key] = value
    return obj


def read(path):
    with Path(path).open("rb") as file:
        raw = file.read(MAX_BYTES + 1)
    if len(raw) > MAX_BYTES:
        raise ValueError("catalog input exceeds byte limit")
    return json.loads(raw.decode("utf-8"), object_pairs_hook=unique_keys)


def exact(value, keys, label):
    if not isinstance(value, dict) or set(value) != set(keys):
        raise ValueError(f"invalid {label} fields")


def name(value, rule, label):
    if not isinstance(value, str) or not rule.fullmatch(value):
        raise ValueError(f"invalid {label}")
    return value


def built_in_namespaces(registry):
    # Only a separately supplied, platform-owned base directory is admissible.
    # The candidate catalog must not define which namespaces are already occupied.
    if not isinstance(registry, dict) or not isinstance(registry.get("actions"), dict):
        raise ValueError("missing base action directory")
    actions = registry["actions"]
    if not actions:
        raise ValueError("empty base action directory")
    namespaces = set()
    for action in actions:
        service, separator, operation = action.partition(":")
        if not separator or not operation:
            raise ValueError("invalid base Action key")
        namespaces.add(name(service.lower(), SERVICE, "base action namespace"))
    return namespaces


def check(platform, active, candidate, registry):
    exact(platform, ("scope", "namespace", "reservedNamespaces"), "platform allocation")
    if platform["scope"] != "project":
        raise ValueError("only project scope is currently supported")
    namespace = name(platform["namespace"], SERVICE, "allocated namespace")
    if not isinstance(platform["reservedNamespaces"], list):
        raise ValueError("invalid reserved namespace list")
    reserved = {name(x, SERVICE, "reserved namespace") for x in platform["reservedNamespaces"]}
    if namespace in reserved | built_in_namespaces(registry):
        raise ValueError("allocation uses a reserved namespace")

    def definitions(catalog):
        exact(catalog, ("actions",), "catalog")
        records = catalog["actions"]
        if not isinstance(records, list) or len(records) > MAX_ACTIONS:
            raise ValueError("invalid action count")
        by_key = {}
        for row in records:
            exact(row, ("name", "resourceType"), "action definition")
            action = name(row["name"], ACTION, "action name")
            if action.split(":", 1)[0] != namespace or row["resourceType"] != "project":
                raise ValueError("action outside allocated namespace or resource type")
            if action.lower() in by_key:
                raise ValueError("case-insensitive action collision")
            by_key[action.lower()] = action
        return by_key

    # Active contains all previously published names, including retired ones.
    previous = definitions(active)
    proposed = definitions(candidate)
    if any(proposed.get(key) != action for key, action in previous.items()):
        raise ValueError("published Action names must remain reserved with exact spelling")
    return {
        "namespace": namespace,
        "newActions": sorted(proposed[key] for key in proposed.keys() - previous.keys()),
        "unchangedCount": len(previous),
        "applied": False,
    }


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--platform-allocation", required=True, help="platform-owned JSON")
    parser.add_argument("--published-catalog", required=True, help="prior platform-owned catalog JSON")
    parser.add_argument("--candidate-catalog", required=True)
    parser.add_argument("--base-registry", required=True,
                        help="platform-owned compiled base Action registry JSON header")
    args = parser.parse_args()
    try:
        report = check(read(args.platform_allocation), read(args.published_catalog),
                       read(args.candidate_catalog), read(args.base_registry))
    except (OSError, ValueError, RecursionError) as exc:
        parser.exit(2, f"catalog rejected: {exc}\n")
    print(json.dumps(report, sort_keys=True))


if __name__ == "__main__":
    main()
