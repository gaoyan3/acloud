#!/usr/bin/env python3
"""Ensure offline Action impact uses the native selectors, not access verdicts."""
import json
from pathlib import Path
import subprocess
import sys


def policy(*statements):
    return json.dumps({"Version": "2012-10-17", "Statement": list(statements)})


def run(binary):
    def cli(raw):
        return subprocess.run([binary, "iam-action-impact"], input=raw, capture_output=True)

    def statement(effect, **which):
        return {"Effect": effect, "Resource": "*", **which}

    actions = ["billing:ListInvoices", "billing:DeleteInvoices"]
    policies = {
        "global": policy(statement("Allow", Action="*")),
        "namespaced": policy(statement("Allow", Action=["iam:ListUsers", "BiLLing:Li*t?nv*"])),
        "exact": policy(statement("Deny", Action="billing:ListInvoices")),
        "inverse": policy(statement("Deny", NotAction="billing:List*")),
        "unrelated": policy(statement("Allow", Action="dns:*")),
        "conditional": policy({**statement("Allow", Action="billing:List*"),
                               "Condition": {"StringEquals": {"resource:owner": "team-a"}}}),
    }
    result = cli(json.dumps({"actions": actions, "policies": policies}).encode())
    assert result.returncode == 0, result.stderr.decode()
    payload = json.loads(result.stdout)
    rows = {(row["policy"], row["action"], row["statement_effect"], row["selector"])
            for row in payload["selector_matches"]}
    assert payload["diagnostic_only"] and "decision" not in payload
    assert rows == {
        ("global", actions[0], "Allow", "wildcard"),
        ("global", actions[1], "Allow", "wildcard"),
        ("namespaced", actions[0], "Allow", "wildcard"),
        ("exact", actions[0], "Deny", "exact"),
        ("inverse", actions[1], "Deny", "not_action"),
        ("conditional", actions[0], "Allow", "wildcard"),
    }, rows
    for raw in [
        b'{"actions":["billing:ListInvoices","BILLING:ListInvoices"],"policies":{}}',
        b'{"actions":["billing:ListInvoices"],"policies":{"a":"{}","a":"{}"}}',
        b'{"actions":["billing:*"],"policies":{}}',
        b'{"actions":["billing:ListInvoices"],"policies":{"bad":"not-json"}}',
        b' ' * (32 * 1024 * 1024 + 1),
    ]:
        result = cli(raw)
        assert result.returncode != 0 and not result.stdout, result
    print("native Action impact for *, glob, case, exact, NotAction and resource-dependent condition; bad inputs rejected")


if __name__ == "__main__":
    run(str(Path(sys.argv[1]).resolve(strict=True)))
