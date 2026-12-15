#!/usr/bin/env python3
"""Check list Policy request budgets against disposable MySQL and local services.

Example: python3 tests/list-policy-regression-local.py --bin-dir target/debug --out "$report"
Uses local mysqld and mysql. No external database is needed.
"""
import argparse
import json
import os
from pathlib import Path
import subprocess
import sys
import time


SYSTEM_ROLE_CASE = "account-system-role-admission"
CASES = {
    "iam-groups": {
        "ACLOUD_TEST_CATALOG_RELATIONS_BATCH": "1",
        "ACLOUD_TEST_GROUP_DIRECTORY_WINDOW": "1",
        "ACLOUD_CATALOG_POLICY_ROLES_NOISE": "72",
    },
    "iam-role-policy-directories": {
        "ACLOUD_TEST_CATALOG_RELATIONS_BATCH": "1",
        "ACLOUD_TEST_CATALOG_DIRECTORY_WINDOW": "1",
        "ACLOUD_CATALOG_POLICY_ROLES_NOISE": "72",
    },
    "iam-policy-related-roles": {
        "ACLOUD_TEST_CATALOG_RELATIONS_BATCH": "1",
        "ACLOUD_CATALOG_POLICY_ROLES_NOISE": "72",
    },
    "iam-authorization-overview": {
        "ACLOUD_TEST_OVERVIEW_BATCH": "1",
        "ACLOUD_OVERVIEW_GRANT_UNLINKED": "72",
        "ACLOUD_OVERVIEW_GRANT_UNLINKED_PREFIX": "zz-no-relation",
    },
    "account-detail-objects": {
        "ACLOUD_TEST_ACCOUNT_DETAIL_USER_SETS": "1",
        "ACLOUD_TEST_ACCOUNT_OBJECT_WINDOW": "72",
    },
    "account-detail-users": {
        "ACLOUD_TEST_ACCOUNT_DETAIL_USER_SETS": "1",
        "ACLOUD_TEST_ACCOUNT_DETAIL_ADMISSION_BATCH": "1",
    },
    SYSTEM_ROLE_CASE: {},
}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--bin-dir", type=Path, required=True)
    parser.add_argument("--out", type=Path, required=True, help="Parent path for a new regression report")
    parser.add_argument("--case", choices=CASES, action="append", help="Run only these cases; repeat to select more")
    args = parser.parse_args()
    bins = args.bin_dir.resolve()
    for binary in ("acloud-iam-api", "acloud-iam-policy", "acloud-dns-server"):
        if not os.access(bins / binary, os.X_OK):
            parser.error(f"missing executable: {bins / binary}")
    cases = list(dict.fromkeys(args.case or CASES))
    root = args.out.resolve()
    root.mkdir(parents=True, exist_ok=True)
    # Keep deployment inputs out of the fixtures. These switches are owned
    # by each case; inherited thresholds and selectors would change the test.
    owned = ("ACLOUD_TEST_", "ACLOUD_CATALOG_", "ACLOUD_GROUP_DIRECTORY_",
             "ACLOUD_OVERVIEW_", "ACLOUD_ACCOUNT_OBJECT_")
    env = {key: value for key, value in os.environ.items() if not key.startswith(owned) and key != "PYTHONOPTIMIZE"}
    env.update(ACLOUD_TEST_PRODUCT_DOMAINS="1", ACLOUD_TEST_MYSQL_TCP_ONLY="1")
    suite = Path(__file__).with_name("default-console-local.py").resolve()
    report = {"cases": []}
    try:
        handle = (root / "summary.json").open("x", encoding="utf-8")
    except FileExistsError:
        parser.error(f"report already exists: {root / 'summary.json'}; choose a new output directory")
    with handle as summary:
        for name in cases:
            start = time.monotonic()
            if name == SYSTEM_ROLE_CASE:
                args_for_case = [str(suite.with_name("account-role-entry-scale-local.py")),
                                 "--bin-dir", str(bins), "--out", str(root / name)]
            else:
                args_for_case = [str(suite), str(bins / "acloud-iam-api"), str(root / name)]
            with (root / f"{name}.log").open("x", encoding="utf-8") as log:
                code = subprocess.run(
                    [sys.executable, "-u", *args_for_case],
                    env=env | CASES[name], stdout=log, stderr=subprocess.STDOUT, check=False,
                ).returncode
            report["cases"].append({"name": name, "passed": code == 0,
                                    "seconds": round(time.monotonic() - start, 2), "log": f"{name}.log"})
            print(f"{name}: {'PASS' if code == 0 else 'FAIL'}", flush=True)
            if code:
                break
        json.dump(report, summary, ensure_ascii=False, indent=2)
        summary.write("\n")
    return 0 if len(report["cases"]) == len(cases) and all(row["passed"] for row in report["cases"]) else 1


if __name__ == "__main__":
    raise SystemExit(main())
