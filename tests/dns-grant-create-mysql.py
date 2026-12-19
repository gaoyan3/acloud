#!/usr/bin/env python3
"""Exercise the unrouted grant creation, replacement, conversions and revocation transactions on a disposable MySQL schema."""
import argparse
import os
from pathlib import Path
import runpy
import secrets
import shutil
import subprocess
import tempfile

ROOT = Path(__file__).resolve().parents[1]
fixture = runpy.run_path(str(ROOT / "tests/four-service-isolation-local.py"))


def main():
    args = argparse.ArgumentParser(description=__doc__)
    args.add_argument("--mysql-image")
    args.add_argument("--reset-stage", action="store_true", help="run the unrouted IAM reset staging transaction instead")
    args.add_argument("--mysqld", default=os.environ.get("ACLOUD_REVIEW_MYSQLD") or shutil.which("mysqld"))
    args.add_argument("--mysql", default=os.environ.get("ACLOUD_REVIEW_MYSQL") or shutil.which("mysql"))
    target = Path(os.environ.get("CARGO_TARGET_DIR") or ROOT / "target")
    args.add_argument("--policy", type=Path, default=target / "debug" / "acloud-iam-policy")
    options = args.parse_args()
    if not options.reset_stage and not options.policy.is_file():
        args.error("build acloud-iam-policy first or pass its binary with --policy")
    if options.mysql_image:
        servers = fixture["docker_servers"](options.mysql_image)
    else:
        if not options.mysqld or not options.mysql:
            args.error("select a disposable MySQL image or a local MySQL server and client")
        os.environ["ACLOUD_TEST_MYSQL_TCP_ONLY"] = "1"
        servers = fixture["servers"](mysqld=options.mysqld, mysql=options.mysql)
    with servers as nodes:
        node = nodes["iam"]
        node.root((ROOT / "tools/sql/acloud-iam/ddl.sql").read_text(encoding="utf-8"))
        password = secrets.token_hex(24)
        node.root(f"CREATE USER 'grant-fixture'@'%' IDENTIFIED BY '{password}';"
                  "GRANT SELECT, INSERT, UPDATE, DELETE ON `acloud-iam`.* TO 'grant-fixture'@'%';")
        env = {k:v for k,v in os.environ.items() if not k.startswith("POLICY_MYSQL_")}
        env.update(ACLOUD_TEST_ISOLATED_MYSQL="1", POLICY_MYSQL_HOST="127.0.0.1",
                   POLICY_MYSQL_PORT=str(node.port), POLICY_MYSQL_DB="acloud-iam",
                   POLICY_MYSQL_USER="grant-fixture", POLICY_MYSQL_PASSWORD=password)
        if options.reset_stage:
            subprocess.run(["cargo","test","--locked","-p","acloud-iam-core","--features","control",
                            "--lib","mysql_password_reset_hold_start_is_atomic_and_idempotent","--","--ignored"],
                           cwd=ROOT,env=env,check=True,timeout=300)
            return
        with tempfile.TemporaryDirectory(prefix="acloud-grant-policy-") as scratch:
            env.update(ACLOUD_TEST_GRANT_POLICY_BINARY=str(options.policy.resolve()),
                       ACLOUD_TEST_GRANT_POLICY_CACHE=str(Path(scratch) / "policy.sqlite"))
            subprocess.run(["cargo","test","--locked","-p","acloud-iam-core","--features","control",
                            "--lib","mysql_dns_limited_lifecycle_is_revision_fenced_and_atomic","--","--ignored"],
                           cwd=ROOT,env=env,check=True,timeout=300)


if __name__ == "__main__":
    main()
