#!/usr/bin/env python3
"""Test workload-only metadata constraints on a fresh, disposable MySQL."""
from argparse import ArgumentParser
import json
import os
from pathlib import Path
import runpy
import shutil

ROOT = Path(__file__).resolve().parents[1]
KIT = runpy.run_path(str(ROOT / "tests/four-service-isolation-local.py"))
SQL = ROOT / "tools/sql/acloud-iam"
SCHEMA = "USE `acloud-iam`;\n"
ID1, ID2, ID3 = ["w_" + digit * 32 for digit in ("1", "2", "3")]


def verify(node):
    def sql(statement):
        return node.root(SCHEMA + statement)

    def reject(statement, error):
        try:
            sql(statement)
        except RuntimeError as exc:
            assert f"ERROR {error} " in str(exc), str(exc)
        else:
            raise AssertionError("expected the schema to refuse the operation")

    def registry(id, account, project):
        return f"INSERT INTO scoped_workload_id(id,account_id,project_slug) VALUES('{id}','{account}','{project}');"

    def metadata(id, account="a/alpha", project="release", owner="owner-a", code="ci-release"):
        return ("INSERT INTO scoped_workload_identity"
                "(id,account_id,project_slug,owner_user_id,code,display_name,created_revision,updated_revision) "
                f"VALUES('{id}','{account}','{project}','{owner}','{code}','Release fixture',7,7);")

    node.root((SQL / "ddl.sql").read_text())
    prototype = (SQL / "workload-directory.sql").read_text()
    node.root(prototype)
    node.root(prototype)
    assert sql("SELECT COUNT(*) FROM scoped_workload_id;") == [("0",)]
    assert sql("SHOW COLUMNS FROM scoped_workload_identity;") and not sql(
        "SELECT column_name FROM information_schema.columns WHERE table_schema=DATABASE() "
        "AND table_name IN ('scoped_workload_id','scoped_workload_identity') "
        "AND column_name REGEXP 'password|secret|token|digest';")

    sql("""INSERT INTO scoped_scope VALUES('system',NULL,'system','system','System'),
        ('a/alpha','system','account','alpha','Alpha'),
        ('a/beta','system','account','beta','Beta'),
        ('a/alpha/release','a/alpha','project','release','Release'),
        ('a/beta/other','a/beta','project','other','Other');
        INSERT INTO scoped_user VALUES('owner-a','Owner A'),('owner-replacement','Owner Replacement'),
            ('owner-b','Owner B'),('project-member','Project member');
        INSERT INTO scoped_member VALUES('owner-a','a/alpha'),('owner-replacement','a/alpha'),
            ('owner-b','a/beta'),('project-member','a/alpha/release');
    """)
    reject(registry("ordinary-user-id", "a/alpha", "release"), 3819)
    reject(registry(ID1, "system", "alpha"), 3819)
    reject(registry(ID1, "a/alpha/release", "nested"), 3819)
    sql(registry(ID1, "a/alpha", "release"))
    reject(metadata(ID1, account="a/beta", project="other", owner="owner-b"), 1452)
    reject(metadata(ID1, owner="owner-b"), 1452)
    reject(metadata(ID1, owner="project-member"), 1452)
    reject(metadata(ID1, code="Invalid Code"), 3819)
    sql(metadata(ID1))
    assert sql(f"SELECT enabled FROM scoped_workload_identity WHERE id='{ID1}';") == [("0",)]
    assert sql(f"SELECT COUNT(*) FROM scoped_user WHERE id='{ID1}';") == [("0",)]
    reject(f"UPDATE scoped_workload_identity SET updated_revision=6 WHERE id='{ID1}';", 3819)
    reject("DELETE FROM scoped_member WHERE user_id='owner-a' AND scope_id='a/alpha';", 1451)
    # The workload's own scope FK must protect the project even without another
    # member row referencing it.
    sql("DELETE FROM scoped_member WHERE user_id='project-member';")
    reject("DELETE FROM scoped_scope WHERE id='a/alpha/release';", 1451)
    reject(f"UPDATE scoped_workload_id SET allocation_state='retired' WHERE id='{ID1}';", 1451)
    reject("UPDATE scoped_scope SET parent_id='a/beta' WHERE id='a/alpha/release';", 1451)

    sql(registry(ID2, "a/alpha", "release") + registry(ID3, "a/beta", "release"))
    reject(metadata(ID2), 1062)
    reject(metadata(ID3, account="a/beta", owner="owner-b"), 1452)
    sql(f"UPDATE scoped_workload_identity SET owner_user_id='owner-replacement',updated_revision=8 WHERE id='{ID1}';")
    sql("DELETE FROM scoped_member WHERE user_id='owner-a' AND scope_id='a/alpha';")

    sql(f"START TRANSACTION; DELETE FROM scoped_workload_identity WHERE id='{ID1}'; "
        f"UPDATE scoped_workload_id SET allocation_state='retired' WHERE id='{ID1}'; ROLLBACK;")
    assert sql(f"SELECT allocation_state FROM scoped_workload_id WHERE id='{ID1}';") == [("registered",)]
    assert sql(f"SELECT owner_user_id FROM scoped_workload_identity WHERE id='{ID1}';") == [("owner-replacement",)]
    sql(f"START TRANSACTION; DELETE FROM scoped_workload_identity WHERE id='{ID1}'; "
        f"UPDATE scoped_workload_id SET allocation_state='retired' WHERE id='{ID1}'; COMMIT;")
    reject(registry(ID1, "a/alpha", "release"), 1062)
    reject(metadata(ID1, owner="owner-replacement"), 1452)

    # A different ID may use the name after retirement, but the old ID remains tombstoned.
    sql(metadata(ID2, owner="owner-replacement"))
    sql(f"START TRANSACTION; DELETE FROM scoped_workload_identity WHERE id='{ID2}'; "
        f"UPDATE scoped_workload_id SET allocation_state='retired' WHERE id='{ID2}'; COMMIT;")
    sql("DELETE FROM scoped_scope WHERE id='a/alpha/release';")
    assert sql(f"SELECT allocation_state FROM scoped_workload_id WHERE id='{ID1}';") == [("retired",)]
    return {"id_shape_and_non_reuse": True, "cross_project_and_account_rejected": True,
            "owner_must_be_direct_account_member": True, "owner_transfer_verified": True,
            "no_human_identity_or_credential_columns": True, "defaults_disabled": True,
            "live_project_is_fenced": True, "retirement_rollback_and_tombstone": True}


if __name__ == "__main__":
    parser = ArgumentParser(description=__doc__)
    parser.add_argument("--mysql-image")
    args = parser.parse_args()
    if args.mysql_image:
        servers = KIT["docker_servers"](args.mysql_image)
    else:
        mysqld = os.environ.get("ACLOUD_REVIEW_MYSQLD") or shutil.which("mysqld")
        mysql = os.environ.get("ACLOUD_REVIEW_MYSQL") or shutil.which("mysql")
        if not mysqld or not mysql:
            parser.error("pass a disposable MySQL image or select local server/client binaries")
        os.environ["ACLOUD_TEST_MYSQL_TCP_ONLY"] = "1"
        servers = KIT["servers"](mysqld=mysqld,mysql=mysql)
    with servers as nodes:
        print(json.dumps(verify(nodes["iam"]), sort_keys=True))
