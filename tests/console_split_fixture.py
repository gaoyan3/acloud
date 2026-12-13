"""Browser fixtures on four schemas in one temporary MySQL instance.

Use four-service-console-local.py to test separation of physical hosts.
"""
import os
from pathlib import Path
import secrets
import subprocess

ROOT = Path(__file__).resolve().parents[1]
SQL = ROOT / "tools/sql"


def statements(cur, file, edit=lambda text: text):
    sql = edit(file.read_text())
    # Seed files have no routines, custom delimiter or client-side includes.
    import re
    sql = re.sub(r"(?m)^\s*--[^\n]*", "", sql)
    for statement in sql.split(";"):
        if statement.strip():
            cur.execute(statement)
            while cur.nextset():
                pass


def password_hash(password):
    if hasher := os.environ.get("ACLOUD_TEST_ARGON_HASHER"):
        return subprocess.check_output([hasher], input=secrets.token_bytes(16)+password.encode()).decode().strip()
    from argon2 import PasswordHasher
    return PasswordHasher(time_cost=2,memory_cost=19456,parallelism=1,hash_len=32,salt_len=16).hash(password)


def setup(cur, username, password, *, bootstrap=False):
    passwords = {}
    for product in ("iam", "account", "dns", "kubernetes"):
        folder = SQL / ("acloud-" + product)
        statements(cur, folder / "ddl.sql")
        pw = secrets.token_hex(24)
        passwords[product] = pw
        statements(cur, folder / "db-user.sql", lambda text: text.replace(f"REPLACE_{product.upper()}_DB_PASSWORD", pw))
    statements(cur, SQL/"acloud-iam/init.sql")
    for product in ("account", "dns", "kubernetes"):
        statements(cur, SQL/f"acloud-{product}/iam-roles.sql")
    cur.execute("SET @acloud_admin_password_hash=%s", (password_hash(password),))
    edit = lambda text: text.replace("'admin'", "'" + username + "'")
    # Preserve synthetic IDs in historical non-bootstrap scenarios only.
    account_edit = edit if bootstrap else lambda text: edit(text).replace(
        "CONCAT('u_',LOWER(HEX(RANDOM_BYTES(16))))", "'"+username+"'")
    statements(cur, SQL/"acloud-account/admin.sql", account_edit)
    statements(cur, SQL/"acloud-iam/admin.sql", edit)
    if not bootstrap:
        # Historical browser scenarios expect no preexisting account/project.
        cur.execute("DELETE FROM scoped_grant WHERE scope_id='a/default'")
        cur.execute("DELETE rp FROM scoped_role_policy rp JOIN scoped_role r ON r.id=rp.role_id WHERE r.owner='a/default'")
        cur.execute("DELETE FROM scoped_role WHERE owner='a/default'")
        cur.execute("DELETE FROM scoped_policy WHERE owner='a/default'")
        cur.execute("DELETE FROM scoped_member WHERE scope_id='a/default'")
        cur.execute("DELETE FROM scoped_scope WHERE id='a/default/default'")
        cur.execute("DELETE FROM scoped_scope WHERE id='a/default'")
    return passwords


def product_env(env, passwords, product):
    return {**env, "POLICY_MYSQL_DB": "acloud-" + product,
            "POLICY_MYSQL_USER": "acloud-" + product, "POLICY_MYSQL_PASSWORD": passwords[product]}


def service_tokens():
    return {f"ACLOUD_{name}_TOKEN": secrets.token_hex(32) for name in (
        "SCOPED_SYNC", "SCOPED_CHECK", "ACCOUNT_IAM", "DNS_IAM", "DNS_LIFECYCLE", "KUBE_IAM", "KUBE_LIFECYCLE")}


def add_identity_fixture(cur, user, display, initial="gaoyan", *, legacy_admin=False):
    """Fixture-only admin connection, two writes to two schemas, no cross-schema SQL."""
    cur.execute("USE `acloud-account`")
    try:
        cur.execute("SELECT password_hash FROM scoped_user WHERE id=%s", (initial,))
        digest, = cur.fetchone()
        cur.execute("INSERT INTO scoped_user (id,name,password_hash) VALUES (%s,%s,%s)", (user, display, digest))
        cur.execute("INSERT INTO scoped_user_login VALUES (%s,%s)", (user, user))
    finally:
        cur.execute("USE `acloud-iam`")
    cur.execute("INSERT INTO scoped_user (id,name,platform_admin) VALUES (%s,%s,%s)",
                (user, display, int(legacy_admin)))
