#!/usr/bin/env python3
"""Generate a PRIVATE, no-placeholder bootstrap bundle; never runs SQL or kubectl."""
import argparse
import os
import re
import secrets
import subprocess
from pathlib import Path


PRODUCTS = ("iam", "account", "dns", "kubernetes")


def gated_sql(source, condition, credential=None):
    """Gate trusted, repository-owned seed files. Transactions still delimit each file."""
    clean = "\n".join(line for line in source.splitlines() if not line.lstrip().startswith("--"))
    for statement in re.split(r";[ \t]*(?:\n|$)", clean):
        statement = statement.strip()
        if not statement:
            continue
        if statement.upper().startswith(("USE ", "START TRANSACTION", "COMMIT")):
            yield statement+";"
            continue
        # Canonical statements contain no backslash escapes. Doubled quotes
        # keep the expanded SQL readable and independent of SQL escape modes.
        if chr(92) in statement:
            raise ValueError("seed statement contains unsupported backslash escapes")
        quote = lambda part: "'" + part.replace("'", "''") + "'"
        if credential and credential[0] in statement:
            before, after = statement.split(credential[0], 1)
            sql = f"CONCAT({quote(before)}, {credential[1]}, {quote(after)})"
        else:
            sql = quote(statement)
        yield f"SET @acloud_stmt = IF({condition}, {sql}, 'DO 0');"
        yield "PREPARE acloud_seed_stmt FROM @acloud_stmt;"
        yield "EXECUTE acloud_seed_stmt;"
        yield "DEALLOCATE PREPARE acloud_seed_stmt;"


def render_sql_source(root):
    """Compose fresh and partial-install SQL without resetting existing identities."""
    sqlroot = root / "tools/sql"
    def read(product, name):
        return (sqlroot / f"acloud-{product}" / name).read_text(encoding="utf-8")
    sections = [
        "-- Complete ACloud bootstrap for one MySQL 8.4 instance. Do not use mysql --force.",
        "-- Generated from tools/sql/acloud-* sources. Use build_fresh_bootstrap.py to supply private session credentials.",
        "-- Existing passwords are never rotated.",
        "SET NAMES utf8mb4;",
        *(read(product, "ddl.sql") for product in PRODUCTS),
        """
    SET @acloud_done = EXISTS (
        SELECT 1 FROM `acloud-iam`.scoped_audit WHERE operation='initialize-admin'
    );
    SET @acloud_admin_user_id = (
        SELECT user_id FROM `acloud-account`.scoped_user_login
        WHERE username='admin' AND BINARY username='admin'
    );
    SET @acloud_has_account_admin = COALESCE(
      BINARY @acloud_admin_user_id='admin' OR REGEXP_LIKE(@acloud_admin_user_id, '^u_[0-9a-f]{32}$', 'c'), FALSE)
      AND NOT EXISTS (SELECT 1 FROM `acloud-account`.scoped_user WHERE id <> @acloud_admin_user_id)
      AND NOT EXISTS (SELECT 1 FROM `acloud-account`.scoped_user_login WHERE user_id <> @acloud_admin_user_id);
    SET @acloud_identity_empty = NOT EXISTS (SELECT 1 FROM `acloud-account`.scoped_user)
      AND NOT EXISTS (SELECT 1 FROM `acloud-account`.scoped_user_login);
    SET @acloud_eligible = NOT @acloud_done
        AND NOT EXISTS (SELECT 1 FROM `acloud-iam`.scoped_user)
        AND (@acloud_has_account_admin OR @acloud_identity_empty);
    SET @acloud_has_credentials = COALESCE(
      REGEXP_LIKE(CONVERT(COALESCE(@acloud_iam_db_password, '') USING utf8mb4), '^[!-~]+$', 'c') AND
      LOCATE(CHAR(39), @acloud_iam_db_password)=0 AND LOCATE(CHAR(92), @acloud_iam_db_password)=0 AND
      REGEXP_LIKE(CONVERT(COALESCE(@acloud_account_db_password, '') USING utf8mb4), '^[!-~]+$', 'c') AND
      LOCATE(CHAR(39), @acloud_account_db_password)=0 AND LOCATE(CHAR(92), @acloud_account_db_password)=0 AND
      REGEXP_LIKE(CONVERT(COALESCE(@acloud_dns_db_password, '') USING utf8mb4), '^[!-~]+$', 'c') AND
      LOCATE(CHAR(39), @acloud_dns_db_password)=0 AND LOCATE(CHAR(92), @acloud_dns_db_password)=0 AND
      REGEXP_LIKE(CONVERT(COALESCE(@acloud_kubernetes_db_password, '') USING utf8mb4), '^[!-~]+$', 'c') AND
      LOCATE(CHAR(39), @acloud_kubernetes_db_password)=0 AND LOCATE(CHAR(92), @acloud_kubernetes_db_password)=0 AND
      (@acloud_has_account_admin OR REGEXP_LIKE(CONVERT(COALESCE(@acloud_admin_password_hash, '') USING utf8mb4),
        '^[$]argon2id[$]v=19[$]m=19456,t=2,p=1[$][A-Za-z0-9+/]{22}[$][A-Za-z0-9+/]{43}$', 'c')), FALSE);
    SET @acloud_install = @acloud_eligible AND @acloud_has_credentials;
    """.strip(),
    ]
    for name in PRODUCTS:
        user = read(name, "db-user.sql")
        marker = "REPLACE_"+name.upper()+"_DB_PASSWORD"
        if user.count(marker) != 1:
            raise ValueError(f"{name}: missing or duplicate database password placeholder")
        sections.extend(gated_sql(user, "@acloud_install", (marker, f"@acloud_{name}_db_password")))
    sections += [
        "SET @acloud_seed_iam = @acloud_install AND NOT EXISTS (SELECT 1 FROM `acloud-iam`.scoped_revision WHERE id=1);",
        *gated_sql(read("iam", "init.sql"), "@acloud_seed_iam"),
        """USE `acloud-account`;
    START TRANSACTION;
    SET @acloud_admin_user_id = IF(@acloud_install AND @acloud_identity_empty,
      CONCAT('u_',LOWER(HEX(RANDOM_BYTES(16)))), @acloud_admin_user_id);
    INSERT INTO scoped_user (id,name,password_hash)
      SELECT @acloud_admin_user_id,'admin',@acloud_admin_password_hash FROM DUAL WHERE @acloud_install AND @acloud_identity_empty;
    INSERT INTO scoped_user_login (user_id,username)
      SELECT @acloud_admin_user_id,'admin' FROM DUAL WHERE @acloud_install AND @acloud_identity_empty;
    INSERT INTO scoped_person_details (user_id,description,email,phone)
      SELECT @acloud_admin_user_id,'','','' FROM DUAL WHERE @acloud_install AND @acloud_identity_empty;
    COMMIT;""",
        """SET @acloud_seed_account = @acloud_install AND NOT EXISTS (
          SELECT 1 FROM `acloud-iam`.scoped_audit WHERE operation='seed-product-roles' AND target='account'
        );""",
        *gated_sql(read("account", "iam-roles.sql"), "@acloud_seed_account"),
    ]
    for name in ("dns", "kubernetes"):
        sections.extend(gated_sql(read(name, "iam-roles.sql"), "@acloud_install"))
    sections.extend(gated_sql(read("iam", "admin.sql"), "@acloud_install"))
    sections.append("""SELECT CASE WHEN @acloud_done THEN 'acloud_already_initialized'
        WHEN @acloud_install THEN 'acloud_initialized'
        WHEN @acloud_eligible THEN 'acloud_missing_bootstrap_credentials'
        ELSE 'acloud_existing_identities_skipped' END AS result;
    SET @acloud_done=NULL, @acloud_admin_user_id=NULL, @acloud_has_account_admin=NULL, @acloud_identity_empty=NULL,
        @acloud_install=NULL, @acloud_eligible=NULL, @acloud_has_credentials=NULL,
        @acloud_seed_iam=NULL, @acloud_seed_account=NULL, @acloud_stmt=NULL,
        @acloud_iam_db_password=NULL, @acloud_account_db_password=NULL,
        @acloud_dns_db_password=NULL, @acloud_kubernetes_db_password=NULL, @acloud_admin_password_hash=NULL;""")
    return "\n\n".join(sections)+"\n"


def render_sql(root, values, phc):
    source = (root / "tools/sql/acloud-init.sql").read_text(encoding="utf-8")
    if source != render_sql_source(root):
        raise ValueError("tools/sql/acloud-init.sql is stale; refresh it with --refresh-sql-source")
    inputs = "".join(f"SET @acloud_{product}_db_password = '{values[product+'-db-password']}';\n"
                     for product in PRODUCTS)
    return inputs + f"SET @acloud_admin_password_hash = '{phc}';\n" + source


def build(root, out, hasher):
    """Writes private files into a new output directory, never overwriting."""
    keys = ('scoped-policy-sync-token','scoped-policy-check-token','control-admin-token','control-sync-token',
            'account-iam-token','dns-iam-token','dns-lifecycle-token','kube-iam-token','kube-lifecycle-token',
            *(x+'-db-password' for x in PRODUCTS),'password')
    values = {x:secrets.token_hex(32) for x in keys}
    if len(set(values.values())) != len(keys):
        raise ValueError("bootstrap credentials are not unique")
    admin = secrets.token_urlsafe(24)
    phc = subprocess.check_output([hasher, 'hash-password'], input=admin+'\n', text=True, stderr=subprocess.DEVNULL, timeout=30).strip()
    if not re.fullmatch(r'\$argon2id\$v=19\$m=19456,t=2,p=1\$[A-Za-z0-9+/]{22}\$[A-Za-z0-9+/]{43}', phc):
        raise ValueError('unexpected admin password hash format')
    sql = render_sql(root, values, phc)
    template = (root/'deploy/k3s/server/acloud-mysql.yaml').read_text()
    head, tail = template.split('\n---\n', 2)[1:]
    def fill(m):
        if m[1] not in values:
            raise ValueError('unrecognized Kubernetes Secret key: '+m[1])
        return f'  {m[1]}: "{values[m[1]]}"'
    head, n = re.subn(r'^  ([a-z0-9-]+): "[^"]*"[^\n]*$', fill, head, flags=re.M)
    if n != len(keys):
        raise ValueError('unexpected number of Kubernetes Secret keys')
    manifest = '# PRIVATE: fresh MySQL volume only. Keep this paired with acloud-init.sql.\n---\n'+head+'\n---\n'+tail
    if 'REPLACE_' in manifest or not all(values[k] in manifest for k in keys):
        raise ValueError('Kubernetes credentials do not match the SQL bundle')
    out.mkdir(mode=0o700)
    for name, data in {
        'acloud-init.sql': sql,
        'acloud-mysql.ready.yaml': manifest,
        'admin-login.txt': 'username=admin\npassword='+admin+'\n',
    }.items():
        with os.fdopen(os.open(out/name, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600), 'w', encoding='utf-8') as f:
            f.write(data)



def main():
    root = Path(__file__).resolve().parents[1]
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output", type=Path, default=root / "acloud-bootstrap.local")
    parser.add_argument("--hasher", type=Path, default=root / "target/debug/acloud-iam-server")
    parser.add_argument("--refresh-sql-source", action="store_true",
                        help="refresh the tracked SQL source without adding any credentials")
    args = parser.parse_args()
    if args.refresh_sql_source:
        (root / "tools/sql/acloud-init.sql").write_text(render_sql_source(root), encoding="utf-8")
        return
    try:
        if args.output.exists() or args.output.is_symlink():
            raise ValueError("output directory already exists; choose a new directory")
        build(root, args.output, args.hasher.resolve())
    except (OSError, subprocess.SubprocessError, ValueError) as exc:
        # The hasher is fed the password on stdin. Never include its stdout/stderr.
        parser.exit(1, f"bootstrap not generated: {exc}\n")
    print(f"Private bootstrap bundle generated in {args.output}.")


if __name__ == "__main__":
    main()
