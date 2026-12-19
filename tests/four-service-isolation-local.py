#!/usr/bin/env python3
"""Validate ACloud's manually bootstrapped schemas with four schemas in one disposable MySQL server.

Use --static without any external dependency. The live mode requires MySQL 8.4
server/client and starts only a freely allocated loopback port. No deployed
cluster credentials are used. --mysql-image mysql:8.4 uses a disposable
Docker container instead of local MySQL binaries. Optionally set ACLOUD_REVIEW_MYSQLD,
ACLOUD_REVIEW_MYSQL, ACLOUD_REVIEW_MYSQL_BASE and ACLOUD_REVIEW_MYSQL_LIBS.
"""
import argparse
from contextlib import ExitStack, contextmanager
import json
import os
from pathlib import Path
import re
import secrets
import shutil
import socket
import subprocess
import tempfile
import time

ROOT = Path(__file__).resolve().parents[1]
SQL = ROOT / "tools/sql"
NAMES = ("iam", "account", "dns", "kubernetes")
SCHEMAS = {name: "acloud-" + name for name in NAMES}
TABLES = {
    "iam": {"scoped_scope", "scoped_user", "scoped_role", "scoped_policy", "scoped_grant", "scoped_revision"},
    "account": {"scoped_user", "scoped_user_login", "scoped_person_details"},
    "dns": {"acloud_dns_zone", "acloud_dns_record", "acloud_dns_scope_gate"},
    "kubernetes": {"kubernetes_cluster_directory", "kubernetes_cluster_audit", "kubernetes_node_inventory", "kubernetes_pod_inventory"},
}
SEEDS = {
    "account": {"system/builtin-account-admin", "system/builtin-account-reader"},
    "dns": {"system/dns-reader", "system/dns-record-operator"},
    "kubernetes": {"system/kubernetes-reader", "system/kubernetes-directory-admin", "system/kubernetes-node-operator"},
}


def need(condition, message):
    if not condition:
        raise AssertionError(message)


def body(path):
    return re.sub(r"(?m)^\s*--[^\n]*", "", path.read_text()).strip()


def check_sql(root=SQL):
    old_entrypoints = sorted(path.name for path in root.glob("*.sql") if path.name != "acloud-init.sql")
    need(not old_entrypoints, "unexpected consolidated/incremental SQL: " + ", ".join(old_entrypoints))
    for product, schema in SCHEMAS.items():
        directory = root / schema
        required = {"ddl.sql", "db-user.sql"}
        if product == "iam":
            required.add("init.sql")
        if product in ("account", "dns", "kubernetes"):
            required.add("iam-roles.sql")
        if product in ("iam", "account"):
            required.add("admin.sql")
        actual = {p.name for p in directory.glob("*.sql")}
        need(required <= actual, f"{schema}: missing {sorted(required - actual)}")
        for path in directory.glob("*.sql"):
            sql = body(path)
            target = "acloud-iam" if path.name == "iam-roles.sql" else schema
            need(not re.search(r"(?im)^\s*(DELIMITER|SOURCE)\b|\bCREATE\s+(PROCEDURE|FUNCTION|TRIGGER)\b", sql),
                 f"{path}: requires a MySQL routine or client-side include")
            for use in re.findall(r"(?im)^\s*(?:USE|CREATE\s+DATABASE(?:\s+IF\s+NOT\s+EXISTS)?)\s+`?([\w-]+)", sql):
                need(use.lower() == target, f"{path}: selects unexpected database {use}")
            for prefix in re.findall(r"`?(acloud-(?:iam|account|dns|kubernetes))`?\s*\.", sql, re.I):
                need(prefix.lower() == target, f"{path}: references peer database {prefix}")
            if path.name == "iam-roles.sql":
                need(re.search(r"(?im)^\s*USE\s+`?acloud-iam`?\s*;", sql) is not None,
                     f"{path}: role publication must target IAM")
                need(not re.search(r"(?i)\b(?:CREATE|DROP|ALTER)\s+(?:TABLE|DATABASE|USER)\b|\b(?:INSERT\s+(?:IGNORE\s+)?INTO|UPDATE)\s+`?scoped_(?:user|grant|member)\b", sql),
                     f"{path}: registration must not create users or assign their permissions")


def ports(count):
    with ExitStack() as stack:
        reservations = [stack.enter_context(socket.socket()) for _ in range(count)]
        for sock in reservations:
            sock.bind(("127.0.0.1", 0))
        return [sock.getsockname()[1] for sock in reservations]


def stop(process):
    if process.poll() is None:
        process.terminate()
        try:
            process.wait(timeout=15)
        except subprocess.TimeoutExpired:
            process.kill()
            process.wait(timeout=15)


def run_mysql(args, sql, *, password=None):
    env = {key: value for key, value in os.environ.items() if key not in ("MYSQL_PWD", "MYSQL_HOST", "MYSQL_TCP_PORT", "DOCKER_HOST", "DOCKER_CONTEXT")}
    if password is not None:
        env["MYSQL_PWD"] = password
    return subprocess.run(args, input=sql, text=True, capture_output=True, env=env, timeout=30)


class Server:
    def __init__(self, mysql, directory, port, *, tcp_root_password=None):
        self.port, self.socket = port, directory / "mysql.sock"
        self.tcp_root_password = tcp_root_password
        self.cli = [mysql, "--no-defaults", "--no-login-paths", "--batch", "--raw", "--skip-column-names", "--ssl-mode=DISABLED"]

    def root(self, sql, *, extra=()):
        if self.tcp_root_password is None:
            transport = ["--protocol=SOCKET", "--socket=" + str(self.socket)]
        else:
            transport = ["--protocol=TCP", "--host=127.0.0.1",
                         "--port=" + str(self.port), "--get-server-public-key"]
        result = run_mysql([*self.cli, *transport, "--user=root", *extra], sql,
                           password=self.tcp_root_password)
        if result.returncode:
            # Statement text could contain a generated fixture password; print only
            # the server's SQL error line (never echo SQL or credential tables).
            info = next((line for line in result.stderr.splitlines() if line.startswith("ERROR")), "")
            raise RuntimeError(f"local MySQL query failed (exit {result.returncode}): {info}")
        return [tuple(line.split("\t")) for line in result.stdout.splitlines()]

    def connect(self, user, password, sql):
        return run_mysql([*self.cli, "--protocol=TCP", "--host=127.0.0.1", "--port=" + str(self.port),
                          "--user=" + user, "--get-server-public-key"], sql, password=password)


@contextmanager
def servers(*, mysqld, mysql):
    # This fixture cannot be redirected toward an existing database.
    with tempfile.TemporaryDirectory(prefix="acloud-four-local-") as tmp, ExitStack() as stack:
        port, = ports(1)
        directory = Path(tmp)
        data = directory / "data"
        data.mkdir(parents=True, mode=0o700)
        tcp_only = os.environ.get("ACLOUD_TEST_MYSQL_TCP_ONLY") == "1"
        root_password = secrets.token_hex(32) if tcp_only else None
        node = Server(mysql, directory, port, tcp_root_password=root_password)
        opts = [mysqld, "--no-defaults", "--datadir=" + str(data)]
        for env_key, flag in (("BASE", "--basedir="), ("MESSAGES", "--lc-messages-dir=")):
            if value := os.environ.get("ACLOUD_REVIEW_MYSQL_" + env_key):
                opts.append(flag + value)
        env = os.environ.copy()
        if libs := env.get("ACLOUD_REVIEW_MYSQL_LIBS"):
            env["LD_LIBRARY_PATH"] = libs
        log = stack.enter_context((directory / "mysql.log").open("w+"))
        subprocess.run([*opts, "--initialize-insecure"], env=env, stdout=log, stderr=log,
                       check=True, timeout=120)
        listener = ["--socket=" + str(node.socket)]
        if tcp_only:
            # Never expose a passwordless root session on the TCP fixture.
            init = directory / "root-auth.sql"
            with open(init, "x", opener=lambda path, flags: os.open(path, flags, 0o600)) as f:
                f.write(f"ALTER USER 'root'@'localhost' IDENTIFIED BY '{root_password}';\n")
            listener = ["--socket=", "--init-file=" + str(init)]
        process = subprocess.Popen([*opts, "--bind-address=127.0.0.1", f"--port={port}",
                                    *listener, "--pid-file=" + str(directory / "pid"),
                                    "--mysqlx=OFF", "--local-infile=OFF", "--secure-file-priv=NULL",
                                    "--innodb-buffer-pool-size=64M"], env=env, stdout=log, stderr=log)
        stack.callback(stop, process)
        deadline = time.monotonic() + 45
        while True:
            if process.poll() is not None or time.monotonic() > deadline:
                raise RuntimeError("disposable MySQL failed readiness")
            try:
                uuid, = node.root("SELECT @@server_uuid;")
                node.uuid = uuid[0]
                break
            except RuntimeError:
                time.sleep(.2)
        yield dict.fromkeys(NAMES, node)


class ContainerServer(Server):
    def __init__(self, docker, name, port, password):
        self.docker, self.name, self.port, self.password = docker, name, port, password
        self.cli = ["mysql", "--no-defaults", "--no-login-paths", "--batch",
                    "--raw", "--skip-column-names", "--ssl-mode=DISABLED"]

    def run(self, args, sql, password):
        return run_mysql([self.docker, "-H", "unix:///var/run/docker.sock", "exec", "-i", "-e", "MYSQL_PWD",
                          self.name, *self.cli, *args], sql, password=password)

    def root(self, sql, *, extra=()):
        result = self.run(["--protocol=SOCKET", "--user=root", *extra], sql, self.password)
        if result.returncode:
            info = next((line for line in result.stderr.splitlines() if line.startswith("ERROR")), "")
            raise RuntimeError(f"disposable container MySQL error ({result.returncode}): {info}")
        return [tuple(line.split("\t")) for line in result.stdout.splitlines()]

    def connect(self, user, password, sql):
        return self.run(["--protocol=TCP", "--host=127.0.0.1", "--user=" + user,
                         "--get-server-public-key"], sql, password)


@contextmanager
def docker_servers(image, *, capture_statement_text=False):
    docker = shutil.which("docker")
    need(docker is not None, "Docker is required with --mysql-image")
    # Do not use any inherited Docker connection to a different host.
    env = {key: value for key, value in os.environ.items()
           if key not in ("DOCKER_HOST", "DOCKER_CONTEXT", "MYSQL_ROOT_PASSWORD")}
    container = "acloud-four-schemas-" + secrets.token_hex(6)
    password = secrets.token_hex(24)
    engine = [docker, "-H", "unix:///var/run/docker.sock"]
    statement_flags = ["--performance-schema-max-sql-text-length=4096"] if capture_statement_text else []
    with ExitStack() as stack:
        stack.callback(subprocess.run, [*engine, "rm", "-f", container],
                       env=env, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=20)
        subprocess.run([*engine, "run", "--detach", "--name", container,
                        "--publish", "127.0.0.1::3306", "-e", "MYSQL_ROOT_PASSWORD", image,
                        "--mysqlx=OFF", "--local-infile=OFF", "--innodb-buffer-pool-size=64M", *statement_flags],
                       env={**env, "MYSQL_ROOT_PASSWORD": password},
                       stdout=subprocess.DEVNULL, check=True, timeout=180)
        endpoint = subprocess.check_output([*engine, "port", container, "3306/tcp"],
                                           env=env, text=True, timeout=15).strip()
        match = re.fullmatch(r"127\.0\.0\.1:(\d+)", endpoint)
        need(match is not None, "disposable MySQL port must be bound to loopback")
        node = ContainerServer(docker, container, int(match[1]), password)
        deadline = time.monotonic() + 90
        while True:
            # The initial bootstrap daemon listens on its local socket only.
            tcp = node.run(["--protocol=TCP", "--host=127.0.0.1",
                            "--user=root", "--get-server-public-key"],
                           "SELECT 1;", node.password)
            if tcp.returncode == 0:
                uuid, = node.root("SELECT @@server_uuid;")
                node.uuid = uuid[0]
                break
            if time.monotonic() > deadline:
                raise RuntimeError("disposable MySQL container failed readiness")
            time.sleep(.5)
        yield dict.fromkeys(NAMES, node)


class ComposeServer:
    """DB process shares the test container's loopback namespace, never a DSN."""
    port = 3306

    def __init__(self, driver, password):
        self.driver, self.password = driver, password

    def execute(self, user, password, sql):
        with self.driver.connect(host="127.0.0.1", port=self.port, user=user,
                                 password=password, charset="utf8mb4", autocommit=True,
                                 connect_timeout=2, read_timeout=20, write_timeout=20,
                                 client_flag=self.driver.constants.CLIENT.MULTI_STATEMENTS) as conn:
            with conn.cursor() as cur:
                cur.execute(sql)
                records = []
                while True:
                    if cur.description is not None:
                        records.extend(tuple(str(field) for field in row) for row in cur.fetchall())
                    if not cur.nextset():
                        return records

    def root(self, sql):
        return self.execute("root", self.password, sql)

    def connect(self, user, password, sql):
        try:
            rows = self.execute(user, password, sql)
        except self.driver.MySQLError as error:
            code = error.args[0]
            return subprocess.CompletedProcess([], 1, "", f"ERROR {code} query denied")
        return subprocess.CompletedProcess([], 0, "\n".join("\t".join(row) for row in rows), "")


def assert_clean_compose_server(node, marker):
    version, = node.root("SELECT VERSION();")
    need(version[0].startswith("8.4."), "the disposable Compose server must use MySQL 8.4")
    expected = {"information_schema", "mysql", "performance_schema", "sys", marker}
    actual = {name for name, in node.root("SHOW DATABASES;")}
    # Verify the per-run marker and refuse any preexisting application database.
    need(actual == expected, "not a clean, per-run Compose MySQL instance")


@contextmanager
def compose_mysql():
    import pymysql
    password = os.environ.get("ACLOUD_FIXTURE_PASSWORD", "")
    marker = os.environ.get("ACLOUD_FIXTURE_MARKER", "")
    need(re.fullmatch(r"[a-f0-9]{48}", password) and re.fullmatch(r"acloud_fixture_[a-f0-9]{16}", marker),
         "run the isolated Compose entrypoint, not a preexisting MySQL instance")
    node = ComposeServer(pymysql, password)
    deadline = time.monotonic() + 90
    while True:
        try:
            assert_clean_compose_server(node, marker)
            break
        except pymysql.OperationalError as error:
            if time.monotonic() >= deadline:
                raise RuntimeError("disposable Compose MySQL did not start") from error
            time.sleep(.25)
    yield dict.fromkeys(NAMES, node)


def fixture_argon2id(password):
    salt = secrets.token_bytes(16)
    external = os.environ.get("ACLOUD_TEST_ARGON_HASHER")
    if external:
        return subprocess.check_output([external], input=salt + password.encode()).decode("ascii").strip()
    try:
        from argon2.low_level import Type, hash_secret
    except ImportError as error:
        raise RuntimeError("install argon2-cffi or set ACLOUD_TEST_ARGON_HASHER for the runtime test") from error
    return hash_secret(password.encode(), salt, 2, 19456, 1, 32, Type.ID).decode("ascii")


def apply(node, product, filename, *, prefix=""):
    path = SQL / SCHEMAS[product] / filename
    return node.root(prefix + path.read_text())


def bootstrap(nodes, *, admin_hash=None):
    check_sql()
    credentials = {}
    for product, schema in SCHEMAS.items():
        node = nodes[product]
        apply(node, product, "ddl.sql")
        if (SQL / schema / "init.sql").exists():
            apply(node, product, "init.sql")
        grants = (SQL / schema / "db-user.sql").read_text()
        placeholder = "REPLACE_" + product.upper() + "_DB_PASSWORD"
        if placeholder in grants:
            password = secrets.token_hex(24)
            node.root(grants.replace(placeholder, password))
            credentials[product] = (schema, password)
        else:
            rows = node.root(grants)
            # CREATE USER ... IDENTIFIED BY RANDOM PASSWORD (user, host, password).
            candidates = [(row[0], row[2]) for row in rows if len(row) == 3 and row[0] == schema]
            need(len(candidates) == 1 and candidates[0][1], f"{schema}: missing generated credential")
            credentials[product] = candidates[0]
    for product in NAMES:
        if product != "iam" and (SQL / SCHEMAS[product] / "iam-roles.sql").exists():
            apply(nodes["iam"], product, "iam-roles.sql")
    if admin_hash is not None:
        need(re.fullmatch(r"\$argon2id\$[\w=/+,$-]+", admin_hash), "invalid fixture Argon2id hash")
        seeded = apply(nodes["account"], "account", "admin.sql",
              prefix=f"SET @acloud_admin_password_hash = '{admin_hash}';\n")
        ids = [row[2] for row in seeded if len(row)==3 and row[:2]==("initialized", "admin")]
        need(len(ids)==1 and re.fullmatch(r"u_[0-9a-f]{32}", ids[0]), "missing generated administrator ID")
        apply(nodes["iam"], "iam", "admin.sql", prefix=f"SET @acloud_admin_user_id = '{ids[0]}';\n")
    return credentials


def audit(nodes, credentials):
    owner_hits = denied_peer_reads = denied_peer_writes = 0
    node = nodes["iam"]
    need(all(peer is node for peer in nodes.values()), "expected one disposable MySQL server")
    databases = {row[0] for row in node.root("SHOW DATABASES;")}
    need(set(SCHEMAS.values()) <= databases, "not all four product schemas were initialized")
    representative = {"iam": "scoped_scope", "account": "scoped_user_login",
                      "dns": "acloud_dns_zone", "kubernetes": "kubernetes_cluster_directory"}
    for product, schema in SCHEMAS.items():
        tables = {row[0] for row in node.root(f"SHOW TABLES FROM `{schema}`;")}
        need(TABLES[product] <= tables, f"{schema}: required tables weren't initialized")
        forbidden = set().union(*(TABLES[n] for n in NAMES if n != product)) - TABLES[product]
        if product == "iam":
            forbidden -= {"scoped_user_login", "scoped_person_details"}  # projection has no passwords
            hashed = node.root(f"""SELECT COLUMN_NAME FROM information_schema.COLUMNS
                                  WHERE TABLE_SCHEMA='{schema}' AND LOWER(COLUMN_NAME) LIKE '%password%';""")
            need(not hashed, "IAM stores a credential column")
        need(not (tables & forbidden), f"{schema}: unexpected peer table")
        need(not node.root(f"""SELECT CONSTRAINT_NAME FROM information_schema.KEY_COLUMN_USAGE
                              WHERE TABLE_SCHEMA='{schema}' AND REFERENCED_TABLE_SCHEMA IS NOT NULL
                              AND REFERENCED_TABLE_SCHEMA<>'{schema}';"""), f"{schema}: cross-database reference")
        need(not node.root(f"SELECT ROUTINE_NAME FROM information_schema.ROUTINES WHERE ROUTINE_SCHEMA='{schema}';"),
             f"{schema}: routine installed")
        user, password = credentials[product]
        grants = node.connect(user, password, "SHOW GRANTS;")
        need(grants.returncode == 0 and f"`{schema}`." in grants.stdout, f"{schema}: missing local grant")
        for grant in grants.stdout.splitlines():
            need(("GRANT USAGE ON *.*" in grant or f" ON `{schema}`." in grant)
                 and "WITH GRANT OPTION" not in grant, f"{schema}: broad or peer grant")
        readable = representative[product]
        access = node.connect(user, password, f"SELECT 1 FROM `{schema}`.`{readable}` LIMIT 1;")
        need(access.returncode == 0, f"{schema}: expected local read rejected")
        owner_hits += 1
        for other, peer in SCHEMAS.items():
            if product == other:
                continue
            table = f"`{peer}`.`{representative[other]}`"
            cross_read = node.connect(user, password, f"SELECT 1 FROM {table} LIMIT 1;")
            need(cross_read.returncode and re.search(r"ERROR (1044|1142) ", cross_read.stderr),
                 f"{schema}: peer schema read was not explicitly denied")
            denied_peer_reads += 1
            # The false predicate guarantees no data changes even if a grant
            # accidentally permits the statement.
            cross_write = node.connect(user, password, f"DELETE FROM {table} WHERE 1=0;")
            need(cross_write.returncode and re.search(r"ERROR (1044|1142) ", cross_write.stderr),
                 f"{schema}: peer schema write was not explicitly denied")
            denied_peer_writes += 1
    records = nodes["iam"].root("SELECT role_id FROM `acloud-iam`.scoped_role_policy;")
    seeded_roles = {row[0] for row in records}
    need(set().union(*SEEDS.values()) <= seeded_roles, "product IAM role-to-policy seeds missing")
    return {"mysql_instances": 1, "schemas": len(nodes), "owner_reads": owner_hits,
            "peer_sql_reads_denied": denied_peer_reads, "peer_sql_writes_denied": denied_peer_writes,
            "distinct_product_role_links": len(seeded_roles)}


def main():
    cli = argparse.ArgumentParser(description=__doc__)
    cli.add_argument("--static", action="store_true")
    cli.add_argument("--mysqld", default=os.environ.get("ACLOUD_REVIEW_MYSQLD") or shutil.which("mysqld"))
    cli.add_argument("--mysql", default=os.environ.get("ACLOUD_REVIEW_MYSQL") or shutil.which("mysql"))
    cli.add_argument("--mysql-image", help="Use a disposable local Docker MySQL image")
    opts = cli.parse_args()
    check_sql()
    if opts.static:
        print("SQL ownership and routine checks passed (static only)")
        return
    if not opts.mysql_image and (not opts.mysql or not opts.mysqld):
        cli.error("install MySQL 8.4 client and server or set ACLOUD_REVIEW_MYSQL{,D}; --static does not require them")
    database = docker_servers(opts.mysql_image) if opts.mysql_image else servers(mysqld=opts.mysqld, mysql=opts.mysql)
    with database as nodes:
        print(json.dumps(audit(nodes, bootstrap(nodes)), sort_keys=True))


if __name__ == "__main__":
    main()
