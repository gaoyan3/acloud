"""Check runner isolation and cleanup without needing Docker for the unit tests."""
from importlib.machinery import SourceFileLoader
from pathlib import Path
import subprocess
import re
import stat
import tempfile
from subprocess import CompletedProcess
import unittest
from unittest.mock import patch

fixture = SourceFileLoader("four_mysql_harness", str(
    Path(__file__).with_name("four-service-isolation-local.py")
)).load_module()


class FourMysqlHarnessTest(unittest.TestCase):
    def setUp(self):
        self.containers = {}
        self.cleaned = []
        self.connections = []

    def run_command(self, args, **kwargs):
        assert args[:3] == ["/fake/docker", "-H", "unix:///var/run/docker.sock"]
        if args[3] == "run":
            name = args[args.index("--name") + 1]
            assert args[args.index("--publish") + 1] == "127.0.0.1::3306"
            assert kwargs["env"]["MYSQL_ROOT_PASSWORD"] not in args
            assert "DOCKER_HOST" not in kwargs["env"]
            self.containers[name] = len(self.containers) + 21000
        elif args[3] == "rm":
            self.cleaned.append(args[-1])
        else:
            raise AssertionError(args)
        return CompletedProcess(args, 0)

    def query(self, args, sql, *, password):
        assert args[:4] == ["/fake/docker", "-H", "unix:///var/run/docker.sock", "exec"]
        name = args[7]
        assert name in self.containers and password not in args
        self.connections.append((name, args[-1], sql))
        return CompletedProcess(args, 0, stdout=f"{name}\n" if "@@server_uuid" in sql else "1\n", stderr="")

    def check_endpoint(self, args, **kwargs):
        assert args[:4] == ["/fake/docker", "-H", "unix:///var/run/docker.sock", "port"]
        return f"127.0.0.1:{self.containers[args[-2]]}\n"

    def test_single_loopback_server_and_cleanup(self):
        with patch.object(fixture.shutil, "which", return_value="/fake/docker"), \
             patch.object(fixture.subprocess, "run", side_effect=self.run_command), \
             patch.object(fixture.subprocess, "check_output", side_effect=self.check_endpoint), \
             patch.object(fixture, "run_mysql", side_effect=self.query), \
             patch.dict(fixture.os.environ, {"DOCKER_HOST": "tcp://outside.invalid:2375"}):
            with fixture.docker_servers("mysql:8.4") as nodes:
                self.assertEqual(tuple(nodes), fixture.NAMES)
                self.assertEqual(len({node.uuid for node in nodes.values()}), 1)
                self.assertEqual(len({node.port for node in nodes.values()}), 1)
                self.assertFalse(self.cleaned)
        self.assertEqual(self.cleaned, list(reversed(self.containers)))
        self.assertEqual(len(self.connections), 2)

    def test_nonloopback_endpoint_fails_and_cleans(self):
        with patch.object(fixture.shutil, "which", return_value="/fake/docker"), \
             patch.object(fixture.subprocess, "run", side_effect=self.run_command), \
             patch.object(fixture.subprocess, "check_output", return_value="0.0.0.0:21000"), \
             self.assertRaisesRegex(AssertionError, "loopback"):
            with fixture.docker_servers("mysql:8.4"):
                self.fail("must not use a non-loopback endpoint")
        self.assertEqual(self.cleaned, list(self.containers))


class SharedSchemaAuditTest(unittest.TestCase):
    class TestNode:
        def __init__(self, permit_peer_write=False):
            self.permit_peer_write = permit_peer_write
            self.queries = []

        def root(self, sql, *, extra=()):
            if sql == "SHOW DATABASES;":
                return [(name,) for name in fixture.SCHEMAS.values()]
            if sql.startswith("SHOW TABLES"):
                product = sql.split("`")[1].removeprefix("acloud-")
                return [(name,) for name in fixture.TABLES[product]]
            if sql.startswith("SELECT role_id"):
                return [(name,) for names in fixture.SEEDS.values() for name in names]
            if "information_schema" in sql:
                return []
            raise AssertionError(sql)

        def connect(self, user, password, sql):
            self.queries.append((user, sql))
            if sql == "SHOW GRANTS;":
                return CompletedProcess(["mysql"], 0, f"GRANT SELECT ON `{user}`.* TO `{user}`@'%'", "")
            schema = sql.split("`")[1]
            if schema == user or (self.permit_peer_write and sql.startswith("DELETE")):
                return CompletedProcess(["mysql"], 0, "", "")
            return CompletedProcess(["mysql"], 1, "", "ERROR 1142 (42000): command denied")

    def audit(self, node):
        credentials = {name: (schema, "test-only") for name, schema in fixture.SCHEMAS.items()}
        return fixture.audit(dict.fromkeys(fixture.NAMES, node), credentials)

    def test_twelve_cross_schema_reads_and_writes(self):
        node = self.TestNode()
        result = self.audit(node)
        self.assertEqual(result["mysql_instances"], 1)
        self.assertEqual(result["schemas"], 4)
        self.assertEqual(result["owner_reads"], 4)
        self.assertEqual(result["peer_sql_reads_denied"], 12)
        self.assertEqual(result["peer_sql_writes_denied"], 12)
        self.assertTrue(all(sql.endswith(" WHERE 1=0;") for _, sql in node.queries if sql.startswith("DELETE")))

    def test_detects_unintended_cross_schema_write_grant(self):
        with self.assertRaisesRegex(AssertionError, "peer schema write"):
            self.audit(self.TestNode(permit_peer_write=True))


class PolicyPublicationBarrierTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        from importlib.util import module_from_spec, spec_from_file_location
        spec = spec_from_file_location("fixture_console", Path(__file__).with_name("four-service-console-local.py"))
        cls.console = module_from_spec(spec)
        spec.loader.exec_module(cls.console)

    def test_ignores_ready_but_stale_revision(self):
        responses = [
            (503, None, {}),
            (200, {"mode": "scoped-policy", "revision": 9}, {}),
            (200, {"mode": "scoped-policy", "revision": 10}, {}),
        ]
        with patch.object(self.console, "request", side_effect=responses) as query, \
             patch.object(self.console.time, "sleep"):
            self.console.wait_policy_revision(21000, 10)
            self.assertEqual(query.call_count, 3)
            self.assertTrue(all(call.args == (21000, "/ready") and not call.kwargs
                                for call in query.call_args_list))

    def test_wrong_revision_and_timeout_never_pass(self):
        with patch.object(self.console, "request", return_value=(
            200, {"mode": "scoped-policy", "revision": 11}, {}
        )), self.assertRaisesRegex(AssertionError, "unexpected Policy revision"):
            self.console.wait_policy_revision(21000, 10)
        with patch.object(self.console, "request", return_value=(503, None, {})), \
             self.assertRaisesRegex(AssertionError, "did not activate revision"):
            self.console.wait_policy_revision(21000, 10, timeout=0)


class ComposeFixtureSafetyTest(unittest.TestCase):
    def test_rejects_preexisting_databases_and_wrong_marker(self):
        marker = "acloud_fixture_" + "a" * 16
        system = [("information_schema",), ("mysql",), ("performance_schema",), ("sys",)]
        cases = [
            (system + [(marker,)], True),
            (system + [(marker,), ("acloud-iam",)], False),
            (system + [("acloud_fixture_" + "b" * 16,)], False),
        ]
        from unittest.mock import Mock
        for databases, ok in cases:
            with self.subTest(databases=databases):
                node = Mock()
                node.root.side_effect = [[("8.4.13",)], databases]
                if ok:
                    fixture.assert_clean_compose_server(node, marker)
                else:
                    with self.assertRaisesRegex(AssertionError, "not a clean"):
                        fixture.assert_clean_compose_server(node, marker)
                # Safety checks themselves may issue only read-only statements.
                self.assertEqual([call.args[0] for call in node.root.call_args_list],
                                 ["SELECT VERSION();", "SHOW DATABASES;"])

    def test_docker_entrypoint_propagates_failure_and_cleans_its_project(self):
        import json
        import os
        import tempfile
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp)
            command_log = path / "docker.log"
            stub = path / "docker"
            stub.write_text("""#!/usr/bin/env python3
import json, os, sys
args=sys.argv[1:]
if args[:2] == ["context","inspect"]:
    print(os.environ["MOCK_CONTEXT_ENDPOINT"])
    sys.exit(0)
if args == ["compose","version"]:
    sys.exit(0)
if args == ["--host","unix:///fixture/docker.sock","info"]:
    assert not os.environ.get("DOCKER_CONTEXT") and not os.environ.get("DOCKER_HOST")
    sys.exit(0)
assert not os.environ.get("DOCKER_CONTEXT") and not os.environ.get("DOCKER_HOST")
with open(os.environ["MOCK_DOCKER_LOG"], "a") as log:
    log.write(json.dumps([args, bool(os.environ.get("ACLOUD_FIXTURE_PASSWORD")),
                          os.environ.get("ACLOUD_FIXTURE_MARKER", "")])+"\\n")
sys.exit(19 if "up" in args else 0)
""")
            stub.chmod(0o700)
            result = subprocess.run(["bash", str(fixture.ROOT/"demo/test-four-databases.sh")],
                                    env={**os.environ, "DOCKER_HOST": "unix:///fixture/docker.sock", "DOCKER_CONTEXT": "",
                                         "PATH": f"{tmp}{os.pathsep}{os.environ['PATH']}",
                                         "MOCK_DOCKER_LOG": str(command_log)}, capture_output=True)
            self.assertEqual(result.returncode, 19, result.stderr.decode())
            up, down = map(json.loads, command_log.read_text().splitlines())
            self.assertEqual(up[0][:7], down[0][:7])
            self.assertEqual(up[0][:2], ["--host", "unix:///fixture/docker.sock"])
            self.assertRegex(up[0][4], r"^acloud-four-[a-f0-9]{16}$")
            self.assertEqual(up[0][-2:], ["--exit-code-from", "integration"])
            self.assertEqual(down[0][-3:], ["down", "--volumes", "--remove-orphans"])
            self.assertTrue(up[1] and down[1])
            self.assertEqual(up[2], down[2])
            self.assertRegex(up[2], r"^acloud_fixture_[a-f0-9]{16}$")

            # A local DOCKER_HOST must not mask an explicitly selected remote context.
            command_log.unlink()
            rejected = subprocess.run(["bash", str(fixture.ROOT/"demo/test-four-databases.sh")],
                                      env={**os.environ, "DOCKER_HOST": "unix:///fixture/docker.sock",
                                           "DOCKER_CONTEXT": "remote",
                                           "MOCK_CONTEXT_ENDPOINT": "ssh://fixture-remote",
                                           "PATH": f"{tmp}{os.pathsep}{os.environ['PATH']}",
                                           "MOCK_DOCKER_LOG": str(command_log)}, capture_output=True)
            self.assertEqual(rejected.returncode, 2, rejected.stderr.decode())
            self.assertIn(b"not a remote engine", rejected.stderr)
            self.assertFalse(command_log.exists(), "remote context must not run up or down")

            # The inverse combination follows the explicit local context, not the remote host.
            local = subprocess.run(["bash", str(fixture.ROOT/"demo/test-four-databases.sh")],
                                   env={**os.environ, "DOCKER_HOST": "ssh://fixture-remote",
                                        "DOCKER_CONTEXT": "desktop-linux",
                                        "MOCK_CONTEXT_ENDPOINT": "unix:///fixture/docker.sock",
                                        "PATH": f"{tmp}{os.pathsep}{os.environ['PATH']}",
                                        "MOCK_DOCKER_LOG": str(command_log)}, capture_output=True)
            self.assertEqual(local.returncode, 19, local.stderr.decode())
            for record in map(json.loads, command_log.read_text().splitlines()):
                self.assertEqual(record[0][:2], ["--host", "unix:///fixture/docker.sock"])



class FailureEvidenceTest(unittest.TestCase):
    setUpClass = classmethod(PolicyPublicationBarrierTest.setUpClass.__func__)

    def test_logs_redacted_and_bounded(self):
        import io
        import tempfile
        with tempfile.TemporaryDirectory() as tmp:
            out = Path(tmp)
            (out / "policy.log").write_text("old log\n" * 1000 + "token secret-token\n" + "revision failed\n")
            readout = io.StringIO()
            self.console.emit_failure_evidence(out, ("iam", "policy"), ["secret-token"], stream=readout)
            rendered = readout.getvalue()
            self.assertIn("policy log", rendered)
            self.assertNotIn("iam log", rendered)
            self.assertNotIn("secret-token", rendered)
            self.assertIn("[redacted]", rendered)
            self.assertTrue(rendered.endswith("revision failed\n"))
            self.assertLessEqual(len(rendered.splitlines()), 31)


BOOTSTRAP_ROOT = Path(__file__).resolve().parents[1]
bootstrap = SourceFileLoader("fresh_bootstrap", str(
    BOOTSTRAP_ROOT / "tools/build_fresh_bootstrap.py"
)).load_module()


class FreshBootstrapTest(unittest.TestCase):
    def test_existing_inputs_offline_and_private(self):
        import json
        import sys
        from unittest.mock import patch as mock_patch
        with mock_patch.dict(sys.modules, {"build_fresh_bootstrap": bootstrap}):
            prepare = SourceFileLoader("offline_prepare", str(
                BOOTSTRAP_ROOT / "tools/prepare-acloud-init.py"
            )).load_module()
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            inputs = root / "inputs.json"
            inputs.write_text(json.dumps({product+"-db-password": "synthetic-"+product
                                         for product in bootstrap.PRODUCTS}))
            hash_value = "$argon2id$v=19$m=19456,t=2,p=1$" + "a" * 22 + "$" + "b" * 43
            out = root/"private"
            inputs.chmod(0o644)
            with mock_patch.object(prepare.subprocess, "check_output", return_value=hash_value+"\n") as hasher:
                with self.assertRaises(ValueError):
                    prepare.prepare(BOOTSTRAP_ROOT,inputs,out,Path("/unused/hasher"))
                hasher.assert_not_called()
                inputs.chmod(0o600)
                prepare.prepare(BOOTSTRAP_ROOT,inputs,out,Path("/unused/hasher"))
                self.assertEqual(hasher.call_args.args[0],["/unused/hasher","hash-password"])
                self.assertEqual(hasher.call_count,1)
                with self.assertRaises(FileExistsError):
                    prepare.prepare(BOOTSTRAP_ROOT,inputs,out,Path("/unused/hasher"))
            self.assertEqual(stat.S_IMODE(out.stat().st_mode),0o700)
            self.assertEqual({stat.S_IMODE(x.stat().st_mode) for x in out.iterdir()},{0o600})
            sql=(out/"acloud-init.sql").read_text()
            self.assertTrue(sql.endswith(bootstrap.render_sql_source(BOOTSTRAP_ROOT)))
            self.assertIn(hash_value,sql)
            self.assertNotIn("REPLACE_",sql)

    def test_matched_private_no_placeholder_artifacts(self):
        hash_value = "$argon2id$v=19$m=19456,t=2,p=1$" + "a" * 22 + "$" + "b" * 43
        with tempfile.TemporaryDirectory() as tmp, patch.object(
            bootstrap.subprocess, "check_output", return_value=hash_value + "\n"
        ) as hash_cmd:
            bundle = Path(tmp) / "out"
            bootstrap.build(BOOTSTRAP_ROOT, bundle, Path("/unused/acloud-iam-api"))
            sql = (bundle / "acloud-init.sql").read_text()
            manifest = (bundle / "acloud-mysql.ready.yaml").read_text()
            password = (bundle / "admin-login.txt").read_text().split("password=", 1)[1].strip()
            self.assertNotIn(password, sql)
            self.assertNotIn(password, manifest)
            self.assertEqual(hash_cmd.call_args.kwargs["input"], password + "\n")
            self.assertIn(hash_value, sql)
            self.assertNotIn("install_requires_empty_acloud_namespaces", sql)
            self.assertIn("acloud_already_initialized", sql)
            self.assertIn("acloud_initialized", sql)
            self.assertNotIn("REPLACE_", sql + manifest)
            keys = dict(re.findall(r'^  ([a-z-]+): "([0-9a-f]{64})"$', manifest, re.M))
            self.assertEqual(len(keys), 14)
            self.assertEqual(len(set(keys.values())), 14)
            self.assertFalse((BOOTSTRAP_ROOT / "tools/sql/acloud-init.sql").exists())
            source = bootstrap.render_sql_source(BOOTSTRAP_ROOT)
            self.assertTrue(sql.endswith(source))
            self.assertNotIn(hash_value, source)
            for product in ("iam", "account", "dns", "kubernetes"):
                value = keys[product+"-db-password"]
                self.assertIn(f"SET @acloud_{product}_db_password = '{value}';", sql)
                self.assertNotIn(value, source)
            self.assertEqual(stat.S_IMODE(bundle.stat().st_mode), 0o700)
            for path in bundle.iterdir():
                self.assertEqual(stat.S_IMODE(path.stat().st_mode), 0o600)
            snapshot = {p.name: p.read_bytes() for p in bundle.iterdir()}
            with self.assertRaises(FileExistsError):
                bootstrap.build(BOOTSTRAP_ROOT, bundle, Path("/unused/acloud-iam-api"))
            self.assertEqual(snapshot, {p.name: p.read_bytes() for p in bundle.iterdir()})
