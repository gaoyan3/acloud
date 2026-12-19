import subprocess
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch
from ci_targets import CORE, RUST, SERVICES, WEB, browser_smoke, changed, plan


class Targets(unittest.TestCase):
    def assert_images(self, paths, expected):
        self.assertEqual(plan(paths)[1], set(expected))

    def test_shared_http_access_log_rebuilds_all_rust_services(self):
        self.assert_images(["server/acloud-iam/core/src/http_access.rs"], RUST)

    def test_independent_web_and_backends(self):
        for name, (directory, _, _) in SERVICES.items():
            self.assert_images([directory+"/src/main"], {name})
        self.assert_images(["web/acloud-home/src/main.jsx", "server/acloud-iam/policy/src/main.rs"],
                           ["acloud-home-web", "acloud-iam-policy"])

    def test_shared_dependencies(self):
        self.assert_images(["server/acloud-iam/core/src/lib.rs"], CORE)
        self.assert_images(["Cargo.lock"], RUST)
        self.assert_images(["web/packages/console-shell/index.jsx"], WEB)
        self.assert_images(["web/packages/static-server.mjs"], ["acloud-iam-web", "acloud-kubernetes-web", "acloud-account-web", "acloud-dns-web"])
        self.assert_images([".dockerignore"], SERVICES)
        self.assertEqual(plan([".github/workflows/ci.yml"]), (set(SERVICES), set(), True))

    def test_operator_bootstrap_and_runtime_schema(self):
        self.assert_images(["tools/config/access-bootstrap.json"], CORE)
        self.assert_images(["tools/sql/10-iam.sql", "tools/sql/30-kubernetes.sql"], CORE)
        self.assert_images(["tools/sql/40-dns.sql"], ["acloud-dns-server"])
        self.assertEqual(plan(["tools/sql/70-dns-roles.sql", "tools/sql/00-database.sql"]), (set(SERVICES), set(), True))

    def test_docs_deploy_and_test_fixtures_do_not_publish(self):
        self.assertEqual(plan(["README.md", "docs/foo", "deploy/k3s/web/app.yaml"]), (set(), set(), False))
        self.assertEqual(plan(["tests/smoke.py"]), (set(SERVICES), set(), True))
        self.assertEqual(plan(["web/acloud-home/test/serve.test.mjs"]), ({"acloud-home-web"}, set(), False))
        self.assertEqual(plan([], force=True), (set(SERVICES), set(SERVICES), True))

    def test_retired_server_is_not_a_build_or_release_target(self):
        self.assertNotIn("acloud-iam-server", SERVICES)
        for paths, force in ((["Cargo.lock"], False), ([], True)):
            tests, images, _ = plan(paths, force)
            self.assertNotIn("acloud-iam-server", tests | images)
            self.assertIn("acloud-iam-api", images)

    def test_browser_scope_does_not_change_image_selection(self):
        for path in [".github/workflows/ci.yml", "tests/iam-browser-smoke.py", "tests/iam-browser/package-lock.json",
                     "tests/iam-save-refresh-browser.cjs", "tests/iam-create-owner-account-browser.cjs",
                     "tests/iam-user-detail-table-browser.cjs", "tests/iam-entitlements-tabs-browser.cjs", "tests/iam-user-detail-relations-browser.cjs", "tests/iam-wildcard-role-browser.cjs", "tests/iam-group-wildcard-browser.cjs", "tests/iam-wildcard-role-local.py",
                     "tests/four-service-console-local.py", "web/acloud-iam/src/scoped.jsx", "web/acloud-kubernetes/src/App.jsx",
                     "web/packages/console-shell/index.jsx", "server/acloud-iam/core/src/lib.rs",
                     "tools/sql/10-iam.sql"]:
            self.assertTrue(browser_smoke([path]), path)
        for path in ["docs/iam.md",
                     "tests/unrelated-browser.cjs", "deploy/k3s/web/acloud-iam-web.yaml"]:
            self.assertFalse(browser_smoke([path]), path)
        self.assertTrue(browser_smoke([], force=True))
        self.assert_images(["tests/iam-browser-smoke.py", ".github/workflows/ci.yml"], [])
        self.assert_images(["web/acloud-iam/src/scoped.jsx", ".github/workflows/ci.yml"], ["acloud-iam-web"])

    def test_iam_browser_case_changes_run_suite_without_publishing(self):
        for path in ("tests/iam-grant-audit-filter-browser.cjs",
                     "tests/iam-role-policy-preview-browser.cjs",
                     "tests/iam-future-regression-browser.cjs",
                     "tests/workspace-canonical-entry-browser.cjs",
                     "tests/dns-self-roles-browser.cjs"):
            self.assertTrue(browser_smoke([path]), path)
            self.assert_images([path], [])
        self.assertFalse(browser_smoke(["tests/iam-fixtures/helper-browser.cjs"]))
        self.assertTrue(browser_smoke(["web/acloud-dns/src/main.jsx"]))
        self.assert_images(["web/acloud-dns/src/main.jsx"], ["acloud-dns-web"])

    def test_opt_in_console_benchmark_does_not_trigger_release_jobs(self):
        paths = ["benchmarks/console-policy/run.py", "benchmarks/console-policy/README.md"]
        self.assertEqual(plan(paths), (set(), set(), False))
        self.assertFalse(browser_smoke(paths))

    def test_registry_manifest_selects_browser_without_images(self):
        registry = "deploy/k3s/server/acloud-iam-server.yaml"
        self.assertTrue(browser_smoke([registry]))
        self.assertEqual(plan([registry]), (set(), set(), False))
        self.assertFalse(browser_smoke(["deploy/k3s/server/acloud-iam-policy.yaml"]))

    def test_account_role_directory_triggers_browser(self):
        self.assertTrue(browser_smoke(["web/acloud-account/src/Administrators.jsx"]))
        self.assertTrue(browser_smoke(["tests/account-system-roles-browser.cjs"]))
        self.assertFalse(browser_smoke(["web/acloud-account/README.md"]))

    def test_account_details_regression_inputs_trigger_browser(self):
        for path in ("web/acloud-home/src/main.jsx", "tests/account-details-browser.cjs",
                     "tests/account-person-fixture.cjs", "tests/default-console-local.py", "tests/console_split_fixture.py",
                     "tests/httproute_fixture.py", "deploy/k3s/httproute/acloud-account.yaml"):
            self.assertTrue(browser_smoke([path]), path)
        self.assert_images(["tests/account-details-browser.cjs", "tests/default-console-local.py"], [])
        for case in ("tests/group-members-paging-browser.cjs", "tests/home-compact-browser.cjs"):
            self.assertTrue(browser_smoke([case]), case)
            self.assert_images([case], [])

    def test_real_git_ranges_and_post_build_race(self):
        script = str(Path(__file__).with_name("ci_targets.py").resolve())
        with tempfile.TemporaryDirectory() as d:
            subprocess.run(["git","init","-q",d],check=True)
            def git(*args):
                return subprocess.check_output(["git","-C",d,*args],text=True).strip()
            git("config","user.name","CI Test")
            git("config","user.email","ci@example.test")
            git("commit","-qm","base","--allow-empty")
            base=git("rev-parse","HEAD")
            old="web/acloud-home/file with spaces.js"
            new="web/acloud-iam/file with spaces.js"
            for f in [old,new]:
                (Path(d)/f).parent.mkdir(parents=True,exist_ok=True)
            (Path(d)/old).write_text("x")
            git("add",".")
            git("commit","-qm","add")
            publish=git("rev-parse","HEAD")
            git("mv",old,new)
            git("commit","-qm","move")
            head=git("rev-parse","HEAD")
            with patch("subprocess.check_output", side_effect=lambda cmd, **kwargs: original(cmd,cwd=d,**kwargs)):
                self.assertEqual(set(changed(publish, head)), {old,new})
                self.assertEqual(changed(base, head, True), [new])
            cmd=["python3",script,"--head",publish,"--base",head,"--latest-for"]
            self.assertEqual(subprocess.check_output(cmd+["acloud-home-web"],cwd=d,text=True).strip(),"false")
            self.assertEqual(subprocess.check_output(cmd+["acloud-kubernetes-web"],cwd=d,text=True).strip(),"true")


original = subprocess.check_output
if __name__ == "__main__":
    unittest.main()
