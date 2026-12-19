"""Run IAM browser regressions against a disposable four-schema fixture."""
import argparse
from contextlib import contextmanager
from http.client import HTTPConnection
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from importlib.util import module_from_spec, spec_from_file_location
import json
import mimetypes
import os
from pathlib import Path
import secrets
import shutil
import subprocess
import tempfile
import threading
from urllib.parse import unquote, urlsplit

ROOT = Path(__file__).resolve().parent.parent
SPEC = spec_from_file_location("console", Path(__file__).with_name("four-service-console-local.py"))
console = module_from_spec(SPEC)
SPEC.loader.exec_module(console)
fixture = console.fixture
BROWSER_PACKAGE = ROOT / "tests/iam-browser"
CASES = ("iam-create-owner-account-browser.cjs", "iam-save-refresh-browser.cjs", "iam-user-detail-table-browser.cjs",
         "iam-entitlements-tabs-browser.cjs", "iam-user-detail-relations-browser.cjs", "iam-wildcard-role-browser.cjs", "iam-group-wildcard-browser.cjs",
         "iam-role-picker-scope-browser.cjs", "iam-retired-check-browser.cjs", "iam-grant-audit-filter-browser.cjs", "iam-restricted-grant-details-browser.cjs",
         "iam-role-policy-preview-browser.cjs", "iam-group-policy-preview-browser.cjs",
         "iam-role-policy-history-browser.cjs", "iam-account-group-edit-browser.cjs", "iam-system-grant-options-browser.cjs")


@contextmanager
def browser_origin(dist, ports, dns_dist=None, account_dist=None, kube_dist=None):
    """Replay console routing on loopback; never forward to a client-supplied host."""
    class Handler(BaseHTTPRequestHandler):
        def log_message(self, *_):
            pass

        def handle_request(self):
            path = unquote(urlsplit(self.path).path)
            headers = []
            if path.startswith("/api/"):
                service = next((service for service in ("account", "dns", "kubernetes")
                                if path.startswith(f"/api/{service}/")), "iam")
                target = ports[service]
                request_headers = {
                    name: self.headers[name] for name in ("Cookie", "Content-Type", "X-ACloud-Intent")
                    if name in self.headers
                }
                if "Origin" in self.headers:
                    request_headers["Origin"] = (
                        f"http://127.0.0.1:{target}" if self.headers["Origin"] == origin else self.headers["Origin"]
                    )
                body = self.rfile.read(int(self.headers.get("Content-Length", "0")))
                connection = HTTPConnection("127.0.0.1", target, timeout=15)
                try:
                    connection.request(self.command, self.path, body=body, headers=request_headers)
                    response = connection.getresponse()
                    code = response.status
                    headers = [(k, v) for k, v in response.getheaders()
                               if k.lower() in ("content-type", "set-cookie", "location")]
                    payload = response.read()
                finally:
                    connection.close()
            elif self.command == "GET" and (prefix_root := next(
                ((prefix, root) for prefix, root in (("/iam/", dist), ("/dns/", dns_dist), ("/account/", account_dist), ("/kubernetes/", kube_dist))
                 if root is not None and path.startswith(prefix)), None
            )):
                prefix, root = prefix_root
                relative = path.removeprefix(prefix)
                asset = (root / relative).resolve()
                if not asset.is_relative_to(root):
                    self.send_error(404)
                    return
                if not relative.startswith("assets/"):
                    asset = root / "index.html"
                if not asset.is_file():
                    self.send_error(404)
                    return
                code, payload = 200, asset.read_bytes()
                headers.append(("Content-Type", mimetypes.guess_type(asset)[0] or "application/octet-stream"))
            else:
                self.send_error(404)
                return
            self.send_response(code)
            for name, value in headers:
                self.send_header(name, value)
            self.send_header("Content-Length", str(len(payload)))
            self.end_headers()
            try:
                self.wfile.write(payload)
            except (BrokenPipeError, ConnectionResetError):
                pass

        do_GET = do_POST = handle_request

    with ThreadingHTTPServer(("127.0.0.1", 0), Handler) as proxy:
        origin = f"http://127.0.0.1:{proxy.server_port}"
        thread = threading.Thread(target=proxy.serve_forever, daemon=True)
        thread.start()
        try:
            yield origin
        finally:
            proxy.shutdown()
            thread.join()


def run():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--bin-dir", type=Path, required=True)
    parser.add_argument("--out", type=Path, required=True)
    parser.add_argument("--dist", type=Path, default=ROOT / "web/acloud-iam/dist")
    parser.add_argument("--dns-dist", type=Path, help="Built DNS Web for the cross-product role test")
    parser.add_argument("--account-dist", type=Path, help="Built Account Web for system role management tests")
    parser.add_argument("--kube-dist", type=Path, help="Built Kubernetes Web for workspace navigation tests")
    parser.add_argument("--mysql-image", help="Run one disposable MySQL container")
    args = parser.parse_args()
    dist = args.dist.resolve()
    dns_dist = args.dns_dist.resolve() if args.dns_dist else None
    if dns_dist and not (dns_dist / "index.html").is_file():
        parser.error("build DNS Web with --base=/dns/ first")
    account_dist = args.account_dist.resolve() if args.account_dist else None
    if account_dist and not (account_dist / "index.html").is_file():
        parser.error("build Account Web with --base=/account/ first")
    kube_dist = args.kube_dist.resolve() if args.kube_dist else None
    if kube_dist and not (kube_dist / "index.html").is_file():
        parser.error("build Kubernetes Web with --base=/kubernetes/ first")
    binaries = args.bin_dir.resolve()
    out = args.out.resolve()
    dependency = Path(os.environ.get("PLAYWRIGHT_MODULE", ROOT / "tests/iam-browser/node_modules/playwright-core"))
    if not (dist / "index.html").is_file():
        parser.error("build IAM Web with --base=/iam/ first")
    if not (dependency / "package.json").is_file():
        parser.error("install tests/iam-browser dependencies with npm ci")
    for name in ("acloud-iam-api", "acloud-iam-policy", "acloud-dns-server"):
        if not os.access(binaries / name, os.X_OK):
            parser.error(f"build {name} first")
    if args.mysql_image:
        database = fixture.docker_servers(args.mysql_image)
    else:
        mysqld = shutil.which("mysqld")
        mysql = shutil.which("mysql")
        if not (mysqld and mysql):
            parser.error("install MySQL 8.4 or pass --mysql-image")
        database = fixture.servers(mysqld=mysqld, mysql=mysql)
    out.mkdir(parents=True, exist_ok=True)
    password = secrets.token_urlsafe(24)
    passed = []
    environment = {k: v for k, v in os.environ.items() if not k.startswith("ACLOUD_")}
    with tempfile.TemporaryDirectory(prefix="acloud-chromium-") as temp:
        # The locked npm package carries Chromium. No separate browser CDN fetch.
        environment["TMPDIR"] = temp
        if not environment.get("CHROMIUM_EXECUTABLE"):
            launch = "import c from '@sparticuz/chromium'; console.log(await c.executablePath());"
            environment["CHROMIUM_EXECUTABLE"] = subprocess.check_output(
                ["node", "--input-type=module", "-e", launch], cwd=BROWSER_PACKAGE,
                env=environment, text=True, timeout=60,
            ).strip()
        environment["PLAYWRIGHT_MODULE"] = str(dependency.resolve())
        with database as nodes:
            credentials = fixture.bootstrap(nodes, admin_hash=fixture.fixture_argon2id(password))
            with console.serve(binaries, nodes, credentials, out, fixture_password=password) as (ports, _):
                with browser_origin(dist, ports, dns_dist, account_dist, kube_dist) as origin:
                    environment.update(ACLOUD_SCOPE_UI=origin, ACLOUD_CONSOLE_BROWSER_PASSWORD=password,
                                       ACLOUD_SCOPE_POLICY_LOG=str(out / "policy.log"))
                    environment["ACLOUD_TEST_ACCOUNT_WEB"] = "1" if account_dist else "0"
                    cases = CASES + ("inline-resource-names-browser.cjs",)
                    cases += (("dns-self-roles-browser.cjs",) if dns_dist else ())
                    cases += (("account-system-roles-browser.cjs",) if account_dist else ())
                    cases += (("workspace-canonical-entry-browser.cjs",) if kube_dist and dns_dist else ())
                    for case in cases:
                        print(f"Running {case}", flush=True)
                        subprocess.run(["node", str(ROOT / "tests" / case)], check=True, env=environment, timeout=120)
                        passed.append(case)
    (out / "browser-summary.json").write_text(json.dumps({"passed": passed}, indent=2) + "\n")


if __name__ == "__main__":
    run()
