"""Loopback-only HTTP fixture for ACloud's Gateway routing rules (not a controller)."""

import contextlib
import http.client
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from threading import Thread
from urllib.parse import urlsplit

import yaml


@contextlib.contextmanager
def local_gateway(root: Path, backends: dict[str, int]):
    routes = {}
    for manifest in root.glob("*.yaml"):
        spec = yaml.safe_load(manifest.read_text())["spec"]
        routes.update((name, spec["rules"]) for name in spec["hostnames"])

    class Handler(BaseHTTPRequestHandler):
        def log_message(self, *args):
            pass

        def forward(self):
            host = self.headers["Host"].rsplit(":", 1)[0]
            parsed = urlsplit(self.path)
            path = parsed.path
            target = path + ("?" + parsed.query if parsed.query else "")
            for rule in routes.get(host, []):
                if "matches" in rule and not any(
                    path == match["path"]["value"] if match["path"]["type"] == "Exact"
                    else path == match["path"]["value"].rstrip("/") or path.startswith(match["path"]["value"].rstrip("/") + "/")
                    for match in rule["matches"]
                ):
                    continue
                filters = rule.get("filters", [])
                assert len(filters) <= 1
                if filters:
                    filter_ = filters[0]
                    query = "?" + parsed.query if parsed.query else ""
                    if filter_["type"] == "RequestRedirect":
                        redirect = filter_["requestRedirect"]
                        self.send_response(redirect["statusCode"])
                        self.send_header("Location", redirect["path"]["replaceFullPath"] + query)
                        self.end_headers()
                        return
                    assert filter_["type"] == "URLRewrite"
                    target = filter_["urlRewrite"]["path"]["replaceFullPath"] + query
                with contextlib.closing(http.client.HTTPConnection("127.0.0.1", backends[rule["backendRefs"][0]["name"]], timeout=10)) as con:
                    n = int(self.headers.get("Content-Length", "0"))
                    con.request(self.command, target, body=self.rfile.read(n) if n else None,
                                headers={k: v for k, v in self.headers.items() if k.lower() != "connection"})
                    res = con.getresponse()
                    self.send_response(res.status)
                    for key, value in res.getheaders():
                        if key.lower() not in {"connection", "transfer-encoding"}:
                            self.send_header(key, value)
                    self.end_headers()
                    if self.command != "HEAD":
                        self.wfile.write(res.read())
                    return
            self.send_error(404)

        do_GET = do_POST = do_HEAD = do_PATCH = do_DELETE = forward

    with ThreadingHTTPServer(("127.0.0.1", 0), Handler) as server:
        worker = Thread(target=server.serve_forever, daemon=True)
        worker.start()
        try:
            yield server.server_port
        finally:
            server.shutdown()
            worker.join()
