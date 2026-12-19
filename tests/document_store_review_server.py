#!/usr/bin/env python3
"""Independent loopback document store for the offline IAM review test only.

The review edge is deliberately not a production data-plane authorizer. This
process receives only fixture identities, documents and a temporary review token.
"""

import hmac
import http.client
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
from pathlib import Path
import re
import sys

PATH = re.compile(r"/documents/([0-9]{16})/([0-9a-f]{32})")
MAX_REPLY = 8192


def serve(port, config):
    rows = {(r["project"], r["id"]): r for r in config["documents"]}
    if len(rows) != len(config["documents"]):
        raise ValueError("ambiguous fixture ownership")
    identities = config["sessions"]
    revision_file = Path(config["revision_file"])
    review_port = int(config["review_port"])
    check_token = config["review_token"]
    protocol = config.get("protocol", "ordinary-review")
    if protocol not in ("ordinary-review", "restricted-doc-fixture-v1"):
        raise ValueError("unknown fixture protocol")
    restricted = protocol == "restricted-doc-fixture-v1"

    def authorize(identity, row):
        # Request parameters supply only a lookup key. ARN, scope, principal,
        # role and the revision floor all originate outside the client request.
        revision = int(revision_file.read_text(encoding="ascii"))
        if revision < 1:
            raise ValueError("invalid fixture revision")
        data = {"user": identity["user"], "active_role": identity.get("active_role"),
                "action": "docs:Get", "resources": [row["arn"]], "revision_floor": revision}
        if restricted:
            data["target"] = {name: row[name] for name in ("scope", "project", "bucket")}
        path = "/test/restricted-document-check" if restricted else "/v1/scoped/check"
        connection = http.client.HTTPConnection("127.0.0.1", review_port, timeout=2)
        try:
            connection.request("POST", path, json.dumps(data), {
                "Authorization": "Bearer " + check_token, "Content-Type": "application/json",
            })
            response = connection.getresponse()
            if response.status != 200:
                return 503
            raw = response.read(MAX_REPLY + 1)
        finally:
            connection.close()
        if len(raw) > MAX_REPLY:
            return 503
        view = json.loads(raw)
        if not isinstance(view, dict) or type(view.get("revision")) is not int:
            return 503
        role = (identity.get("active_role") or {}).get("role")
        if view["revision"] != revision or view.get("user") != identity["user"] or view.get("active_role") != role:
            return 503
        checks = view.get("checks")
        if not isinstance(checks, list) or len(checks) != 1 or not isinstance(checks[0], dict):
            return 503
        proof = checks[0]
        if proof.get("resource") != row["arn"]:
            return 503
        if proof.get("decision") in ("explicit_deny", "implicit_deny"):
            return 403
        exact = proof.get("scope") == row["scope"]
        if restricted:
            exact = exact and all(proof.get(k) == row[k] for k in ("project", "bucket"))
        return 200 if proof.get("decision") == "allow" and exact else 503

    class Handler(BaseHTTPRequestHandler):
        def log_message(self, *_):
            pass

        def respond(self, status, payload):
            raw = json.dumps(payload).encode()
            self.send_response(status)
            self.send_header("Content-Type", "application/json")
            self.send_header("Cache-Control", "no-store")
            self.send_header("Content-Length", str(len(raw)))
            self.end_headers()
            self.wfile.write(raw)

        def do_GET(self):
            authorization = self.headers.get_all("Authorization", [])
            identity = None
            if len(authorization) == 1:
                # Tokens are random, ASCII-only fixture credentials.
                candidate = authorization[0].encode("latin-1")
                identity = next((session for token, session in identities.items()
                                 if hmac.compare_digest(candidate, ("Bearer " + token).encode("ascii"))), None)
            if identity is None:
                self.respond(401, {"error": "unauthenticated"})
                return
            match = PATH.fullmatch(self.path)
            if not match:
                self.respond(404, {"error": "not found"})
                return
            row = rows.get(match.groups())
            if row is None:
                self.respond(403, {"error": "forbidden"})
                return
            try:
                status = authorize(identity, row)
            except (OSError, ValueError, http.client.HTTPException):
                status = 503
            if status == 200:
                self.respond(200, {"content": row["content"]})
            elif status == 403:
                self.respond(403, {"error": "forbidden"})
            else:
                self.respond(503, {"error": "authorization unavailable"})

    with ThreadingHTTPServer(("127.0.0.1", port), Handler) as server:
        if port == 0:
            print(server.server_port, flush=True)
        server.serve_forever()


if __name__ == "__main__":
    if len(sys.argv) != 3 or not 0 <= int(sys.argv[1]) <= 65535:
        sys.exit("usage: document_store_review_server.py PORT TEMP_FIXTURE_CONFIG")
    with Path(sys.argv[2]).open(encoding="utf-8") as source:
        serve(int(sys.argv[1]), json.load(source))
