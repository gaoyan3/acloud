import base64
import datetime
import html
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
import os
import ssl
import subprocess
import threading
import time
import urllib.request

import ssh_help

page = None


def kubectl(*args):
    return subprocess.check_output(["kubectl", "-n", "acloud", *args], timeout=12, text=True).strip()


def table(title, labels, rows):
    def cells(tag, row):
        return "".join(f"<{tag}>{html.escape(str(x))}</{tag}>" for x in row)

    return (
        f"<h2>{title}</h2><div><table><thead><tr>"
        + cells("th", labels.split())
        + "</tr></thead><tbody>"
        + "".join("<tr>" + cells("td", r) + "</tr>" for r in rows)
        + "</tbody></table></div>"
    )


def refresh():
    global page
    renew = 0
    while True:
        try:
            if time.monotonic() >= renew:
                ca = base64.b64decode(
                    kubectl(
                        "config",
                        "view",
                        "--minify",
                        "--raw",
                        "-o",
                        "jsonpath={.clusters[0].cluster.certificate-authority-data}",
                    )
                ).decode()
                ctx = ssl.create_default_context(cadata=ca)
                token = kubectl("create", "token", "acloud-observer", "--duration=1h")
                renew = time.monotonic() + 2700

            def items(kind):
                prefix = "/apis/apps/v1" if kind == "deployments" else "/api/v1"
                req = urllib.request.Request(
                    "https://127.0.0.1:"
                    + os.environ["K3S_PORT"]
                    + prefix
                    + "/namespaces/acloud/"
                    + kind,
                    headers={"Authorization": "Bearer " + token},
                )
                with urllib.request.urlopen(req, context=ctx, timeout=4) as r:
                    return json.load(r)["items"]

            def name(o):
                return o["metadata"]["name"]

            pods = []
            for p in items("pods"):
                s = p["status"]
                cs = s.get("containerStatuses", [])
                phase = next(
                    (c["state"]["waiting"]["reason"] for c in cs if "waiting" in c["state"]),
                    s.get("phase", "–"),
                )
                if p["metadata"].get("deletionTimestamp"):
                    phase = "Terminating"
                pods.append(
                    [
                        name(p),
                        phase,
                        str(sum(c["ready"] for c in cs)) + "/" + str(len(p["spec"]["containers"])),
                        sum(c["restartCount"] for c in cs),
                    ]
                )
            body = table("Pod", "名称 状态 就绪 重启", pods)
            body += table(
                "Deployment",
                "名称 可用 期望 镜像",
                [
                    [
                        name(d),
                        d["status"].get("availableReplicas", 0),
                        d["spec"]["replicas"],
                        d["spec"]["template"]["spec"]["containers"][0]["image"],
                    ]
                    for d in items("deployments")
                ],
            )
            body += table(
                "Service",
                "名称 类型 集群地址 端口",
                [
                    [
                        name(s),
                        s["spec"]["type"],
                        s["spec"].get("clusterIP", "–"),
                        ", ".join(str(p["port"]) for p in s["spec"]["ports"]),
                    ]
                    for s in items("services")
                ],
            )

            def stamp(e):
                return e.get("lastTimestamp") or e.get("eventTime") or e["metadata"]["creationTimestamp"]

            body += table(
                "最近事件",
                "时间(UTC) 对象 类型 原因",
                [
                    [stamp(e)[11:19], e["involvedObject"].get("name", "–"), e["type"], e["reason"]]
                    for e in sorted(items("events"), key=stamp, reverse=True)[:20]
                ],
            )
            page = (
                time.monotonic(),
                datetime.datetime.now(datetime.timezone.utc).strftime("%H:%M:%S UTC"),
                body,
            )
        except Exception as err:
            print(type(err).__name__, flush=True)
            renew = 0
        time.sleep(5)


class Handler(BaseHTTPRequestHandler):
    def do_GET(self):
        if self.path.split("?")[0] == "/ssh" and ssh_help.ENV_ID:
            data = ssh_help.page()
            self.send_response(200)
            self.send_header("Content-Type", "text/html; charset=utf-8")
            self.send_header("Cache-Control", "no-store")
            self.send_header("Content-Security-Policy", "default-src 'none'; style-src 'unsafe-inline'")
            self.send_header("Content-Length", str(len(data)))
            self.end_headers()
            self.wfile.write(data)
            return
        if self.path.split("?")[0] != "/":
            self.send_error(404)
            return
        snapshot = page
        fresh = snapshot and time.monotonic() - snapshot[0] < 20
        when, body = snapshot[1:] if fresh else ("正在重新连接…", "")
        data = (
            """<!doctype html><html lang="zh"><meta charset=utf-8><meta name=viewport content="width=device-width,initial-scale=1"><meta http-equiv=refresh content=5><title>ACloud · K3s</title>
        <style>body{font:15px system-ui;background:#f3f6fa;color:#193351;margin:36px auto;padding:0 5%;max-width:1060px}h1{letter-spacing:-1px;margin:12px 0}h2{font-size:17px;margin:28px 0 10px}b{color:#00765f}div{overflow:auto;border-radius:12px;border:1px solid #dbe4ee;background:white}table{border-collapse:collapse;width:100%;white-space:nowrap;text-align:left}th,td{padding:12px 16px;border-bottom:1px solid #edf1f6}th{background:#e6edf7;color:#496481;font-size:13px}td{font:14px monospace}p{color:#486380}</style>
        <b>ACLOUD　/　K3s</b>"""
            + (
                '<a style="float:right;color:#1357b6" href="/ssh">SSH 连接与指纹 →</a>'
                if ssh_help.ENV_ID
                else ""
            )
            + """<h1>集群观察</h1><p>命名空间 acloud　·　只读　·　每 5 秒刷新　·　"""
            + when
            + "</p>"
            + body
            + "</html>"
        ).encode()
        self.send_response(200 if fresh else 503)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.send_header("Content-Security-Policy", "default-src 'none'; style-src 'unsafe-inline'")
        self.send_header("Cache-Control", "no-store")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def log_message(self, *args):
        pass


threading.Thread(target=refresh, daemon=True).start()
ThreadingHTTPServer(("0.0.0.0", int(os.environ["WATCH_PORT"])), Handler).serve_forever()
