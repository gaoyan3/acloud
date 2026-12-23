"""Start detached previews and verify all same-origin routes."""

from http.client import HTTPException
import os
from pathlib import Path
import socket
import subprocess as sp
import sys
import time
import urllib.request

LAB = Path(os.environ["LAB_DIR"])
WEB = int(os.environ["WEB_PORT"])
WATCH = int(os.environ["WATCH_PORT"])
HTTP = urllib.request.build_opener(urllib.request.ProxyHandler({}))


def supervise():
    while True:
        sp.run(
            [
                "kubectl",
                "-n",
                "acloud",
                "port-forward",
                "--address=0.0.0.0",
                "service/acloud-home-web",
                f"{WEB}:8090",
            ]
        )
        time.sleep(3)


def start(name, port, script, *args):
    pidfile = LAB / f"{name}-{port}.pid"
    if pidfile.exists():
        pid = int(pidfile.read_text())
        try:
            if str(script).encode() in Path(f"/proc/{pid}/cmdline").read_bytes().split(b"\0"):
                return
        except FileNotFoundError:
            pass
    with socket.socket() as sock:
        if sock.connect_ex(("127.0.0.1", port)) == 0:
            # Adopt the original lab's independently managed previews only.
            if os.environ["K3S_NAME"] == "acloud-k8s" and port == {"web": 3000, "watch": 6443}[name]:
                return
            sys.exit(f"Port {port} is occupied")
    with (LAB / f"{name}.log").open("a") as log:
        proc = sp.Popen(
            [sys.executable, "-B", str(script), *args],
            stdin=sp.DEVNULL,
            stdout=log,
            stderr=sp.STDOUT,
            start_new_session=True,
        )
    pidfile.write_text(str(proc.pid))


def check(port, route, marker=b""):
    url = f"http://127.0.0.1:{port}{route}"
    for _ in range(45):
        try:
            with HTTP.open(url, timeout=3) as response:
                if response.status == 200 and response.url == url and marker in response.read():
                    print("OK", url, flush=True)
                    return
        except (OSError, HTTPException):
            pass
        time.sleep(1)
    sys.exit(f"Check failed: {url}. See {LAB}/*.log")


if __name__ == "__main__":
    if "--forward" in sys.argv:
        supervise()
    here = Path(__file__).resolve()
    start("web", WEB, here, "--forward")
    start("watch", WATCH, here.with_name("watch.py"))
    for product in ("", "iam/", "account/", "dns/", "kubernetes/"):
        check(WEB, "/" + product, b"<html")
        if product != "iam/":
            check(WEB, f"/api/{product}health", b'"status":"ok"')
    check(WATCH, "/", b"acloud-home-web")
