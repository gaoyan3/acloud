"""Bootstrap an empty lab once, or verify and reuse its existing MySQL volume."""

import json
import os
import shutil
from pathlib import Path
import subprocess as sp
import sys
import time

import yaml

BASE = Path(__file__).resolve().parents[1]
LAB = Path(os.environ["LAB_DIR"])
PRIVATE = LAB / "private"
MARKER = LAB / "database.json"
NODE = os.environ["K3S_NAME"]
SECRET = "secret/acloud-lab-credentials"
MYSQL = "statefulset/acloud-mysql"
CLAIM = "pvc/data-acloud-mysql-0"
MANIFESTS = sorted((BASE / "server").glob("acloud-*.yaml")) + sorted(
    (BASE / "web").glob("acloud-*.yaml")
)
MANIFESTS.remove(BASE / "server/acloud-mysql.yaml")


def kubectl(*args, data=None):
    return sp.check_output(["kubectl", "-n", "acloud", *args], input=data, text=True).strip()


def uid(resource):
    return kubectl("get", resource, "--ignore-not-found", "-o", "jsonpath={.metadata.uid}")


def rollout(resource):
    print(kubectl("rollout", "status", resource, "--timeout=300s"), flush=True)


def apply(doc):
    # Never store credentials in a last-applied annotation or a command argument.
    if doc["kind"] == "Secret":
        with (LAB / "secret.log").open("w") as log:
            sp.run(
                ["kubectl", "-n", "acloud", "create", "-f", "-"],
                text=True,
                input=yaml.safe_dump(doc),
                stdout=log,
                stderr=log,
                check=True,
            )
    else:
        print(kubectl("apply", "-f", "-", data=yaml.safe_dump(doc)), flush=True)


def render(path, tag):
    for doc in yaml.safe_load_all(path.read_text()):
        if not doc:
            continue
        if doc["kind"] in ("StatefulSet", "Deployment"):
            for c in doc["spec"]["template"]["spec"]["containers"]:
                image = c["image"].split("/")[-1]
                c["imagePullPolicy"] = "Never"
                if image.startswith(("mysql:", "caddy:")):
                    c["image"] = image
                elif path.parent.name == "web":
                    c["image"] = f"{path.stem}:{tag}"
                    if path.stem == "acloud-home-web":
                        c["env"] = [v for v in c["env"] if v["name"] != "PORTAL_COOKIE_DOMAIN"]
                else:
                    c["command"] = ["/usr/local/bin/" + image.split(":")[0]]
                    c["image"] = f"acloud-services:{tag}"
        yield doc


def mysql(sql):
    with (LAB / "mysql-error.log").open("a") as log:
        return sp.check_output(
            [
                "kubectl",
                "-n",
                "acloud",
                "exec",
                "-i",
                "acloud-mysql-0",
                "--",
                "sh",
                "-ec",
                'export MYSQL_PWD="$MYSQL_ROOT_PASSWORD"; exec mysql --default-character-set=utf8mb4 -uroot -BN',
            ],
            text=True,
            input=sql,
            stderr=log,
        ).strip()


def remember(state):
    tmp = MARKER.with_suffix(".tmp")
    tmp.write_text(json.dumps(state) + "\n")
    tmp.replace(MARKER)


def ensure_image(image):
    if sp.run(
        ["docker", "exec", NODE, "crictl", "inspecti", image], stdout=sp.DEVNULL, stderr=sp.DEVNULL
    ).returncode:
        if sp.run(
            ["docker", "image", "inspect", image], stdout=sp.DEVNULL, stderr=sp.DEVNULL
        ).returncode:
            sp.check_call(["docker", "pull", image])
        sp.check_call(["k8s-import", image])


def build():
    for tool in (
        "make",
        "gcc",
        "pkg-config",
        "apt-get",
        "dpkg-deb",
        "xz",
        "node",
        "npm",
        "git",
        "/usr/bin/curl",
    ):
        if not shutil.which(tool):
            sys.exit(f"Missing build dependency: {tool}")
    rev = sp.check_output(["git", "rev-parse", "--short", "HEAD"], text=True).strip()
    tag = f"{rev}-{int(time.time())}"
    print(f"Building {tag}, see {LAB}/build.log", flush=True)
    with (LAB / "build.log").open("w") as log:
        sp.check_call(
            [BASE / "lab/build.sh"], env=dict(os.environ, TAG=tag), stdout=log, stderr=sp.STDOUT
        )
    return tag


def database():
    state = {"secret": uid(SECRET), "volume": uid(CLAIM)}
    existing = bool(uid(MYSQL))
    fresh = not any(state.values()) and not existing
    if MARKER.exists() and json.loads(MARKER.read_text()) != state:
        sys.exit("MySQL PVC or Secret changed. Check storage and credentials before recovery.")
    if fresh:
        if PRIVATE.exists() or (NODE == "acloud-k8s" and Path("/workspace/stack/private").exists()):
            sys.exit("Found previous bootstrap files without a database. Check original storage.")
        tag = build()
        sp.check_call(
            [
                sys.executable,
                "tools/build_fresh_bootstrap.py",
                "--hasher",
                LAB / "target/release/acloud-iam-api",
                "--output",
                PRIVATE,
            ]
        )
        for doc in render(PRIVATE / "acloud-mysql.ready.yaml", tag):
            apply(doc)
    elif not (existing and all(state.values())):
        sys.exit("Incomplete database resources. Refusing to replace credentials or storage.")
    else:
        tag = None
    rollout(MYSQL)
    # Immediately after a Docker restart the API can still report yesterday's Ready state.
    # Retry only a read-only probe. Never repeat an interrupted seed.
    deadline = time.monotonic() + 240
    while True:
        try:
            if mysql("SELECT 1") == "1":
                break
        except sp.CalledProcessError:
            pass
        if time.monotonic() >= deadline:
            sys.exit(f"MySQL unavailable. See {LAB}/mysql-error.log")
        time.sleep(3)
    rollout(MYSQL)
    identity = {"secret": uid(SECRET), "volume": uid(CLAIM)}
    if not all(identity.values()) or (not fresh and identity != state):
        sys.exit("Unstable MySQL identity. Stopping.")
    if fresh:
        remember(identity)
        if (
            mysql("SELECT COUNT(*) FROM information_schema.schemata WHERE schema_name LIKE 'acloud-%'")
            != "0"
        ):
            sys.exit("Refusing to seed existing schemas.")
        if "acloud_initialized" not in mysql((PRIVATE / "acloud-init.sql").read_text()).splitlines():
            sys.exit("Missing bootstrap success marker.")
    counts = mysql(
        "SELECT table_schema, COUNT(*) FROM information_schema.tables "
        "WHERE table_schema LIKE 'acloud-%' GROUP BY table_schema"
    )
    tables = dict(line.split() for line in counts.splitlines())
    for schema, minimum in {"account": 4, "dns": 5, "iam": 50, "kubernetes": 7}.items():
        if int(tables.get("acloud-" + schema, 0)) < minimum:
            sys.exit(f"Incomplete {schema} schema. Automatic reseeding disabled.")
    if int(mysql("SELECT revision FROM `acloud-iam`.scoped_revision WHERE id=1") or 0) < 1:
        sys.exit("Missing IAM revision.")
    remember(identity)
    print("Verified MySQL schemas", tables, flush=True)
    return tag


def main():
    for image in ("mysql:8.4", "caddy:2-alpine"):
        ensure_image(image)
    tag = database()
    resources = [
        "statefulset/" + p.stem if p.stem == "acloud-iam-policy" else "deployment/" + p.stem
        for p in MANIFESTS
    ]
    if not tag and ("--rebuild" in sys.argv or not all(uid(r) for r in resources)):
        tag = build()
    if tag:
        for path in MANIFESTS:
            for doc in render(path, tag):
                apply(doc)
    for resource in resources:
        rollout(resource)
    # A service port-forward can keep serving the old Pod during its termination grace period.
    # Wait until that Pod has gone before probing the new portal.
    for _ in range(90):
        pods = json.loads(kubectl("get", "pods", "-l", "app=acloud-home-web", "-o", "json"))["items"]
        if pods and not any(p["metadata"].get("deletionTimestamp") for p in pods):
            break
        time.sleep(2)
    else:
        sys.exit("Portal replacement still in progress")
    print(kubectl("apply", "-f", str(BASE / "lab/access.yaml")))


if __name__ == "__main__":
    main()
