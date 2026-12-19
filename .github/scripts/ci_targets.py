"""Select ACloud CI jobs from git path changes; keep release builds explicit."""
import argparse
import json
import os
import subprocess

SERVICES = {
    "acloud-dns-server": ("server/acloud-dns", "rust", ""),
    "acloud-dns-web": ("web/acloud-dns", "web", "/dns/"),
    "acloud-iam-api": ("server/acloud-iam/api", "rust", ""),
    "acloud-iam-policy": ("server/acloud-iam/policy", "rust", ""),
    "acloud-home-web": ("web/acloud-home", "web", "/"),
    "acloud-iam-web": ("web/acloud-iam", "web", "/iam/"),
    "acloud-kubernetes-web": ("web/acloud-kubernetes", "web", "/kubernetes/"),
    "acloud-account-web": ("web/acloud-account", "web", "/account/"),
}
RUST = set(name for name, (_, kind, _) in SERVICES.items() if kind == "rust")
WEB = set(SERVICES) - RUST
CORE = {"acloud-iam-api", "acloud-iam-policy", "acloud-dns-server"}


def changed(base, head, pull_request=False):
    # Disable rename detection: both old and new sides of a move are relevant.
    args = ["git", "diff", "--name-only", "--no-renames", "-z", f"{base}...{head}" if pull_request else base]
    if not pull_request:
        args.append(head)
    raw = subprocess.check_output([*args, "--"])
    return [os.fsdecode(p) for p in raw.split(b"\0") if p]


def plan(paths, force=False):
    if force:
        return set(SERVICES), set(SERVICES), True
    tests, images, full = set(), set(), False
    for path in paths:
        if path.startswith(("docs/", "deploy/", "benchmarks/console-policy/")) or path == ".gitignore" or path.casefold().endswith(".md"):
            continue
        if path in {".github/workflows/ci.yml", ".github/scripts/ci_targets.py", ".github/scripts/test_ci_targets.py"}:
            full = True
            continue
        if path.startswith(("tests/", "demo/", "review/")):
            full = True
            continue
        if path in {"Cargo.toml", "Cargo.lock", "rust-toolchain", "rust-toolchain.toml"} or path.startswith(".cargo/"):
            affected = RUST
        elif path.startswith("server/acloud-iam/core/"):
            affected = CORE
        elif path in {"tools/sql/10-iam.sql", "tools/sql/20-policy.sql", "tools/sql/30-kubernetes.sql", "tools/sql/40-dns.sql"}:
            affected = {"acloud-dns-server"} if path == "tools/sql/40-dns.sql" else CORE
        elif path == "tools/config/access-bootstrap.json":
            affected = CORE
        elif path.startswith("tools/"):
            full = True
            continue
        elif path == "web/packages/static-server.mjs":
            affected = {"acloud-iam-web", "acloud-kubernetes-web", "acloud-account-web", "acloud-dns-web"}
        elif path.startswith("web/packages/"):
            affected = WEB
        else:
            own = next((name for name, (prefix, _, _) in SERVICES.items() if path.startswith(prefix+"/")), None)
            affected = {own} if own else set(SERVICES)  # Unknown shared inputs fail safe.
            full |= own is None
        tests.update(affected)
        if not any(path.startswith(prefix+"/test/") for prefix, _, _ in SERVICES.values()):
            images.update(affected)
    return (set(SERVICES) if full else tests), images, full


def browser_smoke(paths, force=False):
    """Run IAM browser regressions on their code, harness, or workflow dependencies."""
    prefixes = ("web/acloud-home/", "web/acloud-iam/", "web/acloud-dns/", "web/acloud-account/", "web/acloud-kubernetes/", "web/packages/", "server/acloud-iam/",
                "server/acloud-dns/", "tools/", "tests/iam-browser/")
    files = {"Cargo.toml", "Cargo.lock", "rust-toolchain", "rust-toolchain.toml",
             ".github/workflows/ci.yml", ".github/scripts/ci_targets.py",
             # The disposable console fixture reads the inline action registry from this manifest.
             "deploy/k3s/server/acloud-iam-server.yaml",
             "tests/iam-browser-smoke.py", "tests/dns-self-roles-browser.cjs", "tests/account-system-roles-browser.cjs", "tests/iam-wildcard-role-local.py",
             "tests/workspace-canonical-entry-browser.cjs", "tests/four-service-console-local.py",
             "tests/four-service-isolation-local.py", "tests/test_four_mysql_harness.py",
             "tests/default-console-local.py", "tests/account-details-browser.cjs",
             "tests/group-members-paging-browser.cjs", "tests/home-compact-browser.cjs",
             "tests/account-person-fixture.cjs", "tests/console_split_fixture.py", "tests/httproute_fixture.py"}
    return force or any(
        p in files
        or p.startswith("deploy/k3s/httproute/")
        or (p.startswith("tests/iam-") and p.endswith("-browser.cjs") and p.count("/")==1)
        or (p.startswith(prefixes + (".cargo/",)) and not p.lower().endswith(".md"))
        for p in paths
    )


def matrix(names):
    return json.dumps({"include": [
        {"image": name, "dir": directory, "dockerfile": directory+"/Dockerfile", "kind": kind, "base": base}
        for name, (directory, kind, base) in SERVICES.items() if name in names
    ]}, separators=(",", ":"))


def main():
    p = argparse.ArgumentParser()
    p.add_argument("--base")
    p.add_argument("--head", default="HEAD")
    p.add_argument("--pr", action="store_true")
    p.add_argument("--full", action="store_true")
    p.add_argument("--github-output", help="GITHUB_OUTPUT path")
    p.add_argument("--latest-for", choices=SERVICES, help="Print false if after HEAD a newer commit affects this image")
    args = p.parse_args()
    if args.latest_for:
        # Check individual changes, not just a net diff: a revert also supersedes
        # an older in-flight image and must not be overwritten by it.
        paths = subprocess.check_output(["git", "log", "--first-parent", "--diff-merges=first-parent", "--format=", "--name-only", "--no-renames", "-z",
                                         f"{args.head}..{args.base}", "--"])
        history = [os.fsdecode(path).lstrip("\n") for path in paths.split(b"\0") if path.strip(b"\n")]
        newer = plan(history + changed(args.head, args.base))
        print("false" if args.latest_for in newer[1] else "true")
        return
    try:
        paths = [] if args.full else changed(args.base, args.head, args.pr)
        tests, images, full = plan(paths, args.full)
        browser = browser_smoke(paths, args.full)
    except (subprocess.CalledProcessError, TypeError):
        # Missing history (e.g. new/force-pushed ref) must never skip work.
        tests, images, full = plan([], True)
        browser = True
    out = {
        "tests": matrix(tests), "images": matrix(images),
        "has_tests": str(bool(tests) and not full).lower(), "has_images": str(bool(images)).lower(),
        "full_tests": str(full).lower(),
        "browser_smoke": str(browser).lower(),
        "test_names": ", ".join(sorted(tests)) or "(none)",
        "image_names": ", ".join(sorted(images)) or "(none)",
    }
    if args.github_output:
        with open(args.github_output, "a", encoding="utf8") as f:
            print(*(f"{k}={v}" for k, v in out.items()), sep="\n", file=f)
    else:
        print(json.dumps(out, indent=2))


if __name__ == "__main__":
    main()
