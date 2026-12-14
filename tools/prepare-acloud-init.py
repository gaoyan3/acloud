#!/usr/bin/env python3
"""Prepare a private SQL bundle for a verified empty identity database, offline."""
import argparse
import json
import os
from pathlib import Path
import re
import secrets
import stat
import subprocess

from build_fresh_bootstrap import PRODUCTS, render_sql


def prepare(root, database_inputs, out, hasher):
    fd = os.open(database_inputs, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    with os.fdopen(fd, encoding="utf-8") as stream:
        info = os.fstat(stream.fileno())
        if not stat.S_ISREG(info.st_mode) or info.st_uid != os.geteuid() or stat.S_IMODE(info.st_mode) & 0o077:
            raise ValueError("expected a private local input file owned by the operator")
        payload = stream.read(65537)
        if len(payload) > 65536:
            raise ValueError("database input file is too large")
        source = json.loads(payload)
    values = {}
    for product in PRODUCTS:
        key = product+"-db-password"
        value = source.get(key) if isinstance(source, dict) else None
        if not isinstance(value, str) or not re.fullmatch(r"[!-~]+", value) or "'" in value or chr(92) in value:
            raise ValueError("invalid database input format")
        values[key] = value
    if out.exists() or out.is_symlink():
        raise FileExistsError("output directory already exists")
    initial = secrets.token_urlsafe(24)
    phc = subprocess.check_output([str(hasher), "hash-password"], input=initial+"\n", text=True, stderr=subprocess.DEVNULL, timeout=30).strip()
    if not re.fullmatch(r"\$argon2id\$v=19\$m=19456,t=2,p=1\$[A-Za-z0-9+/]{22}\$[A-Za-z0-9+/]{43}", phc):
        raise ValueError("administrator hash output is invalid")
    sql = render_sql(root, values, phc)
    out.mkdir(mode=0o700)
    files = []
    try:
        for name, item in (("acloud-init.sql",sql),("admin-login.txt","admin\n"+initial+"\n")):
            destination = out/name
            with os.fdopen(os.open(destination, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600),
                           "w", encoding="utf-8") as stream:
                files.append(destination)
                stream.write(item)
    except OSError:
        for file in files:
            file.unlink(missing_ok=True)
        out.rmdir()
        raise


def main():
    root = Path(__file__).resolve().parents[1]
    cli = argparse.ArgumentParser(description=__doc__)
    cli.add_argument("--database-inputs", type=Path, required=True, help="private local JSON inputs")
    cli.add_argument("--output", type=Path, default=root/"acloud-bootstrap.local")
    cli.add_argument("--hasher", type=Path, default=root/"target/debug/acloud-iam-api")
    args = cli.parse_args()
    try:
        prepare(root,args.database_inputs,args.output,args.hasher.resolve())
    except (OSError, ValueError, subprocess.SubprocessError):
        cli.exit(1, "未生成初始化文件：请检查本地输入权限、格式和哈希程序；不会连接数据库或集群。\n")
    print("已生成本地初始化文件；未修改数据库或集群。")


if __name__ == "__main__":
    main()
