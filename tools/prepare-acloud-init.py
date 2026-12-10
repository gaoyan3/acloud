#!/usr/bin/env python3
"""Prepare local bootstrap SQL using current ACloud Kubernetes database credentials."""
import base64
import json
import os
from pathlib import Path
import re
import secrets
import shutil
import subprocess
import sys

PRODUCTS = ("iam", "account", "dns", "kubernetes")

def prepare():
    source = Path("tools/sql/acloud-init.sql")
    if not source.is_file():
        sys.exit("请先进入 acloud Git 仓库根目录")
    template = source.read_text(encoding="utf-8")
    if "acloud_missing_bootstrap_credentials" not in template:
        sys.exit("当前 SQL 模板版本不匹配")
    out = Path("acloud-bootstrap.local")
    targets = [out / "acloud-init.sql", out / "admin-login.txt"]
    if out.is_symlink() or any(p.exists() or p.is_symlink() for p in targets):
        sys.exit("本地文件已存在，不覆盖。先检查或移走原文件。")

    data = json.loads(subprocess.check_output([
        "kubectl", "-n", "acloud", "get", "secret",
        "acloud-lab-credentials", "-o", "json",
    ]))["data"]
    prefix = []
    for product in PRODUCTS:
        key = f"{product}-db-password"
        if key not in data:
            sys.exit(f"现有 Secret 缺少 {key}，未生成任何文件。")
        value = base64.b64decode(data[key], validate=True).decode("ascii")
        if not re.fullmatch(r"[!-~]+", value) or "'" in value or chr(92) in value:
            sys.exit(f"{key} 不符合现有 SQL 模板的字符要求，未生成任何文件。")
        prefix.append(f"SET @acloud_{product}_db_password = '{value}';\n")

    password = secrets.token_urlsafe(24)
    try:
        from argon2.low_level import Type, hash_secret
    except ImportError:
        if not shutil.which("cargo"):
            sys.exit("缺少 Argon2 和 cargo。可在临时 Python 虚拟环境安装 argon2-cffi 后再运行。")
        phc = subprocess.check_output(
            ["cargo", "run", "--quiet", "--locked", "-p", "acloud-iam-server", "--", "hash-password"],
            input=password + "\n", text=True, timeout=300,
        ).strip()
    else:
        phc = hash_secret(password.encode(), secrets.token_bytes(16), 2, 19456, 1, 32, Type.ID).decode()
    if not re.fullmatch(r"\$argon2id\$v=19\$m=19456,t=2,p=1\$[A-Za-z0-9+/]{22}\$[A-Za-z0-9+/]{43}", phc):
        sys.exit("管理员密码哈希格式不正确，未生成任何文件。")

    os.umask(0o077)
    out.mkdir(mode=0o700, exist_ok=True)
    created = []
    try:
        for path, content in (
            (targets[0], "".join(prefix) + f"SET @acloud_admin_password_hash = '{phc}';\n" + template),
            (targets[1], f"username=admin\npassword={password}\n"),
        ):
            with path.open("x", encoding="utf-8") as file:
                created.append(path)
                file.write(content)
    except OSError:
        for path in created:
            path.unlink(missing_ok=True)
        sys.exit("无法保存本地文件，未保留不完整的输出。")
    print("已生成 acloud-bootstrap.local/acloud-init.sql 和 admin-login.txt（未更改集群）。")

if __name__ == "__main__":
    try:
        prepare()
    except (ValueError, KeyError, OSError, subprocess.SubprocessError):
        sys.exit("无法读取当前集群凭据或计算哈希；未向数据库写入任何内容。")
