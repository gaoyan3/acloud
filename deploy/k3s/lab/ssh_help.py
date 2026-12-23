import html
import os
import re
import subprocess

ENV_ID = os.getenv("ACLOUD_SSH_ENV_ID", "")
if not re.fullmatch(r"ccarenv_b64_[a-zA-Z0-9_-]+", ENV_ID) or not os.access(
    "/run/codex-ssh/host_key.pub", os.R_OK
):
    ENV_ID = ""
COMMAND = (
    "/usr/bin/ssh -F /dev/null -o KexAlgorithms=curve25519-sha256 "
    "-o HostKeyAlgorithms=ssh-ed25519 -o Ciphers=aes128-ctr "
    "-o MACs=hmac-sha2-256 -o IPQoS=none -o ServerAliveInterval=30 "
    "-o ServerAliveCountMax=3 -o 'ProxyCommand=codex tcp-tunnel --environment-id %n --port 22' "
    "agent@" + ENV_ID
)


def page():
    fingerprint = subprocess.check_output(
        ["ssh-keygen", "-lf", "/run/codex-ssh/host_key.pub", "-E", "sha256"], text=True, timeout=3
    ).split()[1]
    return f"""<!doctype html><html lang="zh"><meta charset=utf-8>
<meta name=viewport content="width=device-width,initial-scale=1">
<title>ACloud · SSH 连接</title>
<style>body{{margin:42px auto;max-width:820px;padding:0 6%;font:16px/1.65 system-ui;color:#193351;background:#f3f6fa}}a{{color:#1357b6}}h2{{font-size:19px;margin-top:30px}}pre{{white-space:pre-wrap;overflow-wrap:anywhere;background:#132b46;color:#eef5ff;padding:18px;border-radius:12px;font:14px/1.7 monospace;user-select:all}}code{{overflow-wrap:anywhere;color:#075c50}}</style>
<a href="/">← 集群观察</a><h1>从 Mac 连接 SSH</h1>
<p>在本地终端运行。需要已登录的 Codex CLI。此页适用于当前云实例，重启后请刷新核对指纹。</p>
<h2>当前 ED25519 主机指纹</h2><code>{html.escape(fingerprint)}</code>
<h2>直接连接</h2><pre>{html.escape(COMMAND)}</pre>
<h2>以后只输入 acloudssh</h2>
<p>将下面这一行加入 Mac 的 <code>~/.zshrc</code>，保存后新开终端，运行 <code>acloudssh</code>。</p>
<pre>acloudssh() {{ {html.escape(COMMAND)} "$@"; }}</pre>
<h2>断线排查</h2>
<p>若出现主机密钥变化警告，先在可信的云端终端执行下方命令独立核对。指纹不一致时请停止连接。</p>
<pre>ssh-keygen -lf /run/codex-ssh/host_key.pub -E sha256</pre>
<p>仅在确认主机已更换且新指纹匹配时，才在 Mac 上清理该主机旧记录并重连。</p>
<pre>ssh-keygen -R {ENV_ID.lower()}</pre></html>""".encode()
