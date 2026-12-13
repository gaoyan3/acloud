> 历史测试目录：仅用于旧独立 IAM 服务的回归，不是发布或部署入口。当前控制台请用 [本地联调](../../docs/local.md)。

# ACloud 多账号控制台：一个身份，一次登录

这是可选模式。现有双 YAML 不启用目录，旧的单账号登录和已有策略数据保持原样。多账号只切换控制台操作的授权账号，不修改 Policy 请求格式，也不签发云服务临时凭证。

## 配置

1. 每个需要接入的账号有自己的控制面与数据面。至少使用独立 MySQL schema、独立策略同步 lineage（`POLICY_CLUSTER_ID`）、独立 Policy SQLite 和不同的控制面凭据。可以复用一个 MySQL 实例；不要把同一控制面挂到两个账号名下。控制面和 BFF 都要升级到支持 `x-acloud-expected-authority` 的版本。
2. 以 [directory.example.json](directory.example.json) 为例写入自己的目录，并将其只读挂进 BFF，在 BFF 设置 `PORTAL_DIRECTORY_FILE` 指向绝对路径。账号 ID 可自由设定为字母小写、数字、连字符或下划线，显示名可以是任意业务名称。没有 Dev/Prod 预设。为每个人仅分配所需账号及 `admin` 或 `read_only` 权限。同一身份的所有账号写在同一条 people 记录。
3. 用 Secret 给 BFF 注入每个账号的控制面凭据；仅使用 SSO 时才需要独立的 broker 凭据。示例文件不含可用凭据。生产入口用 HTTPS（可以由入口网关终止，进程间沿用隔离的内网传输）。BFF 不信任浏览器提供的角色、账号 header 或 IdP 头。目录是此版本的管理配置，权限改动请替换配置并重启 BFF；重启会清除旧会话。不是在线账号管理 API。

## 用户名和密码登录，不接 SSO

1. 将 [示例目录](directory.example.json) 中每个账号的地址、lineage、凭据变量和项目换成你的配置。没有 SSO 时，删除顶层 `broker`，并删除用户的 `sso_subject`。
2. 为每个人生成不同的 Argon2id 密码哈希。用新版 Server 二进制的内置命令生成，不把明文放在命令参数、YAML 或 Git 中：

   ```sh
   python3 -c 'from getpass import getpass; print(getpass("个人密码："))' | ./target/debug/acloud-iam-server hash-password
   ```

   此命令只输出哈希。密码至少 16 UTF-8 字节，可用密码管理器生成。以目录中该用户的 `password_hash` 保存完整输出（JSON 字符串），例如把 `sso_subject` 换成 `"password_hash": "此处粘贴完整 Argon2id 哈希"`。目录文件同控制面凭据一样限制读取。原来的 `PORTAL_PASSWORD` 不能登录命名目录，避免共享管理员口令绕过账号授权。
3. 在 Server 的工作负载挂载目录文件，并设置 `PORTAL_DIRECTORY_FILE`。更新 Server 和 Web 到支持密码登录的同一版本。通过配置的 `public_origin` 登录，用户名是 `people[].id`，不是账号或项目名。生产用内网 HTTPS 入口，代理应保留浏览器 Host；入口之后 Web → Server → 控制面仍可走 HTTP。不要把当前浏览器的纯 HTTP IP 地址配置成生产入口。

更新密码或分配权限需要替换目录并重启 Server；当前没有在线改密页面，也不会自动创建账号的控制面。

## 对接你的 OIDC / 企业 SSO

BFF 不内置身份提供商。把同站 `/auth/login` 路由到你的登录适配器，由适配器使用成熟 OIDC 客户端完成登录并验证 issuer、audience、签名、有效期、state 和 nonce 等。之后适配器以自己的独立凭据，在私有网络调用 BFF 的接口：

```http
POST /internal/sso/exchange
Authorization: Bearer <broker credential>
Content-Type: application/json
```

```json
{"issuer":"https://idp.example.internal","subject":"verified-idp-subject"}
```

只接受目录预先注册且匹配同一 issuer 的 subject。适配器必须把成功响应的 `Set-Cookie` 转回**这次完成登录的浏览器**，在同一个公网域名下返回管理台，不能把 cookie 或适配器凭据写入日志、URL 或 JavaScript。公开 Web 不代理 `/internal/`；生产 NetworkPolicy 只额外放行指定的适配器到 BFF。退出登录清除本地管理台会话，不修改 IdP 全局登录状态。会话目前属单 BFF 进程，未做多副本会话共享。

## 没接 SSO 时本地验证

仅显式设置 `PORTAL_DIRECTORY_HTTP_LAB=1` 时支持预置的个人测试登录密钥。HTTP 仅允许 loopback 公共地址。生成随机 32 字节密钥并编码为无 padding 的 Base64URL；在用户条目保存原始编码文本的 SHA-256 十六进制值到 `login_key_sha256`，输入原始密钥登录，别提交原始密钥或把它当弱密码使用。本地可不配置 broker；生产命名模式支持个人密码或 SSO，但不接受本地测试密钥。

右上角展示登录人、当前账号和角色。通过选择器切换会保留个人登录身份；每个标签页的 URL 带自己的账号。后端拒绝未授权账号、只读账号的写入和不带账号的管理接口；每个账号的上游还校验预期 lineage。

## 验收

```sh
cargo build --locked -p acloud-iam-server
python3 tests/account-switch-e2e.py target/debug/acloud-iam-server
```

测试用真实 Rust BFF 和三个独立控制面替身，覆盖同一会话切换、只读写入拒绝、未授权账号、错误 lineage、SSO 交换与退出。设置 `ACLOUD_ACCOUNT_WEB_DIR` 为已构建的 Web 目录后，可同时测试真实 Node 代理和 Chromium 两个标签页；需要 `playwright-core`（或 `PLAYWRIGHT_MODULE`）以及已安装的 Chromium（或 `CHROMIUM_EXECUTABLE`）。

## Select an account and a project in the console

Add optional `accounts[].projects` entries with `id` and `name`. Project IDs only need to be unique within the account. Account administrators see all of that account's projects. Give everyone else explicit project visibility with `people[].projects`, a map from account ID to a list of project IDs. A person can have a project assignment without an account-level role; that lets them open the project overview but does not grant access to the account's policies, identities or write APIs. Changes to the directory take effect when restarting the console server.

The top bar has separate account and project selectors; the URL preserves both IDs per tab. Choose **账号工作区** to return to account-level IAM. A project link does not fall back to account data if access is denied. When no projects are visible, account-only behavior is unchanged.

This release provides project navigation and server-checked access to the project overview. Projects are not yet synchronized to edge nodes and cannot scope IAM policies or resource grants. Account-level routes remain explicitly separate. No database migration and no separate service deployment per project are required for console navigation.
