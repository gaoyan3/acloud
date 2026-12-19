# ACloud DNS 解析记录管理

这版是**数据库目录**，不是权威 DNS 或递归解析器。控制台保存的记录不会发布、不会响应 DNS 查询，也不会调用云厂商、修改 CoreDNS 或影响现有解析。

## 使用

1. 在首页进入「DNS 解析」，选择有 DNS 权限的账号或项目。每个域名只属于一个范围。
2. 添加域名，例如 `demo.internal`。可编辑说明；域名标识创建后不改名。删除域名之前必须先清空记录。
3. 进入域名添加、查看、编辑、删除记录。支持 `A`、`AAAA`、`CNAME`、`TXT`、`MX`、`NS`。主机名可用 `@`、相对名或首段通配符，如 `*.dev`。记录保存 TTL，MX 额外保存优先级。
4. 同一主机名下，CNAME 不能与其他记录共存，也不能设置在根域。相同主机与类型的多条记录使用同一 TTL。并发编辑使用旧版本会返回 409，需要刷新再改。

## 权限

[手动初始化访问控制](access-bootstrap.md)可导入 DNS 只读、DNS 记录维护和 DNS 管理员。新角色不会自动授权。

## 部署结构

- `server/acloud-dns`：独立 Rust HTTP 服务，集群内 Service `acloud-dns-server:8095`。使用同一个 MySQL 数据库，启动时只读检查 `acloud_dns_*` 表。
- `web/acloud-dns`：独立 React / Arco 前端，外部入口 `https://dns.acloud.example.test/`。复用 ACloud 登录，业务 API 由 Home Web 转发。在生产条件下应为 DNS 数据库账号授予所需最小权限；仓库 K3s 示例沿用现有实验库连接和 Secret，未新增凭据。
- 每个 DNS 请求通过 IAM 会话校验目标范围。数据库写提交前校验 IAM 版本；域名持有不可复用的范围数字 ID，删除后用同英文名新建的账号不会继承旧 DNS 数据。销毁范围前应先清空 DNS 域名；已失去范围的残留数据保留在库中，不自动转给新账号。
- 合并并发布相关镜像后，应用 `deploy/k3s/server/acloud-dns-server.yaml`、`deploy/k3s/server/acloud-iam-server.yaml` 和更新的 Home/IAM/Kubernetes/Account Web、DNS Web 以及 `deploy/k3s/httproute/acloud-dns.yaml`。控制台域名需要单独指向现有 Gateway；这是为了打开控制台，不会发布控制台里的记录。

## 本地复现

构建后端和 Web 后，运行 `ACLOUD_TEST_PRODUCT_DOMAINS=1 ACLOUD_TEST_DNS=1 python3 tests/default-console-local.py target/debug/acloud-iam-api /tmp/acloud-dns-shots`。测试用临时 MySQL、现有 IAM、独立 DNS 后端和 Chromium，覆盖界面增删改查、账号隔离、记录冲突、并发版本和重启持久化。

## 列表分页

`GET /api/dns/zones` 和 `GET /api/dns/zones/{zone}/records` 保留原 `scope` 与可选
`role`，另支持 `limit`（默认 12、范围 1–100）、`after`（上一页的 `next_after`）、
`q`（域名／备注，或主机名／记录类型／记录值）。记录列表可附加 `type`。服务端执行搜索
和 Policy 检查，仅返回最多 `limit` 条可见记录。响应包含 `items` 和 `next_after`（末页为
`null`）；记录页在有权查看域名时另返回 `zone_name`。没有全集计数，不会返回隐藏行的游标。

域名按不可修改的规范名称排序，记录按不可修改的记录 ID 排序；游标不是操作权限凭证，
每次翻页会重新鉴权。新数据插入到游标之前时，刷新第一页可见。新库的 `tools/sql/acloud-dns/ddl.sql` 已包含 `(zone_id,id)` 索引；服务启动不会执行 DDL。

DNS 的账号／项目选择器只在打开时请求 `GET /api/dns/scopes`。可按名称、英文名或 ID
搜索，`limit` 默认 12、范围 1–100，`cursor` 取上一页的 `next_cursor`；不会发送
隐藏范围、隐藏数量或全量选项。选中角色时范围固定在当前账号，并重新通过 IAM 目录和 DNS
`ListZones` 权限检查。界面以 `GET /api/dns/profile` 读取当前或默认范围，
不下载账号清单。旧客户端仍可调用不带 `compact` 的兼容接口。部署时请一起更新 IAM API、
DNS Server 和 DNS Web。

### 列表授权与分页

域名列表以当前账号或项目为集合，解析记录列表以当前域名为集合。每次分页请求一次 IAM Policy，先确认集合访问权，再把可证明的资源级拒绝转换为 ID 排除条件，在数据库分页之前应用。返回条数不会增加 Policy 请求数。未能确定授权的资源也不会返回，包括切换角色后才出现的条件不确定。域名标题可见性仍独立判定；新增、修改、删除继续针对具体资源鉴权。

如果现有拒绝条件可能命中集合，但无法安全转换成查询条件（例如只命中部分子资源的通配符），列表拒绝返回数据，不会退回逐行鉴权，也不会忽略拒绝规则。此时可用明确的资源 ARN 表达拒绝，或改用适用于整个域名、项目或账号的规则。

浏览器回归会逐一打开并取消域名、记录的新增／编辑／删除弹窗，验证不发 API 请求。在统一授权模式（`ACLOUD_TEST_UNIFIED=1`）下，只读用户仍可打开编辑弹窗，实际保存才返回 403，数据库的描述和版本保持不变。

显式账号或项目的入口会在同一个 Policy 请求中分别检查 DNS 导航与 IAM 元数据权限；只允许 DNS 导航时，返回范围键但不返回 IAM 显示名或公开 ID。实际域名列表仍发起独立的集合鉴权，不复用入口判定。
