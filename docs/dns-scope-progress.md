# DNS 数据范围开发记录

2026-12-19 · V1.0 第三批 · 基线 25aed82

**已交付存储、快照索引、单目标鉴权、DNS 列表过滤、工作区导航和角色选择后端。禁止在业务环境手工插入受限绑定。** 受限授权表单、Change 写接口和生命周期管理尚未开放。现有全量授权保留原语义。

## 实现与约束

- 在 [IAM DDL](../tools/sql/acloud-iam/ddl.sql) 独立存储受限绑定和域名明细。两张表都不存在时兼容旧库，只有一张时拒绝加载。现有普通授权表不新增列或受限数据。后续写入需复用同一 revision 事务和审计。
- [范围索引](../server/acloud-iam/core/src/policy_control/scoped/data_scope.rs) 在现有一致性快照中执行两次流式扫描。绑定按主体类型、主体、项目、角色排序，按前缀查找。将 32 位十六进制 ID 转为 128 位整数，每条绑定最多 128 个有序域名 ID。用户组不展开成成员副本。
- 装载时校验项目公开编号、角色引用、主体和资源明细，拒绝空范围、非法类型、重复和与全量绑定冲突的数据。旧评审快照不能表示受限授权时拒绝导出。
- [单目标判定](../server/acloud-iam/core/src/policy_control/scoped.rs) 只为当前域名及其记录追加命中的角色策略，保留全部适用策略和活动角色两组判定。创建域名不继承指定域名授权。通用角色解析不包含受限绑定。
- 绑定排序成本为 O(B log B)，域名明细加载为 O(Z)，B 为绑定数，Z 为关联数。快照仍需全量重建，切换期间需要同时容纳新旧索引。单请求成本还与组数、匹配绑定数、策略数量及服务延迟有关。

## 第一批验证记录

在 macOS arm64、Rust 测试构建、临时 MySQL 8.4.13 环境下重复执行完整 IAM DDL 两次。IAM Core 启用 control 后共 175 项测试通过，包含 6 项范围单测、1 项数据库测试和 1 项容量探针。测试使用独立数据目录和 Unix 套接字。

容量探针生成 10 万个用户绑定，每条关联 10 个域名。一次并行运行中，纯内存构建约 504 ms，10 万轮绑定与域名正反向查找断言约 182 ms。未计数据库读取、实际 Policy 求值、网络和快照切换。不能据此推算生产 QPS 或撤权时延。

在已安装 Connector/C 的开发环境中，从仓库根目录运行以下命令。数据库测试仅在初始化了 IAM DDL 的独立测试库执行，按现有 Config 设置 POLICY_MYSQL_DB、POLICY_MYSQL_USER 及本地连接参数。测试通过连接级临时表写入夹具。

```sh
cargo test --locked -p acloud-iam-core --features control --lib
cargo test --locked -p acloud-iam-core --features control --lib million_zone_links -- --ignored --nocapture
cargo test --locked -p acloud-iam-core --features control --lib mysql_streaming_scope_roundtrip -- --ignored
```

## 第二批 · 列表与 SQL 过滤

[列表计划](../server/acloud-iam/core/src/policy_control/scoped/dns_scope_plan.rs)沿用已有拒绝范围投影。域名列表单独计算当前项目的受限绑定，先按域名合并命中角色，再按完整的角色集合分组。同组在一个 Policy 批次内复用工作区判定。记录列表只加入已匹配父域名的绑定，再对记录执行原有拒绝范围投影。域名可见性与记录访问权限独立判定。

- 全量列表已获授权时保留全量语义。受限绑定带来的显式拒绝会增加排除项。无全量授权时只返回逐域名判定通过的稳定 ID。
- [DNS 服务](../server/acloud-dns/src/main.rs)要求列表协议 `dns-collection-v2`，响应必须明确携带 `allowed.kind`。仅允许 `all` 或带非空、严格升序 ID 的 `only`。指定集合只适用于域名列表。SQL 在排序和 LIMIT 之前同时约束工作区、owner、允许 ID、拒绝 ID、搜索和游标。稀疏列表按主键范围读取。
- 单次域名列表最多计算 4096 个受限资源关联、1024 个不同域名。每批至多 256 个判定，检查数据预算 480 KiB，受限部分最多发起 32 批。超过上限返回错误，不截断、不回退全量。限制是试点保护值，单个项目总资源数可以高于候选数。
- 升级先 IAM Server 后 DNS。无相关受限绑定时 IAM 仍接受 v1 列表请求。遇到相关受限绑定时拒绝旧客户端。新版 DNS 不接受缺少允许集合的结果。回滚前先停用并处理受限授权，避免旧版本忽略范围内的拒绝。

### 验证方法

IAM 用例从协议反序列化进入真实 scoped 策略引擎，将列表与单目标结果对照，覆盖用户组撤销、活动角色、显式拒绝和 1024 个候选的边界。[DNS MySQL 用例](../server/acloud-dns/src/scope_tests.rs)在临时表生成 1 万个域名，对照全量扫描结果并检查搜索、游标、归属、排除项和 EXPLAIN 主键范围访问。查询计划的行数为优化器估计值。

```sh
cargo test --locked -p acloud-iam-core --features control --lib data_scope
cargo test --locked -p acloud-dns-server
# 仅在加载 tools/sql/acloud-dns/ddl.sql 的独立测试库中运行，配置 POLICY_MYSQL_* 连接参数
cargo test --locked -p acloud-dns-server sparse_zone_pages -- --ignored
```

## 第三批 · 工作区导航与角色切换

[DNS 工作区](../server/acloud-iam/core/src/policy_control/scoped/dns_management_page.rs)保留普通授权的项目可见性判定。在没有普通入口时，检查当前主体或组在项目内的受限绑定。至少一个域名通过 ListZones 才显示入口。此判定只允许发现工作区，域名列表、记录和写操作分别重新鉴权。

- 入口检查复用当前 Graph 和 Policy 版本，按用户及有效组的绑定前缀缩小候选。每个窗口最多保留 64 个待判定项目。每个项目先检查 1 个域名，仍未命中时每轮再查 8、64、最多 128 个。已命中项目退出后续轮次。单次受限导航计算共享 32 批上限，超限时返回错误。
- 账号可通过获准项目被发现，不因此获得账号级操作权限。项目名称和公开编号仍单独检查 IAM 读取权限。无权读取时只显示导航所需的标识，按隐藏名称或编号搜索也不返回该项目。
- [DNS 角色选择器](../server/acloud-iam/core/src/policy_control/scoped/workspace_roles.rs)保留 iam:ListOwnWorkspaces 门槛，只在 DNS 产品当前项目内合并本人和组的受限角色。角色选项只表示存在绑定，具体动作仍需单独授权。通用 IAM 角色解析不变。
- 新增回归覆盖默认工作区、账号与项目切换、隐藏字段搜索、角色分页、退组、账号停用、跨项目同一域名 ID 和显式拒绝。130 项目测试包含末个域名才允许和全部拒绝的项目，使用进程内策略引擎，尚未测量远程 Policy 延迟。
- 导航验证授权中的稳定 ID，不向 DNS 查询资源是否仍存在。若资源已经删除且绑定未清理，项目可能仍显示，但列表不会返回已删除域名。后续资源生命周期处理需覆盖此场景。

## 跨服务验证：指定域名授权

真实 IAM、Policy、DNS 和独立 MySQL 的回归覆盖路线图中的角色复用：只读角色分别绑定到指定域名和全量，直接授权与组授权合并；活动维护角色只访问选定域名。测试还覆盖列表分页与搜索、记录读取、域名外写入拒绝、选定域名内更新，以及退组后同一会话和已有游标均不再返回被撤权域名。该测试仅在一次性测试库预装绑定，不开放产品写入口，也不代表浏览器或规模验收已通过。

```sh
ACLOUD_TEST_DNS_LIMITED_SCOPE=1 \
  python3 tests/default-console-local.py target/debug/acloud-iam-api /tmp/acloud-dns-limited-scope
```

## DNS 资源归属复核

DNS 提供仅供 IAM 服务调用的只读批量复核。一批最多 128 个不重复的域名 ID，必须都属于同一个项目及其公开编号。缺失、跨项目和编号不匹配统一返回 404，不返回部分结果或域名信息。IAM 后续仍须独立检查操作者权限，在写锁外调用 DNS，然后在事务中核对版本和项目编号。此接口不是授权写入口，也不代替操作者的策略判断。

## 尚未开放的能力

1. 接入授权详情和用户权限回显，区分直接、组和全量授权来源。
2. 实现资源归属复核、创建、替换、撤销、成员及组生命周期和审计。完成管理表单后再开放写入口。
3. 运行跨服务浏览器回归，测量大项目列表、快照重载峰值内存、版本切换及多副本撤权时延。单机索引和 MySQL 测试不能替代端到端压测。
