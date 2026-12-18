# 后端鉴权约定

浏览器提交工作区、角色或资源定位信息；它不能声明调用者，也不能声明自己有权限。产品后端从 IAM 会话获得身份，IAM 使用资源的实际归属和账号/项目成员关系，求值该动作的策略。显式拒绝优先；无明确 Allow 或 IAM 不可用时不执行业务写入。选中的角色只收窄权限，不会绕开其他适用策略的显式拒绝。

| 后端入口 | IAM 决策点 |
| --- | --- |
| 登录与登出 | IAM 校验个人密码、签发或清除会话；未登录的 session 查询只返回匿名状态 |
| 会话和可切换工作区 | `iam:GetOwnSession`、`iam:ListOwnWorkspaces`，只针对已验证的本人 |
| Account 账号和个人目录 | 账号控制台入口受 `iam:ViewAccountConsole` 约束；个人目录使用 `iam:ListPersonalUsers`。查看具体个人身份时单独检查 `iam:GetUser`，写入使用对应的管理动作。 |
| IAM 工作区和对象 | `iam:ListWorkspace` 和对象对应的 `iam:GetAccount/GetProject/GetUser/GetGroup/GetRole/GetPolicy/GetResource` |
| IAM 权限、授权目录、邀请 | `iam:ViewEntitlements`、`iam:ListGrantOptions`、`iam:ListRoleGrants`、本人或成员权限动作；发出的邀请按管理范围过滤，接收和回应只针对本人 |
| IAM 创建、修改、删除、授予或撤销 | 逐操作 IAM Action，在事务锁定的同一版本上求值，额外检查跨账号、成员资格、角色可引用性和负责人保护 |
| DNS | DNS Server 向 IAM 检查具体 DNS 动作和资源所属账号或项目；版本变化时不执行 stale 操作 |
| Kubernetes | Kubernetes Server 向 IAM 检查集群、节点和 Pod 对象及对应操作。列表只返回有权限的资源。写操作核对 IAM 判定的版本与资源实际归属。 |

健康检查和静态页面不返回业务数据。Policy 的可信调用使用服务凭据建立调用者信任；快照分发、回放、状态上报使用独立机器凭据，不使用个人会话，避免初始化循环依赖。控制台使用统一的 scoped Policy 入口消费 IAM 策略。旧 Policy 分发协议保留给历史调用，不参加控制台决策。

## 验证

- 浏览器测试 `ACLOUD_TEST_DEFAULT_ROLES=1`：检查账号负责人、项目管理员、只读角色、显式拒绝、禁止跨范围，并验证四个管理读接口响应为 403。
- 加 `ACLOUD_TEST_IAM_OUTAGE=1`：直连 Account、DNS、Kubernetes 后端验证无会话 401、有授权 200、只停 Policy 后 503、恢复后 200；停机期间不返回业务数据。
- policy smoke：空盘离线不就绪，连通后自动建库；新增无缓存节点在第一次响应前已追到拒绝版本；旧库可离线重启，错集群或损坏文件不覆盖。
- policy control e2e：真实 MySQL、两个控制面、空的本地 SQLite 卷，检验跨实例发布和 Allow / ExplicitDeny / ImplicitDeny。

## 单一决策服务

业务后端仍经 IAM 校验登录态和解析可信资源。IAM 服务从同一 MySQL 版本解析用户、组、角色及作用域，只转发鉴权输入，不保留本地授权求值。唯一判定入口是 `acloud-iam-policy` 上的内部 `POST /v1/scoped/evaluate`，只有 IAM 服务的专门凭据可访问。不是浏览器接口。

同一事务提交用户/角色/策略变化及修订号后，IAM 立即唤醒 Policy 的长轮询，返回当时最新策略快照。快照不含密码哈希、用户资料、Cookie 或 MySQL 凭据。Policy 原子交换经过验证的索引，持久化到独立 SQLite。判定请求携带 MySQL 修订号和快照内容校验值；滞后、超前或不同内容的节点不能代为放行。写操作提交时仍检查数据库版本，防止拿旧 Allow 提交。DNS 能力和 Kubernetes 资源判定以批为单位调用 Policy。

部署文件在 `deploy/k3s/server/`，不再使用合并的 YAML。滚动更新时先更新 IAM Policy，再更新 IAM API；回滚时顺序相反。新版 Policy 可处理旧 API 请求，旧 Policy 遇到新增字段会拒绝，相关 API 返回 503。为 Secret 配置两个不同的至少 32 字符随机值：`scoped-policy-sync-token` 与 `scoped-policy-check-token`。不要改掉既有 MySQL 密码。新缓存是 `scoped-policy.sqlite`，不会覆盖旧 `policy.sqlite`；边缘不用连 MySQL，也不需要手工初始化 SQLite。旧 `sync` CLI 和独立发布接口仍供历史协议测试/迁移，但不作为这些业务接口的回退。

这是**全量策略快照 + 事件唤醒**，不是策略增量分发；也还没验证百万级权限目录或多 IAM 写主并发。Policy 短时追赶可以在有界等待内完成；无法确认该版本时返回 503，不用上一版权限放行。

### 资源 ARN

IAM 项目、用户、用户组、角色、策略按各自 ARN 读取和过滤；修改现有项目按项目 ARN，给角色改策略要同时允许操作角色和挂载/移除指定策略。新增对象仍先检查其创建归属。DNS 列表返回真实策略 ARN：域名是 `...:scope/project/{项目ID}/zone/{域名内部ID}`，记录是 `.../zone/{域名ID}/record/{记录ID}`。创建域名匹配 `.../zone-name/{规范化域名}`；创建记录检查父域名。项目、父域名、目标的显式拒绝都优先。集合列表按范围向 Policy 请求过滤条件，在分页前应用，不对每条返回记录发起独立鉴权请求。具体对象的读写仍按相应动作检查。

### DNS 列表权限与单项权限

- 域名列表先检查项目范围的 `dns:ListZones`。只对几个域名 ARN 写 `Allow`，并不授予项目列表权限；同时允许项目列表和几个域名，也不会把列表限定为这几个域名。
- 项目列表通过后，Policy 返回可安全表达的排除范围。例如，通过精确的域名 ARN 显式 `Deny` 该域名的 `dns:ListZones`，会在分页前把它从列表过滤掉。若系统无法安全生成过滤范围，则不返回列表，而不是忽略限制。
- 如果业务只允许用户看到少数域名，优先把这些域名放到单独项目，并仅授予该项目的列表权限。修改、删除等单项操作仍由各自的动作与目标 ARN 决定；能看到不代表能修改。

本地复测（使用临时数据库）：`python3 tests/product-policy-rollover-local.py --bin-dir target/release --out /tmp/acloud-dns-list-contract --dns-list-contract`。

## 控制台操作按钮

产品入口和业务操作按钮不使用角色名、管理员标记或范围级权限汇总来决定是否展示。所有业务请求仍由后端按当前登录身份、范围、所选角色和资源授权；拒绝时在页面显示服务端响应。分配角色下拉框里的候选来自后端，点击保存仍会重新鉴权。前端只保留必填项、未选资源、防止重复提交、内置不可删除对象等交互或业务结构；这些都不是授权。策略查看默认逐条展示规则，并保留原始 JSON。

授权绑定、用户详情和角色详情中的撤销授权确认框不预检权限：打开或取消不触发撤销鉴权，确认提交时才按实际授权记录、选中角色和当前策略由后端判定。

### 切换工作区角色

IAM、Kubernetes 和 DNS 把所选账号、项目及角色带到业务 API。没有选择角色时，由主体在目标资源作用域的所有有效角色共同求值（含用户组继承）。选了角色后，仅该角色在目标范围内的绑定可以提供 Allow；其它角色的显式 Deny 仍有效，不能通过切换避开。未授权、已撤销或不属于该范围的选择不会回退到全部角色。

角色选择器使用 IAM 的服务端分页，仅列出当前主体有权选择的角色，不代替后端鉴权。独立的账号管理控制台不使用工作区角色切换。


### IAM 用户目录

工作区用户列表使用实际作用域的 `iam:ListUsers`，不对每行调用 `iam:GetUser`。用户组成员列表另外检查所选的具体用户组，角色关联列表检查相应的关系权限；这不等于逐个检查成员详情。查看具体用户时仍单独鉴权，明确拒绝优先，切换角色不会绕过。

个人用户目录使用 `iam:ListPersonalUsers`。项目选择器只返回本人可访问的工作区，所需的项目读取权限按真实范围交给 Policy 判定。列表、详情与写入的权限不能互相替代，见[列表鉴权接口约定](acloud-list-policy-review.md)。
