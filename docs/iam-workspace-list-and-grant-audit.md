# IAM 用户目录与授权审计升级

IAM 用户目录以当前登录用户和账号或项目为范围，使用 `iam:ListUsers` 授权。选了角色时也按该角色收窄。通过后，目录直接查询并分页返回范围内用户，不按 `iam:GetUser` 逐行过滤。单用户详情和变更接口仍单独鉴权。Policy 不可用时，目录返回 503。

## 用户详情的跨项目权限关系

用户详情的「角色」「用户组」在账号与全部项目视图下仍检查该范围的列表权限。项目范围通过 IAM Policy 集合计算：查看本人需要项目可见；查看他人还要对固定用户确认成员权限查看和用户读取，三项必须在同一项目通过。项目明示拒绝、已选角色和成员关系边界保留，不对列表行补做详情鉴权。不支持的策略投影仍返回 503。 按关联策略名称搜索角色时，也按候选项目集合判断 `iam:ListPolicies`，不逐项目发请求。缺少该权限只影响策略名称匹配，不影响独立可见的角色名称匹配，也不授予查看策略文档的权限。

## 授权绑定分页

`iam:ListRoleGrants` 允许在当前可访问工作区查看自己的直接角色绑定。查看其他用户、用户组或汇总子项目绑定，还需要目标工作区的 `iam:ListScopeRoleGrants`。跨项目列表把这两个权限与 `iam:GetProject` 的项目范围集合取交集，不逐项目发送判定，也不对列表内的角色或主体逐行检查详情权限。按指定用户、用户组查询与操作单条绑定仍各有精确鉴权。选中角色只收窄权限，显式拒绝仍生效；Policy 不可用或不能安全计算范围时返回 503。撤销继续检查 `iam:RevokeRole`。此变更需要协调更新 IAM API 和 IAM Policy，不需要执行 SQL。 授权绑定翻页只编译当前候选批次需要的项目局部策略；账号级策略仍参与每个候选项目，项目局部显式拒绝仍优先。 同一 Policy 请求内，只有生效规则和请求上下文完全一致的计算才会复用；不同决策各自保留，既有的计算和返回大小限制仍生效。

用户组目录在包含上级用户组时，按实际归属工作区检查 `iam:ListWorkspace`、账号元数据读取权限以及每个组的 `iam:GetGroup`。选中角色不能借用其他角色的允许。只看项目自有用户组时不查询上级目录；目录可读并不授予编辑权限。

## 已有 MySQL 数据库

先备份。不要在已有数据库上重新执行管理员初始化。

空库按 [tools/README.md](../tools/README.md) 初始化。审计表和权限已包含在各项目 SQL 内。

### 查找历史授权

在「授权查询 → 变更记录」选择角色、授权主体或操作者，再输入完整值并搜索。角色和授权主体支持记录中的完整名称、ID 或 ARN；操作者用登录名。可以同时筛选新增授权或撤销。搜索使用历史事件里保存的值，即使对象后来改名或删除也能查询旧记录。

也可以点记录里的角色、授权主体或操作者直接筛选。角色和授权主体优先按历史 ID 精确匹配（没有 ID 时按 ARN），不会把名称刚好等于该 ID 的其他对象带进结果。操作者使用记录中的登录名。新搜索从第一页开始，保留当前账号或项目、角色以及变更类型。

接口 `POST /api/scoped/grant-audit-page` 可传 `"filter":{"field":"role","value":"报表只读"}`，字段为 `actor`、`subject` 或 `role`。可选的 `match_kind: "id"` 或 `"arn"` 只用于 `subject` 和 `role`，省略时仍按名称、ID 或 ARN 匹配。匹配区分大小写；搜索由数据库在当前授权范围内执行，再返回一页。游标只适用于同一筛选条件和角色。无需新增表或执行升级 SQL；稀有值仍可能扫描该范围的较多历史行。


### 角色关联策略与授权绑定的区别

授权变更记录只展示用户或用户组获得、撤销角色，不包含对角色所关联策略的修改。对已有角色新增、移除或替换关联策略，会在 MySQL 的 `scoped_audit` 与业务写入同一事务记一条 `role_policies` 记录，包含修订号、操作者 ID 和角色 ID。新装的 IAM 数据库另外在 `scoped_role_policy_audit` 保存实际新增和移除的策略 ID 与 ARN、角色 ID 与 ARN、角色归属范围和修订号。通过修订号可与通用审计记录关联。不保存策略正文，也不把关联变更混进授权绑定页。预览、拒绝和过期版本请求不产生已提交记录；没有实际增删时不记明细。

旧版库没有明细表时，IAM 仍正常启动并保留通用审计，不会自行建表。启动日志 `role_policy_audit_status` 的 `legacy_schema` 表示未启用明细，`enabled` 表示启用。已有环境如要启用，只需从 `tools/sql/acloud-iam/ddl.sql` 对自己的 IAM schema 手动执行 `CREATE TABLE IF NOT EXISTS scoped_role_policy_audit (...)` 这一整条建表语句，再重启 IAM Server；不要重跑初始化。明细只覆盖新版且已启用的 IAM Server 提交的变更，滚动更新完成前可能不全；不补造旧历史。


### 查询角色的策略关联历史

在「角色 → 角色详情 → 策略变更记录」查看。打开标签才执行查询，不改变当前账号、项目和角色选择；分页由 IAM Server 返回。

`POST /api/scoped/role-policy-audit-page` 接收角色的实际归属 `scope`、`role`、`limit`（1–30），可带 `active_role` 和 `cursor`。IAM 用一次 Policy 批请求检查这个角色 ARN 的 `iam:GetRole` 和独立的 `iam:ListRolePolicyAudit`；只读角色没有自动获得历史权限。账号、项目和所选角色都参与授权；账号范围不汇总项目记录。当前只支持查询仍存在的角色。

事件按修订号倒序，仅返回操作者 ID、操作、时间和实际变更引用。历史权限可查看同归属范围的策略 ID 与 ARN，即使策略后来删除；不返回其他范围的策略标识、策略正文或条件。引用过多时每类最多返回 100 条，或因跨范围省略引用时，以 `details_omitted: true` 标记。游标只在同一登录用户、角色和选择范围内使用。旧库未启用明细时，授权成功后返回 `available: false`，不把它误读为没有变更。

### 更新服务与本地回归

用独立 K3s 清单部署时，后端先更新 Deployment `acloud-iam-server` 的 `server` 容器（镜像仓库名为 `acloud-iam-api`）。不要只更新另一个同名镜像对应的 Deployment `acloud-iam-api`。等前者的新版副本全部就绪并验证历史接口，再更新 Deployment `acloud-iam-web` 的 `web` 容器。已有明细表不用再执行 SQL。

本地混版本回归用 `python3 tests/four-service-console-local.py --previous-bin-dir <旧版二进制目录> --bin-dir <新版二进制目录> --out <输出目录>`。旧版取 `0f995f9`（已写明细但还没有历史查询）；旧 Policy 保持运行，只替换 IAM Server。回归验证同一数据库修订号下 Policy 能按新指纹同步、历史可查、选中只读角色仍被拒绝。另加 `--mixed-iam-replicas` 可令新旧副本同时运行，并在同一个 Policy 进程下切换同步来源，分别核对指纹匹配时的授权、不匹配时的响应和全部使用新版后的恢复。该测试不保证升级期间零中断。

双副本本地实测：在数据库修订号不变时，Policy 跟随同步来源切换快照指纹。请求命中与当前快照不匹配的 IAM Server 时，旧版的角色详情接口或新版的策略历史接口都可能返回 503，不返回业务数据。旧副本退出、同步来源统一为新版后，无需重启 Policy，管理员查询恢复为 200，选中只读角色仍为 403。因此不要长时间保留混合版本；更新 Web 前，确认旧 Server 副本已退出且实际查询通过，而不只看 Pod Ready。

排查 Policy 503 时，查 Policy 实例本身的 `http_request` 日志，筛选 `route="/v1/scoped/evaluate"`、`status=503`。即使关闭逐条鉴权日志，该行也会记录 `requested_revision`、当前 `revision`（有快照时）和 `policy_failure_reason`，不记录指纹：
- `snapshot_fingerprint_mismatch`：修订号相同但快照内容不同，优先检查是否还有旧版 IAM Server 副本。
- `snapshot_behind` / `no_active_snapshot`：快照还没追上或尚未加载，查看 Policy 同步日志；`snapshot_ahead`：Policy 比请求方更新。
- `revision_floor_ahead`：某一项校验要求更高修订号；`snapshot_wait_expired`：等候已超时，记录时匹配快照刚到。
- `workspace_project_compute_limit` / `workspace_project_response_limit`：已命中请求所需的策略版本，但项目集合计算量或返回体大小超限。先检查涉及的工作区范围和策略复杂度，不要按快照未同步处理。
- Policy 详细日志中的 `workspace_project_projection` 保留 `evaluation_programs`（收到的投影数），另有 `compile_stats`：`compiled_programs` 是实际编译成功的不同计划数，`reused_programs` 是同次请求复用次数，`compile_work_units` 是计算预算单位，不是毫秒，`projected_nodes` 是生成的结果节点数（包括重复计划的节点）。超限时统计只包含失败前已处理的部分。普通响应和空 503 响应均不包含这些日志字段。
- 若请求根本未到达 Policy（例如连接失败），Policy 不会有这一行；应转查调用方与网络路径。

这些字段只用于服务日志，不改变 503 响应、重试或鉴权结果。

项目范围的批量鉴权在 IAM Server 和 Policy 都支持时，可以用计划字典传输：同一份计划只写一次，按检查顺序引用。单独更新任一服务仍使用原格式；两种格式都绑定请求的修订号和指纹，鉴权结果、请求次数上限和展开后的节点上限不变。长度不符、引用无效或混用两种格式时不返回授权数据。

如果是 **Policy 拉取快照** 失败，查看 `event=policy_sync status=unavailable`。先看 `phase` 再看 `reason`：`request` 的 `connect_failed` / `timeout` 表示上游连接或等待失败；`headers` 的 `upstream_http_error` 带 HTTP 状态码（如 401）；`body` 表示读取失败或包过大；`validate`、`persist` 分别指快照无效或降版本、SQLite 写入失败。日志保留当前已装载的 `active_revision`（未装载时为 null），不记录 URL、指纹、令牌、响应正文或编译错误原文。失败不会替换现有快照；原有重试和请求鉴权不变。

### DNS 产品内的角色选择

DNS 的角色下拉使用同一个 IAM 自助角色入口，显式带上 `product: "dns"`。IAM Policy 先检查当前用户的 `iam:ListOwnWorkspaces` 和当前账号或项目的 `dns:ListZones`。只返回本人在该范围实际绑定的角色 ID 和显示名，包括用户组继承的授权，不逐个试算角色的 DNS 权限。选中角色后，读取域名和具体操作仍由 IAM Policy 按所选角色授权；没有 DNS 权限时可以切换回其他角色。不返回角色 ARN、策略文档或其他项目的目录信息。IAM 管理页面仍单独鉴权。

下拉选项不等于写权限。保存 DNS 操作时服务端仍用当前范围和实际选中的角色作判定，同时保留显式拒绝优先和撤销检查。发布时先更新 IAM Server，再更新 DNS Web；不需要改 SQL、重启 Policy 或修改 DNS Server。
