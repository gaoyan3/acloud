# 外部服务注册 Action 和路由授权（设计草案）

**状态：离线审核和隔离验证已实现；在线注册和路由发布仍是设计，示例不能部署。** ACloud 现有控制台路由由
[K3s HTTPRoute](../deploy/k3s/httproute) 转发，各产品后端负责把真实业务操作映射为 IAM Action。
现有 Policy 边缘节点负责求值，但不是开放给任意业务服务的注册接口。不能把 Policy 内部令牌发给业务方，
也不需要把外部路由写进 IAM Server 的代码。

## 对接方需要做什么

1. **首次开通**：平台管理员把服务、发布身份、可管理的 host / path / upstream、Action 命名空间和允许使用的资源解析器绑定在一起。
   这些授权由平台保存，不能由服务清单自报。
2. **随服务发布**：服务仓库维护一份授权清单。新增路由只需增加路由到 Action 的引用；已有 Action 可以复用。
   新 Action 才需在清单里填名称、用途和资源类型。此步骤不改变任何用户、组、角色或绑定。
3. **分配权限**：管理员通过现有 IAM 角色和策略体系，按账号或项目给主体授予已发布的 Action。
4. **生效**：注册服务持久化 Action 和路由的验证结果，在 IAM Policy 确认相应注册版本可用后才激活路由。
   网关按可信注册内容检查访问请求；注册或 Policy 不可用不放行。网关、注册端和 IAM 不要求随着每条路由重新构建。

[账单导出的完整草案](examples/gateway-registration/billing-draft.yaml)：POST
`/projects/{projectId}/invoices/export` 检查 `billing:ExportInvoices`。路径中的 `projectId` 只用于查找，
项目目录确认其真实归属账号并生成项目资源 ARN；不信任请求头或请求体中另行提供的账号、角色、Action 或 ARN。

## 注册端的契约

| 要素 | 权威来源与校验 |
|---|---|
| 服务与发布人 | 经过验证的服务发布身份，匹配平台已授权的服务登记；不能凭清单的 `service` 字段获得其他服务权限。 |
| Action | 按平台分配的命名空间校验，重复提交同一定义幂等。已发布 Action 的资源类型与授权语义不能由业务发布者悄悄放宽；不兼容变更使用新 Action。IAM 继续是动作和资源类型目录的权威。 |
| 路由 | host + method + 动作的匹配形状。与网关实际选择的路由使用同一匹配结果，不能两边分别解释路径；多重匹配或旧/新路由解析不一致时不发布。转发目标只能是平台登记的 upstream。 |
| 资源 | 从路由提取的参数只能作为查询键。资源解析器来自平台允许列表，并返回真实归属及规范 ARN。第一阶段只支持 IAM 能确认的账号或项目，不开放任意外部解析器。 |
| 版本 | 按服务提交版本，旧版本不能覆盖新版本。先让 IAM Policy 可识别新 Action，再启用相应路由；Policy 版本不满足请求时不回落到放行。回滚使用已验证的整份路由与规则。 |
| 授权数据 | 注册与授权是两套操作。部署身份不能借登记 Action 给自己绑定权限；拒绝载入也不改变既有角色授权。 |

建议业务服务 CI 检查配置结构、没有权限映射的受保护路由，以及 Action、资源类型和解析器引用。
最终权限校验必须在注册端和运行时完成，不能把仓库里的检查当作安全边界。

## 离线检查 Action 目录

可用以下命令检查项目级 Action 是否符合平台分配的命名空间，以及是否保留以往发布过的 Action。
这一步只检查目录，不认证发布身份、不检查路由、不写数据库，也不会让 Policy 生效。

```sh
python3 tools/check-external-action-catalog.py \
  --platform-allocation allocation.json \
  --published-catalog published.json \
  --base-registry base-registry.json \
  --candidate-catalog candidate.json
```

平台持有 `allocation.json`（例如 `{"scope":"project","namespace":"billing","reservedNamespaces":["iam","dns","kubernetes"]}`）
和该命名空间完整的 `published.json`（首次发布为 `{"actions":[]}`，以后包含已停用但仍保留名称的条目）。
`base-registry.json` 也必须来自平台，是实际编译后的完整内置 Action 目录（JSON 头部的 `actions` 对象），不包含任何外部服务；
不能用服务清单或不含运行时补充动作的初始种子文件代替。该检查会自动拒绝与内置目录重叠的命名空间。
候选文件使用同一目录结构，例如 `{"actions":[{"name":"billing:ExportInvoices","resourceType":"project"}]}`。
检查结果只列出新增 Action，不表示该发布已通过审批或已有访问权限。

## 第一阶段：平台审批，不开放注册 API

先使用平台自己的配置发布流程，不另建一套审批系统。服务提交清单作为提案；平台在其控制的发布仓库或配置入口审核同一份内容。
发布身份由平台现有的发布流程验证，服务不能自行选择命名空间、网关监听器或后端服务。

1. 发布流水线分别读取服务提案、平台分配、已发布目录和内置 Action 目录。提案通过校验，只生成待审核记录，不写 IAM、不改网关。
2. 平台审核记录同时引用四份输入的摘要、网关生成配置的摘要，以及本次 Action 变更。审核之后只使用这些已核对的版本；任一输入变化重新生成审核记录。
3. 第一条对接路由使用独立的测试入口，不复用 ACloud 控制台的 `/api` 通配前缀，也不修改现有登录或转发路径。
   同一个受保护条目负责路由匹配和鉴权，验证匹配发生在重写之前。不能把现有 HTTPRoute 当成鉴权配置。
4. 独立候选实例用实际授权快照验证 Action、作用域和明确拒绝。受保护入口只在网关能力和后端入口限制都已验证时才接通。
   若发布平台无法同时约束两者，就只交付配置检查，不把外部路由标记为可用。

上述审批决定的是“是否可以注册、接入这一条路由”，不代替 IAM 对最终用户的鉴权。
平台审核人也不需要在权限策略里被硬编码成特定用户或角色。

### 运行只读审核示例

从仓库根目录运行。示例文件只用于演示，不能作为生产发布输入：

```sh
example=docs/examples/gateway-registration/offline-review
python3 tools/prepare-external-action-release.py \
  --allocation "$example/allocation.json" \
  --published "$example/published.json" \
  --base-registry "$example/base-registry.json" \
  --candidate "$example/candidate.json"
```

输出包含新增 Action、重写前的两条路由、输入摘要和 `reviewDigest`。摘要按规范化 JSON 内容计算，格式调整不影响审核结果。
`applied: false` 表明没有写入数据库或配置网关。这个工具仅接受项目级 GET 路由；平台仍须验证业务操作不会写入，
并以完整平台目录和实际网关规则验证冲突。单独提供摘要不代表获得了审批，也不能代替发布身份认证。

如需在隔离测试中验证 Policy，给同一条命令添加
`--candidate-registry-for-review "$APPROVED_REVIEW_DIGEST"`，其中摘要来自平台对同一版本的审核记录。
工具重新计算审核摘要，只有一致才输出候选目录。候选目录只包含路由引用的外部 Action，不包含任何角色绑定或权限策略，也不是部署配置。

从待审核的同一代码版本重新构建 Policy，再运行隔离回归：

```sh
cargo build --locked -p acloud-iam-policy
python3 tests/external-action-impact.py target/debug/acloud-iam-policy
python3 tests/external-action-candidate-policy.py target/debug/acloud-iam-policy
```

不要用历史压测目录里的 Policy 二进制替代本次构建。旧版本可能仍能正常鉴权，却没有 `iam-action-impact` 命令。
影响检查报错或超时时不会生成审核结果，不能按零影响继续。
默认无授权时不会放行；已有匹配的通配符策略仍可能覆盖新 Action，因此发布前须检查通配符影响。

### 发布前检查现有策略是否匹配新 Action

平台可在生成审核记录时追加 `--policy-snapshot bundle.json --policy-fingerprint "$CURRENT_POLICY_FINGERPRINT"
--policy-binary /path/to/acloud-iam-policy`。三个参数须同时指定。指纹来自可信的当前 Policy 版本，不能由服务提案提供。
工具先检查快照原始字节，再用原生 Policy 二进制计算诊断，把作用中的全部候选路由 Action、快照版本与影响结果纳入审核摘要。
后续生成测试目录须使用同一组参数；策略快照变化时必须重新生成审核记录。该能力不访问线上服务，也不会自行验证导出渠道是否可信。


在隔离环境运行 `acloud-iam-policy iam-action-impact < impact-input.json`。
输入中的 `actions` 取自审核记录中的 `newActions`，`policies` 是同一授权快照导出的策略 ID 与策略 JSON 字符串映射。
例如：

```json
{
  "actions": ["billing:ListInvoices"],
  "policies": {
    "example-policy": "{\"Version\":\"2012-10-17\",\"Statement\":[{\"Effect\":\"Allow\",\"Action\":\"billing:*\",\"Resource\":\"*\"}]}"
  }
}
```

命令复用 Policy 匹配逻辑，报告可能匹配新 Action 的 `Action`、通配符和 `NotAction` 语句，只输出策略 ID、
语句序号、Action、语句效果和匹配方式。不读取或计算角色关系、资源、条件和用户的最终权限；
`statement_effect: Allow` 不等于已授权。发布前需审核候选范围，并核对使用的是完整、当前的策略快照。
命令只离线运行；若输入不合法或超出编译检查上限，应缩小发布批次或另行审核，不把失败视为没有影响。

## 发布与回滚的版本边界

现有 IAM 从启动文件载入 Action 目录，Policy 边缘按 **授权数据 revision + Bundle 指纹**选择求值版本。
这不是路由发布机制：仅确认某个 Policy 实例能识别 Action，不代表网关已经采用同一份路由，也不代表其他实例已经就绪。

- **分别跟踪两个版本**：服务清单使用单调递增的发布代数，标识路由匹配规则和 Action 定义；角色与策略修改继续推进授权数据 revision。
  遇到授权数据变化，不必重新发布路由。每个请求用所选路由版本及当时权威授权快照的 revision 和指纹作校验。
- **草稿不影响现有请求**：先验证路由冲突、可信范围解析及 Action 定义。现有 Policy 实例只有一个当前求值快照；
  不允许把只包含待发布配置的快照提前装到现役实例。第一阶段用隔离的候选实例验证完整快照，
  或在受控切换期间对待启用入口拒绝服务；未验证新旧配置能共存前，不承诺热切换无中断。
- **激活要重新核对权威状态**：数据库事务校验预期的当前发布代数、候选清单摘要和验证所用授权 revision，再更新活动指针和记录审计。
  审计或校验失败不更新指针。若验证后发生授权变更，基于新 revision 重新验证，不持有数据库锁等待远程检查。
- **单实例就绪不能替代运行时校验**：请求只按当前选中的已验证发布配置执行。经认证的 Policy 实例必须对该请求的精确快照作出允许决策；
  旧实例或无法确认版本时不转发。路由与上游应固定在同一份配置上，不能鉴权后重新匹配另一版本。
  已经放行并进入业务执行的请求不在这个切换协议内。
- **发布不直接授予权限，但要预览通配符影响**：显式授权不改；已有 `billing:*` 或 `*` 可能匹配新 Action。
  激活前提示涉及的策略，是否实际允许仍由主体绑定、作用域、条件和明确拒绝决定。停用路由不释放原 Action 名称供他人重新定义。
- **回滚也是新发布**：恢复曾验证的清单内容，但用新代数并结合当前授权数据生成新快照。
  不回滚当前角色绑定或授权 revision，不复用旧的允许决策。

## 一次请求的处理顺序

1. 网关认证实际调用者；使用网关选中的 host / method / route 匹配授权登记。
2. 从可信登记取得 Action 和资源规则，再查真实资源归属。调用者选择的角色只能使用 IAM 已验证的会话或选择，不采信由请求自报的身份。
3. 用调用者、Action、真实资源和范围向 IAM 请求精确授权；只在肯定允许后转发。无效身份返回 401，已认证但没有权限返回 403，
   Policy 或资源解析器不可用返回 503，均不访问后端。
4. 受保护的后端入口限制为经网关或经批准的同等鉴权入口访问，不能保留可绕过网关的直连。上游如果需要判断数据权限，
   先验证网关透传的身份、范围和请求绑定信息，不重用客户端提供的同名头。

动态路径不会生成新 Action。如果同一路由承载多个操作，初期应拆成可明确映射的路由。
未来如支持多操作分发，只允许由可信分发器按已登记的操作标识选择 Action，不把请求 JSON 任意字段当能力名称。

## 网关能管到哪里

- **接口和账号/项目范围**：适合第一阶段。只要整个操作天然属于已验证的范围，现有应用不一定要增加独立 IAM 客户端。
- **列表行过滤、创建人、账单明细以及跨范围的批量请求**：网关不根据 URL 猜；由拥有数据的服务执行授权后的精确查询或过滤。
  签出的范围不能允许服务访问范围外的数据。不能仅靠网关准许某项目导出，就让业务服务读取其他项目的结果。
- **同步故障**：没有有效登记或 Policy 不可用时，不产生业务写入。删除路由先撤下入口，避免新请求继续使用被撤销的映射；
  删除或弃用 Action 的权限对象不静默改写。

## 第一阶段验收

选一个隔离测试服务，只开放一条 project 范围路由，覆盖注册并不授予权限、重复发布幂等、错误命名空间、
未授权 host/upstream、未知 Action、跨账号项目、明确拒绝、Policy 不可用、回滚和后端直连阻断。
第二个服务复用同一个发布流程，应只增加自己的登记与服务清单，无需向 IAM 源码增加路由。

本地回归：独立文档库进程通过已登记的 `docs:Get` 与普通 IAM 绑定测试跨项目同 ID、可信归属、选定角色、显式拒绝、退组和精确版本；失去评审边缘时不返回内容。它仅接临时的 SQLite 评审边缘，不发布生产路由，不提供生产身份接入、受限绑定或通用 SDK 验收。

```sh
ACLOUD_TEST_DOCUMENT_STORE_REVIEW=1 ACLOUD_TEST_MYSQL_IMAGE=mysql:8.4 \
  python3 tests/default-console-local.py target/debug/acloud-iam-api /tmp/acloud-document-store-review
```
其中数据行过滤另做端到端验收，不包含在第一条接口接入的验收结论中。
