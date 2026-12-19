# 请求日志

ACloud 服务把请求日志写到容器标准输出或标准错误，直接用 `kubectl logs` 查看，不需要额外日志组件。

```sh
kubectl -n acloud logs statefulset/acloud-iam-policy -c policy --tail=100 -f
kubectl -n acloud logs deployment/acloud-iam-server --tail=100 -f
kubectl -n acloud logs deployment/acloud-dns-server --tail=100 -f
```

日志使用 JSON，每个请求结束后记录一行。常用字段：`service`、`method`、`route`、`status`、`duration_us`。`route` 是固定路由模板而不是原始 URL，所以普通 HTTP 行不会收录原始 URL 或请求参数。浏览器入口和处理实际业务的后端各记一条，两条是不同服务观测到的同一个流程，不要跨服务相加计算 QPS。

Policy 的判定结果与 HTTP 状态是两回事：明确拒绝或隐式拒绝可能是正常返回；HTTP 503 表示此次无法求值，不表示已经完成授权判定。用策略修订号确认本次决定使用的版本。健康检查、正常静态资源加载和同步长轮询不会按普通业务流量刷屏，不输出请求体、密码、Token、Cookie 或完整策略。

示例：

```json
{"event":"http_request","service":"acloud-iam-policy","method":"POST","route":"/v1/scoped/evaluate","status":200,"duration_us":42,"policy_request_id":17,"revision":42,"allow":2,"explicit_deny":1,"implicit_deny":0,"indeterminate":0}
```

## IAM Policy 鉴权明细

新版 Policy 为通过服务鉴权的 `/v1/scoped/evaluate` 请求输出 `policy_decision` JSON 行，
使用 `policy_request_id` 与上述 HTTP 汇总行关联（ID 在单个 Policy 进程内有效）。

```json
{"event":"policy_decision","service":"acloud-iam-policy","caller_service":"acloud-iam-server","entry_service":"acloud-dns-server","target_service":"dns","policy_request_id":17,"requester":"u_01","username":"dns-operator","principal":"arn:aws:iam::111111111111:user/u_01","selected_role":"a/example/dns-reader","policy_basis":"selected_role","action":"dns:ListZones","resource":"arn:acloud:dns::111111111111:scope/example","resource_type":"dns-scope","decision":"allow","outcome":"evaluated","status":200,"revision":42,"requested_revision":42}
```

- `caller_service` 是直接调用 Policy 的服务；`entry_service` 由 IAM 的受控入口路由标记（不是浏览器传入）；`target_service` 是动作的业务命名空间（如 DNS 或 Kubernetes）。例如 DNS 操作可由 IAM 服务转发给 Policy。
- `requester` 和 `username` 来自 IAM 已登录身份；替别人模拟鉴权时，`principal` 是被评估对象。旧 IAM 客户端没有日志提示时，调用方为 `unknown`，请求人回退到被评估主体，用户名不可用。
- `selected_role: null` 表示未传选中角色；`policy_basis` 区分全角色和选中角色两次求值。一次业务操作可能有多个 Policy 判定，这里的 `decision` 是该次引擎求值结果，不是整次业务操作最终结果。遇到版本不一致的 503，记录 `outcome: not_evaluated`，不把它当成拒绝。
- 不记录凭据、请求体、条件属性或策略。明细默认启用；设置 `ACLOUD_POLICY_DECISION_LOG=0` 只保留请求汇总。明细每批最多记录 256 个对象，日志队列拥堵或超出明细条数时，可能看到 `policy_log_truncated` / `dropped_before`。应限制容器日志的访问权限和保留期限。

Rust 的耗时覆盖进入处理到响应生成，不包含客户端收完响应的时间。日志写出拥堵时，允许丢日志但不让请求等待或拒绝请求；恢复后 `dropped_before` 会报告丢失条数。因此业务日志不是完整审计记录。MySQL 不开启记录全部 SQL 的 general log。

## 启动与下游故障

ACloud 后端输出 `event: "startup"`：应用配置、MySQL 连接和表检查、权限快照、监听等阶段分别记录。后端阶段用 `begin`、`ok`、`failed` 表示进度；`listener: listening` 只表示端口已绑定，不等于依赖已经就绪。Policy 新节点等待第一份快照时记录 `waiting_for_sync`，成功后记录 `active` 和版本。各 Web 进程记录配置、静态入口与监听阶段。MySQL 和 Caddy 使用自身启动日志。

Account 的 `dependency_health` 只在数据库检查状态变化时记录：`mysql_connect` 失败表示未连上，`mysql_schema` 失败表示连上但所需表或权限检查失败。IAM 登录收到 Account 连接错误、超时或非预期 HTTP 状态时，记录 `dependency_request_failed` 的类别和状态码；不打印账号密码、Token、URL、SQL 或错误响应体。正常的密码校验拒绝不是依赖故障。


### Pod 已就绪，但登录或读取返回 503

健康检查只确认各进程的本地就绪状态，不保证整条授权链路可用。IAM、Account、DNS 和 Kubernetes 的健康端点可以同时返回 200，
而受保护接口因 Policy 不可用返回 503。Policy 的 `GET /ready` 返回 200 时只表示**该副本已加载某一版快照**，`revision` 是它当前的版本；
不保证它已追到 IAM 刚提交的版本。它不返回快照指纹，也不是业务访问验证。

按照下列顺序排查，不用先清库或删 Policy 的 PVC：

1. **先区分登录依赖和策略同步。** IAM 登录日志若有 `dependency_request_failed`，先检查 IAM Pod 到 Account Service 的连通性，以及 Account 的数据库连接和表检查日志。Account Pod 自己返回 200，不能证明 IAM 到它的网络路径可达。同步失败则看 Policy 的 `policy_sync`：`connect_failed` 或 `timeout` 指向连通性；`headers/upstream_http_error` 且状态码 401 时，核对 IAM 和 Policy 引用的同步 Secret 是否一致，不打印其值。
2. **再看版本是否追上。** 对照各 Policy 副本近期的 `policy_snapshot_install` 以及判定汇总中的 `requested_revision` 和现用版本。落后的边缘节点不使用旧版 Allow。若版本相同仍返回 503，继续查不一致原因，例如快照指纹不同；不要以“版本号相同”判断已可放量。
3. **用正常的只读请求做确认。** 使用标准登录的已授权用户，在明确的账号或项目范围读一页已知数据，验证业务状态和日志版本。记录“拒绝”和“不可用”的区别：已登录但无权通常是 403；当前策略无法确认时不返回受保护记录，可看到 503。不要把内部 Policy 凭据带进浏览器或公开命令记录。

以上区别由本地双副本及四服务联调回归覆盖：滞后副本的 `/ready` 仍返回 200，但拒绝评估尚未加载的版本；
Policy 停机期间其余服务的本地健康正常，业务不放行，同一会话在恢复后可继续。
