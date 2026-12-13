# ACloud IAM 三层作用域：本地 Review

这是基于 master `580ae54b6d54b2921741fd1dace93789469f737f` 的本地验证分支内容。没有提交、推送、镜像发布或集群变动。旧控制面、Server 和 Policy 节点启动路径未替换。

## 运行范围

- 使用一个 MySQL schema 存储全局用户、系统/账号/项目作用域、成员、用户组、角色、策略、角色绑定、资源归属和变更审计。无账号目录文件，不为账号重复部署服务。手工执行 [四库初始化 SQL](../tools/README.md)；管理员密码哈希只写入 Account。之后在页面在线建账号、项目、用户及授权。
- 页面右上角显示登录人的姓名，点姓名查看当前账号和切换已授权账号。顶部项目筛选只列当前账号下可进入的项目，不改变账号或授权边界。系统工作区是独立入口，不伪装成账号。账号/项目可见性与资源授权分开。项目成员可看父账号名称用于导航，不获得父账号的管理接口访问权。账号级成员资格覆盖该账号下的项目，但不等于资源 Allow。账号/项目管理员只能管理相应作用域；管理员委派需由父层管理者完成。
- 策略、角色、资源有自己的归属，角色授权记录有独立的生效范围。在同一作用域内可引用；父作用域对象只有标记可复用才在下级可引用。禁止引用其他账号或平级项目对象。项目 IAM 模板默认不外借。
- 写操作提交前检查预期版本，先更新事务内容，再在提交前验证可以生成新内存视图，最后原子发布。每次授权验证只读一份内存视图，资源归属取自登记表，不从页面选择推断；同一批检查逐资源覆盖，现有 IAM 编译器负责策略语义。声明条件、ARN 等依旧由现有内核解释，不另写一个简化的 IAM 求值器。

## 个人角色切换

在右上角打开个人菜单。「全部角色」保留默认授权行为；「开发」「运维」等角色来自该用户在当前账号实际生效的直接或用户组角色绑定（包括账号下项目级绑定），并非账号角色目录。选择写入标签页 URL，换项目保留当前账号的选择，换账号清除原选择。

选择角色后，只能从所选角色的适用绑定获得 Allow，其他角色不会贡献 Allow。所有原本适用的明确 Deny 仍保留，角色选择不能绕过账号的限制。服务端和边缘在一次授权快照中重新验证选择，角色撤销、不属于此账号或未分配均拒绝，不回落到全部角色。本地单角色模式不继承账号/平台管理权限；管理功能未纳入所选角色的 IAM Action 时，必须显式切回全部角色才可管理。角色不是新登录身份，密码和存量库结构不用变。

桌面和 390px 窄屏共用同一套导航和管理操作。窄屏导航与表格可局部横向滚动，个人菜单保持在视口内；允许、显式拒绝和隐式拒绝均有文字标签，不依赖颜色判断。

新版控制台保留 React + Vite，按组件引入 [Arco Design React](https://arco.design/react/docs/start) 的表单、下拉选择器、卡片、表格和标签。只有进入新版工作区才加载 Arco 样式和组件；旧版入口不迁移。没有修改服务端授权规则。

## HTTP（本地 Review 路由）

| 方法 | 路径 | 用途 |
|---|---|---|
| GET | `/api/session` | 当前会话、身份和可见作用域 |
| POST | `/api/login` | JSON `{username,password}` |
| POST | `/api/logout` | 清除当前会话 |
| POST | `/api/scoped/workspace-accounts-page`、`/api/scoped/workspace-choices-page` | 分页读取可切换的账号和项目 |
| POST | `/api/scoped/workspace-context` | 当前产品的账号、项目与所选角色 |
| POST | `/api/scoped/catalog-page`、`/api/scoped/catalog-item` | 分页读取角色或策略，以及按 ID 读取详情 |
| POST | `/api/scoped/workspace-members-page`、`/api/scoped/groups-page`、`/api/scoped/grants-page` | 分页读取成员、用户组和授权绑定，各自执行相应的策略检查 |
| POST | `/api/scoped/changes` | `{expected_revision,change}`；账号、项目、用户、成员、政策、角色、组、角色授权和资源的变更 |
| POST | `/api/scoped/check` | `{action,resources,user?,revision_floor?,active_role?:{account,role}}`；代他人验证需 `iam:SimulateUserAccess`，查询者须有 `iam:GetResource` 才返回资源归属 |
| GET | `/internal/scoped/snapshot/{after}` | 仅同步凭据允许；版本未前进则 204；不包含密码哈希 |
| GET | `/v1/scoped/status`（边缘） | 生效版本 |
| POST | `/v1/scoped/check`（边缘） | 独立网关凭据，指定用户，校验最低生效版本 |

管理接口检查当前会话身份及实际作用域。账号工作区路径使用 `a/<账号>`，项目路径使用 `a/<账号>/<项目>`。资源 ARN 批量验证入参不准伪造项目字段。

## 本地复测

在已有 Rust、Node、MariaDB Connector/C 开发库、MySQL 8.4、Python PyMySQL 和 Playwright Chromium 的环境执行：

```sh
cargo build --locked -p acloud-iam-api
(cd web/acloud-iam && npm ci && npm run build)
python3 tests/scoped-review-local.py target/debug/acloud-iam-api ./review-screenshots
```

脚本启动独立临时 MySQL、Rust API、独立 Rust 边缘进程和 Web，并以 Chromium 实际操作。边缘端不提供 MySQL 凭据，SQLite WAL/FULL 落盘后再发布内存；断开中心并重启后，验证本地已生效版本和较新版本请求的 stale 拒绝。不会连接现有集群。若非系统安装，设置 `ACLOUD_REVIEW_MYSQLD`、`ACLOUD_REVIEW_MYSQL_BASE`、`ACLOUD_REVIEW_MYSQL_MESSAGES`、`ACLOUD_REVIEW_MYSQL_LIBS`；浏览器可设置 `CHROMIUM_EXECUTABLE` 和 `PLAYWRIGHT_MODULE`。

## 当前边界

- 这是仅 loopback 的本地验证入口。React 通过 Web 代理访问 Review API。边缘进程用独立同步凭据轮询中心，仅在版本变化时取全量安全快照，写入 SQLite 后原子发布；网关校验使用独立凭据。生产 BFF、旧数据迁移、现有增量发布协议和按账号生产分发尚未切到新模型。测试页面的版本来自管理面，独立边缘状态走 `/v1/scoped/status`。
- 目前变更在单一全局版本下发布，整份视图在写入期间重建，边缘测试使用 100 ms 轮询，不代表高频热更新或百万数据可接受；授权路径没有 SQL。后续正式版本需要账号分片、按账号增量同步与编译、批量并发验证。
- `check` 是本地策略验证，不是生产数据面接口。当前标准 seed 只注册 `docs:Get`；项目资源身份取自服务端资源表。策略管理是身份策略的创建与复用；并未把所有已有 IAM 策略层全部纳入新的 CRUD。会话存在本地内存，不支持复制；管理变更覆盖创建、授权撤销、成员移除、资源移动，不含所有对象删除和历史版本恢复。
