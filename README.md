# ACloud 开发控制台

[IAM 建设计划与 OKR](docs/iam-program.md) · [技术规范](docs/iam-rfcs/README.md) · [IAM 资源授权模型](docs/iam-authorization-model.md) · [总体架构](docs/iam-architecture.md) · [开发任务与依赖](docs/iam-tasks.md) · [任务分工表 CSV](docs/iam-tasks.csv)

[Codex Cloud 一键部署和恢复完整环境](deploy/k3s/restore.md) · 在 master 分支运行 `./deploy/k3s/restore.sh`，启动 K3s、MySQL、业务服务、门户与观察页。

[平台能力评估与演进路线图](docs/acloud-roadmap.md) · 查看建设顺序、DNS 数据范围验收样例和高可用验证计划。

**当前开发入口只有新版。** 登录后默认进入 ACloud 首页，再选 IAM 或 Kubernetes。默认部署不再读取账号目录 JSON，也不回退旧页面。

- `server/acloud-iam/{api,policy,server,core}`：IAM 后端、边缘引擎、历史独立服务组件和共享内核。
- `web/acloud-home`：登录和产品首页；`web/acloud-iam`：IAM；`web/acloud-kubernetes`：集群目录；`web/packages/console-shell`：共享顶栏。
- 开发部署保留已有浏览器域名，入口后端改为首页 Web 服务。初次启动空的新版表时，用户名为 `gaoyan`，密码使用现有实验部署的登录 Secret；后续重启不重置密码。
- 新版管理数据写入同一个 MySQL 中的独立表。不会删除或自动迁移旧权限数据。Kubernetes 仍是经过真实 IAM 授权过滤的演示目录，不连接真实集群；旧 `/v1` 机器鉴权链路没有自动迁移。

# acloud IAM

一个源码仓库，后端和三个 Web 应用独立部署。策略实现与存储协议保留，页面后端和边缘同步均为 Rust。前端是 React + Vite，Node 仅用来构建/托管前端及同源代理。

| 项目 | 技术 | 入口与职责 |
|---|---|---|
| [acloud-iam-policy](server/acloud-iam/policy) | Rust | `acloud-iam-policy sync DB 127.0.0.1:7800`：同步事件、在本地持久化、热切换并鉴权；同步与求值分进程 |
| [acloud-iam-api](server/acloud-iam/api) | Rust | `acloud-iam-api 127.0.0.1:7700 [SEED]`：MySQL 控制面、策略发布和节点状态 |
| `acloud-iam-server`（K3s 服务名） | Rust | 使用 [acloud-iam-api](server/acloud-iam/api) 镜像运行 `scoped-console`，负责登录、会话及 IAM 管理数据 |
| [acloud-home-web](web/acloud-home) | React | 登录和首页；同源路由转发 |
| [acloud-iam-web](web/acloud-iam) | React | IAM 页面 |
| [acloud-kubernetes-web](web/acloud-kubernetes) | React | Kubernetes 页面 |

```text
Browser → acloud-home-web
  /api/*       → acloud-iam-server → MySQL
  /iam/*       → acloud-iam-web
  /kubernetes/* → acloud-kubernetes-web
Trusted gateway → acloud-iam-policy (local authorization)
acloud-iam-policy ← acloud-iam-api ← MySQL (ROW binlog sync)
```

`server/acloud-iam/core/` 是公共 Rust 库，不是第五个服务。它保留策略语法、求值、索引、SQLite 和控制面协议。三个独立二进制用 Cargo workspace 共享锁文件。用 `acloud-iam-policy iam-format|iam-validate|iam-check|iam-explain` 运行策略工具。应用运行时不依赖 Python；Python 只用于测试及实验。

## 构建、联调

Linux 上安装 Rust 1.85.1+、C 编译器、pkg-config、MariaDB Connector/C 与 SQLite 开发包（Debian：`libmariadb-dev libsqlite3-dev`），以及 Node.js 22.12+。页面建议用 Node 24。

```sh
make build                 # Rust release binaries
make web                   # React dist
make test                  # 构建 Web；运行 Rust、Web 和本地烟测
make images REGISTRY=registry.example.com/acloud TAG=0.4.0
```

### 列表鉴权回归

先运行 `make web` 和 `cargo build --locked --workspace`，并准备本机 MySQL 8.4 的 `mysqld`、`mysql` 与 Python 的 PyMySQL。脚本为每组用例创建临时 MySQL 数据目录，仅使用本机回环地址，不连接部署环境。

```sh
python3 tests/list-policy-regression-local.py --bin-dir target/debug --out "$(mktemp -d)"
```

默认运行七组 IAM 和账号用例，检查实际 Policy 请求数、分页结果及拒绝场景。系统角色用例会增加 12 个无关账号，验证列表、成员和授权选择器的调用次数保持不变。用 `--case iam-role-policy-directories` 可以只跑指定用例；用 `--help` 查看其他可选值。输出目录包含每组日志与 `summary.json`；重跑时选一个新目录。若 MySQL 工具不在 PATH，可通过 `ACLOUD_REVIEW_MYSQLD` 和 `ACLOUD_REVIEW_MYSQL` 指定本机可执行文件。

需要检查大规模账号目录、稀疏工作区选择、账号侧个人用户关联、继承角色的用户组来源、以及多项目下的角色和用户组搜索时，可单独运行扩展回归。它检查真实 Policy 调用与分页结果，也覆盖明确拒绝和无法判定时不返回数据的路径。

```sh
python3 tests/list-policy-regression-local.py --scale --bin-dir target/debug --out "$(mktemp -d)"
```

需要用浏览器验证「用户名、成员身份和账号负责人不会自动获得权限」时，构建 Web 后单独执行：

```sh
python3 tests/list-policy-regression-local.py --case iam-strict-admin-browser --bin-dir target/debug --out "$(mktemp -d)"
```

该用例需要 Node.js、Playwright Core 和 Chromium；可用 `PLAYWRIGHT_MODULE`、`CHROMIUM_EXECUTABLE` 指定本机路径。它验证真正授权后允许操作、拒绝或撤权后同一会话立即失效，以及被拒绝的操作不会写入数据库。默认和 `--scale` 不运行此浏览器用例。

### IAM API 与 IAM Policy 升级顺序

账号列表和用户详情的跨项目关系搜索会向 IAM Policy 发送按账号或项目范围裁剪的批量判定请求。滚动升级时先更新 IAM Policy，再更新 IAM API；回滚时顺序相反。新版 Policy 能处理旧 API 的请求；旧 Policy 不认识新增字段时会拒绝请求，API 返回 503，不会放行或展示部分数据。

## 管理账号和项目

在 IAM 的「账号管理」创建和编辑账号，点击「查看项目」进入该账号的项目列表。账号和项目通过版本化的 `/api/scoped/changes` 写入 MySQL，修改记录写入 `scoped_audit`。部署文件只配置数据库连接和首位管理员引导，不初始化业务账号或项目。账号和项目 ID 分别由后端生成 16/18 位数字，API 以字符串传输；账号英文名在平台内唯一，项目英文名在同一账号下唯一；显示名称和说明可改，编号不变。已有账号和项目首次启动时补齐编号，不改已有权限绑定；只允许删除没有项目、成员、角色、策略、授权或资源的空工作区，不级联删除。

从个人菜单选账号后，项目筛选默认为「全部项目」。列表只汇总该账号下有权查看的项目；选具体项目才收窄。系统级仍可作为资源归属，不再提供单独的个人菜单切换项。

## 统一归属

策略、角色、用户组和资源都用 MySQL 外键 `owner` 指向同一棵系统、账号、项目树。目录 API 返回 `ownership`（级别、实际归属、账号、项目），账号和项目不重复写入对象表，避免出现互相矛盾的归属。项目下引用的账号级或系统级模板仍显示原归属；授权绑定的生效范围单独校验。页面只列出能管理的创建目标，后端再验证写权限及策略是否可引用。

## 用户开通与权限明细

管理员可在账号或项目下新建个人用户并设置初始密码。用户、Argon2id 密码哈希和普通成员关系在同一事务写入 MySQL；初始成员身份不自动授予操作权限。账号或项目管理员也可添加已有用户，之后通过用户组或直接绑定角色授权。用户用自己的用户名与密码登录，可查看有权进入的账号与项目。

「用户与成员」里的权限明细区分直接授权、用户组授权、角色和关联策略以及绑定生效范围。管理员可查看自己管理范围内的成员，普通成员只看自己的明细；是否允许访问具体资源由后端 IAM Policy 根据实际请求与策略条件判定。

## GitHub CI

普通 PR 和 `master` push 按文件变更选择受影响的测试和镜像。只改某个前端或后端，不构建其他镜像；公共 React 组件变化验证三个前端，IAM Rust 内核变化验证依赖它的 API 和 Policy。文档和部署 YAML 不重建镜像，单改测试文件也不推镜像。判断详情见 GitHub Actions 的 **Detect affected services** 摘要。

`v*` 发布标签、手动运行 CI、工作流或全局构建配置变化仍可全量验证。PR 只构建不推送；`master` 只推本次选中的镜像。

## K3s 快速联调

每个服务一份 YAML，命名空间为 `acloud`。前提：K3s 的 **cluster domain** 是 `dev.k8s.example.test`（仅把集群名字改成这个值不会改变 DNS），已创建 `acloud` 命名空间，并有 `local-path` StorageClass。

先确认新镜像已发布。首次部署在本地填写 [MySQL YAML](deploy/k3s/server/acloud-mysql.yaml) 的 `stringData.password`，不要提交实际密码；复用旧 PVC 时继续用当前 MySQL root 密码。

```sh
kubectl apply -f deploy/k3s/server/
kubectl apply -f deploy/k3s/web/
```

### 使用 Envoy Gateway

三个 HTTPRoute 已放在 `deploy/k3s/httproute/`，父 Gateway 统一为 `envoy-gateway-system/eg`。等新 Web 镜像发布后，更新 Web 并应用路由：

```sh
kubectl apply -f deploy/k3s/web/
kubectl apply -f deploy/k3s/httproute/
```

| 入口 | 路由 |
|---|---|
| `http://acloud.example.test` | 首页和登录 |
| `http://iam.acloud.example.test` | IAM 前端 |
| `http://kubernetes.acloud.example.test` | Kubernetes 前端 |

产品入口用各自域名根路径。IAM 各菜单由独立路径区分，例如 `/users`、`/roles` 和 `/policies`；已选工作区（含登录后的默认值）始终保留 `account`、`project`、`role` 三个查询参数。例如 `/roles?account=engineering&project=&role=` 表示该账号下的全部项目、全部已分配角色；具体项目填英文标识，具体角色填角色 ID。没有可访问账号时不填虚构值。链接只记录选择，查看和操作仍由 IAM Policy 鉴权。 项目新建和编辑使用 `/projects/new` 与 `/projects/edit`；用户、用户组的角色管理及其它列表编辑操作走各自的 `/actions` 页面，可刷新或返回列表。三个域名的 `/api/` 统一使用首页服务转发到同一个页面后端，保留原始 Host。一次登录后三个产品域名共用会话。不需要重部署 MySQL 或更改集群内部 Service 域名。

把三个内网 DNS 记录指向 `eg` 的入口地址；HTTPRoute 不自带 DNS。 使用自定义后缀时，保持 `acloud.<域名后缀>` 与 `{iam,kubernetes,account,dns}.acloud.<域名后缀>` 的命名结构，同步修改 HTTPRoute、DNS 记录和 Home Web 的 `PORTAL_COOKIE_DOMAIN`（填首页域名）。前端从当前域名推导产品入口，不需要为不同后缀重新构建镜像。Gateway listener 需允许 `acloud` 命名空间挂载，通过 `kubectl get httproute -n acloud -o yaml` 查看 `Accepted` 与 `ResolvedRefs`。内网开发不要把其他服务放到 `*.acloud.example.test`（这里共享登录 Cookie），也不要把本配置直接对公网暴露。

集群服务命名统一为 `<service>.acloud.svc.dev.k8s.example.test`。策略鉴权入口示例：`http://acloud-iam-policy.acloud.svc.dev.k8s.example.test/v1/iam/check-user`，仍需可信网关凭据。

同机联调请看 [本地启动](docs/local.md)。

## 从原 Policy 项目升级

- MySQL 表结构、事务版本和日志不变。新安装的实例叫 `acloud-mysql`、IAM 专库叫 `acloud-iam`；已部署旧库时请先复用原连接参数和 **原来的** `POLICY_CLUSTER_ID`；切换前备份现有数据库，不能直接覆盖。
- 在同一 PVC 保留原 SQLite 文件路径和集群标记；先停旧边缘，再启新边缘，不让两个进程共用一个 SQLite。
- 边缘通过内部 HTTP 连接控制面，不需要证书。默认 async 继续现有断网行为。旧节点 ID 对历史发布依然有效；改成新 ID 就把发布目标设置为新的 Pod 名称。
- BFF 会话只存在内存，迁移后需重新登录。API 路径、cookie 名、操作 ID 重试、冲突和 JSON 数值精度兼容。管理台仍是单管理员原型，不等同于企业 SSO/审计。
- `benchmarks/` 保留旧 Policy 版的复现脚本与历史报告，不是 acloud 本版性能结论。CPU 隔离仍是独立实验，未改变默认配置。本版也未部署生产。

## 一键本地浏览器联调

使用 Docker Desktop 时，先手动初始化四库，再启动本地联调。详见 [demo/README.md](demo/README.md)。


### 更新 IAM 策略和角色

策略可以编辑显示名称、说明和原始 IAM JSON；角色可以编辑显示名称和说明。编辑不会更换 ID、ARN、归属或关系。策略正文会影响已经关联的角色；内置角色与策略不可在页面修改。编辑依赖 `iam:UpdatePolicy` / `iam:UpdateRole` 对目标资源的授权。


### 账号管理员权限

账号管理员只有一条 `Allow`：`Action: "*"`、`Resource: "*"`。Policy 只在角色绑定的账号及其项目下评估这条规则；新接入并完成 IAM 注册的账号内操作不必逐项加入模板。其他账号、系统操作和角色授权范围不变；显式拒绝仍优先。项目管理员采用同样的写法，但只在绑定的单个项目生效。只读模板显式列出读操作。

账号级角色可在授权时选择「全部项目（*）」，只覆盖这个账号的项目，不等同于「整个账号」。详见[使用和部署说明](docs/iam-all-project-role-bindings.md)。
