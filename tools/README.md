# ACloud 空库初始化

只支持从空库重新部署，不用旧库升级 SQL。中心服务启动不建表、不导入数据。Policy 边缘节点从 IAM 收到已验证的快照后自动创建本地 SQLite。

## 单份 SQL 空环境初始化（推荐）

完整单文件 SQL 在 [`tools/sql/acloud-init.sql`](sql/acloud-init.sql)，不依赖其他 SQL 文件，也不含真实凭据。Git 中的版本读取会话变量；实际执行用生成后的同名 SQL，凭据已自动写入会话变量，无需手工编辑。维护分库 SQL 时，运行 `python3 tools/build_fresh_bootstrap.py --refresh-sql-source` 更新这份入库文件。

在仓库根目录生成一套本机专用文件，不输入密码或 Token：

```sh
cargo build --locked -p acloud-iam-api
python3 tools/build_fresh_bootstrap.py
```

产物在忽略提交的 `acloud-bootstrap.local/`，均为私有文件。生成器只写文件，不连接数据库或集群，不覆盖旧产物。

1. 只对**全新 MySQL 数据卷** apply 生成的 `acloud-mysql.ready.yaml`，不要再 apply 仓库里的原版 MySQL YAML。
2. 等 MySQL 就绪，用管理员在同一实例执行生成的 `acloud-init.sql`。无需改文件、无需预先执行 `SET` 或其他 SQL，也不要用 `mysql --force`。看到 `acloud_initialized` 再部署其他服务；重复执行同一份 SQL 返回 `acloud_already_initialized`，不重设密码或恢复已撤销的管理员授权。若返回 `acloud_existing_identities_skipped`，则检测到非本次初始化可以接管的身份数据，跳过授权数据写入。
3. 用 `admin-login.txt` 的初始账号登录。服务间 Token 由生成器自动生成，每个 64 字符；SQL 不修改服务端 Token 校验。若要再次生成，请用 `--output` 指定一个不存在的目录；不要在原环境混用两套凭据。

本入口要求四个库在同一个 MySQL 实例。只在全新环境使用，不能用来重置旧环境，不删除现有库、账号或卷。

授权变更记录按操作者精确筛选，区分大小写。空库初始化会建立对应索引；已建表的环境无需重跑初始化，也不会在服务启动时自动新增索引。旧库上的查询行为不变。

## 已建表但 IAM 提示 `missing scoped revision`

仅当确认 IAM 和 Account 没有已有身份数据时，才用完整 SQL 补初始化。不要手插版本行，也不要为此清库或重新应用 MySQL YAML。

从仓库根目录运行 `python3 tools/prepare-acloud-init.py`。它使用当前 kubectl context，读取 `acloud` 命名空间下 `acloud-lab-credentials` 的四个数据库密码；请先核对当前 context 就是目标集群。它需要 Python 的 `argon2-cffi` 或本机 Cargo，仅在本地生成 `acloud-bootstrap.local/acloud-init.sql` 和 `admin-login.txt`，不会写集群或覆盖已有文件。

确认后将生成的 SQL 导入同一台 MySQL，看到 `acloud_initialized` 再检查 IAM。两个本地文件都含凭据，不要提交或共享。

## 手动执行的 SQL

可以用一台 MySQL 放四个 schema，也可以用四台 MySQL；四套账号各只能访问自己的库。用 MySQL 管理员登录后逐份粘贴，不需要 `SOURCE` 或 shell 初始化脚本。用 UTF-8，遇到报错立即停止并核对，不要用 `mysql --force`。

| 执行位置 | 按顺序执行 |
| --- | --- |
| IAM 实例 | `sql/acloud-iam/ddl.sql`、`db-user.sql`、`init.sql` |
| Account 实例 | `sql/acloud-account/ddl.sql`、`db-user.sql`、`admin.sql`（先在本会话设置下方的哈希） |
| DNS 实例 | `sql/acloud-dns/ddl.sql`、`db-user.sql` |
| Kubernetes 实例 | `sql/acloud-kubernetes/ddl.sql`、`db-user.sql` |
| 回到 IAM 实例 | 依次执行 `sql/acloud-account/iam-roles.sql`、`sql/acloud-dns/iam-roles.sql`、`sql/acloud-kubernetes/iam-roles.sql`、`sql/acloud-iam/admin.sql` |

`iam-roles.sql` 由部署人员导入 IAM，不是产品服务去连接 IAM 数据库。账号/项目管理员是使用范围限定的 `*` 权限；DNS 管理员是 `dns:*`。只读按操作显式授予。初始化的 `admin` 只有通过绑定的角色和策略才能获得管理员权限。 新装还会在默认账号为 `admin` 显式绑定「账号管理员」，因此能在该账号的 IAM 用户角色列表中查看；系统级「全局管理员」绑定仍独立。已初始化的环境无需重跑 SQL，可在默认账号通过 IAM 的「管理角色」补这条账号级绑定。

拆分执行时，Account 的 `admin.sql` 返回 `user_id`，供 IAM 的 `admin.sql` 绑定同一人。在同一 MySQL 会话执行会直接沿用；换连接或实例时，先在 IAM 会话执行 `SET @acloud_admin_user_id = 'Account 返回的 user_id';`。

执行 Account 的 `admin.sql` 前，在同一 MySQL 会话设置：

```sql
SET @acloud_admin_password_hash = '替换为本机生成的完整 Argon2id PHC 字符串';
```

哈希参数须为 Argon2id v19，m=19456、t=2、p=1，盐 16 字节、哈希 32 字节。此值不是明文密码。不要把实际密码或使用中的哈希提交到 Git。网页登录仍用 `admin` 和生成该哈希时的原密码。新环境的内部用户 ID 与普通用户一样是随机的 `u_` 加 32 位小写十六进制；单文件初始化会把同一个 ID 写到 Account 和 IAM。旧环境不会被自动改 ID。默认账号 ID 为 `100000000000`，默认项目 ID 为 `1000000000000000`。


已存在的初始 `admin` 如需重置密码，不用清库、也不用重跑 IAM 的 SQL。按上面设置新的哈希，再在同一个会话执行 `SET @acloud_admin_reset = 1;`，随后执行 Account 的 `admin.sql`。返回 `password_reset` 表示只更新了该账号的密码；角色、其他用户不变。默认不覆盖已有账号。以新的浏览器会话验证登录。

## K3s

1. 在 `deploy/k3s/server/acloud-mysql.yaml` 的本地副本填写数据库密码和服务令牌。不复用密钥。所有服务令牌至少 32 个字符；四个 `*-db-password` 与各自 `db-user.sql` 填写值一致。
2. 已有 `acloud` namespace 时，先 apply MySQL YAML（如用外部 MySQL，只在集群创建该 Secret），再手动执行上面的 SQL。外部 MySQL 的主机地址按服务设在各自 YAML 里。
3. 镜像构建完成后，apply `deploy/k3s/server/`、`deploy/k3s/web/`、`deploy/k3s/httproute/`。访问 `https://acloud.example.test/`。Policy 就绪前，权限判断拒绝继续，不回退到绕过鉴权。

单实例四库验收入口：

```sh
cargo build --locked --workspace
python3 tests/four-service-console-local.py --bin-dir target/debug --out /tmp/acloud-four-result
```

验收使用本地 MySQL 8.4 和测试账号，不连接现有环境；依赖见测试文件。只检查 SQL 边界可运行 `python3 tests/four-service-isolation-local.py --static`。

只有 Docker、没有本机 MySQL 二进制时可给验收命令加 `--mysql-image mysql:8.4`。它启动一个临时实例，建四个库并检查账号隔离，只绑定回环端口，退出时清理。GitHub Actions 的 `test/four-databases-*` 分支运行同一验收，不发布镜像。


只有 Docker Desktop / Docker Compose v2 也可以直接验收，无需在宿主机安装 Rust、MySQL 或 Python：

```sh
bash demo/test-four-databases.sh
```

此命令在容器内编译后端，启动单台临时 MySQL 并执行四库验收。只通过容器回环连接，不映射数据库端口，不加载真实数据库凭据；失败返回非零，退出后清理本次测试容器和数据。它不是部署或清库指令。


### 账号详情的项目列表权限

账号详情的「项目」页需要在该账号作用域允许 `iam:ListProjects`，并对返回的项目允许 `iam:GetProject`。账号控制台入口和账号元数据仍分别检查 `iam:ViewAccountConsole`、`iam:GetAccount`。现有自定义策略如需使用该功能，应在对应账号范围明确允许 `iam:ListProjects`；`iam:ListOwnWorkspaces` 仅控制个人工作区选择器。

账号详情的「用户组」「角色」「策略」分别检查 `iam:ListGroups`、`iam:ListRoles`、`iam:ListPolicies`。账号和贡献记录的子项目分别检查对应列表权限，子项目仍需要 `iam:GetProject`，每条记录仍受对应的 `iam:GetGroup`、`iam:GetRole`、`iam:GetPolicy` 控制。自定义策略若逐项枚举操作，需显式加入所需列表动作。
