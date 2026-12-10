> 最新开发入口：根路径登录后落到独立的 ACloud 首页；`/iam/` 和 `/kubernetes/` 加载独立构建包。K3s 开发部署默认用新 MySQL 管理 API，无旧界面回退。下方双域名桥接仅供单独复测。

# ACloud：IAM + Kubernetes 两个独立前端（本地审阅）

这一增量基于草稿 PR #16 的 commit `9590e911639139700bb9d38e5f00e54ccd1b21fc`。不会写入现有集群，也不会改动生产入口。本地验证地址根据可用端口动态分配。

```text
web/acloud-home/                登录、产品主页、统一静态入口
web/acloud-iam/                 React + Vite + Arco，IAM 产品页面与路由
web/acloud-kubernetes/          React + Vite + Arco，集群列表 / 集群详情与路由
web/packages/console-shell/      两个前端唯一共享的控制台顶栏组件包
review/console-gateway/          单独的 Kubernetes 本地展示网关，不属于任何前端代码
tests/console-products-local.py  一键启动临时 MySQL、IAM、两个域名，跑浏览器验证
```

每个前端有自己的 `package.json`、锁文件、Vite 配置和构建产物。IAM 不导入 Kubernetes 业务代码，Kubernetes 不导入 IAM 业务代码。两个前端只通过 `@acloud/console-shell` 共用产品切换、账号与角色菜单以及项目筛选。产品列表默认收起，点最左上角的产品图标才弹出。JavaScript 共享包使用 React peer dependencies，不替两个产品管理业务全局状态。

## 实际流程

- 浏览器在 `iam.localhost` 登录。选择账号、项目和角色，再通过产品入口进入 `kube.localhost`。两边分别加载自己的页面和资源包。
- 切换产品只把导航需要的账号/项目范围和角色 ID 放入 URL，不传凭据。若 Kubernetes 没有产品会话，由其本地服务发起跳转。IAM 有有效个人会话时不再次要求密码。预览网关验证有效的个人会话、一次性短期授权码、state 和固定回调；为 Kubernetes 发自己的 host-only Cookie。IAM 退出后，下游在下一次会话检查时失效。
- Kubernetes 的集群记录是明确标记的本地样例，不调用真实集群 API。页面列表仍用 IAM 的实际 MySQL 作用域、角色、策略和资源记录做筛选；用户无权访问的账号、项目或角色不得读到样例记录。本地仅验证列表和详情，不签发 kubeconfig，不做任何集群写操作。
- 这是 loopback 测试桥接，不是生产 OIDC 实现。生产接入需由统一身份服务提供标准授权码流程、明确的客户端凭据、受众和 HTTPS 回调；并复用 KubeAccess 的真实集群目录和审计权限。当前不会创建这些线上资源。

## 分开构建和本地复测

```sh
(cd web/acloud-home && npm ci && npm run build)
(cd web/acloud-iam && npm ci && npm run build -- --base=/iam/)
(cd web/acloud-kubernetes && npm ci && npm run build)
cargo build --locked -p acloud-iam-api
python3 tests/console-products-local.py target/debug/acloud-iam-api ./review-products-screenshots
```

本地脚本需要 MySQL 8.4、MariaDB 客户端开发库、Python PyMySQL 和 Playwright Chromium。同旧的 scoped review 可选 `ACLOUD_REVIEW_MYSQLD` 等环境变量，见 [原审阅说明](scoped-review.md)。两个应用独立部署时都需要读取仓库中的共享包来构建；没有部署时注入人员、账号、项目。演示所用域名和桥接凭据是服务连接设置，真实人员与授权来自 MySQL。
