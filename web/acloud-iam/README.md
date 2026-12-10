# ACloud IAM 前端

独立的 React、Vite 和 Arco Design 应用，产品入口为 `/iam/`。账号、项目、角色、策略、授权及鉴权模拟在这里实现；不依赖 Kubernetes 前端源码。三个产品入口共用 `web/packages/console-shell` 顶栏。

在仓库根目录运行 `make web` 构建首页、IAM 和 Kubernetes。IAM 输出位于 `web/acloud-iam/dist/`，由独立的 IAM Web 服务提供，首页把同源 `/iam/` 请求转给它并复用登录会话。开发部署使用 `deploy/k3s/web/acloud-iam-web.yaml`，UI 请求新版 MySQL `scoped-console`，没有旧前端或旧登录回退。

账号、项目和角色通过 URL 传递候选值，后端逐请求检查权限，不把 URL 当作授权凭据。

进入 IAM 默认打开用户列表。项目管理中的项目名进入独立详情页，用户组、角色和策略的路径分别为 `/projects/detail/groups`、`/projects/detail/roles` 和 `/projects/detail/policies`（同源开发入口加 `/iam`）。列表只显示当前项目自有对象，后端按范围和当前角色鉴权、搜索、分页；账号级策略仍可在项目鉴权时按原规则继承。发布时更新 IAM API、IAM Web 和 IAM 的 HTTPRoute；不需要数据库迁移。
