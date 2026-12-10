# ACloud Kubernetes Web

独立的 React + Vite + Arco 前端，只依赖公共 `@acloud/console-shell`，不引用 IAM 产品的页面、状态或服务客户端。可在和 IAM 不同的域名独立发布。

- `src/App.jsx`：产品导航、当前账号或项目集群列表、后端搜索与分页、加载/空态/权限错误。
- `src/ClusterDetail.jsx`：按需加载的只读集群详情。
- `src/workspace.mjs`：链接和账号/项目/角色上下文；未知或撤销的选择不降级为全权限。
- `src/api.mjs`：同源会话以及集群、节点、Pod API。浏览器仅请求同源入口，不直接访问 IAM 内部鉴权接口或真实集群。

在仓库中保留 `packages/console-shell`（构建时工作区相对路径）。本项目独立安装和构建：

```sh
cd web/acloud-kubernetes
npm ci
npm test
npm run build
```

部署 `dist/` 到 Kubernetes 产品域名，静态资源和 `/api/*`、`/auth/*` 交给同源入口（本地审阅用配套 Node 入口）。同源 `GET /api/session` 提供用户、账号、项目、角色；会话响应可通过 `products.iam` 提供 IAM 地址。作为构建时备选地址，也可设置 `VITE_IAM_ORIGIN`。同源入口需要配置 `PORTAL_KUBE_BACKEND_URL` 指向 Kubernetes 服务，不能用 IAM 库或旧版 IAM 演示数据代替。登记集群使用 `POST /api/kubernetes/clusters?scope=…`：浏览器发送会话和操作意图标识；Kubernetes 服务通过受信的 IAM API 鉴权，只写自己的目录库。集群、节点和 Pod 路由 `GET /api/kubernetes/{clusters,nodes,pods}` 共用分页约定：

- `scope` 必填，`role` 可选；节点和 Pod 还支持 `cluster` 精确筛选，Pod 支持 `namespace` 精确筛选。
- `limit` 默认为 20，范围 1–100；`q` 为后端不区分大小写的字面子串搜索。请求下一页时把上一页 `next_cursor` 原样放入 `after` 参数，并保留原搜索和范围参数。
- 每一页在 MySQL 按稳定唯一键分批候选，再经 IAM Policy 鉴权，最多返回 `limit` 个可见条目。响应包含 `items`、`next_cursor`（没有下一页时为 `null`）、`revision`、`source`；不返回未授权条目或精确总数。
- 这是实时浏览而非快照导出；每页都重新鉴权。翻页期间新增到游标之前的记录在刷新后可见。单次加载若检测到权限版本变化会要求重试。
- 集群选项支持后端检索；只有库存权限、无集群列表权限时仍可按集群 ID 和命名空间精确查询。

本地演示集群明确标注为演示数据，不连接真实集群，不执行集群操作。
