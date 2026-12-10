# 同机本地开发

先准备 MySQL 8.4，启用 ROW binlog，关闭 binlog 事务压缩，创建专用 DB、业务账户和独立订阅账户。见 [控制面文档](control-protocol.md) 或 [K3s MySQL 部署](../deploy/k3s/mysql/README.md)。新安装默认命名为 `acloud-iam`，可通过 `POLICY_MYSQL_DB` 对接已有数据库。下面的命令从项目根目录运行；各终端通过本机 Secret 配置注入所需变量，不要复制真实凭据进仓库。

1. API：设置 `POLICY_CLUSTER_ID`、`POLICY_MYSQL_*`、`POLICY_BINLOG_*`、`POLICY_ADMIN_TOKEN`、`POLICY_SYNC_TOKEN`，需追踪时设置 `POLICY_TARGET_NODES=edge-a`。仅在空库首次传 seed：
   ```sh
   target/release/acloud-iam-api 127.0.0.1:7700 crates/iam-core/examples/initial.jsonl
   ```
2. Policy：设置同一 cluster 和 sync token；设置 `IAM_ADMIN_TOKEN`、`IAM_CHECK_TOKEN` 两份不同凭据：
   ```sh
   mkdir -p var/edge-a
   POLICY_NODE_ID=edge-a IAM_REQUIRE_LOCAL_IDENTITY=1 \
     POLICY_CONTROL_URL=http://127.0.0.1:7700 \
     target/release/acloud-iam-policy sync var/edge-a/policy.sqlite 127.0.0.1:7800
   ```
3. Server：注入同一 `POLICY_ADMIN_TOKEN` 和一个独立 `PORTAL_PASSWORD`：
   ```sh
   PORTAL_ORIGIN=http://127.0.0.1:8090 POLICY_CONTROL_URL=http://127.0.0.1:7700 target/release/acloud-iam-server
   ```
4. Web：`cd acloud-iam-web && node serve.mjs`，打开 http://127.0.0.1:8090。开发模式可运行 `npm run dev`。

路径：浏览器后端使用 `/api/*`；管理控制面使用 `/v1/changes`、`/v1/releases/{revision}` 等；可信网关调用 `POST /v1/iam/check-user`。原 Python 同步器文档在 `legacy-edge-notes.md` 中仅作历史参考；本版本启动命令如上。
