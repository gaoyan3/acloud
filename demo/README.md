# Docker Desktop 本地联调

不连接 K3s。设置 `ACLOUD_ROOT_PASSWORD` 后，先运行 `docker compose -f demo/compose.yaml up -d mysql`。再运行 `docker compose -f demo/compose.yaml exec mysql mysql -uroot -p`，按 [四库初始化](../tools/README.md) 粘贴 SQL。本地容器不自动执行初始化。

把四个服务 SQL 的各自密码设为 `ACLOUD_IAM_DB_PASSWORD`、`ACLOUD_ACCOUNT_DB_PASSWORD`、`ACLOUD_DNS_DB_PASSWORD`、`ACLOUD_KUBERNETES_DB_PASSWORD`，再执行 `bash demo/start.sh`。IAM 与 Kubernetes 页面可从 http://127.0.0.1:18090 访问；登录用户名 `admin`，密码是 Account 初始化时生成 Argon2id 哈希的原密码，不是 MySQL root 密码。

`docker compose -f demo/compose.yaml down` 可停服务并保留本地数据。此入口只用于本机联调。
