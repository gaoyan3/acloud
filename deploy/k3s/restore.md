# 在 Codex Cloud 一键启动 ACloud

在云端终端执行。仓库应检出 `master` 分支，默认工作目录为 `/workspace/acloud`。

```bash
cd /workspace/acloud
./deploy/k3s/restore.sh
```

如果是新工作区且尚未克隆仓库，先执行 `git clone -b master https://github.com/gaoyan3/acloud.git /workspace/acloud`。已有仓库先用 `git status -sb` 确认分支和未保存的修改。需要时在干净工作区执行 `git switch master && git pull --ff-only`。脚本不会切分支或拉取代码。

| 使用场景 | 执行方式 | 结果 |
| --- | --- | --- |
| 首次启动 | `./deploy/k3s/restore.sh` | 创建 K3s、构建镜像、初始化四个库、部署并验收 |
| 云环境休眠或节点停止后 | 同上 | 启动原节点，检查原库，恢复门户和观察页。工作负载齐全时跳过构建 |
| 修改代码或需要重新应用业务清单 | `./deploy/k3s/restore.sh --rebuild` | 从当前工作树构建并更新业务服务，保留现有 MySQL 和账号 |

**数据边界**　恢复已有数据需要保留原 Docker 节点、卷和集群 Secret。全新实例只会生成初始数据和新密码。Git 仓库无法还原此前录入的数据。重要数据需提前在云环境之外加密备份四个业务库、数据库用户和授权、配套 Secret 及必要的持久卷。脚本不执行跨实例备份恢复、数据库版本迁移或密码重置。

## 云环境准备

- 使用 Debian 13 amd64 的 Codex Cloud 开发环境，当前用户可写 `/workspace`，本机 rootless Docker 在 `/var/run/docker.sock` 运行。可用 `docker -H unix:///var/run/docker.sock info --format '{{json .SecurityOptions}}'` 检查 `name=rootless`。不要切换到 rootful Docker。
- 基础镜像需提供 Bash、Git、curl、flock、tar、xz、sha256sum、Python 3 和 PyYAML、make、GCC、pkg-config、apt-get、dpkg-deb、Node.js 22.12+ 和 npm。当前环境使用 Node 24。无需 sudo。首次构建建议预留 20 GiB 以上可用空间，Docker 使用 vfs 时尤其注意磁盘占用。
- 首次启动需允许 HTTPS 出站访问 Kubernetes 下载站、GitHub Releases、Docker Hub、static.rust-lang.org、deb.debian.org、crates.io 和 npm。脚本使用官方 Rust 1.85.1 组件并校验 SHA-256，从 Debian 签名索引下载 MariaDB、SQLite 开发包和运行库，在工作区解包，不改系统软件包。
- 在 Cloud 环境设置中允许 **HTTP 3000 和 6443**，通过当前实例的端口预览打开。脚本不会修改平台的网络设置。两个监听地址均为 `0.0.0.0`，观察页无独立登录，会显示资源名称、镜像和事件摘要，请限制预览访问范围。只在可信开发环境使用。

## 启动后怎么用

| 端口 | 用途 |
| --- | --- |
| 3000 | ACloud 门户，登录后访问 `/iam/`、`/account/`、`/dns/`、`/kubernetes/` |
| 6443 | HTTP 只读集群观察页，每 5 秒刷新。可在启动观察页前设置 `ACLOUD_SSH_ENV_ID` 为当前实例的 SSH 环境 ID，具备主机公钥时显示连接说明 |
| 127.0.0.1:16443 | K3s HTTPS API，仅云端回环地址。kubectl 不能使用 6443 观察页作为 API |

脚本最后打印初始登录文件的路径。仅在自己的云端终端查看，不要发送到聊天、提交到 Git 或复制到公开日志。

```bash
cat /workspace/acloud-k8s-debug/lab/private/admin-login.txt
source /workspace/acloud-k8s-debug/env.sh
kubectl get pods,svc,pvc
kubectl get events --sort-by=.metadata.creationTimestamp | tail
```

早期手工部署的默认集群沿用 `/workspace/stack/private/admin-login.txt`。账号改密后请用新密码。云端的 `env.sh` 指向管理员配置，请勿公开。云环境休眠时预览与 SSH 可能中断，无法保证全天在线。

## 脚本按什么顺序部署

1. `restore.sh` 校验端口和节点名，按节点加锁，调用 [local-debug.sh](local-debug.sh) 的 `start`。校验 kubectl 和 crun，创建或启动 rootless Docker 内的单节点 K3s v1.34.5-k3s1。使用 host-gw、native snapshotter、`dev.k8s.example.test` 集群域名和 `acloud` 命名空间，等待 CoreDNS、local-path 就绪。底层参数见 [单节点说明](local-debug.md)。完整环境请始终使用 restore.sh，单独执行 local-debug.sh 的默认动作会覆盖门户配置。
2. `lab/stack.py` 导入 MySQL 8.4 和 Caddy 2。首次启动、缺少业务工作负载或明确要求重建时，`lab/toolchain.sh` 准备编译环境，`lab/build.sh` 执行锁定版本的 Cargo 构建和五个前端的 npm ci、Vite 构建。前端在临时副本中编译，保留工作树的 dist 和 node_modules。生成一个后端镜像和五个前端镜像，通过 `k8s-import` 导入节点，不依赖私有镜像仓库。
3. 仅在全新部署时运行 [空库初始化工具](../../tools/README.md)，随机生成数据库凭据、服务密钥和管理员密码。创建 Secret、MySQL 服务和 StatefulSet。等待实际 SQL 查询成功，确认没有 acloud-* 库后执行一次初始化 SQL。随后校验 account、dns、iam、kubernetes 库的表数量和 IAM 版本记录。
4. 读取 `server/` 和 `web/` 的清单，替换本地镜像，移除门户固定 Cookie 域。通过同源门户代理访问后端，无需外部 Gateway。等待 10 个 Deployment 和 2 个 StatefulSet。DNS 处于数据库模式，Kubernetes 产品页管理目录记录，不会操作调试集群。
5. `lab/preview.py` 启动可重连的端口转发和观察页，验证五个页面、四个健康接口及观察页。观察页使用命名空间只读身份，短期令牌在云端自动刷新。

## 状态和故障处理

默认状态目录为 `/workspace/acloud-k8s-debug`。其中 `config` 是集群配置，`lab/` 保存构建缓存、工具链、凭据、数据库资源 UID、进程号和日志。不要将此目录添加到 Git。

- 构建失败时检查 `lab/build.log`、网络及 `df -h /workspace`。修复后重新运行。重建会保留旧镜像，频繁重建时检查 `docker system df`。
- 服务未就绪时先加载上面的 env.sh，再执行 `kubectl describe pod <名称>`、`kubectl logs <名称> --all-containers --tail=60`。节点刚启动可能需要数分钟。预览问题检查 `lab/web.log` 和 `lab/watch.log`。只在私有终端查看日志，尤其是 `mysql-error.log` 和 `secret.log`。
- 发现旧目录但节点丢失、MySQL 资源不完整、Secret 或 PVC 的 UID 改变、初始化中断或表不完整时，脚本停止。先查原 Docker 存储、`kubectl get pvc` 和 `kubectl get secret acloud-lab-credentials`，核对备份与凭据。不要删除标记、覆盖 Secret 或在已有库上重放 SQL。
- 需要隔离演练时，给新节点分配一组空闲端口。以后恢复该节点也使用相同参数。新实例的状态位于 `/workspace/<节点名>-debug`。

```bash
K3S_NAME=acloud-sandbox K3S_PORT=18443 WEB_PORT=13000 WATCH_PORT=16444 \
  ./deploy/k3s/restore.sh
```
