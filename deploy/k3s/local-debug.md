# 在 Codex Cloud 部署单节点 K3s 和 ACloud 首页

需要 MySQL、全部业务服务和观察页时，请使用[完整环境一键恢复](restore.md)。

适用于 Linux amd64、可写的 /workspace、本机 rootless Docker 套接字 /var/run/docker.sock、Bash、curl、flock、Git 和 Node.js 22.12+（已用 Node 24 验证）。首次安装需要访问 dl.k8s.io、GitHub Releases、Docker Hub 和 npm。

## 通过 SSH 使用

在包含本脚本的仓库根目录执行以下命令。首次部署和更新首页使用同一条命令。

```bash
cd /workspace/acloud
./deploy/k3s/local-debug.sh deploy
source /workspace/acloud-k8s-debug/env.sh
kubectl get nodes
kubectl get pods,svc
kubectl logs deployment/acloud-home-web --tail=30
kubectl exec -it deployment/acloud-home-web -- sh
```

每个新终端都需要加载 env.sh。它只设置当前会话的 PATH 和 KUBECONFIG。配置文件包含集群管理员凭据，请勿分享或提交。原来的 /workspace/k8s/env.sh 仍指向同一个默认节点。

- `start` 创建或启动节点、准备系统镜像并检查 CoreDNS 和本地存储控制器。已有容器会保留部署。新建的空集群需要运行 deploy 才会安装首页。
- `deploy` 包含 start，在临时目录运行 npm ci 和 Vite 构建，将首页打包为 Node 24 镜像。每次生成新标签，通过 docker save 和 ctr 导入节点，使用仓库 web/acloud-home.yaml 的临时副本，改为本地镜像及 Never 拉取策略。随后应用 Service 和 Deployment，等待滚动更新并验证。
- `verify` 刷新本地工具及凭据，检查已有节点和部署，从 Pod 内通过集群 DNS 请求首页，要求返回 HTTP 200 且包含 ACloud，并读取日志。不会创建节点或修改工作负载。

## 配置与边界

| 项目 | 默认配置 |
| --- | --- |
| 节点 | K3S_NAME=acloud-k8s，K3s v1.34.5-k3s1，重启策略 unless-stopped |
| API | K3S_PORT=16443，仅发布到 127.0.0.1，映射容器 6443 |
| 工具目录 | /workspace/节点名-debug，kubectl v1.34.5 和 crun 1.32 均验证 SHA-256 |
| 集群网络 | Flannel host-gw，Pod 10.42.0.0/16，Service 10.43.0.0/16，域名 dev.k8s.example.test |
| 应用 | acloud 命名空间，acloud-home-web 单副本，ClusterIP 8090，探针 GET / |

只在 rootless Docker 内使用特权节点容器。宿主未委派 cgroup，节点内使用 crun 禁用 cgroup 管理，kubelet 开启 KubeletInUserNamespace，关闭分级 QoS 和节点资源强制分配。内核消息设备用空 FIFO 兼容，无法依赖内核 OOM 通知。使用 native 快照和 host-gw 避开嵌套 overlay 与 VXLAN 限制。集群内部地址加入 NO_PROXY，以便日志请求直达 kubelet。未启用 NetworkPolicy、Traefik、ServiceLB 或 metrics-server。仅供可信代码单机调试。容器重启策略不保证云环境持续在线或重建后数据仍在。

同时运行其他集群时，请为每次调用设置同一组独立参数，例如 `K3S_NAME=acloud-lab K3S_PORT=17443 ./deploy/k3s/local-debug.sh deploy`，随后加载 /workspace/acloud-lab-debug/env.sh。

## 调试

```bash
# 在云端监听回环地址，另开一个云端终端执行 curl
kubectl port-forward svc/acloud-home-web 18090:8090
# curl -fsS http://127.0.0.1:18090/

# 查看调度、镜像和探针错误
kubectl get events -A --sort-by=.lastTimestamp
docker logs --tail 50 acloud-k8s
```

部署其他本地服务时，先构建带明确版本标签的镜像，再运行 `k8s-import 镜像名:版本`。清单使用相同标签和 imagePullPolicy: Never，再执行 kubectl apply。更改镜像时使用新标签。

脚本仅部署首页，不包含 MySQL、IAM、账号、Kubernetes 业务后端或 DNS 业务服务。完整登录依赖这些后端的相应配置。首页的 ClusterIP 不对外发布，原 3000 端口的 HTTPS 预览保持原样。
