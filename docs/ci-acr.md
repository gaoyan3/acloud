# GitHub Actions 构建与阿里云 ACR 发布

工作流：`.github/workflows/ci.yml`。先做 `make test`，通过后按变更并行构建相关服务。PR 只构建，不使用 ACR 凭据、不推送。

## 首次配置

1. 在阿里云 ACR 的北京地域，确认 `gaoyan-public` 下有 [CI 发布列表](../.github/scripts/ci_targets.py) 中的镜像仓库，或者当前实例允许首次推送时创建。用可以向这些仓库推送的专用账号；不要把阿里云主账号密码交给 CI。以 ACR 控制台显示的公网登录地址为准：如果你的实例使用 `crpi-...` 专属域名，需要同步改工作流的 `ACR_REGISTRY`。
   - `registry.cn-beijing.aliyuncs.com/gaoyan-public/acloud-iam-api`
   - `registry.cn-beijing.aliyuncs.com/gaoyan-public/acloud-iam-policy`
   - `registry.cn-beijing.aliyuncs.com/gaoyan-public/acloud-iam-web`
2. 在 [仓库的 Actions Secrets](https://github.com/gaoyan3/acloud/settings/secrets/actions) 添加两个 **Repository secrets**：
   - `ACR_USERNAME`：ACR 登录名。
   - `ACR_PASSWORD`：ACR 容器镜像仓库访问密码，不是阿里云控制台登录密码。不要写到仓库、聊天或 workflow 日志。
3. 默认发布 `linux/amd64`。如果 K3s 节点是 ARM64，在同一个页面的 **Variables** 中设置 `ACLOUD_IMAGE_PLATFORMS=linux/arm64`。混合架构可设 `linux/amd64,linux/arm64`，前提是 ACR 支持写入多架构镜像索引。PR 构建始终在原生 AMD64 runner 上运行。

旧独立 `acloud-iam-server` 镜像不再发布。K3s Deployment 和 Service 仍叫 `acloud-iam-server`，运行的是 `acloud-iam-api` 镜像与 `scoped-console` 参数。

## 触发与标签

| 触发 | 结果 |
|---|---|
| PR | 测试 + 构建受影响的镜像，不推送 |
| 推送到 `master` | 测试、构建并推送 `latest` 和 `sha-<完整提交 SHA>` |
| 推送 `v*` Git 标签（例如 `v0.4.0`） | 推送对应版本标签和 SHA 标签，不覆盖 `latest` |
| Actions → Run workflow | 默认只构建；从 `master` 或 `v*` 标签运行时，可勾选 `publish` 进行推送 |

缺少 Secrets 时，默认分支和版本发布会在登录前报出明确错误，PR 检查不受影响。各镜像独立推送，不是原子发布；部署前确认所需镜像任务均成功。工作流记录镜像 digest，不会自动更新 K3s。若仓库是私有的，拉取镜像的 K3s 也需要独立授权。

优先使用 CI 记录的镜像 digest，或 `sha-<完整提交 SHA>` 这样的可追溯标签。推送镜像不会自动部署。

参考：[GitHub Actions Docker 镜像发布](https://docs.github.com/en/actions/tutorials/publish-packages/publish-docker-images) · [阿里云 ACR 访问凭据](https://www.alibabacloud.com/help/zh/acr/user-guide/configure-access-credentials)
