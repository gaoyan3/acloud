# Kubernetes 集群目录：账号、项目、用户和用户组授权示例

这个版本只管理 ACloud 的集群目录。修改会写集群名称及说明，移除会留下数据库删除标记；二者都不访问真实 Kubernetes API。IAM 中登记的资源不会随目录移除而被删除。

## 在页面添加集群

登录 ACloud，打开 Kubernetes → 全部集群 → 添加集群，填写名称和说明，再选择归属账号或项目。账号视图优先选内置 `default` 项目；进入特定项目后只登记到该项目。集群 ID 和 ARN 由后端生成，添加成功时页面会显示 ARN，供策略使用。每个账号自动拥有一个内置 `default` 项目；旧账号启动时补齐，不需要手工插 SQL。

添加需要当前归属范围的管理员权限，且不能使用「单角色」模式。添加不会授予查看、修改和移除权限：列表仍按 `kubernetes:ListClusters` 策略过滤。登记与 IAM 归属、审计记录在同一次 MySQL 事务提交。不会请求 Kubernetes API，不收 kubeconfig，不读取真实 Node 或 Pod。

## 工作区和集群

先在 IAM 创建账号 `platform`，在它下面创建项目 `obsi`、`sandbox`。另外创建一个用于隔离测试的独立账号 `delivery`。

| 资源归属 | 集群名称 | 登记 ARN |
|---|---|---|
| platform / obsi | 观测集群 | `arn:acloud:kubernetes:::cluster/directory-obsi` |
| platform / sandbox | 演练集群 | `arn:acloud:kubernetes:::cluster/directory-sandbox` |
| delivery（账号级） | 其他账号集群 | `arn:acloud:kubernetes:::cluster/directory-foreign` |

业务用户编写策略不需要提前在 IAM 登记 ARN。后端鉴权仍依赖可信的资源归属，当前本地验收脚本通过管理员测试 API 写入上述集群及其归属，真实业务的资产同步不在这个目录样例中。名字可修改，ARN 不变。

## 四条策略

在 IAM 的「策略」中填以下 JSON。每份策略创建一个同名角色并关联；所列归属同时适用于策略和角色。「账号集群只读」角色勾选允许下级作用域引用。

**账号级：账号集群只读**（platform）

```json
{
  "Version": "2012-10-17",
  "Statement": [{
    "Effect": "Allow",
    "Action": "kubernetes:ListClusters",
    "Resource": "arn:acloud:kubernetes:::cluster/directory-*"
  }]
}
```

**项目级：可观测集群维护**（platform / obsi）

```json
{
  "Version": "2012-10-17",
  "Statement": [{
    "Effect": "Allow",
    "Action": ["kubernetes:UpdateCluster", "kubernetes:DeleteCluster"],
    "Resource": "arn:acloud:kubernetes:::cluster/directory-obsi"
  }]
}
```

**项目级：保护观测集群**（platform / obsi）

```json
{
  "Version": "2012-10-17",
  "Statement": [{
    "Effect": "Deny",
    "Action": "kubernetes:DeleteCluster",
    "Resource": "arn:acloud:kubernetes:::cluster/directory-obsi"
  }]
}
```

**项目级：演练目录清理**（platform / sandbox）

```json
{
  "Version": "2012-10-17",
  "Statement": [{
    "Effect": "Allow",
    "Action": "kubernetes:DeleteCluster",
    "Resource": "arn:acloud:kubernetes:::cluster/directory-sandbox"
  }]
}
```

## 绑定与预期

1. `directory-operator` 是 platform 账号成员，加入账号级的「平台运维组」。在账号下给组授予「账号集群只读」。
2. 在 obsi 给 `directory-operator` **直接授予**「可观测集群维护」，并给「平台运维组」授予「保护观测集群」。两个来源对同一删除动作分别 Allow / Deny，最终为明确拒绝。
3. 在 sandbox 给「平台运维组」授予「演练目录清理」。账号组可以在某个项目绑定角色，不会把该项目的权限扩大到别的项目。
4. `directory-viewer` 仅加入 obsi。在 obsi 给该用户直绑「账号集群只读」，不授予账号级成员资格或额外权限。

| 身份和范围 | 查看 | 修改 | 移除 |
|---|---|---|---|
| operator，platform 全部项目 | 观测、演练 | 仅观测 | 仅演练；观测明确拒绝 |
| operator，选择「账号集群只读」角色 | 观测、演练 | 拒绝 | 拒绝 |
| viewer，obsi | 仅观测 | 隐式拒绝 | 隐式拒绝 |
| viewer，sandbox 或 operator，delivery | 403 | 403 | 403 |

## 接口验证

从 Kubernetes 产品域名访问。使用自己的已登录 Cookie（不要把它发给别人）。修改和移除需要自定义请求头 `X-ACloud-Intent: cluster-mutation`，以及列表返回的 `directory_version`。它不是权限凭据，真实鉴权仍使用登录会话与 IAM。目录版本不符时返回 409，刷新后重试。下例的新记录版本为 0。

```bash
BASE=http://kubernetes.acloud.example.test
curl -b "$COOKIE" "$BASE/api/kubernetes/clusters?scope=a%2Fplatform"

curl -b "$COOKIE" -X POST \
  -H 'Content-Type: application/json' -H 'X-ACloud-Intent: cluster-mutation' \
  -d '{"name":"开发 K3s","description":"只登记目录"}' \
  "$BASE/api/kubernetes/clusters?scope=a%2Fplatform%2Fdefault"

curl -b "$COOKIE" -X PATCH \
  -H 'Content-Type: application/json' -H 'X-ACloud-Intent: cluster-mutation' \
  -d '{"version":0,"name":"观测集群 · 已更新","description":"目录说明"}' \
  "$BASE/api/kubernetes/clusters/directory-obsi?scope=a%2Fplatform%2Fobsi"

curl -b "$COOKIE" -X DELETE \
  -H 'Content-Type: application/json' -H 'X-ACloud-Intent: cluster-mutation' \
  -d '{"version":0}' \
  "$BASE/api/kubernetes/clusters/directory-sandbox?scope=a%2Fplatform%2Fsandbox"
```

Rust `kubernetes-console` 以单独进程运行，通过 IAM 会话检查资源的实际归属和 Allow/Deny。页面的按钮不是安全边界，提交时后端重新鉴权。修改、移除使用 MySQL 事务确认授权版本和目录版本，防止在权限撤销后用旧的判定提交，也防止旧页面覆盖新记录。部署示例仍使用现有的开发数据库配置，不应将开发数据库权限模式直接用于生产。

本地验收脚本：`ACLOUD_TEST_PRODUCT_DOMAINS=1 ACLOUD_TEST_KUBERNETES_DIRECTORY=1 python3 tests/default-console-local.py target/debug/acloud-iam-api /tmp/acloud-kubernetes-directory-shots`。依赖已构建的 Web、MySQL 8.x、PyMySQL 和 Playwright Chromium，脚本会创建临时库。

集群和节点列表只向 IAM 请求列表权限，不返回逐行编辑、删除或调度权限标记。相应写操作在实际提交时独立检查 Policy；列表通过不代表有权写入。

目录浏览器回归还会打开、取消并重新打开修改弹窗，确认这期间没有 API 请求。弹窗保持打开时撤销操作者的修改角色，保存必须返回 403，原记录和版本保持不变，列表仍可查看。恢复角色后，同一个浏览器会话可以保存；后端日志只记录实际提交的写动作。
