# Kubernetes 清单与 IAM 权限

「全部集群」和「节点」的全部均指**当前账号/项目内且已获授权**的范围。Pod 列表支持指定集群和精确 namespace。节点页能标记禁止/恢复调度；这个版本只写 ACloud 本地目录，不访问真实 Kubernetes API，不执行 cordon、drain，也不会驱逐 Pod。

## 资源名与动作

| 操作 | IAM Action | 资源样例 |
|---|---|---|
| 查看集群 | `kubernetes:ListClusters` | `arn:acloud:kubernetes:::cluster/inventory-obsi` |
| 查看节点 | `kubernetes:ListNodes` | `arn:acloud:kubernetes:::cluster/inventory-obsi/node/worker-1` |
| 标记节点禁止调度 | `kubernetes:CordonNode` | 同一节点 ARN |
| 恢复节点调度标记 | `kubernetes:UncordonNode` | 同一节点 ARN |
| 查看 Pod | `kubernetes:ListPods` | `arn:acloud:kubernetes:::cluster/inventory-obsi/namespace/monitoring/pod/p-prom` |

后端按节点或 Pod 所属集群的真实归属鉴权，不采信请求传来的所有者。选择单个角色不能把原有明确拒绝变成允许。修改节点调度标记时，重新校验 IAM 版本和节点版本，成功写入目录及审计记录。

## 策略示例

给账号级运维组只读列表权限。在 IAM 中把策略关联到账号级角色，再绑定到组：

```json
{
  "Version": "2012-10-17",
  "Statement": [
    {"Effect":"Allow","Action":"kubernetes:ListClusters","Resource":"arn:acloud:kubernetes:::cluster/*"},
    {"Effect":"Allow","Action":"kubernetes:ListNodes","Resource":"arn:acloud:kubernetes:::cluster/*/node/*"},
    {"Effect":"Allow","Action":"kubernetes:ListPods","Resource":"arn:acloud:kubernetes:::cluster/*/namespace/*/pod/*"}
  ]
}
```

只给具体运维人员在 `obsi` 项目调度权限，同时保护某个节点：

```json
{
  "Version": "2012-10-17",
  "Statement": [
    {"Effect":"Allow","Action":["kubernetes:CordonNode","kubernetes:UncordonNode"],"Resource":"arn:acloud:kubernetes:::cluster/inventory-obsi/node/*"},
    {"Effect":"Deny","Action":"kubernetes:CordonNode","Resource":"arn:acloud:kubernetes:::cluster/inventory-obsi/node/protected-1"}
  ]
}
```

给项目成员限定 namespace 的 Pod 只读权限，不附加查看节点或修改权限：

```json
{
  "Version": "2012-10-17",
  "Statement": [{
    "Effect":"Allow",
    "Action":"kubernetes:ListPods",
    "Resource":"arn:acloud:kubernetes:::cluster/inventory-obsi/namespace/monitoring/pod/*"
  }]
}
```

可以另外把以下显式拒绝绑定给运维组。即使账号级策略允许查看所有 Pod，这个 namespace 内的 Pod 依然不返回：

```json
{
  "Version": "2012-10-17",
  "Statement": [{
    "Effect":"Deny",
    "Action":"kubernetes:ListPods",
    "Resource":"arn:acloud:kubernetes:::cluster/inventory-obsi/namespace/secret-ns/pod/*"
  }]
}
```

## 验证

使用产品登录会话，不需要另发集群凭据。例：

```bash
BASE=http://kubernetes.acloud.example.test
curl -b "$COOKIE" "$BASE/api/kubernetes/nodes?scope=a%2Fplatform&cluster=inventory-obsi"
curl -b "$COOKIE" "$BASE/api/kubernetes/pods?scope=a%2Fplatform%2Fobsi&cluster=inventory-obsi&namespace=monitoring"
curl -b "$COOKIE" -X PATCH \
  -H 'Content-Type: application/json' -H 'X-ACloud-Intent: node-scheduling' \
  -d '{"version":0,"unschedulable":true}' \
  "$BASE/api/kubernetes/nodes/inventory-obsi/worker-1?scope=a%2Fplatform%2Fobsi"
```

列表无权限的条目不会返回；请求无权访问的工作区、或直接操作无权修改的节点返回 403；节点版本过期返回 409。未经登记的集群不会产生子资源。浏览器验收用 `ACLOUD_TEST_PRODUCT_DOMAINS=1 ACLOUD_TEST_KUBERNETES_INVENTORY=1 python3 tests/default-console-local.py target/debug/acloud-iam-api /tmp/kube-inventory`，测试脚本会在独立 MySQL 数据库内填入目录样例。没有默认环境数据注入，也未连接生产 Kubernetes。
