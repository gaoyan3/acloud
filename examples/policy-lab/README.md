# ACloud IAM 手工测试数据

只用于 dev 集群。数据包括两个虚拟用户、一个组、一个角色、两份策略（七条 Statement）。测试资源统一在 `arn:jaco:docs:::bucket/lab-fixture/` 下；用现有 dev 种子的 `docs:Get` 动作，不修改动作目录。

这批数据通过 **控制面写入 MySQL，再由 binlog 推送到边缘**。不要直接 INSERT 到策略表，否则会跳过修订号、事件日志和边缘热更新。以下不需要改部署 YAML，也不需要运行脚本。

## 1. 导入

从仓库根目录执行。需要 `curl` 和 `jq`；Web 地址要与 YAML 的 `PORTAL_ORIGIN` 一致。输入现有 Web 登录密码（双 YAML 的 dev 部署使用同一个本地密码）。

```sh
BASE='http://acloud.svc.dev.k8s.example.test'
FIX=examples/policy-lab
COOKIE=$(mktemp)
printf 'Web password: '; read -rs PW; printf '\n'
printf '%s' "$PW" | jq -Rs '{password:.}' |
  curl -fsS -c "$COOKIE" -H "Origin: $BASE" -H 'Content-Type: application/json' \
    --data-binary @- "$BASE/api/login"

HEAD=$(curl -fsS -b "$COOKIE" "$BASE/api/head" | jq -er '.revision')
OP="acloud-fixture-v1-$(uuidgen)"
jq --argjson rev "$HEAD" --arg op "$OP" \
  '. + {expected_revision:$rev,operation_id:$op}' "$FIX/seed.json" |
  curl -fsS -b "$COOKIE" -H "Origin: $BASE" -H 'Content-Type: application/json' \
    --data-binary @- "$BASE/api/changes"
```

成功会返回 `{"revision":43,"replayed":false}`（版本号以实际为准）。若有人同时发布导致 HTTP 409，重新获取 HEAD 再提交。反复导入不会复制测试对象，固定测试 ID 会更新同名记录；每次新发布会生成一个修订号。

查看边缘是否已加载该版本。把 43 换成刚才返回的版本号，确认目标边缘 ACK 达到此版本（或更新版本）后再测：

```sh
REV=43
curl -fsS -b "$COOKIE" "$BASE/api/releases/$REV" | jq .
```

## 2. 手动 curl 到边缘

另开终端运行（保持运行）：

```sh
kubectl -n acloud port-forward svc/acloud-iam-policy 17800:80
```

回到第一步的终端。使用双 YAML 的 dev 配置；若你的实例使用独立的 `IAM_CHECK_TOKEN`，请使用该 token，不要用 Web 会话 cookie。以下把 token 放进 curl 的临时配置输入，不打印它：

```sh
CHECK=$(printf 'acloud-direct-v1:check:%s' "$PW" | shasum -a 256 | cut -d ' ' -f 1)
unset PW

CASE=explicit-overrides-allow
jq -r --arg case "$CASE" '.[$case].expect' "$FIX/cases.json"
jq -ec --arg case "$CASE" '.[$case].request' "$FIX/cases.json" |
  curl -fsS -K <(printf 'header = "Authorization: Bearer %s"\n' "$CHECK") \
    -H 'Content-Type: application/json' --data-binary @- \
    http://127.0.0.1:17800/v1/iam/check-user | jq '{decision, revision}'
```

换 `CASE` 复用同一条 curl。正常判定都是 HTTP 200（包括两种拒绝），以 JSON 的 `decision` 为准；对照返回的 `revision` 确认不是旧快照。结束后用 `unset CHECK; rm -f "$COOKIE"` 清除本地测试凭据。

| CASE | 预期 `decision` | 验证点 |
| --- | --- | --- |
| `exact-allow` | `allow` | 用户 → 用户组 → 角色 → 策略 |
| `no-role` | `implicit_deny` | 同一资源，无组和角色的用户不继承权限 |
| `wildcard-allow` | `allow` | Resource 含两个 `*`，忽略大小写与布尔条件同时成立 |
| `wildcard-miss` | `implicit_deny` | 文件名后缀不符合资源模式 |
| `mfa-missing` | `implicit_deny` | 请求缺少必需布尔属性 |
| `explicit-overrides-allow` | `explicit_deny` | 同时命中 Allow 和 Deny，Deny 优先 |
| `numeric-boundary` | `allow` | 大小恰好等于 100，日期在截止时间前一秒 |
| `numeric-over` | `implicit_deny` | 大小 101，超过上限 |
| `date-boundary` | `implicit_deny` | 时间等于截止时间，`DateLessThan` 不包含边界 |
| `ip-allow` | `allow` | IP 在允许网段且不在禁止网段 |
| `ip-deny` | `explicit_deny` | IP 跨入禁止网段的起始地址 |
| `ip-outside` | `implicit_deny` | IP 不属于允许或禁止网段 |
| `tags-any` | `allow` | 多值标签中任一值匹配 |
| `tags-missing` | `implicit_deny` | 缺少标签键，不匹配 |

请求里的 IP、标签、MFA 和日期都是模拟上下文，用来测试策略计算，不代表 curl 的实际来源或身份。在实际业务链路，这些属性应由可信调用方提供。

## 3. 可选：在 MySQL 只读核对

连接现有的 `acloud-iam` 数据库后执行。第一条预期返回两行；第二条预期返回四行（两名用户、一个组、一个角色）及其修订号。

```sql
SELECT CAST(binding_id AS CHAR) AS binding_id, CAST(kind AS CHAR) AS kind
FROM policy_bindings WHERE scope = 'lab-policy-fixture-v1';

SELECT CAST(entity_kind AS CHAR) AS kind, CAST(entity_id AS CHAR) AS id, revision
FROM policy_identity_records
WHERE is_deleted = 0 AND entity_id IN (
  'lab-policy-fixture-v1-reader', 'lab-policy-fixture-v1-group',
  'arn:aws:iam::111111111111:user/acloud-fixture-reader-v1',
  'arn:aws:iam::111111111111:user/acloud-fixture-no-role-v1'
);
```
