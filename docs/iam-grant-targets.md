# 按账号或多个项目授予角色

进入 IAM「授权绑定 → 新增授权」，选定账号，再明确选择「整个账号」或「指定项目」。指定项目可以勾选一个或同账号内多个项目。只列出管理员可以管理的项目；选定多个项目后，只显示这些项目共同可用的角色或用户组。项目管理员不可以给整个账号授权。

在 IAM「用户」中打开用户详情的「角色」页，或用列表里的「管理角色」，也可以点「授予角色」。弹窗固定当前用户，支持整个账号或同账号的一个或多个指定项目。项目视图默认选中当前项目。

整个账号的授权覆盖账号级资源和现有、未来的项目；指定项目只作用于勾选的范围。角色仍由原有 IAM Policy 决定允许的动作、资源 ARN 和条件，范围选择不会绕过策略。用户需已经具备目标范围的成员资格；批量授权不创建身份或成员。

- 单次提交建立各自独立的授权绑定，任一目标失败则全部回滚。
- 在账号级授权页可看到账号级与项目级授权，按行撤销某一个项目不会影响其余项目。
- 授权提交经同一个数据库事务写入并保存具体授权范围的批次审计记录。旧的单范围授权 API 仍兼容。

## 示例

```json
{
  "expected_revision": 42,
  "change": {
    "kind": "grant_targets",
    "account": "a/platform",
    "target": {"kind":"projects", "ids":["a/platform/obsi", "a/platform/sandbox"]},
    "subject_kind": "group",
    "subject": "a/platform/operators",
    "role": "a/platform/reader"
  }
}
```

账号级授权用 `"target":{"kind":"account"}`，不同时指定项目。项目之间共享同一个账号级角色时，角色需允许下级范围引用。


## 查询授权变更

在「授权查询 → 变更记录」可查看所选账号或项目内的新授权和撤销。账号页不合并项目事件。
接口 `POST /api/scoped/grant-audit-page` 需要对精确工作区获授 `iam:ListGrantAudit`，会应用当前选中的角色及明确拒绝。
这是独立的历史可见性权限，授予后能看到该范围内已删除角色的历史名称和资源名；请只授予审计人员。
`scope` 必填；`limit` 为 1–100；`operation` 可选 `grant` 或 `revoke`；下一页使用 `next_cursor`。
多项目授权每个目标各记一行。不会回填旧记录，也不包含成员移除产生的隐式撤销或策略文档更新。

## 给用户组一次授予多个角色

在「用户组 → 角色 → 添加权限」先选账号或指定项目，再勾选至多 20 个角色。项目级用户组固定在自己的项目。切换生效范围会清空已选角色，搜索和翻页不会。提交两个及以上角色时，后端以当前选定角色在 IAM Policy 检查每个「角色 × 生效范围」。权限不足、绑定重复或版本过期时，整批不落库。成功时一次提交、一个版本，每个角色在对应范围的审计中各记一行，并可单独撤销。

已有 IAM 数据库若仍使用 `(scope_number, revision)` 为授权审计主键，请在 IAM 数据库手动执行 `tools/sql/acloud-iam/enable-group-role-batch.sql`，再更新 IAM Server（`acloud-iam-api` 镜像）和 IAM Web。新建数据库已包含此调整，不执行升级 SQL。未升级的 Server 或数据库仍只开放单选。无需重启 Policy。启用多选后不要回滚到只按 revision 分页的 IAM Server，否则审计分页可能跳过同一批次的部分记录。

批量写入回归使用一次性 MySQL：在最后一个角色的审计行触发数据库拒绝后，核对绑定、审计和策略版本都没有变化；移除测试约束后，同一批次一次提交，可在各项目逐条分页查到。常规集成测试覆盖 9 个角色 × 9 个项目；本地可在编译 IAM API、Policy 和 DNS 后运行 `python3 tests/four-service-console-local.py --bin-dir target/debug --out /tmp/acloud-batch-check --mysql-image mysql:8.4 --group-batch-capacity` 验证 20 × 50 上限。不要把测试约束应用到运行中的环境。
