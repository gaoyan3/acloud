# ACloud IAM 资源名与只读委派

ACloud 使用自己的 ARN 格式，不冒充 AWS 资源。不改旧主键、用户名、角色绑定或原有策略正文；API 增加只读 `arn` 投影。

```text
arn:acloud:iam::1234567890123456:account/1234567890123456
arn:acloud:iam::1234567890123456:project/123456789012345678
arn:acloud:iam:::user/u_7d4b2c91a8054ef7b147ab03a83c9941
arn:acloud:iam:::role/default-reader
arn:acloud:iam::1234567890123456:group/operators
arn:acloud:iam::1234567890123456:project/123456789012345678/role/r_51ca5aec292f4df995a2728858cab892
arn:acloud:iam::1234567890123456:project/123456789012345678/policy/p_94f261aff1244a38a16cca7b39a97c59
```

- **持久化**：账号和项目用现有数字编号；用户取全局键；用户组取固定英文组名，旧组仍接受原 ID；角色和策略沿用当前作用域键的末段。平台校验实际父子关系，改显示名不会改 ARN。控制台新建策略时使用固定英文标识；未提供标识的程序化创建仍可使用自动分配的 ID。
- **空段**：地域固定为空。账号为空时只能是系统级对象或全局用户。项目级对象同时带所属账号 ID 与项目 ID。新账号 ID 为 12 位数字，新项目 ID 为 16 位数字，首位不能是 0；既有的 16 位账号与 18 位项目 ID、ARN 保持不变。
- **精确名与模式分开**：对象 ARN 不接受通配或编码别名。策略 `Resource` 可写通配模式；它不能扩大成员资格或授予范围。业务资源继续使用已有 ARN，不自动重写旧策略。
- **开放只读**：注册 `iam:GetAccount`、`iam:GetProject`、`iam:GetUser`、`iam:GetGroup`、`iam:GetRole`、`iam:GetPolicy`。列表过滤，精确查询走 `POST /api/scoped/identity/read`，输入 `scope`、`arn` 和可选当前角色。不应通过权限明细读取没有 `iam:GetPolicy` 权限的策略正文。 系统目录按目标用户的 `iam:GetUser` 判定；从账号或项目查询用户仍要求该用户属于当前工作区。
- **角色关联主体**：查询角色详情里的关联用户或用户组需要对该角色 ARN 的 `iam:ListRoleSubjects`。工作区仍需允许 `iam:ListRoleGrants`；关联用户还需要 `iam:ListUsers`。角色、主体的读取权限和账号／项目边界照常检查。这个动作不授予新增或撤销授权。
- **管理和导航不混淆**：现有管理员保留管理权限；其读取可被适用的显式 Deny 阻止。下拉菜单仍展示可进入的工作区和已授予本人的角色名称，便于切换。工作区详情、用户目录及策略文档不等同于导航标签。
- **目标和范围**：资源 ARN 中的归属是对象实际归属，不能被请求改写；可复用的上级角色/策略可以在下级授权时被引用。授权范围看绑定所在工作区。新加的 IAM 只读查询可以使用服务端提供的条件键 `acloud:resourcearn`、`acloud:workspaceaccount` 和 `acloud:workspaceproject`，不将 AWS 兼容模拟账号当成真实 ACloud 账号。
- **角色委派条件**：`iam:GrantRole`、`iam:RevokeRole` 和委派链上的 `iam:DelegateWorkspaceAdmin` 可用 `acloud:roleownerkind`（角色归属）、`acloud:bindingtargetkind`（绑定目标）和 `acloud:bindingmode`（`direct` 或 `all_projects`）。归属和目标的值为 `system`、`account` 或 `project`；全项目绑定的目标是所属账号，模式为 `all_projects`。这些值由 IAM 从已校验的角色和工作区生成，不读请求自带的条件值。此版本不改变已有范围校验。
- **不委派写权限**：有只读权限仍不能创建或修改用户、绑定角色、修改策略。部署范围是 ACloud 控制台的 scoped API，不改旧业务鉴权入口。

示例：在项目 `obsi` 绑定一份只读角色，让用户看到本项目角色；把数字替换成实际资源名中的数字。

```json
{
  "Version": "2012-10-17",
  "Statement": [{
    "Effect": "Allow",
    "Action": "iam:GetRole",
    "Resource": "arn:acloud:iam::1234567890123456:project/123456789012345678/role/*"
  }]
}
```

关联策略正文的查看还需要相应 `iam:GetPolicy`。可在对应列表展开「资源名」复制 ARN。


## 用户组的英文名

新建时填写固定英文组名，例如 `operators`，在所属账号或项目内唯一。ARN 使用这个名字；修改显示名称和说明不会改变 ARN。已存在的数字或旧 ID 组可在编辑页设置一次英文组名，成员和角色绑定仍指向原对象，原 ARN 继续可用。鉴权同时识别两种写法，任何一个 ARN 命中明确拒绝都会拒绝；使用 `NotResource` 导致的别名判定歧义不予放行。

新建角色可以不关联策略；在「角色 → 管理策略」后续追加。空角色不授予业务权限。

角色管理中主动预览批量新增或解除关联时，调用 `POST /api/scoped/role-policy-preview`。请求沿用
`expected_revision`、`active_role` 和 `change.kind: "role_policy_delta"`，只返回本次获准查看及变更的
角色和策略，不写库、不发布、不展示不可见的关联。确认后按预检返回的版本向 `/api/scoped/changes`
提交原变更。提交再次经过 IAM Policy，并在数据库事务中校验版本；版本变化返回 409，必须重新确认。
这里只预览关联变化，不统计受影响用户，也不推算最终 Allow 或 Deny。角色详情直接解除单条关联时，用已显示的策略行和列表版本确认，不调用预览接口；确认提交仍进行同样的鉴权和版本校验。

角色列表及项目详情的「新增授权」可搜索、分页选择可引用且尚未关联的策略，复核后一次提交所选关联。
「删除角色」要求操作者对目标拥有 `iam:DeleteRole` 且能读取它。仍有关联策略或用户、用户组授权时，必须先解除关联或撤销授权。删除角色不会删除策略本身。空库角色由各项目 SQL 导入。

## 策略英文标识

新建策略时，英文标识固定用于 ARN；显示名称和说明可以修改。标识以 ASCII 字母开头，最多 64 字符，只接受字母、数字、点、下划线和连字符。同一归属范围不区分大小写判重，ARN 保留创建时的大小写，引用时请使用完整 ARN。不支持自定义路径。既有策略的 ARN、角色关联与策略引用不重写。

```text
arn:acloud:iam:::policy/DNSReadOnlyAccess
arn:acloud:iam::100000000000:policy/DNSRecordWriteAccess
arn:acloud:iam::100000000000:project/1000000000000000/policy/DNSRecordWrite-example.com
```

### 角色关联策略

按 ARN 读取一个角色只需要该角色的 `iam:GetRole`，不会展开关联策略。
关联策略走分页目录（`POST /api/scoped/catalog-page`，传入 `linked_role`），在同一范围内鉴权 `iam:ListPolicies`。打开某条策略的正文仍单独检查 `iam:GetPolicy`。
