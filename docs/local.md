# 同机本地开发

用 [Docker 本地联调](../demo/README.md) 启动当前控制台。数据库按 [四库初始化](../tools/README.md) 在本机生成和导入，角色、授权和撤销由 IAM Policy 处理。不要使用旧目录服务的静态账号权限配置。

本地联调和 K3s 使用同一个 IAM 入口 `acloud-iam-api scoped-console`，账号身份由独立 Account 服务管理。离线生成初始密码哈希可以使用 `acloud-iam-api hash-password`，从 stdin 读取密码，不连接数据库。

如只调试策略控制面和 Policy 边缘同步，使用 [控制面文档](control-protocol.md) 中的协议与测试环境。旧独立 IAM 程序及其静态账号目录已移除。当前控制面的集成测试直接连接 API，浏览器回归使用现在的四服务控制台。
