# IAM 控制台 Policy 本地复测

这是开发诊断，不是生产性能结论，也不进 CI 的延迟门禁。它只启动自己的本地 MySQL、IAM、Policy 和代表性服务，不接受线上地址或现有数据库的连接参数。每轮重新建四个库，使用随机测试凭据，结束后清理。

从当前代码构建后运行：

```sh
cargo build --release --locked -p acloud-iam-api -p acloud-iam-policy -p acloud-dns-server
python3 benchmarks/console-policy/run.py --bin-dir target/release --mysql-image mysql:8.4 --out /tmp/acloud-console-ab
python3 benchmarks/console-policy/run.py --bin-dir target/release --mysql-image mysql:8.4 --order dense-sparse --out /tmp/acloud-console-ba
```

需要 Python 3.10+、`argon2-cffi` 和 Docker。也可使用本机 MySQL 8.4 的 `mysqld`、`mysql`，这时省略 `--mysql-image`。先用 `--writes 2` 可以检查本地环境。输出目录必须为空。

- 两组都有 5,015 条合成策略；密集组把其中 2,000 条绑定到同一个角色，混入通配符、反向资源和条件。稀疏组不绑定这些策略。默认匀速发起每秒 36 次 IAM 用户列表请求，每 2 秒真实提交一次不影响列表结果的策略更新，共 16 次。
- 校验每次列表的数据和版本，以及每个已提交版本都有真实鉴权过的列表响应。采样期间不轮询 Policy readiness。
- `summary.json` 按更新前、更新中、更新后分别记录从计划发起、实际发送和客户端调度延迟的 P50/P95/P99，以及正确响应和已观察版本数。它不把这些端到端数字当成 Policy 内部 CPU 耗时。
- 比较两个代码版本时，对各版本重复运行并交换先后顺序，查看调度延迟；同一版本的波动如果和收益相当，不要据此发布。不要提交本地结果或服务日志。
