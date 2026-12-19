# IAM 控制台 Policy 本地复测

这是开发诊断，不是生产性能结论，也不进 CI 的延迟门禁。它只启动自己的本地 MySQL、IAM、Policy 和代表性服务，不接受线上地址或现有数据库的连接参数。每轮重新建四个库，使用随机测试凭据，结束后清理。

从当前代码构建后运行：

```sh
cargo build --release --locked -p acloud-iam-api -p acloud-iam-policy -p acloud-dns-server
python3 benchmarks/console-policy/run.py --bin-dir target/release --mysql-image mysql:8.4 --out /tmp/acloud-console-ab
python3 benchmarks/console-policy/run.py --bin-dir target/release --mysql-image mysql:8.4 --order dense-sparse --out /tmp/acloud-console-ba
```

要比较同一版本选中角色与不选角色的开销，用新的空输出目录再运行一次，加入 `--reader-role unselected`。默认是 `selected`。这个选项只改变列表请求；策略写入仍使用同一个显式角色，两种模式都校验每次读取及每个已发布版本。比较同类负载并交换两种模式的先后顺序再判断尾延迟。每组结果在 `summary.json` 记录读取模式。

要复测更大规模，可使用 `--policies 20000 --attachments 2000`，仍然使用专门的临时库。两组生成相同数量的策略，只有密集组建立这些角色绑定；每次写入只修改未绑定的策略，保持列表内容不变。参数需满足 `1 ≤ attachments ≤ 2000 且 attachments < policies ≤ 120000`，各组实际规模已记录在 `summary.json`。上限是测试保护，不是生产容量。要复测超过完整缓存预算的连续更新，在默认命令后加 `--policies 60000 --attachments 2000 --writes 32`。如需比较不指定角色的读请求，再加 `--reader-role unselected`，并换一个输出目录。

要在并发读列表时切换生效的权限，加 `--edit-mode list-access`。它交替将同一个已绑定策略改为 Allow 和显式 Deny，每次写入成功后用原会话立即读取：允许必须返回该版本和正确的列表，拒绝必须返回不含列表的 403。用写入确认时间检查并发读是否用了过期授权，结束后再核对 Policy 日志中的逐版本判定。默认 `unbound` 模式保持原有的负载和输出。

要复测 12 万条策略连续更新时的列表读取，对同一套 release 二进制分别执行：

```sh
python3 benchmarks/console-policy/run.py --bin-dir target/release --out /tmp/acloud-120k-selected \
  --policies 120000 --attachments 2000 --writes 16 --reads-per-second 96 \
  --reader-role selected --edit-mode list-access
python3 benchmarks/console-policy/run.py --bin-dir target/release --out /tmp/acloud-120k-unselected \
  --policies 120000 --attachments 2000 --writes 16 --reads-per-second 96 \
  --reader-role unselected --edit-mode list-access
```

可按前面的说明加 `--mysql-image`，或用本机临时 MySQL。每个疏/密场景应有 4,608 次计时列表读取、16 次同会话更新确认；`list_policy_requests=4721` 包含基线读取、暖机请求和更新后验证，仍然每次列表请求只调用一次 Policy。先用小规模确认环境可用，给进程和临时库留足资源。12 万是脚本的测试上限，不是服务容量或延迟承诺。

需要 Python 3.10+、`argon2-cffi` 和 Docker。也可使用本机 MySQL 8.4 的 `mysqld`、`mysql`，这时省略 `--mysql-image`。先用 `--writes 2` 可以检查本地环境。输出目录必须为空。

- 默认两组都有 5,015 条合成策略；密集组把其中 2,000 条绑定到同一个角色，混入通配符、反向资源和条件。稀疏组不绑定这些策略。默认匀速发起每秒 36 次 IAM 用户列表请求，每 2 秒真实提交一次不影响列表结果的策略更新，共 16 次。
- 校验每次列表的数据和版本，以及每个已提交版本都有真实鉴权过的列表响应。采样期间不轮询 Policy readiness。
- `summary.json` 按更新前、更新中、更新后分别记录从计划发起、实际发送和客户端调度延迟的 P50/P95/P99，以及正确响应和已观察版本数。它不把这些端到端数字当成 Policy 内部 CPU 耗时。
- 比较两个代码版本时，对各版本重复运行并交换先后顺序，查看调度延迟；同一版本的波动如果和收益相当，不要据此发布。不要提交本地结果或服务日志。

## 授权选择与提交的请求数回归

```sh
python3 tests/list-policy-regression-local.py --transport --bin-dir target/release --out /tmp/acloud-grant-transport
```

这组回归需要本地 MySQL 8.4 的 `mysqld` 和 `mysql`、Python 的 `argon2-cffi` 以及上面构建的三个二进制，不需要 Chromium，也不读取已有数据库。每个用例使用独立的临时服务和数据库；`summary.json` 列出五个用例的结果和日志。可用 `--case transport-group-grant-options` 等单独复测。

它核对两类操作，避免把读取候选和实际授权混在一起：

- 用户和用户组的候选列表只检查读取权限；账号、指定项目、全部项目以及分页按各自接口覆盖。选定角色时，普通用户角色选择每页一次 Policy；多项目选择按范围分批：候选角色为 0、1、40 条时，2 个项目均为 1 次 Policy 请求；50 个项目在未选角色时为 1 次，选中角色时为 2 次，仍保留全角色的显式拒绝检查。反向从角色选择用户或用户组时，候选读取在 64 个项目下合成一次 Policy 请求，65–66 个项目为两次；不改变已有授权关系的可见性。
- 实际创建角色、关联策略、授予或撤销角色仍检查提交的具体目标和动作。验证独立拒绝、版本一致性、批量写入原子性以及真实 HTTP 请求数。请求合批不等于减少应有的权限判断。 从角色详情提交多项目用户组授权时，先判定 GrantRole，拒绝后不再读组；放行后合并选中角色与全角色的 GetGroup，保留 ARN 别名、反向资源证明和独立拒绝。浏览器回归另覆盖用户组多项目授权：搜索只读取候选页，勾选、移除和重新勾选不发 API 请求，确认才写入。

## IAM 进程内存对照

Linux/glibc 上，同一套测试二进制可以分别加 `--iam-malloc-arenas default` 和 `--iam-malloc-arenas 2` 对照。前者只对测试 IAM API 进程取消继承的 `MALLOC_ARENA_MAX`，后者只在该进程设为 2；都不改 Policy、MySQL 或镜像的默认配置。请用新输出目录交换运行顺序，记录两次结果，避免把机器波动误认为调参收益。

建议两组都加 `--policies 60000 --attachments 2000 --writes 16 --reads-per-second 96 --reader-role unselected --edit-mode list-access`，同时看更新窗口和写入的尾延迟、版本校验及 Policy 请求数。结果中的 `iam_allocator` 记录运行环境的 glibc 信息、IAM 启动就绪和测完时的 RSS、该进程 RSS 峰值（KiB）。测完时的 RSS 不代表长时间空闲后的数值；不同 glibc 或机器上的结果不能直接外推。未指定 allocator 选项时，不采集内存数据。

## 鉴权请求日志开销

```sh
cargo build --release --locked -p acloud-iam-policy
python3 benchmarks/console-policy/logging-bench.py target/release/acloud-iam-policy
python3 benchmarks/console-policy/logging-bench.py target/release/acloud-iam-policy --checks 30
```

仅使用回环地址、临时 SQLite、合成快照和随机测试凭据，不连接线上环境，不需要 MySQL 或 Docker。每轮用同一个 release 二进制比较 `ACLOUD_POLICY_DECISION_LOG=1` 与 `0`；关闭逐条日志不会关闭每请求摘要。稳态默认按计划每秒发 400 个请求（8 个连接），突发采用 32 个并发连接、无间隔。第二轮反转开关次序。每个场景分别验证 1,600 次 HTTP 响应的版本、指纹、完整 Allow/Deny 序列。

结果为 JSONL，每个场景记录客户端耗时、实际吞吐、稳态发起延迟、接收到的摘要耗时、日志字节数、缺失摘要与逐条记录数。摘要耗时不包含写日志，也不代表客户端等待时间；如果摘要丢失，摘要耗时分位数只能代表保留下来的样本。日志停用时逐条记录缺失量为 null。只用结果定位日志开销，不把本机并发数和吞吐推算成生产容量。实际压测输出与服务日志不要提交。

另可在 Linux 上加 `--stall-log-reader --checks 30`，把 stderr 接到小容量管道，直到 32 并发的全部鉴权请求返回才开始读取。这个故意堵塞采集的测试预期部分日志丢弃；它核对授权结果、丢弃计数，并确认恢复后新鉴权仍能写摘要与（开启时）逐条明细。只要日志可丢弃，就不能把调试日志当作完整审计记录。测试不模拟生产采集器。


## 快照同步和日志采集隔离

CI 使用 `python3 benchmarks/console-policy/sync-log-recovery.py target/debug/acloud-iam-policy` 在本机 Linux 回归同步恢复。它检查测试上游短暂不可用时仍按当前快照鉴权、拒绝尚未发布的版本，以及日志采集恢复前已能安装新版本并按新规则鉴权。运行中的同步诊断与请求日志共用有界队列；采集器持续不可用时允许丢弃诊断并统计丢弃量，不将日志写入作为恢复条件。


Policy 安装不同的快照后写一条 `policy_snapshot_install`，记录版本、字节数和四个阶段的微秒数：响应体读取、编译线程排队、验证与编译、持久化与激活。读取耗时不包括等待上游长轮询返回响应头。鉴权请求实际等待指定快照时，请求摘要另外记录 `snapshot_wait_us`；快照已就绪的请求没有这个字段。日志不改变授权结果，不包含快照指纹，而且在队列满时可能丢弃。

双副本回归：`python3 tests/policy-replica-convergence.py target/debug/acloud-iam-policy`。它使用真实 Policy 进程、两个独立的临时 SQLite 及本地合成快照，分别核对连续发布中请求的版本与指纹、滞后副本仍使用其已安装版本、追上后旧请求被拒绝、重启且上游仍不可用时恢复最新已持久化版本。连续发布可以合并中间版本；测试不要求每个副本逐个安装所有中间版本，也不把本地耗时当作生产承诺。


DNS 和 Kubernetes 列表的版本回归：

```sh
python3 tests/product-policy-rollover-local.py --bin-dir target/release --out /tmp/acloud-product-rollover
python3 tests/product-policy-rollover-local.py --bin-dir target/release --out /tmp/acloud-product-rollover-large --policies 120000
```

测试用普通用户的原会话，在策略提交后立即并发读取两个产品的 1 条和 16 条列表，不等待 Policy 就绪，也不重试请求。验证每次列表仅调用一次 Policy、判定使用精确版本和指纹、选中角色不会绕过显式拒绝、相邻项目隔离以及 Policy 暂时不可用后的恢复。另用只拒绝部分资源的策略验证：每页仅调用一次 Policy，有权行不漏不重，旧版游标会按新策略继续分页。默认只用 512 条合成策略；需要时可加 `--mysql-image mysql:8.4`。

账号管理的用户列表可单独运行：

```sh
python3 tests/product-policy-rollover-local.py --bin-dir target/release --out /tmp/acloud-account-rollover --account-detail-policy
```

此用例在同一会话下检查账号的打开权限、列表权限和子项目的列表权限。只包含账号直属成员的页面发送一次 Policy 请求；需要显示项目独有成员时额外检查子项目列表，不逐个检查用户。撤销子项目的列表权限后，旧游标继续分页但不再返回该项目的用户。账号读取、控制台入口或账号用户列表其中任一动作被拒绝时，不返回记录；停机同样不返回数据，恢复后原会话可继续。对收到的 Policy 判定核对精确版本和指纹；停机时不接受旧版判定。可加 `--policies 120000` 复测较大的合成快照，不代表生产容量。

稀疏账号用户列表可用 `python3 tests/account-detail-user-sparse-local.py --bin-dir target/release --out /tmp/acloud-sparse-account-users --max-requests 3`。测试账号有 170 个有成员的项目，操作者只能列出其中 20 个项目的用户。第一页 15 条和 50 条都检查结果与精确策略版本。第一次子项目检查保留原有小批；如果同一页需要更多批且项目策略组合足够少，后续项目复用同一请求内的 Policy 判定计划。仍按实际所属项目过滤，不缓存跨请求的授权。可用 `--local-variants`（不加 `--max-requests`）复测较多策略组合下的原有分批路径。报告包含本地耗时用于对照，不是生产延迟承诺。

要验证较大快照下的连续撤权和恢复，在同一个用例里加 `--policies 120000 --concurrent-updates --max-requests 3`。每次提交策略后，不等 Policy 就绪，在原会话立即发起 16 个列表读取（并发 8 个），混合首屏、旧游标和两种页大小。四次变更共检查 64 次读取，验证结果、精确策略版本与鉴权请求总量；不是持续吞吐测试。

另加 `--mixed-load` 可复测简单直属成员查询是否被稀疏列表拖慢：两路分别计划每秒 48 次，各读 144 页；从计划发起时计时，包含客户端排队。对照同一环境下单独运行的直属成员查询，核对每页结果和策略版本。比较代码版本时应交换运行顺序，不把本机延迟当作生产承诺。

要单独检查 Policy 重启后紧接着更新的场景，可在上述命令加 `--partial-after-restore`。该模式将停机复测放在部分资源更新前；首个列表如果超时会报告失败，不重试或接受旧版本。

DNS 记录场景独立运行：给上述命令加 `--dns-records`。覆盖记录级拒绝在分页前生效、旧游标沿用、名称搜索与记录类型筛选、拒绝父域名下的记录列表，以及仅拒绝域名列表时隐藏域名标签。已选角色和未选角色都会检查，每个受测列表请求只调用一次 Policy，并校验策略版本。测试同时限制每次调用中的判定数：单项目 DNS 域名列表最多 2 项；Kubernetes 集群列表最多 2 项，列表不预计算编辑或删除权限；DNS 记录的两个动作各最多 4 项。判定数不随页内行数增长。另验证 Policy 停机时返回 503 且没有记录，恢复后原会话仍排除已撤权记录。

Kubernetes 节点和 Pod 场景加 `--kube-inventory`。用临时数据库中的模拟节点和 Pod 验证 1/16 条分页、撤权后旧游标、命名空间筛选、项目隔离和原会话的权限恢复。每页一次 Policy，校验精确版本；单项目的节点和 Pod 列表各自最多 2 项，只检查对应 List 动作，不预计算调度权限。切换至只读角色后提交调度仍会被拒绝；Policy 停机时两个列表均返回 503 且不返回记录，恢复后原会话的权限边界不变。账号视图按具体集群筛选时，只对其当前所属范围计算节点、Pod 权限。40 个其他项目不会增加判定数；集群不存在或所属项目代际不匹配时，仍由 IAM 校验账号入口，且不返回记录。滚动更新请先部署 IAM API，再部署 Kubernetes API；旧 Kubernetes 不发送新的内部筛选字段。反向顺序会让按集群筛选的请求暂时返回 503、不返回记录；IAM 进程重启后，原进程内的会话需要重新登录。

账号视图未选集群时，库存服务先从自己的数据库取有节点或 Pod 的归属范围。IAM 核对项目和不可变的归属 ID，Policy 仍判定是否可见；空项目不进入列表策略计算。170 个空项目、两个有资源的项目、显式拒绝和空库存停机都在本地用例中覆盖。空库存仍调用一次精确版本的 Policy；候选过多或查询失败时不截断，使用原有计算路径。更新顺序同上，先更新 IAM API。

使用 `--kube-dense-inventory` 复测大量项目都有库存的账号。IAM 仅合并其他鉴权字段完全相同的输入，Policy 核对精确策略版本并证明与项目无关后才复用判定；依赖项目的规则仍逐项目计算。170 个有库存项目用例包括角色切换、跨页、按项目拒绝、旧游标、精确计算超预算以及停机恢复。超过原有精确计算预算仍返回 503、不返回数据。滚动升级先更新 IAM Policy，再更新 IAM API；内层升级不涉及数据库迁移。

使用 `--kube-inventory-role-revocation` 验证全账号角色绑定撤销后旧分页游标仍按当前权限过滤。保持同一会话，保留两个项目的独立授权；撤销后只有这两个项目仍可读取，恢复绑定后旧游标可继续翻页。选中角色和使用全部角色两种模式均验证：8 次列表请求各调用一次 Policy，并核对实际策略版本和指纹。 `--kube-inventory-group-revocation` 改为移除用户组成员关系，验证继承的权限立即失效，同时保留直接授予的两个项目。 用户组场景在撤权写入返回后，立即放行 8 个等待中的读请求；总计验证 32 次并发列表请求，每次都必须使用新策略版本。 `--product-group-revocation` 同时发起 IAM 用户组、DNS 域名和 Kubernetes 节点列表，各 16 次，每次仅调用一次 Policy 并核对新版本。IAM 和 DNS 的唯一列表授权被撤销后返回 403 且不返回数据；Kubernetes 仍能读取直接授予的两个项目。三个产品均验证旧游标及恢复授权后的同一会话。 同一次 Policy 停机期间，三个入口的首屏和旧游标共 6 次请求均只尝试调用一次 Policy，返回 503 且不返回数据。Policy 恢复后，三个入口均用原会话和旧游标成功翻页，并核对精确策略版本。

使用 `--iam-related-lists` 验证用户组成员、角色关联策略两个列表。一次请求同时验证具体父资源与列表权限，不逐行检查子资源；选中角色也不能绕过拒绝。覆盖独立拒绝父资源或列表、用户组更名后旧 ARN 上的拒绝、原会话旧游标、错误项目和 Policy 重启。可分别测试 512 和 12 万条策略；`--iam-related-baseline` 仅用于测量旧二进制在选中角色时的两次请求。

使用 `--iam-grant-page` 追加验证单项目的指定用户组授权列表。项目元数据仅用全部角色判定；授权列表和主体查看仍受选中角色限制。在同一次 Policy 请求中核对各项判定，继续覆盖项目读取、列表权限、主体读取分别拒绝后的旧游标和停机恢复。`--iam-grant-baseline` 可测旧二进制的三次请求。

使用 `--iam-cross-project-grants` 验证从账号查看指定用户组的跨项目授权。两个项目、每个项目三条授权，首页返回 1 条或 6 条均为两次 Policy 请求：账号入口一次，两个项目合批一次。逐项拒绝某项目的授权列表、范围授权列表或项目查看，只隐藏该项目；切换角色不能放宽结果，旧游标按当前版本判定。

使用 `--iam-cross-project-sparse 64` 或 `128` 测量 66 或 130 个候选项目中仅两个可见的授权列表。第一批仍使用原有范围检查；仅当指定主体且后续仍有范围需扫描、策略关联组合有限时，在同一请求内复用 Policy 对整类项目编译的证明。不同项目条件仍分别判定，不跨页缓存。130 个候选的本地对照中首屏请求数 8→3，末页保持 2；用 `ACLOUD_TEST_SPARSE_GRANT_REUSE=0` 对照旧二进制。用 `ACLOUD_TEST_SPARSE_GRANT_VARIANTS=1` 验证项目本地策略组合较多时保留原分批路径。

用 `ACLOUD_TEST_SPARSE_GRANT_MIXED_RATE=96 python3 tests/product-policy-rollover-local.py --bin-dir target/release --out /tmp/acloud-sparse-mixed --policies 512 --iam-cross-project-sparse 128` 复测并发首屏和末页，交替测试已选角色和全部角色。可改用 192 做更高负载对照。延迟从预定发送时刻算到响应完成（包含排队）；同时输出实际完成速率和真实 Policy HTTP 请求数。此结果包含本地测试代理开销，不代表生产吞吐。

用 `ACLOUD_TEST_SPARSE_GRANT_UPDATE_ROUNDS=8 python3 tests/product-policy-rollover-local.py --bin-dir target/release --out /tmp/acloud-sparse-updates --policies 120000 --iam-cross-project-sparse 128` 验证连续策略变更。每次写入返回后立即发起 16 个并发列表任务（8 个并发执行），不预等 Policy 或重试。首屏和旧游标页都必须立即反映撤权或恢复，核对每次 Policy 请求的版本、指纹和调用数；读写延迟分开报告。此用例是连续的写后读批次，不是任意速率下的生产压测。

若要定位更新后的尾延迟，按版本关联 Policy 日志中的 `http_request.snapshot_wait_us` 和 `policy_snapshot_install.timings`。后者保留 `verify_compile_us` 总值，并分别记录 `hash_us`（新包指纹）、`predecessor_us`（旧包读取、校验和解析）、`incoming_decode_us`（新包解析）、`snapshot_build_us`（比较、复用及构建）。`persist_activate_us` 单独记录落盘并激活。只记录耗时，不记录策略内容或指纹。

本地设 `IAM_BENCH_PHASES=1` 可进一步查看分片分桶、精确比对和重建耗时。对于同布局、已验证且完整的上一个快照，64 分片路径用两个按 ID 排序的映射比对原始策略内容；新增、删除或内容变化都让对应分片重建。缺少完整前序输入时仍逐分片验证，仅复用能证明未变的分片。

使用 `--iam-cross-project-pending-revoke` 确定性暂停一次跨项目翻页的第三次 Policy 请求，在真实 Policy 安装撤权版本后再放行旧请求。已选角色和未选角色两种模式下，旧请求都返回 503 且不返回部分数据；随后同一会话用原游标读取最新版本，撤权项目消失，恢复授权后重新出现。

不指定场景时，在同一会话内交替发布 8 次允许和拒绝，覆盖 IAM 用户组、DNS 域名和 Kubernetes 集群的 96 次列表请求。IAM 用户组同时测试首屏和旧游标，全部角色与选中角色都不能绕过显式拒绝。选中角色的两项权限判定合并在一次 Policy 请求中，不按用户组逐行鉴权。

```bash
python3 tests/product-policy-rollover-local.py --bin-dir target/release --out /tmp/acloud-kube-role-revocation --policies 120000 --kube-inventory-role-revocation
python3 tests/product-policy-rollover-local.py --bin-dir target/release --out /tmp/acloud-kube-group-revocation --policies 120000 --kube-inventory-group-revocation
python3 tests/product-policy-rollover-local.py --bin-dir target/release --out /tmp/acloud-product-group-revocation --policies 120000 --product-group-revocation
```


账号视图按名称搜索或筛选 Pod 命名空间时，只有库存归属范围较多，才用相同的数据库筛选条件预先收窄候选范围。单项目或少量归属不重复扫描名称；最终查询仍应用 Policy 返回的授权范围及游标。170 个有库存项目的测试覆盖命中、拒绝、无结果、旧游标和停机恢复，每次请求仍只调用一次 Policy。

对照测试资源选择器的解析开销，可用同一份测试脚本分别对两套 release 二进制运行：

```sh
python3 tests/product-policy-rollover-local.py --bin-dir target/release --out /tmp/acloud-kube-selectors-ordinary --kube-inventory-selector-benchmark ordinary
python3 tests/product-policy-rollover-local.py --bin-dir target/release --out /tmp/acloud-kube-selectors-complex --kube-inventory-selector-benchmark complex
```

两种模式都创建 170 个额外项目。复杂模式增加 4 条各有 20 个资源 ARN、依赖项目条件的规则，不改变测试预期的可见记录。每个角色状态预热 4 次，再测量 36 次端到端请求，输出 P50/P95、版本和每页 Policy 调用数。每个样本必须返回完全一致的授权结果并命中精确策略版本。Policy 服务本身的耗时在输出目录的 `policy.log` 中按版本查看，与端到端延迟分开。新旧二进制交替运行并使用不同输出目录；不在 CI 中设本机耗时的通过阈值，也不把测量结果当作生产承诺。

## 账号目录首屏与尾页

同一登录会话读取 270 个账号中有权查看的 21 个，每页 15 条。先验证两页内容，再计时，比较每次返回的完整页面（含版本与游标）和实际 Policy 请求数。尾页可能需要多批账号范围证明，不按返回行逐条请求。

```sh
cargo build --release --locked -p acloud-iam-api -p acloud-iam-policy -p acloud-dns-server
ACLOUD_REVIEW_MYSQLD="$(command -v mysqld)" ACLOUD_REVIEW_MYSQL="$(command -v mysql)" \
  python3 tests/account-directory-windows-local.py --mode paged --benchmark-pairs 32 \
  --bin-dir target/release --out "$(mktemp -d)"
```

使用本机 MySQL 8.4 可执行文件，不连接已有数据库。输出目录下的 `account-directory-benchmark.json` 记录 HTTP 端到端中位耗时、P95 和每页 Policy 批次大小。比较两个版本时在同一台机器上分别使用两个 Release 目录和独立输出目录，交换先后顺序重测。不把延迟作为 CI 通过条件。

如需验证翻页期间撤权，追加 `--verify-revocation`。它在临时库中通过 IAM 接口撤销、恢复一个尾页账号的授权，复用原登录会话。撤权前已开始的尾页请求若在下一批次遇到新版本，返回 503 且不返回账号数据；重新提交旧游标返回 409；新游标只返回当前可见账号；Policy 停止时返回 503 且不返回账号数据。这项验证也包含在列表规模回归的 `scale-account-directory-paged` 用例中。

要测量不经过测试转发层的并发翻页，在上述环境和构建命令不变的情况下运行：

```sh
ACLOUD_REVIEW_MYSQLD="$(command -v mysqld)" ACLOUD_REVIEW_MYSQL="$(command -v mysql)" \
  python3 tests/account-directory-windows-local.py --mode paged --accounts 2048 \
  --mix-group-grants --benchmark-direct --benchmark-pairs 12 \
  --bin-dir target/release --out "$(mktemp -d)"
```

这条命令以 1、4、8、4、1 并发交替读取首屏与尾页。每次校验完整页面，按 Policy 请求 ID 联结服务日志，对照每轮批次数、批次大小和生效版本。结果写入 `account-directory-direct-benchmark.json`，分别报告端到端和 Policy HTTP 处理的 P50/P95；两者不能相互替代。撤权和故障测试仍用上面的独立 `--verify-revocation` 命令，不与直连计时混跑。测试数据与机器资源不代表生产容量。

要分开观察普通首页和重尾页，让独立客户端持续翻尾页，同时每 35 ms 发起一次首页读（上一读未完成时顺延）：

```sh
ACLOUD_REVIEW_MYSQLD="$(command -v mysqld)" ACLOUD_REVIEW_MYSQL="$(command -v mysql)" \
  python3 tests/account-directory-windows-local.py --mode paged --accounts 2048 \
  --mix-group-grants --benchmark-mixed-load \
  --bin-dir target/release --out "$(mktemp -d)"
```

尾页并发按 0、2、6、6、2、0 运行，每轮校验 120 个首页以及所有尾页的完整响应、真实 Policy 请求次数和策略版本。结果写入 `account-directory-mixed-load.json`，同时记录首页请求实际速率、相对计划时刻的延迟和端到端耗时，便于区分发压侧跟不上与接口本身变慢。

### 首页与 DNS 首屏的策略版本回归

```sh
python3 tests/product-policy-rollover-local.py --bin-dir target/release --out /tmp/acloud-entry-freshness --entry-freshness --policies 120000
```

同一会话在每次提交变更后立即并发读取工作区、DNS 导航资料和域名列表，不提前等待 Policy 同步。分别检查项目元数据、DNS 列表权限和工作区发现权限被拒绝后的行为；已选角色不得借用其他角色的元数据读取权限。停止 Policy 时不返回数据，恢复后无需重新登录。每个成功判定都核对提交后的版本和指纹；12 万是合成快照规模，不代表生产吞吐。

### 授权记录与角色策略变更记录的策略版本回归

```sh
python3 tests/product-policy-rollover-local.py --bin-dir target/release --out /tmp/acloud-audit-freshness --iam-audit-freshness --policies 120000
```

授权记录每页只判定 `iam:ListGrantAudit`；角色策略变更记录将 `iam:GetRole` 和 `iam:ListRolePolicyAudit` 合在一次 Policy 请求中，不逐条鉴权。选中角色时，同一个请求还保留全角色显式拒绝检查。用同一会话和旧游标验证拒绝即时生效、不返回记录；恢复权限后继续翻页。测试也核对 Policy 停止时无数据、重启后恢复，以及实际判定使用当前版本与指纹。可用 `--policies 512` 快速回归。


### 角色授权选项与确认时的策略版本回归

```sh
python3 tests/product-policy-rollover-local.py --bin-dir target/release --out /tmp/acloud-fixed-role-freshness --fixed-role-freshness --policies 120000
```

使用同一会话和旧游标测试从角色添加用户或用户组，覆盖选中角色和未选角色。一个项目撤销列表权限后，旧游标立即被拒绝；旧版本提交返回冲突。只拒绝写入时，候选仍能翻页，但实际提交不能写入任一项目。测试核对当前版本和指纹、Policy 不可用时无数据和无写入，以及恢复后一次确认写入准确的目标和主体。相同版本并发确认用户或用户组授权时，只提交一次，并且每个项目只记录一条审计；旧版本请求不会再次鉴权。Chromium 双标签页也验证失败的一侧会清空选项并要求用户重新选择，不会自动重试。 单个 IAM 进程重启会清空进程内会话，旧 Cookie 不可继续读写。重新登录后，旧版本提交仍被拒；候选列表按最新权限翻页，已提交授权与审计都不会重复。 产品域名的浏览器回归另验证：会话失效后，重新登录可回到原角色详情及账号、项目和角色范围；旧授权弹窗不恢复，也不重放写请求。 若原角色在登录前被撤销，旧链接保持原范围但阻断页面内容和授权操作，不会自动改用其他角色；用户主动选择仍有效的角色后才恢复访问。 若原项目的入口读取权限被拒，仍保留原链接并显示不可用，不会自动打开同账号里的其他项目。 DNS 和 Kubernetes 另用两个各有真实目录记录的测试项目验证：只拒绝原项目的产品列表权限后，DNS 返回 403，Kubernetes 返回空目录；二者均保持原 URL，仅向原项目发送列表请求，手动打开同账号的对照项目后才返回其记录。可用 `--policies 512` 快速回归。
