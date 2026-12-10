#!/usr/bin/env python3
import json,sys
from pathlib import Path
def load(path):return [json.loads(s) for s in Path(path).read_text().splitlines() if s.strip()]
base,worst=map(load,sys.argv[1:3])
normal={s["label"]:s for s in base if s["event"]=="perf"}
hard={s["label"]:s for s in worst if s["event"]=="perf"}
graph=next(s for s in base if s["event"]=="graph_via_portal_bff")
mysql=next(s for s in base if s["event"]=="mysql_bootstrap")
rep=[s for s in base if s["event"]=="replica_full"]
cats=[s for s in base if s["event"]=="catalog_api"]
main=[
 ("5 万用户，精确资源混合",normal["many-64"]),
 ("5 万用户，提高连接数和速率",normal["many-256"]),
 ("单用户关联 100 万规则，精确资源",normal["hot-exact"]),
 ("10 万条重叠通配符，共享条件可排除",normal["hot-wide-1"]),
 ("0.2% 可排除的通配符混入",normal["hot-mixed"]),
 ("10 万条重叠通配符，条件数组各异",hard["hot-wide-1"]),
 ("同一长扫描，8 连接",hard["hot-wide-8"]),
 ("0.2% 条件数组长扫描混入",hard["hot-mixed"]),
]
diag=hard["hot-wide-profile"]["scan"]
w=hard["hot-wide-1"]["scan"]["work"]
mix=hard["hot-mixed"]
tot=sum(v["overall"]["rows"] for v in list(normal.values())+list(hard.values()))
wrong=sum(v["overall"]["wrong"] for v in list(normal.values())+list(hard.values()))
lines=["# Policy 管理台全链路与规模实测", "",
"## 浏览器 → 页面后端 → 控制面 → 边缘",
"",
"Chromium 登录管理台，依次创建策略、角色、用户组、用户并建立关联。页面后端请求控制面 A，边缘连接 B。MySQL 提交后，B 收到 binlog 通知，边缘按版本持久化到 SQLite 并切换内存快照。以下直接从可信调用方调用 /v1/iam/check-user，不自行传授予的策略范围。",
"",
"| 页面操作 | 实际边缘版本 | 接口判定 |","| --- | ---: | --- |",
"| 新建策略及用户 → 用户组 → 角色 → 策略作用域 | 50 | Allow |",
"| 把策略改成拒绝 | 51 | ExplicitDeny |",
"| 删除角色，用户失去这条授权来源 | 52 | ImplicitDeny |",
"| 删除策略，管理列表不再返回它 | 53 | ImplicitDeny |",
"",
"另外复验了未登录访问、跨源保护、相同操作 ID 重放、旧版本返回 409、删除过的角色 ID 不可复用、分页、精确大整数、注销和 390 px 移动端布局。网页口令是管理员登录；业务用户的身份由可信入口提供。本轮不等于验证企业 SSO。",
"",
"## 规模与口径",
"",
f"- 真实 MySQL 8.4.13，两个控制面和两个独立 SQLite 边缘，均在同一 Linux 主机。MySQL 初始化 100 万条语句 {mysql['seconds']:.2f} 秒；{graph['users']:,} 用户、{graph['groups']:,} 用户组、{graph['roles']:,} 角色通过真实页面后端分 {graph['batches']} 批发布，耗时 {graph['seconds']:.2f} 秒。",
f"- 两个边缘同时首次加载，在约 {max(x['observed_seconds'] for x in rep):.2f} 秒到达版本 {rep[0]['revision']}。规模环境撤权从 96→97，热点用户转为隐式拒绝，另一用户仍允许；恢复关系到 98，两个边缘确认，热点用户重新允许。",
"- 90 万条不同精确资源规则分 100 个作用域；10 万条多通配符 Deny 规则在独立作用域。普通用户绑定一或两个作用域；热点用户通过一个角色关联全部 101 个作用域、共 100 万条规则。两次建库的数据结构一致，只改变 10 万条重叠规则的 Condition 形状：变量单值共享条件，或每条不同的否定值数组。",
"- 压测只打一个已预热的边缘 HTTP 鉴权接口，不经管理台或 MySQL。边缘 6 个逻辑 CPU、压测器 3 个逻辑 CPU。定速每轮 10 万条不同的用户/资源请求，独立计算预期的版本和决策。单连接与 8 连接长扫描是闭环小样本；报告给出其实际完成速率，不把小样本尾部当作生产 SLO。",
"- HTTP 往返从发出请求计时；计划到响应另计等待。每连接最多一个在途请求，赶不上计划时会在发压端等待，没有静默丢弃。各列都是本地毫秒，不能当作跨网络的时延。",
"",
"## 鉴权实测",
"",
"| 工作负载 | 请求 | 连接 | 目标请求/秒 | 实际请求/秒 | HTTP P50 | HTTP P99 | HTTP P99.9 | 计划到响应 P99 | 不符/失败 |",
"| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |"]
for label,v in main:
    a=v["overall"];ms=a["rtt_ms"]
    lines.append(f"| {label} | {a['rows']:,} | {v['configured_clients']} | {v['target_rps'] or '闭环'} | {v['completion_rps']:,.0f} | {ms['p50']:.3f} | {ms['p99']:.3f} | {ms['p999']:.3f} | {a['scheduled_ms']['p99']:.3f} | {a['wrong']} |")
base_tail=normal["many-64"]["indexed"]["rtt_ms"]["p999"]
mix_tail=mix["indexed"]["rtt_ms"]["p999"]
lines+=["",
f"含预热、诊断及表外 8 连接对照共 {tot:,} 条响应，{wrong} 条状态码、版本或决策和预期不符。每轮原始 JSON 包含 HTTP 状态与三种决策计数。",
"",
"### 瓶颈不是总规则数",
"",
f"- 可筛选的重复形状，10 万条重叠规则最终最多精确检查 {normal['hot-wide-1']['scan']['work']['evaluated']['max']:,.0f} 条；不同否定数组形状则最多仍有 {w['candidates']['max']:,.0f} 个候选、检查 {w['evaluated']['max']:,.0f} 条，执行 {w['condition_checks']['max']:,.0f} 次条件。",
f"- 长扫描的单请求诊断：索引阶段中位 {diag['profile_us']['index']['p50']/1000:.3f} ms，剩余求值及版本阶段中位 {diag['profile_us']['eval_and_revision']['p50']/1000:.2f} ms。当前应优先优化高重叠多值否定条件的剩余求值，而不是只加连接或再加精确 ARN 索引。",
f"- 混入 0.2% 真正的长扫描后，普通请求 HTTP P99.9 从独立基线 {base_tail:.3f} ms 变为 {mix_tail:.3f} ms，慢请求本身 P99 为 {mix['scan']['rtt_ms']['p99']:.3f} ms。两组是同一套拓扑和精确规则、更换重叠条件形状后在独立运行中测得，不是逐请求同时对拍。",
"",
"## 管理界面 API",
"",
"测试为预热后的页面后端到控制面再返回，每个接口顺序抽样 40 次。它不是完整 React 页面渲染时间，也不是管理员并发写吞吐。",
"",
"| 查询 | P50 (ms) | 最大 (ms) |","| --- | ---: | ---: |"]
for title,c in zip(["策略首 50 条","用户首 50 条","指定用户详情"],cats):
    lines.append(f"| {title} | {c['p50_ms']:.3f} | {c['max_ms']:.3f} |")
lines += ["","未修改生产环境，不把这一轮测试当作全数据分布下的 5 ms 硬上界。",""]
Path(sys.argv[3]).write_text("\n".join(lines))
