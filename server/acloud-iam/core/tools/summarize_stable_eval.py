#!/usr/bin/env python3
import json,pathlib,sys
d=pathlib.Path(sys.argv[1] if len(sys.argv)>1 else "../iam-wild-build")
def read(n):return [json.loads(l) for l in (d/n).read_text().splitlines()]
old=read("stable-repro-before.jsonl")
new=read("stable-repro-after.jsonl")
assert len(old)==2 and len(new)==14 and [x['status'] for x in old]==[503,200]
runs=read("stable-perf.jsonl")
assert len(runs)==32 and all(r["overall"]["wrong"]==r["overall"]["http_503"]==0 and r["overall"]["completed"]+r["not_started"]==r["scheduled"] for r in runs)
arms=("typed-tail-final","stable-eval")
def select(arm,cl,c,rate):return [r for r in runs if r["arm"].startswith(arm+"-") and r["workload"]==cl and r["connections"]==c and r["offered_target"]==rate]
def rng(xs,dp=0):
    lo,hi=min(xs),max(xs)
    return f"{lo:,.{dp}f}" if lo==hi else f"{lo:,.{dp}f}–{hi:,.{dp}f}"
print("# IAM Gateway · 审查合并、资源判定稳定化与惰性查询验收\n")
print("前版为类型索引与共享片段版。两版同一主机、Rust 工具链、合成快照 400,001 条、6 服务 worker。每次请求仍由一个 worker 处理；没有改 HTTP I/O 隔离、没有加授权执行池、队列、规则数上限或请求截止时间。闭环与固定到达率分开分析。\n")
print("## 逐条审查结论\n")
print("1. **多资源判定：采纳。** 旧版同一请求仅交换资源就得到 503 / 200。新版资源内按策略层的三值 AND/OR 合成；全局优先已命中的显式 Deny，接着是任一资源的确定隐式拒绝，再是不确定，最后才是全部允许。明确失败不受其他资源的不确定影响；不确定永远不是允许。此为当前网关的本地多资源合并契约，不是对真实 AWS 每个服务 API 的统一承诺。")
print("2. **公共条件前置：已有并回归。** 当前整合仍支持按资源 tuple 只求值一次的组条件，false 才剪整组。新的测量中 ordinary 仍为 0 规则槽。")
print("3. **候选只查一次，Allow 按需：采纳。** 普通鉴权准备不再扫描候选。每个走到的桶只查一次，随取随统计。先排除所有适用 Deny；发现明确 Deny 就不查 Allow。Explain 单独全量遍历以保留未在快速路径访问的命中证据。")
print("4. **独立 I/O 和求值池：按用户指示不改。** 上层流控职责保持不变。固定到达率的客户端空闲连接数不是运行时规则或请求限制。")
print("5. **按选择性挑索引：已有部分范围/通配选择，本轮不替换规划器。**")
print("6. **正文/绑定：采纳请求内共享复杂 Resource 匹配。** 原有等价正文复用保留；物理索引压缩和移除重复规则槽未做，不能误合并不同绑定或解释来源。\n")
print("## 新计数口径\n")
print("- candidates：实际查询桶产出的候选数（在后续精确 Action 位图筛选前），并非每次必枚举的候选上界。evaluated：真正进入的规则槽。计数可能因已确定判定时早停而随顺序不同，授权结论与 HTTP 状态不变。")
print("- body_checks 是真正求值的规则正文数；resource_checks 是真正执行的规则 Resource 匹配次数，不含入口 ARN 校验；condition_checks 不含直接复用的正文/条件/共享 glob 和组级结果。gate_checks 是真实组谓词求值次数，deny_lookups / allow_lookups 则按索引桶计。\n")
print("### 定向 HTTP 证据\n")
for row in new:
 v=row["verdict"]
 print(f"- {row['case']}: HTTP {row['status']}, {v['decision']}, candidates {v['candidates']}, evaluated {v['evaluated']}, Deny/Allow {v['deny_lookups']}/{v['allow_lookups']}, Resource {v['resource_checks']}, Condition {v['condition_checks']}")
print("\n## 闭环同口径（HTTP 往返，不含装载）\n")
print("|场景|连接|吞吐 req/s 前 → 后|P99 ms 前 → 后|P99.9 ms 前 → 后|\n|---|---:|---:|---:|---:|")
for c in (64,1):
 for s,name in [("exact","精确"),("ordinary","公共条件为假"),("fast-deny","首条 Deny，Allow 桶很宽"),("slow","确实筛不掉、末尾拒绝")]:
    a,b=[select(k,s,c,0) for k in arms]
    assert len(a)==len(b)==(2 if c==64 else 1)
    def col(rs,k):return rng([x["overall"]["http_rtt"][k] for x in rs],3)
    print(f"|{name}|{c}|{rng([x['completed_per_sec'] for x in a])} → {rng([x['completed_per_sec'] for x in b])}|{col(a,'p99_ms')} → {col(b,'p99_ms')}|{col(a,'p999_ms')} → {col(b,'p999_ms')}|")
print("\n## 固定到达率：每轮 100,000 请求，64 连接，0.2% 不可剪枝的真慢请求\n")
print("|目标请求/秒|普通请求 RTT P99.9 ms 前 → 后|普通请求按计划时刻到响应 P99.9 ms 前 → 后|计划中未发起请求 前 → 后|全部计划中完成判定比例 前 → 后|\n|---:|---:|---:|---:|---:|")
for rate in (12000,24000):
 a,b=[select(k,"mixed",64,rate) for k in arms]
 assert len(a)==len(b)==2
 def tail(rows,key):return rng([x["classes"]["exact"][key]["p999_ms"] for x in rows],3)
 def misses(rows):return rng([x["not_started"] for x in rows])
 def done(rows):return rng([100*x["overall"]["completed"]/x["scheduled"] for x in rows],3)
 print(f"|{rate:,}|{tail(a,'http_rtt')} → {tail(b,'http_rtt')}|{tail(a,'scheduled_to_response')} → {tail(b,'scheduled_to_response')}|{misses(a)} → {misses(b)}|{done(a)}% → {done(b)}%|")
print(f"\n合计计划 {sum(r['scheduled'] for r in runs):,} 次，实际收到 {sum(r['overall']['completed'] for r in runs):,} 个响应，全部完成判定、0 错误、0 HTTP 503。未发起的计划请求计为客户端生成容量缺口，不算服务端超时或拒绝。不把目标速率当作已送达速率。固定到达测试客户端采用 1 ms 定时批次，只调度空闲连接，不在被测引擎里增加队列。\n")
print("## 复跑\n\n```sh\ncargo build --locked --release --bins\nmkdir -p evidence\ncp target/release/iam-gateway evidence/engine-stable-eval\ncp target/release/stable_eval_load evidence/stable_eval_load\n# 把上一个 typed-tail 版本编译后放在 evidence/engine-typed-tail-final\npython3 tools/stable_eval_fixture.py evidence/stable-data.jsonl\npython3 tools/verify_stable_eval.py evidence/engine-typed-tail-final --legacy > evidence/stable-repro-before.jsonl\npython3 tools/verify_stable_eval.py evidence/engine-stable-eval > evidence/stable-repro-after.jsonl\nbash tools/run_stable_eval.sh evidence\npython3 tools/summarize_stable_eval.py evidence\n```")
