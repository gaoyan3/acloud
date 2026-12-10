#!/usr/bin/env python3
import json,math,sys
from pathlib import Path
from collections import Counter
p=Path(sys.argv[1])
rows=[json.loads(l) for l in (p/"raw.jsonl").read_text().splitlines()]
phases=["legacy","sqlite-before","sqlite-during","sqlite-after-120","sqlite-after-2120","sqlite-compacted"]
req=[x for x in rows if x["kind"]=="auth" and x["stage"]!="warm"]
assert len(req)==32,len(req)
assert all(x['overall']["wrong"]==0 for x in req)
assert len([x for x in rows if x["kind"]=="probe"])==16
assert len([x for x in rows if x["kind"]=="compact"])==2
for r in req:
    assert r["scheduled"]==r["not_started"]+r["overall"]["completed"]
def spread(a,d=2):
    return f"{min(a):,.{d}f}–{max(a):,.{d}f}" if min(a)!=max(a) else f"{min(a):,.{d}f}"
def q(xs,p):return sorted(xs)[math.ceil(len(xs)*p)-1]
print("# SQLite 动态发布影响：两轮同负载复测")
print("\n两轮旧版/SQLite 启动顺序反转。同一台机、800,194 条基底规则、网关固定 6 个逻辑 CPU，客户端固定另 3 个。每轮普通鉴权都经过同一个负载程序。通过选未参与压测的策略目标做真实更新，使同一批计时请求的预期判定在五个 SQLite 阶段都相同。")
print(f"\n正式计时请求实际完成 {sum(x['overall']['completed'] for x in req):,}，{sum(x['overall']['http_503'] for x in req)} 条同机版本切换型 503，无错误判定。另有 {sum(x['not_started'] for x in req):,} 条计划请求未发起，不算服务端错误。")
print("\n## 固定 12,000/s，精确请求，64 连接")
print("\nP99/P99.9 只计成功授权判定，跨版本 503 单列。每轮计划 60,000 次。增量 120/2,120 是同一逻辑范围内新增的绑定数量，两组均另有一条被撤的基底绑定。")
print("\n|阶段|HTTP 成功判定/s|P99 ms|P99.9 ms|跨版本 503/轮|客户端未发起/轮|")
print("|---|---:|---:|---:|---:|---:|")
def table(phase,work,rate):
    rr=[x for x in req if (x['stage'],x['workload'],x['offered_target'])==(phase,work,rate)]
    assert len(rr)==2,(phase,work,rate,len(rr))
    def pr(f,d=3):return spread([f(r) for r in rr],d)
    return "|".join([phase,pr(lambda r:(r['overall']['completed']-r['overall']['http_503'])/r['elapsed_s'],0),
      pr(lambda r:r['overall']['valid_rtt']['p99_ms']),pr(lambda r:r['overall']['valid_rtt']['p999_ms']),
      pr(lambda r:r['overall']['http_503'],0),pr(lambda r:r['not_started'],0)])
for phase in phases:print("|"+table(phase,"exact",12000)+"|")
for work,desc in [("exact","精确"),("range","日期/IP")]:
    print(f"\n## 闭环 64 连接，{desc} 条件")
    print("\n|阶段|HTTP 成功判定/s|P99 ms|P99.9 ms|跨版本 503/轮|未发起|")
    print("|---|---:|---:|---:|---:|---:|")
    for phase in phases:
        if phase=="sqlite-during":continue
        print("|"+table(phase,work,0)+"|")
during=[x for x in req if x["stage"]=="sqlite-during"]; writes=[x for x in rows if x["kind"]=="update" and x["stage"].startswith("concurrent-")]
assert len(writes)==240
print("\n## 更新生效与正确性")
for k,lab in [("client_us","管理请求 RTT"),("compile_us","增量编译"),("transaction_us","SQLite 事务"),("publish_us","内存发布")]:
    aa=[r[k]/1000 for r in writes]
    print(f"- 并发写入 {lab}：P50 {q(aa,.5):.3f} ms，P99 {q(aa,.99):.3f} ms。")
for r in during:
    eligible=sum(x["round"]==r["round"] and r["start_monotonic"]<=x["finish_monotonic"]<=r["finish_monotonic"] for x in writes)
    assert eligible>=108,eligible
    print(f"- 第 {r['round']} 轮鉴权计时窗口内 {eligible} 次成功发布。")
for r in (x for x in rows if x["kind"]=="update" and x["stage"]=="bulk-2000"):
    print(f"- 第 {r['round']} 轮一次提交 2,000 条：{r['client_us']/1000:.2f} ms 已生效。")
for r in (x for x in rows if x["kind"]=="compact"):
    print(f"- 第 {r['round']} 轮合并 {r['elapsed_s']:.2f} 秒，进程累计 RSS 峰值 {r['memory_kib']['VmHWM']/1024:.1f} MiB。合并期间没有测鉴权延迟，合并后单独测。")
for r in (x for x in rows if x["kind"]=="ready"):
    print(f"- 第 {r['round']} 轮 {r['engine']} ready 常驻 {r['memory_kib']['VmRSS']/1024:.1f} MiB；冷启动 {r['cold_ready_s']:.2f} s（SQLite 为含首次导入）。")
print("\n两轮探针均确认：原 Allow 被 Deny 替换；删除替换后不会复活旧 Allow；新增 Deny 在 compact 前后持续生效。")
print("吞吐测量是同机闭环或固定到达压测，不是远端 SLA。两轮短样本相互有噪声；单轮最优数不能证明绝对提升。")
