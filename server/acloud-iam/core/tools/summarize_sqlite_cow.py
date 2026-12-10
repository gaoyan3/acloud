#!/usr/bin/env python3
"""Summarize matched SQLite publication A/B runs, without pooling HTTP percentiles."""
from pathlib import Path
import json,math,statistics,sys
rows=[json.loads(x) for x in Path(sys.argv[1]).read_text().splitlines()]
def q(seq,p):
    s=sorted(seq)
    return s[min(len(s)-1,math.ceil(p*len(s))-1)]
def stage(kind,mode,s):
    return [v for v in rows if (v["kind"],v["mode"],v.get("stage"))==(kind,mode,s)]
def rng(a):
    s=[round(x,3) for x in a]
    return f'{s[0]:.3f}' if len(s)==1 else f'{min(s):.3f}–{max(s):.3f}'
print("# SQLite 策略更新：累计重建与局部分页对照\n")
print("同一台 9 逻辑 CPU Linux，服务固定 6 核、压测端固定另 3 核；800,194 条启动 Statement。两轮反转启动顺序。")
print("鉴权为同机 HTTP，64 连接、目标 12,000/s，每窗口安排 60,000 个请求；尾延迟不跨轮次合并。")
print("首次批量加入 4,096 个精确 ARN 绑定；之后持续加入不同绑定、重复修改同一绑定；再加入 4,096 个同作用域的全资源通配绑定，反复更新其中一条。\n")
print("## 更新确认（客户端往返，毫秒）\n")
print("| 场景 | 原版 P50 / P99 | 分页 P50 / P99 | 新版单次最多重新编译的绑定 |")
print("|---|---:|---:|---:|")
for s,name in [("distinct","增加不同 ARN"),("same-key","反复修改同一 ARN"),("same-wide","反复修改同一通配策略"),("bulk-exact","整批 4,096 个精确 ARN"),("bulk-wide","整批 4,096 个全资源通配")]:
    arms=[stage("write",mode,s) for mode in ("old","cow")]
    if not all(arms):continue
    fmt=lambda rs:f'{statistics.median(x["client_ms"] for x in rs):.3f} / {q([x["client_ms"] for x in rs],.99):.3f}'
    print(f'| {name} | {fmt(arms[0])} | {fmt(arms[1])} | {max(x["bindings_compiled"] for x in arms[1])} |')
print("\n单条更新每场景两轮共 270 次，批量更新每场景两次，批量 P99 只代表两次中的较大值。目标间隔 30 ms；旧版过慢时不能达到目标写速率，不能把并发尾延迟视作实际同写入速率对比。\n")
print("## 鉴权延迟（本地 HTTP RTT，含跨版本的 503，毫秒）\n")
print("| 场景 | 原版 P99 / P99.9 | 分页 P99 / P99.9 |")
print("|---|---:|---:|")
for s,name in [("before","无增量"),("distinct","新增不同策略中"),("after-distinct","新增后，停止写入"),("same-key","反复修改同一精确策略中"),("same-wide","反复修改同一通配策略中"),("after-wide","通配策略存在，停止写入")]:
    arms=[stage("auth",mode,s) for mode in ("old","cow")]
    if not all(arms):continue
    fmt=lambda rs:' / '.join(rng([r["overall"]["http_rtt"][k] for r in rs]) for k in ("p99_ms","p999_ms"))
    print(f'| {name} | {fmt(arms[0])} | {fmt(arms[1])} |')
print()
for mode in ("old","cow"):
    a=[r for r in rows if r["kind"]=="auth" and r["mode"]==mode]
    m=[r for r in rows if r["kind"]=="memory" and r["mode"]==mode]
    print(f'- {mode}: 完成 {sum(r["overall"]["completed"] for r in a):,}，错误判定 {sum(r["overall"]["wrong"] for r in a)}，'
          f'跨版本 503 {sum(r["overall"]["http_503"] for r in a)}，客户端未发起 {sum(r["not_started"] for r in a):,}。'
          f'服务峰值 RSS MiB: {rng([r["VmHWM"]/1024 for r in m]) if m else "无"}。')
print("\n## 功能回归与边界\n")
print("- 版本提交、重复提交、冲突、事务回滚、权限撤销、启动恢复和崩溃恢复走真实 SQLite/HTTP。")
print("- 页索引与同版本全量索引比对 1,100 个判定、16 个 Explain。")
print("- 额外覆盖多 Resource、多 Statement、UTF-8 前缀、策略变量缺失、取反、跨页变更、双写冲突；8 个读线程在 70 次跨页原子切换期间检查 1,440 次。")
print("- 基础静态规则不重编；针对到达的更新只重编 1 个精确 ARN 绑定，或最多 64 个同页通配绑定。对于一个很大的策略文档，64 不是 Statement 数上限。")
print("- 旧版在同一 scope 内扫描累计增量并重新编排；新版可以提前绕过未命中的动态 ARN。这一收益不保证适用于任何通配模式。")
print("- 没有远程控制面下发、生产网络和多节点撤权；固定速率实验不是吞吐上限。手工合并重建不在本轮压测窗口中。")
