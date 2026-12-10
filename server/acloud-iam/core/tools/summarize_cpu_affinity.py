#!/usr/bin/env python3
import json,sys
from pathlib import Path
d=Path(sys.argv[1]); rows=[json.loads(x) for x in (d/"measurements.jsonl").read_text().splitlines()]
assert len(rows)==22, len(rows)
assert all(x['overall']['wrong']==0 and x['overall']['http_503']==0 for x in rows)
def r(values,p=2):
    a,b=min(values),max(values)
    return f"{a:,.{p}f}" if a==b else f"{a:,.{p}f}–{b:,.{p}f}"
print("# IAM 连接数、CPU 与 worker 对照")
print("\n同一份授权二进制，800,194 条规则，本机环回 HTTP。固定客户端在另外 3 个逻辑 CPU 上，服务器只用不重叠的 3 或 6 个逻辑 CPU。真实机架拓扑未知；不是远端压测，更不代表外网或该机器以外的 CPU。");
print(f"\n{sum(x['overall']['completed'] for x in rows):,} 次计时 HTTP 完成，零错误判定、零 HTTP 503。")
print("\n## 闭环请求：每个格子两个独立快照轮次、每轮十万个不同请求")
print("\n|网关逻辑 CPU/worker|连接|吞吐 req/s|HTTP P99 ms|服务 CPU 核当量|客户端 CPU 核当量|")
print("|---|---:|---:|---:|---:|---:|")
for c,w in [(3,3),(6,3),(3,6),(6,6)]:
    for con in (64,512):
        z=[x for x in rows if (x["server_vcpu"],x["workers"],x["connections"],x["offered_target"],x["workload"])==(c,w,con,0,"exact")]
        assert len(z)==2,len(z)
        print(f"|{c}/{w}|{con}|{r([x['completed_per_sec'] for x in z],0)}|{r([x['overall']['http_rtt']['p99_ms'] for x in z])}|{r([x['server_core_equiv'] for x in z])}|{r([x['client_core_equiv'] for x in z])}|")
print("\n## 固定目标 30,000/s：网关 6 CPU/6 worker，改变连接池")
print("\n|连接|实际吞吐 req/s|HTTP P99 ms|HTTP P99.9 ms|每轮 6 万中客户端未发起|")
print("|---:|---:|---:|---:|---:|")
for con in (64,512):
    z=[x for x in rows if x["offered_target"] and x["connections"]==con]
    print(f"|{con}|{r([x['completed_per_sec'] for x in z],0)}|{r([x['overall']['http_rtt']['p99_ms'] for x in z])}|{r([x['overall']['http_rtt']['p999_ms'] for x in z])}|{r([x['not_started'] for x in z],0)}|")
print("\n## 无法剪枝的单请求")
print("\n单连接，每组 32 个样本，仅对照中位数。均为十万条才发现末条 Deny，同一时刻只有一个在途请求。")
for x in rows:
    if x["workload"]=="unselective":
        v=x['overall']; print(f"- {x['server_vcpu']} CPU / {x['workers']} worker：P50 {v['http_rtt']['p50_ms']:.3f} ms。")
print("\n普通鉴权未发现应用级全局互斥锁：从共享快照交换器获取当前不可变快照，再做同步求值。有并发限制的是策略重载和 Explain，不是普通鉴权。快照获取、引用计数以及运行时和分配器内部的竞争仍可能存在；没有锁等待剖析，不能声称完全没有争用。闭环压测加连接同时加在途负载；固定到达度量用于区分连接数量与在途负载。客户端收到的实际吞吐不是物理上限，三核同机客户端本身也消耗 CPU。")
