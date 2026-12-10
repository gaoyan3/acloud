#!/usr/bin/env python3
import json,sys
from pathlib import Path
p=Path(sys.argv[1])
def load(n):return [json.loads(l) for l in (p/n).read_text().splitlines() if l]
t=load("ten-metrics.jsonl");m=load("mixed-metrics.jsonl")
assert len(t)==7 and len(m)==31,(len(t),len(m))
assert all(x["wrong_or_unexpected"]==0 for x in t)
assert all(x["overall"]["wrong"]==0 for x in m)
for x in t:
    x["dropped"]=sum(z["dropped_arrivals"] for z in x["classes"].values())
    assert x["dropped"]+x["http_completions"]==x["distinct_offered"]
    x["http_503"]=sum(z["statuses"].get("503",0) for z in x["classes"].values())
for x in m:
    assert x["scheduled"]==x["not_started"]+x["overall"]["completed"]
def n(v,d=3):return "—" if v is None else f"{v:,.{d}f}"
def spread(values,d=3):return n(min(values),d)+(f"–{n(max(values),d)}" if max(values)!=min(values) else "")
def q(v,k="p99_ms",slot="http_rtt"):return v[slot][k]
def pha(v,k,s="p50_us"):return v["phase_us"][k][s]/1000
hot_t=[x for x in t if x["offered_target_qps"]==0]
total=sum(x["http_completions"] for x in t)+sum(x["overall"]["completed"] for x in m)
print("# 现有 IAM 引擎版本不变 · 功能与瓶颈复测")
print(f"实际完成 {total:,} 次计时 HTTP 请求；HTTP 503 合计 {sum(x['http_503'] for x in t)+sum(x['overall']['http_503'] for x in m)}；无错误判定。客户端未发起分别为 {sum(x['dropped'] for x in t):,}（千万组）、{sum(x['not_started'] for x in m):,}（诊断组），不能计作服务端拒绝。")
print("\n## 10,000,000 条·普通 HTTP")
print("\n|连接|正确判定/秒|精确 P99 ms|前缀 P99 ms|服务进程 CPU 核当量|")
print("|---:|---:|---:|---:|---:|")
for x in hot_t:
    print(f"|{x['connections']}|{n(x['wall_precise_qps'],0)}|{n(x['classes']['exact']['http_p99_ms'])}|{n(x['classes']['prefix']['http_p99_ms'])}|{n(x['server_cpu_s']/x['seconds'],2)}|")
for x in t:
    if not x["offered_target_qps"]:continue
    print(f"\n固定到达目标 {x['offered_target_qps']:,}/s、64 连接：正确判定 {n(x['wall_precise_qps'],0)}/s、{x['dropped']} 条未发起、精确 P99 {n(x['classes']['exact']['http_p99_ms'])} ms。")
print("\n快照："+ "；".join(s.strip() for s in (p/"ten-six-memory.txt").read_text().splitlines()))
print("\n## 1,180,194 条·分阶段诊断")
print("\n分阶段用现有诊断入口（同样求值器，加计时）。区间以每条请求独立计算，不用一个分位数减另一个分位数。引擎=准备上下文＋索引＋最终求值和版本检查；“计时之外”包含客户端、环回传输、服务器调度及未打点步骤，不能单独归因给网络或调度。CPU 核当量是进程用户＋内核 CPU 秒除以该轮墙时。")
print("\n|workload / worker|连接|HTTP P50/P99 ms|引擎 P50/P99 ms|JSON P50 ms|计时之外 P50/P99 ms|该组 RTT 最慢 1% 引擎均值 ms|")
print("|---|---:|---:|---:|---:|---:|---:|")
for x in m:
    if not x["profile"] or x["workload"] not in {"exact","ordinary","range","cat-compound"}:continue
    v=x["overall"]; tail=v["top_rtt_1pct"]["phase_mean_us"]["engine"]/1000
    print(f"|{x['workload']} / {x['server_workers']}|{x['connections']}|{n(q(v,'p50_ms'))}/{n(q(v))}|{n(pha(v,'engine'))}/{n(pha(v,'engine','p99_us'))}|{n(pha(v,'json'))}|{n(pha(v,'outside_measured'))}/{n(pha(v,'outside_measured','p99_us'))}|{n(tail)}|")
print("\n|关闭诊断计时 / 6 worker|连接|实际吞吐|P99/P99.9 ms|未发起|服务 CPU 核当量|")
print("|---|---:|---:|---:|---:|---:|")
for x in m:
    if x["profile"]:continue
    v=x["overall"]; suffix=f" @{x['offered_target']:,}/s" if x["offered_target"] else ""
    print(f"|{x['workload']}{suffix}|{x['connections']}|{n(x['completed_per_sec'],0)}|{n(q(v))}/{n(q(v,'p999_ms'))}|{x['not_started']:,}|{n(x['server_cpu_s']/x['elapsed_s'],2)}|")
print("\n### 同样 10 万个候选的四个末条 Deny")
print("按交替顺序各两轮，各 64 个单连接请求。这里的 P50 才是定位成本的主指标。")
print("\n|场景|规则槽 / 实际条件 / Resource 次数|索引 P50 ms|剩余求值 P50 ms|HTTP P50 ms|")
print("|---|---:|---:|---:|---:|")
for name in ("scan-literal","scan-variable","scan-constant-glob","unselective"):
    z=[x["overall"] for x in m if x["workload"]==name]
    assert len(z)==2
    checks=lambda k:spread([v["work"][k]["mean"] for v in z],0)
    print(f"|{name}|{checks('evaluated')} / {checks('condition_checks')} / {checks('resource_checks')}|{spread([pha(v,'index') for v in z])}|{spread([pha(v,'eval_and_revision') for v in z])}|{spread([q(v,'p50_ms') for v in z])}|")
print("\n### 固定到达 12,000/s：难筛数组对普通请求的影响")
print("\n|Workers|计划慢请求比例|实际吞吐 /s|未发起 / 6 万|实际送达的慢请求|普通精确 P99.9 ms|全体 P99.9 ms|最慢数组组 P50 ms|")
print("|---:|---:|---:|---:|---:|---:|---:|---:|")
for x in m:
    if not (x["profile"] and x["offered_target"]==12000):continue
    v=x["overall"]; exact=x["classes"]["exact"]; slow=x["classes"].get("unselective"); ratio=0 if x["workload"]=="catalog-mixed" else 100/x["rare_every"]
    slow_med=n(slow["http_rtt"]["p50_ms"]) if slow and slow["completed"] else "—"
    print(f"|{x['server_workers']}|{ratio:g}%|{n(x['completed_per_sec'],0)}|{x['not_started']:,}|{0 if slow is None else slow['completed']}|{n(q(exact,'p999_ms'))}|{n(q(v,'p999_ms'))}|{slow_med}|")
