#!/usr/bin/env python3
"""Render the scale report from checked raw benchmark results."""
import json
import re
from pathlib import Path
root=Path(__file__).resolve().parent.parent
raw=(root/"benchmark-10m.txt").read_text()
rows=[json.loads(line) for line in raw.splitlines() if line.startswith('{"')]
assert next(r for r in rows if r["mode"]=="aws")["statements"]==10_000_000
runs=[r for r in rows if r["mode"] in ("closed","fixed_mixed","fixed_selective")]
assert len(runs)==4
for r in runs:
    assert r["distinct_offered"]==100_000 and r["wrong_or_unexpected"]==0
    assert r["http_completions"]+sum(x["dropped_arrivals"] for x in r["classes"].values())==100_000
ph=next(r for r in rows if r["mode"]=="phases")
assert ph["distinct_requests"]==ph["matched"]==5000
p=ph["measurements"]
cold_ms=int(re.search(r"compile_elapsed_ms=(\d+)",raw)[1])
idx_ms,total=map(int,re.search(r"index_elapsed_ms=(\d+) total_elapsed_ms=(\d+)",raw).groups())
rss=list(map(int,re.findall(r"VmRSS:\s+(\d+)",raw)))
peak=list(map(int,re.findall(r"VmHWM:\s+(\d+)",raw)))
out=["# 千万策略实测报告（V3.2）","",
     "原 V3.1 读到 200 万条上限后拒绝加载，未得到千万级 HTTP 数据。"
     "V3.2 装载了同一主体直接关联的 10,000,000 条不同策略。下表每轮都是 100,000 条不同请求、64 个同机 HTTP 长连接。","",
     "| 测试 | 实际 HTTP 完成 | 精确判断 | 503 | 丢弃未发 | 精确判断/秒 | 精确类 HTTP P99 | 精确类含排队 P99 |",
     "|---|---:|---:|---:|---:|---:|---:|---:|"]
labels={"closed":"闭环，仅选择性","fixed_mixed":"固定到达，混合","fixed_selective":"固定到达，仅选择性"}
for r in runs:
    cc=r["classes"]; mode=r["mode"];exact=cc["exact"]; label=labels[mode]
    if r["offered_target_qps"]:label+=f" {r['offered_target_qps']:,}/s"
    dropped=sum(x["dropped_arrivals"] for x in cc.values())
    out.append(f"| {label} | {r['http_completions']:,} | {r['precise']:,} | {r['http_completions']-r['precise']:,} | {dropped:,} | {int(r['wall_precise_qps']):,} | {exact['precise_http_p99_ms']:.3f} ms | {exact['scheduled_to_response_p99_ms']:.3f} ms |")
out+=["","全部精确响应符合已知预期。混合组含 5% 宽条件请求；503 代表没有给出精确判定，并非精确 Deny。"
    "表中的 P99 是 exact 类；前缀和宽条件类别见原始日志。固定到达最后一列含负载器的调度和排队。","",
    "## 瓶颈","",
    f"1. **冷启动。** 读入 2.36 GiB JSONL、解析/编译和索引前统计用 {cold_ms/1000:.2f} s，构造并排序索引用 {idx_ms/1000:.2f} s，合计 {total/1000:.2f} s。"
    f"服务 RSS 启动 {rss[0]/1024:.0f} MiB，测试后 {rss[-1]/1024:.0f} MiB，峰值 {max(peak)/1024:.0f} MiB。建议优先做离线预编译快照，并独立测双代热更新峰值。",
    f"2. **粗筛时主要耗在额外候选上。** 同一 5,000 条请求，候选 P99 从 {p['resource_candidates']['p99']:,} 降到 {p['pair_candidates']['p99']:,}；"
    f"求值 P99 从 {p['resource_eval_ns']['p99']/1000:.1f} µs 到 {p['pair_eval_ns']['p99']/1000:.1f} µs，结果全一致。"
    f"优化后的 JSON 解码 P99 {p['parse_ns']['p99']/1000:.1f} µs、验证并建计划 P99 {p['pair_plan_ns']['p99']/1000:.1f} µs，都比规则求值高。端到端还包含 HTTP、调度和队列，不能用分位数相减当成精确成本归因。",
    "3. **宽条件仍是容量瓶颈。** 一条请求最多仍匹配 500,000 个候选，而每请求预算是 4,096 条、重队列两个并行槽。"
    "应该在策略发布时检查宽候选，并设计保守索引或隔离重路径；不要放松显式 Deny 的规则来换吞吐。","",
    "此数据的选择器和部分条件允许共享，千万条全不同 ARN/条件的数据需要独立测内存。未测真实 AWS、业务认证、mTLS、外部属性加载或并行热更。"
    "详见 [复现与工作负载说明](SCALE.md) 及附带的原始基准输出。"]
(root/"PERF-10M.md").write_text("\n".join(out)+"\n")
print("\n".join(out))

