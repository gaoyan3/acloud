#!/usr/bin/env python3
import json, sys
from pathlib import Path
root=Path(sys.argv[1])
arms=('general-gates','condition-catalog')
def jsonlines(name):return [json.loads(s) for s in (root/name).read_text().splitlines() if s]
def fmt(x,prec=3):return f"{x:,.{prec}f}" if x is not None else "—"
def spread(values,prec=3):
    vals=[a for a in values if a is not None]
    if not vals:return "—"
    return fmt(min(vals),prec)+(f"–{fmt(max(vals),prec)}" if min(vals)!=max(vals) else "")
def pair(rows,field,prec=3):
    return " → ".join(spread([field(r) for r in rows if r["arm"]==a],prec) for a in arms)
t=jsonlines("ten-million-perf.jsonl")
m=jsonlines("mixed-perf.jsonl")
assert len(t)==12 and len(m)==16, (len(t),len(m))
assert all(json.loads((root/f"ten-ready-{a}.json").read_text())["statements"]==10000000 for a in arms)
assert all(json.loads((root/f"mixed-ready-{i}.json").read_text())["statements"]==880194 for i in range(1,5))
assert all(r["wrong_or_unexpected"]==0 for r in t)
assert all(r["overall"]["wrong"]==0 for r in m)
for r in t:
    r["client_unsent"]=sum(v["dropped_arrivals"] for v in r["classes"].values())
    r["server_503"]=sum(v["statuses"].get("503",0) for v in r["classes"].values())
    assert r["http_completions"]+r["client_unsent"]==r["distinct_offered"]
for r in m:
    assert r["scheduled"]==r["overall"]["completed"]+r["not_started"]
print("# IAM Condition 整合验收 · 测量摘要")
print("\n全部是本机普通授权入口 HTTP/1.1 持久连接、合成策略；基线为新增类型索引前的通用分组。本期没有改授权引擎代码。每轮先独立完成加载和预热。")
for title,rows,offered,completed,unsent,errors in [
 ("千万规则",t,lambda r:r["distinct_offered"],lambda r:r["http_completions"],lambda r:r["client_unsent"],lambda r:r["server_503"]),
 ("混合条件",m,lambda r:r["scheduled"],lambda r:r["overall"]["completed"],lambda r:r["not_started"],lambda r:r["overall"]["http_503"])]:
    print(f"- {title}：计划 {sum(map(offered,rows)):,}，HTTP 完成 {sum(map(completed,rows)):,}，客户端未发起 {sum(map(unsent,rows)):,}，HTTP 503 {sum(map(errors,rows)):,}；无错误判定。")
print("\n## 千万规则：普通闭环")
print("\n|并发连接|正确判定/s 旧 → 新|精确 Action+Resource P99 ms 旧 → 新|前缀 Action P99 ms 旧 → 新|")
print("|---:|---:|---:|---:|")
for c in (1,64,256,512):
    rr=[r for r in t if r["mode"]=="closed" and r["connections"]==c]
    print(f"|{c}|{pair(rr,lambda r:r['wall_precise_qps'],0)}|"+
          "|".join(pair(rr,lambda r:r['classes'][k]['http_p99_ms']) for k in ("exact","prefix"))+"|")
print("\n|固定到达目标/s|正确判定/s 旧 → 新|客户端未发起/10万 旧 → 新|精确请求 RTT P99 旧 → 新|")
print("|---:|---:|---:|---:|")
for q in (20000,60000):
    rr=[r for r in t if r["offered_target_qps"]==q]
    print(f"|{q:,}|{pair(rr,lambda r:r['wall_precise_qps'],0)}|{pair(rr,lambda r:r['client_unsent'],0)}|{pair(rr,lambda r:r['classes']['exact']['http_p99_ms'])}|")
print("\n加载证据：")
for a in arms:
    print(f"- {a}："+"；".join(x.strip() for x in (root/f"ten-memory-{a}.txt").read_text().splitlines()))
print("\n## 880,194 条规则：条件混合、每组 A/B 各两轮")
print("\n|场景|吞吐 req/s 旧 → 新|P99 ms 旧 → 新|P99.9 ms 旧 → 新|客户端未发起 旧 → 新|")
print("|---|---:|---:|---:|---:|")
for label,cc,rate,kind,subset in [
 ("闭环 64",64,0,"catalog-mixed",None),
 ("闭环 256",256,0,"catalog-mixed",None),
 ("固定 12k/s",64,12000,"catalog-mixed",None),
 ("固定 12k/s，混入 0.2% 残余长扫描",64,12000,"catalog-residual",None),
 ("残余混合中的普通精确请求",64,12000,"catalog-residual","exact"),
 ("残余混合中每次仍检查十万条的数组请求",64,12000,"catalog-residual","unselective"),
]:
    rr=[r for r in m if (r["workload"],r["connections"],r["offered_target"])==(kind,cc,rate)]
    def select(r):return r["overall"] if subset is None else r["classes"][subset]
    q=[pair(rr,lambda r:select(r)["http_rtt"][k]) for k in ("p99_ms","p999_ms")]
    uns=pair(rr,lambda r:r["not_started"] if subset is None else select(r)["not_started"],0)
    print("|"+"|".join([label,pair(rr,lambda r:r["completed_per_sec"],0) if subset is None else "—",*q,uns])+"|")
print("\n固定到达率记账遵循计划发送时刻，来不及使用一条空闲连接时单独计入“未发起”，不当作服务端拒绝。表中 RTT 是实际发出后测量；原始文件另有从计划到响应的时间。")
print("\n### 64 连接闭环按类型分层")
print("\n|类型|规则槽均值 旧 → 新|RTT P99 ms 旧 → 新|")
print("|---|---:|---:|")
rr=[r for r in m if r["connections"]==64 and r["offered_target"]==0]
for name in ("exact","range","ordinary","cat-binary","cat-binary-miss","cat-fold","cat-arn","cat-compound"):
    print(f"|{name}|{pair(rr,lambda r:r['classes'][name]['work']['evaluated']['mean'],0)}|{pair(rr,lambda r:r['classes'][name]['http_rtt']['p99_ms'])}|")
