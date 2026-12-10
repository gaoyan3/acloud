#!/usr/bin/env python3
import collections,json,sys
from pathlib import Path
data=list(map(json.loads,Path(sys.argv[1]).read_text().splitlines()))
arms=collections.defaultdict(list)
rows=[v for v in data if v.get("case")=="authorization" and v["scheduled"]==60000]
for v in rows:arms[v["local_resolution"]].append(v)
def fmt(items):
    lo,hi=min(items),max(items)
    return f"{lo:.3f}" if lo==hi else f"{lo:.3f}–{hi:.3f}"
print("# 实测：Policy 全量副本与用户组解析\n")
print("真实 MySQL 8.4.13，同机两个独立 Policy + SQLite。每个节点保存 **100 万条策略 Statement、5 万用户、5,000 个组、500 个角色**。")
print("基础 800,194 条来自原压测集，另有 199,806 条用于全量复制体积的合成归档策略。实际授权请求命中 exact 作用域，不是每个用户都挂满 100 万条规则。")
s=next(x for x in data if x["case"]=="center_seed")
g=next(x for x in data if x["case"]=="central_graph")
print(f'\n中心首次装载 100 万条：{s["seconds"]:.2f} s；随后写入完整关系集：{g["seconds"]:.2f} s（分批提交，不算在边缘启动时间内）。策略种子 {s["source_bytes"]/1024**2:.1f} MiB。')
for d in data:
    if d["case"]=="replica_full":
        print(f'- {d["node"]} 验证达到完整版本 {d["revision"]}：从两个节点同时冷启动到可按该版鉴权 {d["seconds"]:.2f} s，SQLite 主文件 {d["sqlite_bytes"]/1024**2:.1f} MiB + WAL {d.get("sqlite_wal_bytes",0)/1024**2:.1f} MiB'+(f'，当时进程 RSS {d["VmRSS"]/1024:.1f} MiB。' if "VmRSS" in d else "。"))
print("\n## 鉴权 A/B\n")
print("每臂两轮，同主机回环 HTTP、64 连接、12,000/s 目标、每轮 60,000 请求。两组分别使用同样已展开的策略作用域及通过本地关系解析得到该作用域；同一组 50,000 个用户，半数属于一个组、半数属于八个组。每个组一到两个角色，另有部分直接绑定。端到端 RTT 不是纯策略评估延迟。")
print("\n| 请求方式 | RTT P50 (ms) | RTT P99 (ms) | RTT P99.9 (ms) | 准备阶段 P50 (µs) |")
print("|---|---:|---:|---:|---:|")
for k,label in [(False,"入口已给出策略作用域"),(True,"Policy 本地解析组、角色和作用域")]:
    a=arms[k]
    assert len(a)==2,a
    parts=[fmt([x["overall"]["http_rtt"][f] for x in a]) for f in ("p50_ms","p99_ms","p999_ms")]
    prep=fmt([x["overall"]["phase_us"]["prepare"]["p50_us"] for x in a])
    print(f"| {label} | {' | '.join(parts)} | {prep} |")
print()
for k in (False,True):
    a=arms[k]
    print(f'- {"本地解析" if k else "已展开作用域"}：完成 {sum(x["overall"]["completed"] for x in a):,}，客户端未发起 {sum(x["not_started"] for x in a):,}，错误判定 {sum(x["overall"]["wrong"] for x in a)}，HTTP 503 {sum(x["overall"]["http_503"] for x in a)}。')
print("\n这是一个固定速率的冒烟压测，不是吞吐上限或多地网络 SLA；没有测单个用户同时命中众多独立大规则桶。异步发布仍可能让落后的节点按完整旧版本判定，不代表全节点同时对外生效。")
