#!/usr/bin/env python3
import json,re,sys
from pathlib import Path
d=Path(sys.argv[1])
arms=("condition-combo","prebuilt-bitmap")
rows=[json.loads(l) for l in (d/"prebuilt-perf.jsonl").read_text().splitlines()]
rows=[r for r in rows if r["scheduled"]!=8000 or r["connections"]!=64]
assert len(rows)==40 and all(len([r for r in rows if r["round"]==n])==10 for n in range(1,5))
assert all(r["scheduled"]==r["overall"]["completed"] and not r["overall"]["wrong"] and not r["overall"]["http_503"] for r in rows)
def spread(values,fmt=".3f"):
    a,b=min(values),max(values)
    return f"{a:{fmt}}" if a==b else f"{a:{fmt}}–{b:{fmt}}"
def both(rows,op,fmt):
    return " → ".join(spread([op(r) for r in rows if r["arm"]==a],fmt) for a in arms)
tests=[("exact","精确对照"),("combo","日期/IP 各保留约一半，交集 1 条"),("range","日期 10 万个不同阈值＋IP，交集 1 条"),
       ("overlap","日期/IP 保留同一半"),("ordinary","原公共条件整组跳过"),("slow","变量公共条件，末条才拒绝"),
       ("unselective","数组条件无法筛选")]
print(f"热态本机 HTTP 对照，共 **{sum(r['scheduled'] for r in rows):,}** 条计时请求（不含预热），均完成；0 错误，0 HTTP 503。")
print("\n|场景|并发连接|吞吐 req/s 旧 → 新|P99 ms 旧 → 新|P99.9 ms 旧 → 新|精确求值规则槽均值 旧 → 新|")
print("|---|---:|---:|---:|---:|---:|")
for key,name in tests:
    for conn in (64,1):
        rr=[r for r in rows if r["workload"]==key and r["connections"]==conn]
        if not rr:continue
        pairs=[both(rr,lambda r:r["completed_per_sec"],",.0f")]
        pairs += [both(rr,lambda r:r["overall"]["http_rtt"][k],".3f") for k in ("p99_ms","p999_ms")]
        pairs += [both(rr,lambda r:r["overall"]["work"]["evaluated"]["mean"],",.0f")]
        print("|"+"|".join([name,str(conn),*pairs])+"|")
print("\n### 诊断入口：索引阶段")
print("单连接，各轮各 1,000 个样本；不混入普通 HTTP 压测数据。")
print("\n|场景|索引 P50 µs 旧 → 新|索引 P99 µs 旧 → 新|")
print("|---|---:|---:|")
pp=[]
for i in range(1,5):
    for l in (d/f"prebuilt-profile-{i}.jsonl").read_text().splitlines():
        pp.append({**json.loads(l),"arm":arms[0 if i in (1,4) else 1]})
for key,name in tests:
    selected=[r for r in pp if r["workload"]==key]
    if selected:print("|"+"|".join([name,*[both(selected,lambda r:r["lookup"][k],".3f") for k in ("p50","p99")]])+"|")
print("\n### 加载与发布")
for i in range(1,5):
    log=(d/f"prebuilt-server-{i}.log").read_text()
    mem=(d/f"prebuilt-memory-{i}.txt").read_text()
    total_ms = re.search(r"total_elapsed_ms=(\d+)",log)[1]
    rss_mib = int(re.search(r"VmRSS:\s+(\d+)",mem)[1])/1024
    print(f"- 第 {i} 轮 {arms[0 if i in (1,4) else 1]}：{total_ms} ms 编译与索引（内部计时，不含最后 ActionBits 构建和监听）；ready RSS {rss_mib:.1f} MiB。")
for arm in arms:
    j=json.loads((d/f"prebuilt-reload-{arm}.json").read_text())
    print(f"- {arm} 全快照热更新：{j['duration_ms']/1000:.2f} s；切换前成功检查 {j['old_checks']} 条，切换后 {j['new_checks']} 条；版本切换 503 {j['transition_503']}；进程 RSS 峰值 {j['after_kib']['VmHWM']/1024:.1f} MiB。")
