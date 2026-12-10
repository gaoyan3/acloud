#!/usr/bin/env python3
import json, pathlib, sys
data=pathlib.Path(sys.argv[1] if len(sys.argv)>1 else "../iam-wild-build")
def read(name): return [json.loads(x) for x in (data/name).read_text().splitlines()]
def raw(label):
    p=data/f"memory-{label}.txt"
    return p.read_text().strip().replace("\t"," ")
before=read("func-before.jsonl"); after=read("func-after.jsonl")
comp=lambda r:(r["name"],r["decision"],r["sids"])
assert len(before)==len(after)==289 and list(map(comp,before))==list(map(comp,after))
ab=read("ab.jsonl")
assert len(ab)==34
assert all(x["http_503"]==x["errors"]==0 for x in ab)
assert all(sum(v["n"] for v in x["decisions"].values())==x["requests"] for x in ab)
names={"exact":"纯精确","all":"Action/Resource/Condition 多星号","resource":"只有资源字面片段能筛选","condition":"只有 Condition 字面片段能筛选","shared":"高度重叠、无选择性字面片段","mixed":"100 万规则：90% 多星号混合"}
by={(r["arm"],r["scenario"],r["connections"]):r for r in ab}
print("# IAM Gateway V3.11 多通配符优化实验\n")
print("两个相同 Rust 1.85.1 release 构建、同一 Linux 主机、6 服务 worker，客户端也在同一台主机，预热后的 HTTP/1.1 闭环。合成策略 1,500,017 条，总视图同一快照，单请求只绑定对应 scope。策略生成及启动时间不计入请求延迟。\n")
print(f"- {len(after)} 个功能用例经前后版本验证，判定相同；验证正反例、显式拒绝优先、不可判定，以及 {sum(x['sids'] is not None for x in after)} 个用例的实际命中 Sid 顺序。")
print(f"- 压测 A/B 和大样本对照共 {sum(r['requests'] for r in ab):,} 次计时请求，全都给出预期结果，无 503（功能组预期的 503 单独统计）。")
print("- 分桶依据：保留原有 Action/Resource 前缀、精确对和 Condition 尾锚；只对低选择性桶用必含 8 字节片段二次筛选，再走原 glob。需要合并多个子桶时按原 ordinal 顺序归并，不重复、不重排。")
print("- 未覆盖变量、取反、集合类或 OR 条件不做这种剔除；继续用原匹配路径。类型不符保留原规则参与不确定判定。")
print("- 8 字节是索引键宽，不是策略格式限制；无可筛片段时保留完整求值。\n")
print("## 同一合成数据前后 A/B\n")
print("以下 P99 只统计 **Implicit Deny**。其他两种判定见 JSONL。部分 A/B 组样本较少，不能从其 P99 推 SLO；新增大样本单独看。\n")
print("|场景|连接|吞吐 req/s（前 → 后）|未命中 P99 ms（前 → 后）|平均求值条数（前 → 后）|\n|---|---:|---:|---:|---:|")
for s,name in names.items():
 for c in (1,64):
    b,n=[by[k,s,c] for k in ("before","after")]
    z,x=[r["decisions"]["implicit_deny"] for r in (b,n)]
    print(f"|{name}|{c}|{b['req_s']:,.0f} → {n['req_s']:,.0f}|{z['p99_us']/1000:.3f} → {x['p99_us']/1000:.3f}|{z['mean_evaluated']:,.0f} → {x['mean_evaluated']:,.0f}|")
print("\n## 优化版大样本对照\n")
print("同样 64 个常连接，每场景每轮 100,000 次，两轮反向走组；吞吐和 P99 为两轮范围。\n")
print("|场景|吞吐 req/s|Allow P99 ms|Explicit Deny P99 ms|Implicit Deny P99 ms|\n|---|---:|---:|---:|---:|")
def ran(xs,d): return "–".join(format(v,d) for v in sorted(xs))
for s,name in names.items():
 if s=="shared": continue
 r=[by[f"after-long-{rep}",s,64] for rep in (1,2)]
 vals=[ran([x["decisions"][k]["p99_us"]/1000 for x in r],".3f") for k in ("allow","explicit_deny","implicit_deny")]
 print(f"|{name}|{ran([x['req_s'] for x in r],',.0f')}|"+"|".join(vals)+"|")
print("\n## 装载总成本\n")
for label in ("before","after"):
 print(f"`{label}` 快照 ready：\n\n```\n{raw(label)}\n```\n")
print("这是从进程启动到 ready 的一次测量。VmRSS 是 ready 时驻留内存，VmHWM 是该进程当时的峰值；没有并发 reload 或生产多租户数据，也没有调用真实 AWS。\n")
print("## 复跑\n\n```sh")
print("cargo build --locked --release --bins")
print("mkdir -p evidence")
print("cp target/release/iam-gateway evidence/engine-after")
print("# 把同编译环境构建的 V3.11 二进制复制到 evidence/engine-before")
print("python3 tools/multiwild_fixture.py generate evidence/multi.jsonl")
print("g++ -O3 -std=c++17 -pthread tools/multiwild_bench.cpp -lcurl -o evidence/multiwild_bench")
print("bash tools/run_multiwild.sh evidence 8799 verify-before")
print("bash tools/run_multiwild.sh evidence 8799 verify-after")
print("bash tools/run_multiwild.sh evidence 8799 ab")
print("python3 tools/summarize_multiwild.py evidence")
print("```\n")
