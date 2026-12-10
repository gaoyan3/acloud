#!/usr/bin/env python3
import json,pathlib,sys
d=pathlib.Path(sys.argv[1] if len(sys.argv)>1 else "../iam-wild-build")
def read(n):return [json.loads(l) for l in (d/n).read_text().splitlines()]
before=read("typed-tail-func-gate.jsonl");after=read("typed-tail-func-typed-tail.jsonl")
f=lambda x:(x["name"],x["want"],x["sids"])
assert len(before)==len(after)==116 and list(map(f,before))==list(map(f,after))
runs=read("typed-tail-perf.jsonl")
assert len(runs)==62 and all(r["errors"]==r["http_503"]==0 and r["requests"]==r["overall"]["n"] for r in runs)
arms=("gate","typed-tail")
groups={"exact":"精确","shared":"多星号短输入","late-last":"共享尾部的字符间隔，末尾才拒绝","middle-gap":"共享中间的字符间隔，末尾才拒绝","hard":"通配固定片段全过，数值条件有区分度","numeric":"数字范围","date":"日期范围","ip":"IP / CIDR","text":"字符串等值","mixed":"混 0.2% 原末尾拒绝"}
def subset(arm,scenario,c):return [r for r in runs if r["arm"].startswith(arm+"-") and r["scenario"]==scenario and r["connections"]==c]
def rng(xs,dp=0):
    lo,hi=min(xs),max(xs)
    return f"{lo:,.{dp}f}" if lo==hi else f"{lo:,.{dp}f}–{hi:,.{dp}f}"
print("# IAM Gateway · 类型索引和共享通配固定片段验收\n")
print("前版为公共条件前置版。两版同机、同一合成快照 900,258 条、6 服务 worker、同一 Rust 版本，HTTP 常连接，启动不计入请求延迟。两轮反向场景顺序。\n")
print(f"- {len(after)} 个 HTTP 专项用例的判定、预期状态和匹配 Sid 对照一致；{sum(r['requests'] for r in runs):,} 次计时 HTTP 请求符合预期，0 次 503。故意构造的不确定功能用例单列。")
print("- 新增正向静态标量字符串等值、数值/日期范围、IPv4/IPv6 CIDR 前缀索引。数值保留精确十进制比较，错类型保留候选。数组、取反、变量、IfExists 和集合量词走完整参考语义。")
print("- 正向静态 StringLike 按星号分块，共享带问号固定块的必要性检查；支持首部、尾部和中间位置。问号按 Unicode 字符计，片段命中仍不能代替完整求值。")
print("- 这版在没有原有可用精确联合、尾部、字面或有序筛选的单锚候选桶中启用新类型索引，尚没有任意组合的多维交集。密集索引保留完整候选，不截断。")
print("- 语义参考 [AWS IAM Condition Operators](https://docs.aws.amazon.com/IAM/latest/UserGuide/reference_policies_elements_condition_operators.html)，未访问真实 AWS。\n")
print("## 按场景 HTTP 对比\n")
print("|场景|连接数|吞吐 req/s 前 → 后|P99 ms 前 → 后|P99.9 ms 前 → 后|每次平均求值槽 前 → 后|\n|---|---:|---:|---:|---:|---:|")
for c in (64,1):
 for s,desc in groups.items():
    a,b=[subset(k,s,c) for k in arms]
    assert len(a)==len(b)==(2 if c==64 else 1)
    def col(rs,k):return rng([x['overall'][k]/1000 for x in rs],3)
    def tput(rs):return rng([x['req_s'] for x in rs])
    def ev(rs):return rng([x['overall']['mean_evaluated'] for x in rs],2)
    print(f"|{desc}|{c}|{tput(a)} → {tput(b)}|{col(a,'p99_us')} → {col(b,'p99_us')}|{col(a,'p999_us')} → {col(b,'p999_us')}|{ev(a)} → {ev(b)}|")
a=subset("large","late-last",64)
assert len(a)==2 and all(r["requests"]==100000 for r in a)
print(f"\n新版原末尾拒绝单独 2 轮 × 100,000 次：吞吐 {rng([x['req_s'] for x in a])} req/s，P99 {rng([x['overall']['p99_us']/1000 for x in a],3)} ms，P99.9 {rng([x['overall']['p999_us']/1000 for x in a],3)} ms。\n")
print("64 连接前后配对中，精确、短输入和混跑各 100,000 次/轮，三个长尾组各 384 次/轮，四种类型各 768 次/轮。小样本 P99.9 只作诊断，不是固定到达率或生产上界。\n")
print("## 定向正确性\n")
for k in ("old late Deny with common suffix and fixed-gap failures","unanchored shared gap can eliminate most distinct rules","native and text anchors can all be unselective","numeric positive scalar","date positive scalar","ip positive scalar","text positive scalar"):
 b,n=[next(r for r in v if r["name"]==k) for v in (before,after)]
 print(f"- {k}: {n['want']}, candidates {b['candidates']} → {n['candidates']}, evaluated {b['evaluated']} → {n['evaluated']}, Sid {n['sids']}")
print("\n## 快照开销\n")
for k in arms:
 print(f"`{k}`：\n\n```\n"+(d/f"typed-tail-memory-{k}.txt").read_text().strip()+"\n```\n")
print("## 复跑\n\n```sh\ncargo build --locked --release --bins\nmkdir -p evidence\ncp target/release/iam-gateway evidence/engine-typed-tail\n# 构建上一轮公共条件前置版，放到 evidence/engine-gate\npython3 tools/typed_tail_fixture.py generate evidence/typed-tail.jsonl\ng++ -O3 -std=c++17 -pthread tools/typed_tail_bench.cpp -lcurl -o evidence/typed_tail_bench\nbash tools/run_typed_tail.sh evidence\npython3 tools/summarize_typed_tail.py evidence\n```")
