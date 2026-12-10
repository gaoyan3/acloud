#!/usr/bin/env python3
import json,pathlib,sys
d=pathlib.Path(sys.argv[1] if len(sys.argv)>1 else "../iam-wild-build")
def read(n):return [json.loads(l) for l in (d/n).read_text().splitlines()]
before=read("gate-func-integrated.jsonl");after=read("gate-func-gate.jsonl")
f=lambda x:(x["name"],x["want"],x["sids"])
assert len(before)==len(after)==182 and list(map(f,before))==list(map(f,after))
runs=read("gate-perf.jsonl")
assert len(runs)==44 and all(r["errors"]==r["http_503"]==0 and r["requests"]==r["overall"]["n"] for r in runs)
arms=("integrated","gate")
groups={"exact":"纯精确","shared":"原多星号短输入","ordinary":"原 10 万 distinct，公共条件假","late-first":"公共条件真，第一条 Deny","partial":"只共享 9 万条，剩下组末尾 Deny","late-last":"公共条件真，末尾 Deny","mixed":"混跑 0.2% distinct ordinary"}
def subset(arm,scenario,c):return [r for r in runs if r["arm"].startswith(arm+"-") and r["scenario"]==scenario and r["connections"]==c]
def rng(xs,dp=0):
    lo,hi=min(xs),max(xs)
    return f"{lo:,.{dp}f}" if lo==hi else f"{lo:,.{dp}f}–{hi:,.{dp}f}"
print("# IAM Gateway · 公共条件在候选组入口求值\n")
print("旧版为位图、Trie、尾部筛选和请求内复用整合版；新版只增加公共条件筛选。两版同机、同一合成快照、6 服务 worker、HTTP/1.1 keep-alive，计时不含装载。各轮反向执行场景。\n")
print(f"- {len(after)} 个 HTTP 专项用例的判定、预期状态和匹配 Sid 对照一致；{sum(r['requests'] for r in runs):,} 次计时 HTTP 请求均符合预期，0 次 503。刻意测试异常形态、预期返回 503 的用例不计入压测。")
print("- 公共条件按键、文本操作数、是否取反、是否 IfExists 完整分组。这一版只优化单操作数的标量 StringEquals/StringNotEquals 及 IfExists 变体；值数组、集合运算、变量不走这个前置索引。编译时只为重复覆盖有收益的条件建组；不限制规则数。")
print("- 按已解析资源 tuple 计算一次并复用；只有明确为假才排除整个子桶。为真或不可判定都保留候选，后者继续按原有精确判定处理。原始规则序号、Deny 优先和解释证据不变。")
print("- 混跑与旧版使用相同的纯精确和短输入，0.2% 是这次的 distinct ordinary 请求（不是上一轮尾部不同的密集请求，也不是 Go 的 Alice 数据）。\n")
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
a=subset("large","ordinary",64)
assert len(a)==2 and all(r["requests"]==100000 for r in a)
print(f"\n新版 ordinary 单独做 2 轮 × 100,000 次：吞吐 {rng([x['req_s'] for x in a])} req/s，P99 {rng([x['overall']['p99_us']/1000 for x in a],3)} ms，P99.9 {rng([x['overall']['p999_us']/1000 for x in a],3)} ms。\n")
print("64 连接的前后配对中，精确、短输入和混跑各 100,000 次/轮，ordinary 各 768 次，末尾 Deny 和部分覆盖各 384 次，首条 Deny 各 12,000 次。小样本 P99.9 只作诊断。\n")
print("## 定向正确性\n")
for k in ("distinct wide miss","gate true and first explicit Deny","missing negated key must not prune","mistyped key retains potential Deny","outside group Deny survives 90k pruned rules","gate true and last explicit Deny"):
 b,n=[next(r for r in v if r["name"]==k) for v in (before,after)]
 print(f"- {k}: {n['want']}, candidates {b['candidates']} → {n['candidates']}, evaluated {b['evaluated']} → {n['evaluated']}, Sid {n['sids']}")
print("\n## 快照开销\n")
for k in arms:
 print(f"`{k}`：\n\n```\n"+(d/f"gate-memory-{k}.txt").read_text().strip()+"\n```\n")
print("## 复跑\n\n```sh\ncargo build --locked --release --bins\nmkdir -p evidence\ncp target/release/iam-gateway evidence/engine-gate\n# 构建上一轮整合版，放到 evidence/engine-integrated\npython3 tools/gate_fixture.py generate evidence/gate.jsonl\ng++ -O3 -std=c++17 -pthread tools/gate_bench.cpp -lcurl -o evidence/gate_bench\nbash tools/run_gate.sh evidence\npython3 tools/summarize_gate.py evidence\n```")
