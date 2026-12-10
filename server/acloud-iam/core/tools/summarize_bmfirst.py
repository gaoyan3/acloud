#!/usr/bin/env python3
import json,pathlib,sys
d=pathlib.Path(sys.argv[1] if len(sys.argv)>1 else "../iam-wild-build")
def read(n):return [json.loads(l) for l in (d/n).read_text().splitlines()]
before=read("bm-func-ordered-v2.jsonl"); after=read("bm-func-bmfirst.jsonl")
f=lambda x:(x["name"],x["want"],x["sids"])
assert len(before)==len(after)==166 and list(map(f,before))==list(map(f,after))
runs=read("bm-perf.jsonl")
assert len(runs)==40 and all(r["errors"]==r["http_503"]==0 and r["requests"]==r["overall"]["n"] for r in runs)
arms=("ordered-v2","bmfirst")
groups={"exact":"纯精确","shared":"Action 通配的旧重叠组（可被 Trie 筛掉）","selective":"Action 只剩 1,000/100,000，普通短输入","selective-dense":"Action 只剩 1,000/100,000，长输入都通过顺序筛选","dense-miss":"Action 通配，10 万条均需完整求值"}
def subset(arm,scenario,c):return [r for r in runs if r["arm"].startswith(arm+"-") and r["scenario"]==scenario and r["connections"]==c]
def rng(xs,dp=0):
    lo,hi=min(xs),max(xs)
    return f"{lo:,.{dp}f}" if lo==hi else f"{lo:,.{dp}f}–{hi:,.{dp}f}"
print("# IAM Gateway · Action 位图先剪 Trie 分支\n")
print("同一台 Linux 主机、6 服务 worker、HTTP/1.1 常连接，使用相同数据、请求和 Rust 版本，启动不计入延迟。两轮反向场景顺序。旧版是有序 Trie 第一阶段；新版只增加进入 Trie 前的 Action 位图剪枝。没有实现第二阶段共享 glob。\n")
print(f"- 两版 {len(after)} 个 HTTP 例子结果和匹配 Sid 一致；{sum(r['requests'] for r in runs):,} 次计时请求判定全部正确，0 次 503（功能用例里的预期类型错误不计入压测）。")
print("- 策略快照 500,015 条；选择性组目标资源共 100,000 条，其中请求 Action 只适用 1,000 条。该组另有不相交资源规则，保证实验确实命中共享 Resource 桶，而不是已被原来的 Action 哈希索引隔开。")
print("- 每个 Trie 节点以 128 位记录后代可能匹配的 Action。子树位图无交集才跳过字符串查找；通配、NotAction 保守通过。注册 Action 多于 128 时可共用一位，最多导致少剪枝；现有精确 Action 位图及完整规则复核保留。全通配树直接用原无剪枝遍历，不展开位图。\n")
print("## 对照（每组两轮，按整组 HTTP 延迟）\n")
print("|场景|连接数|吞吐 req/s 前 → 后|P99 ms 前 → 后|P99.9 ms 前 → 后|未命中平均候选 前 → 后|\n|---|---:|---:|---:|---:|---:|")
for c in (64,1):
 for s,desc in groups.items():
    a,b=[subset(k,s,c) for k in arms]
    assert len(a)==len(b)==2
    def col(rs,k):return rng([x['overall'][k]/1000 for x in rs],3)
    def tput(rs):return rng([x['req_s'] for x in rs])
    def cand(rs):return rng([x['decisions']['implicit_deny']['mean_candidates'] for x in rs],2)
    print(f"|{desc}|{c}|{tput(a)} → {tput(b)}|{col(a,'p99_us')} → {col(b,'p99_us')}|{col(a,'p999_us')} → {col(b,'p999_us')}|{cand(a)} → {cand(b)}|")
print("\n64 连接的纯精确、旧重叠、选择性短输入每轮 10 万请求；选择性长输入 4,096；不可剪枝控制每轮 1,024。小样本组的 P99.9 只用来诊断，不用于生产 SLO。\n")
print("## 快照开销\n")
for k in arms:
 print(f"`{k}`：\n\n```\n"+(d/f"bm-memory-{k}.txt").read_text().strip()+"\n```\n")
print("## 复跑\n\n```sh\ncargo build --locked --release --bins\nmkdir -p evidence\ncp target/release/iam-gateway evidence/engine-bmfirst\n# 用相同 Rust 工具链构建上一轮有序 Trie 版本，放到 evidence/engine-ordered-v2\npython3 tools/bmfirst_fixture.py generate evidence/bmfirst.jsonl\ng++ -O3 -std=c++17 -pthread tools/bmfirst_bench.cpp -lcurl -o evidence/bmfirst_bench\nbash tools/run_bmfirst.sh evidence\npython3 tools/summarize_bmfirst.py evidence\n```")
