#!/usr/bin/env python3
import json,pathlib,sys
d=pathlib.Path(sys.argv[1] if len(sys.argv)>1 else "../iam-wild-build")
def read(n):return [json.loads(l) for l in (d/n).read_text().splitlines()]
before=read("merge-func-bmfirst.jsonl"); after=read("merge-func-integrated.jsonl")
f=lambda x:(x["name"],x["want"],x["sids"])
assert len(before)==len(after)==172 and list(map(f,before))==list(map(f,after))
runs=read("merge-perf.jsonl")
assert len(runs)==48 and all(r["errors"]==r["http_503"]==0 and r["requests"]==r["overall"]["n"] for r in runs)
arms=("bmfirst","integrated")
groups={"exact":"纯精确","shared":"原多星号短输入","dense-miss":"10 万条原重叠，尾部不同，最终全不命中","dense-late":"同组，末尾 Deny 命中","mixed":"精确、短输入，加 0.2% 原密集输入","dedup":"10 万绑定共用一个规则正文","typed":"10 万不同阈值，共用一个多星号谓词","distinct":"10 万不同 glob，同尾，后续条件均不成立"}
def subset(arm,scenario,c):return [r for r in runs if r["arm"].startswith(arm+"-") and r["scenario"]==scenario and r["connections"]==c]
def rng(xs,dp=0):
    lo,hi=min(xs),max(xs)
    return f"{lo:,.{dp}f}" if lo==hi else f"{lo:,.{dp}f}–{hi:,.{dp}f}"
print("# IAM Gateway · 条件复用、规则复用与通用尾部索引整合版\n")
print("同一台 Linux 主机、同一 Rust 工具链、同一合成快照、6 服务 worker、同机 HTTP/1.1 常连接。旧版为位图优先，新版保留 Action 剪枝。请求不计启动。两轮反向执行组别；旧、新都做相同场景。\n")
print(f"- 两版 {len(after)} 个功能用例的判定和匹配 Sid 一致；{sum(r['requests'] for r in runs):,} 次计时 HTTP 请求符合预期，0 次 503（功能验证故意构造的不确定响应单独统计）。")
print("- 总快照约 60 万条语句，每个性能请求走自己的 10 万条 scope；混合组包含精确、短输入和 0.2% 原密集输入。")
print("- 多星号正向静态 StringLike 的固定尾部先分桶；只在必要不匹配时剔除。问号按 Unicode 字符处理，缺值、列表、错类型保留原逻辑。原字面片段或有序 Trie 可继续在匹配的尾子桶内筛。")
print("- 每个已解析资源 tuple 复用数值/日期/IP/二进制解析，以及共享的静态 StringLike 结果；同正文身份规则可共享判定，但全部保留原始语句序号和 Sid。没有跨请求结果缓存。")
print("- evaluated 表示遍历到的规则槽，并不等于实际重新运行正文的次数。重复组即使复用结果也保留原顺序。\n")
print("## HTTP 对比\n")
print("|场景|连接|吞吐 req/s 前 → 后|P99 ms 前 → 后|P99.9 ms 前 → 后|每次平均求值槽 前 → 后|\n|---|---:|---:|---:|---:|---:|")
for c in (64,1):
 for s,desc in groups.items():
    a,b=[subset(k,s,c) for k in arms]
    assert len(a)==len(b)==(2 if c==64 else 1)
    def col(rs,k):return rng([x['overall'][k]/1000 for x in rs],3)
    def tput(rs):return rng([x['req_s'] for x in rs])
    def ev(rs):return rng([x['overall']['mean_evaluated'] for x in rs],2)
    print(f"|{desc}|{c}|{tput(a)} → {tput(b)}|{col(a,'p99_us')} → {col(b,'p99_us')}|{col(a,'p999_us')} → {col(b,'p999_us')}|{ev(a)} → {ev(b)}|")
print("\n64 连接下，精确、短输入、混跑各 100,000 条/轮；两组共享测试各 1,024 条/轮；纯密集、末尾 Deny 及不同 glob 控制各 768 条/轮。小样本 P99.9 仅用于诊断，不用于 SLO。混跑同时提供分组延迟与最大值（见 JSONL），不是固定到达率压测。\n")
print("## 快照加载\n")
for k in arms:
 print(f"`{k}`：\n\n```\n"+(d/f"merge-memory-{k}.txt").read_text().strip()+"\n```\n")
print("## 复跑\n\n```sh\ncargo build --locked --release --bins\nmkdir -p evidence\ncp target/release/iam-gateway evidence/engine-integrated\n# 构建上一轮位图优先版本，放到 evidence/engine-bmfirst\npython3 tools/integrated_fixture.py generate evidence/integrated.jsonl\ng++ -O3 -std=c++17 -pthread tools/integrated_bench.cpp -lcurl -o evidence/integrated_bench\nbash tools/run_integrated.sh evidence\npython3 tools/summarize_integrated.py evidence\n```")
