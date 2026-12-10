#!/usr/bin/env python3
import json, pathlib, sys
d=pathlib.Path(sys.argv[1] if len(sys.argv)>1 else "../iam-wild-build")
def rows(file):
    return [json.loads(x) for x in (d/file).read_text().splitlines()]
def stats(r,k="overall"):
    if k=="overall":return r[k]
    return r["decisions"][k]
def spread(nums,n=2):
    return "–".join(f"{x:,.{n}f}" for x in (min(nums),max(nums)))
before=rows("ord-func-after.jsonl")
after=rows("ord-func-ordered.jsonl")
f=lambda x:(x["name"],x["want"],x["sids"])
assert len(before)==len(after)==160 and list(map(f,before))==list(map(f,after))
tests=rows("ord-perf.jsonl")
assert len(tests)==46
assert all(x["errors"]==x["http_503"]==0 and x['overall']['n']==x['requests'] for x in tests)
def bench(arms,s,c=64):
    return [x for x in tests if x["arm"] in arms and x["scenario"]==s and x["connections"]==c]
ab=(("after-1","after-2"),("ordered-1","ordered-2"))
long=("large-1","large-2")
print("# IAM Gateway 有序片段索引 · 第一阶段验收\n")
print("旧版为上一轮字面片段实验版，新版只增加有序片段树。旧、新二进制、合成数据 SHA-256 见环境记录。Linux 单机 loopback HTTP/1.1 keep-alive，服务 6 worker；进程启动和数据加载不计入请求时间。单快照 3 个性能 scope 各 10 万规则，外加少量功能策略。父级原有字段索引、Action 位图与完整 glob 求值保持不变。\n")
print(f"两版 {len(after)} 个 HTTP 功能用例结果一致，其中 {sum(x['sids'] is not None for x in after)} 个核对匹配 Sid 和顺序。计时压测 {sum(x['requests'] for x in tests):,} 次，全部符合各场景预期，0 次 503。错误类型功能用例的预期 503 不计入压测。\n")
print("- 对单值、正向、静态 StringLike，将多个短字面片段按顺序建立 Trie。沿树每一条路径取最早的下一个字面片段；完整匹配中的片段一定按此顺序出现，因此只过滤不可能匹配的规则。问号、锚点、拒绝优先等最终仍由原匹配器判断。")
print("- 剪枝发生在原索引桶内，多个列表按原规则序号归并，保留不确定性、匹配顺序与原 Action 位图。")
print("- 密集命中或索引探索工作过大时，改用原始排序列表，仍完整判定；这是索引路径选择，不是规则数上限、超时、限队或截断。")
print("- 缺失和空集合遵守原语义，类型不符保留原始规则；非静态条件、取反、量词、值数组不走该优化。\n")
names={"exact":"精确","shared":"原高重叠 / 普通短输入","dense-miss":"全过顺序过滤、最终未命中","dense-late":"全过顺序过滤、最后才明确拒绝","mixed":"混跑（0.2% 不可剪枝请求）"}
print("## 64 连接，前后 A/B（每组两轮）\n")
print("|场景|吞吐 req/s 前 → 后|HTTP P99 ms 前 → 后|HTTP P99.9 ms 前 → 后|末尾判定每次平均求值条数 前 → 后|\n|---|---:|---:|---:|---:|")
for s,name in names.items():
 b,a=[bench(arms,s) for arms in ab]
 k="explicit_deny" if s=="dense-late" else ("overall" if s=="mixed" else "implicit_deny")
 print(f"|{name}|{spread([x['req_s'] for x in b],0)} → {spread([x['req_s'] for x in a],0)}|{spread([stats(x,k)['p99_us']/1000 for x in b],3)} → {spread([stats(x,k)['p99_us']/1000 for x in a],3)}|{spread([stats(x,k)['p999_us']/1000 for x in b],3)} → {spread([stats(x,k)['p999_us']/1000 for x in a],3)}|{spread([stats(x,k)['mean_evaluated'] for x in b],0)} → {spread([stats(x,k)['mean_evaluated'] for x in a],0)}|")
print("\n除混跑外，表中延迟按 Implicit Deny，末尾 Deny 行按 Explicit Deny；吞吐为整组。重组每轮 1,024 次，P99.9 贴近极少数样本，只作为诊断。单连接、其他结果分组、最大值见 JSONL。\n")
print("## 优化后大样本：64 连接，每轮 100,000 次\n")
print("|场景|吞吐 req/s|整体 P99 ms|整体 P99.9 ms|最大观测 ms|\n|---|---:|---:|---:|---:|")
for s in ("exact","shared","mixed"):
 a=bench(long,s)
 print(f"|{names[s]}|{spread([x['req_s'] for x in a],0)}|"+"|".join(spread([x["overall"][k]/1000 for x in a],3) for k in ("p99_us","p999_us","max_us"))+"|")
print("\n### 验收目标（P99 ≤ 2 ms、P99.9 ≤ 5 ms）\n")
for s in ("exact","shared","mixed"):
 a=bench(long,s)
 ok=all(x["overall"]["p99_us"]<=2000 and x["overall"]["p999_us"]<=5000 for x in a)
 print(f"- {names[s]}：{'两轮均通过' if ok else '未达到（至少一轮超线）'}。")
print("- 全候选仍需求值的反例单独判断，不用普通请求的结果覆盖它。")
print("\n## 装载成本\n")
for label in ("after","ordered"):
 print(f"`{label}`：\n\n```\n"+(d/f"ord-memory-{label}.txt").read_text().strip()+"\n```\n")
print("## 复跑\n\n```sh\ncargo build --locked --release --bins\nmkdir -p evidence\ncp target/release/iam-gateway evidence/engine-ordered\n# 用相同 Rust 工具链构建上一轮多通配符版本，放到 evidence/engine-after\npython3 tools/ordered_fixture.py generate evidence/ordered.jsonl\ng++ -O3 -std=c++17 -pthread tools/ordered_bench.cpp -lcurl -o evidence/ordered_bench\nbash tools/run_ordered.sh evidence\npython3 tools/summarize_ordered.py evidence\n```\n\n未实现第二阶段的多模式共享匹配或条件结果复用；也未进行生产分布式压测。大样本是同一台机器闭环结果，不代表任意到达率下的硬上界。")
