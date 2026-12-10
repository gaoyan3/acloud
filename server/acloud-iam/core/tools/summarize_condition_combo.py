#!/usr/bin/env python3
import json,pathlib,sys
d=pathlib.Path(sys.argv[1] if len(sys.argv)>1 else "../iam-wild-build")
def read(n):return [json.loads(l) for l in (d/n).read_text().splitlines()]
a=read("combo-functional-before.jsonl");b=read("combo-functional-after.jsonl")
assert len(a)==len(b)==13
assert [(r["case"],r["status"],r["verdict"]["decision"]) for r in a]==[(r["case"],r["status"],r["verdict"]["decision"]) for r in b]
rows=read("combo-perf.jsonl")
assert len(rows)==54 and all(r["overall"]["wrong"]==r["overall"]["http_503"]==0 and r["overall"]["completed"]+r["not_started"]==r["scheduled"] for r in rows)
arms=("stable-eval","condition-combo")
groups={"exact":"精确","ordinary":"原公共条件","fast-deny":"首条 Deny","slow":"变量公共条件不同、末尾才拒绝","combo":"日期/IP 各保留约一半，交集 1 条","overlap":"日期/IP 保留同一半","unselective":"含变量的数组条件，仍无可用筛选"}
def select(arm,s,c,rate):return [r for r in rows if r["arm"].startswith(arm+"-") and r["workload"]==s and r["connections"]==c and r["offered_target"]==rate]
def rng(xs,dp=0):
 lo,hi=min(xs),max(xs)
 return f"{lo:,.{dp}f}" if lo==hi else f"{lo:,.{dp}f}–{hi:,.{dp}f}"
print("# IAM Gateway · 公共变量条件与类型索引位图交集\n")
print("对比基线为多资源稳定判定与惰性查询版。两版在同一主机、同一合成快照 700,194 条、同一 Rust 工具链、6 服务 worker 下测量。每次请求仍由一个 worker 处理，不改上层流控、不加引擎队列、规则数限制或超时。\n")
print("### 实现边界\n")
print("- 把重复的正向或取反标量 StringEquals 模板编译为同一个组门；按已解析资源上下文复用。变量缺失/不合法导致的不确定保留原候选，只在条件确定为假时剪整组。IfExists 保留原语义。仍只索引单个标量操作数，不改数组、集合量词或动态 ARN。")
print("- 大范围单锚桶可对两个不同字段的、已证明必要的正向标量索引做候选交集。支持字符串等值、数字/日期阈值与 CIDR 组合。组内两个索引覆盖完全相同的规则宇宙，未索引规则在别的集合中照查。未知表示全放行该轴，另一轴能明确排除时仍可剪。")
print("- 小集合直接求交，较密集才临时分配位图；集合相同或重叠很大时退回原有序规则列表。bitmap_words 只计新条件组合实际执行 AND 的字数，不含已有 Action 位图。候选顺序和 Sid 的含义不变。")
print(f"- {len(a)} 个定向 HTTP 用例前后判定与检查的 Sid 一致。合计计划 {sum(r['scheduled'] for r in rows):,} 次计时请求，实际完成 {sum(r['overall']['completed'] for r in rows):,} 次，0 错误、0 503。计划未发起与服务端错误/超时分开。\n")
print("### 关键正确性与工作量\n")
for prev,nxt in zip(a,b):
 p,n=prev['verdict'],nxt['verdict']
 print(f"- {nxt['case']}: {n['decision']} / HTTP {nxt['status']}，候选 {p['candidates']:,} → {n['candidates']:,}，执行槽 {p['evaluated']:,} → {n['evaluated']:,}，后版 Gate {n['gate_checks']}、位图字 {n['bitmap_words']:,}。")
print("\n## 64 连接或单连接的同口径前后对照\n")
print("|场景|连接|吞吐 req/s 前 → 后|P99 ms 前 → 后|P99.9 ms 前 → 后|规则槽均值 前 → 后|\n|---|---:|---:|---:|---:|---:|")
for c in (64,1):
 for s,name in groups.items():
    x,y=[select(k,s,c,0) for k in arms]
    assert len(x)==len(y)==(2 if c==64 else 1)
    def col(rs,k):return rng([r["overall"]["http_rtt"][k] for r in rs],3)
    def ev(rs):return rng([r["overall"]["work"]["evaluated"]["mean"] for r in rs],2)
    print(f"|{name}|{c}|{rng([r['completed_per_sec'] for r in x])} → {rng([r['completed_per_sec'] for r in y])}|{col(x,'p99_ms')} → {col(y,'p99_ms')}|{col(x,'p999_ms')} → {col(y,'p999_ms')}|{ev(x)} → {ev(y)}|")
print("\n64 连接每轮：默认组 50,000 请求、日期/IP 组合 512、两组原慢请求各 256。小样本 P99.9 只作诊断。\n")
print("### 新版单独放大样本\n")
for s in ("slow","combo"):
 r=select("large",s,64,0)
 assert len(r)==2 and all(x['scheduled']==100000 for x in r)
 print(f"- {groups[s]}：两轮各 100,000 请求，P99 {rng([x['overall']['http_rtt']['p99_ms'] for x in r],3)} ms，P99.9 {rng([x['overall']['http_rtt']['p999_ms'] for x in r],3)} ms。")
print("\n## 固定到达率：目标 12,000/s，64 连接，每轮 50,000 请求\n")
print("|0.2% 混入类别|普通 RTT P99.9 ms 前 → 后|按计划到响应 P99.9 ms 前 → 后|计划未发起 前 → 后|\n|---|---:|---:|---:|")
for m,label in (("mixed","本次已优化的单变量慢请求"),("mixed-residual","仍不可筛的数组条件")):
 x,y=[select(k,m,64,12000) for k in arms]
 assert len(x)==len(y)==2
 def tails(r,field):return rng([s['classes']['exact'][field]['p999_ms'] for s in r],3)
 print(f"|{label}|{tails(x,'http_rtt')} → {tails(y,'http_rtt')}|{tails(x,'scheduled_to_response')} → {tails(y,'scheduled_to_response')}|{rng([r['not_started'] for r in x])} → {rng([r['not_started'] for r in y])}|")
print("\n客户端仅向空闲连接发起，1 ms 批次；不能把目标速率当成实际送达，也不能把客户端未发起记成网关拒绝。\n")
print("## 快照开销\n")
for k in arms:
 print(f"`{k}`：\n\n```\n"+(d/f"combo-memory-{k}.txt").read_text().strip()+"\n```\n")
print("## 复跑\n\n```sh\ncargo build --locked --release --bins\nmkdir -p evidence\ncp target/release/iam-gateway evidence/engine-condition-combo\ncp target/release/condition_combo_load evidence/condition_combo_load\n# 将前一版 stable-eval 用相同 Rust 编译并复制到 evidence/engine-stable-eval\npython3 tools/condition_combo_fixture.py evidence/condition-combo-data.jsonl\npython3 tools/verify_condition_combo.py evidence/engine-stable-eval evidence/condition-combo-data.jsonl --legacy > evidence/combo-functional-before.jsonl\npython3 tools/verify_condition_combo.py evidence/engine-condition-combo evidence/condition-combo-data.jsonl > evidence/combo-functional-after.jsonl\nbash tools/run_condition_combo.sh evidence\npython3 tools/summarize_condition_combo.py evidence\n```")
