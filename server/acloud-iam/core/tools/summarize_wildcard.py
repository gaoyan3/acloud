#!/usr/bin/env python3
"""Verify captured run counts and append a median/range summary from JSONL."""
import json, pathlib, statistics, sys
d=pathlib.Path(sys.argv[1] if len(sys.argv)>1 else "wildcard-evidence")
def read(name): return [json.loads(s) for s in (d/name).read_text().splitlines()]
rows=read("wildcard-perf.jsonl")
fn=read("wildcard-functional.jsonl")
ten=read("original-closed.jsonl")
mixed,=read("original-fixed.jsonl")
assert len(rows)==28 and len(fn)==41 and fn[-1]["passed_decisions_and_explanations"]==40
assert len(ten)==2 and {x["connections"] for x in ten}=={1,64}
assert all(x["wrong_or_unexpected"]==0 and x["precise"]==x["http_completions"] for x in ten+[mixed])
assert all(r["errors"]==0 and r["http_503"]==0 and sum(v["n"] for v in r["decisions"].values())==r["requests"] for r in rows)
names={
 "exact":"精确匹配",
 "action_star":"Action docs:Get* + 精确资源",
 "resource_prefix":"Resource team-N/*",
 "resource_middle":"Resource team-N/*/file.json",
 "like_indexed":"Resource * + StringLike *team-N?",
 "like_dense":"Resource * + StringLike *team-N-*",
 "all_dense":"Action * + Resource * + StringLike *team-N-*",
}
def p99(rs,k): return "–".join(f"{v/1000:.3f}" for v in sorted(x["decisions"][k]["p99_us"] for x in rs))
print("\n## 实测结果\n")
print(f"40 个功能用例通过，均核对 HTTP 判定与匹配 Sid。专项压测共 {sum(r['requests'] for r in rows):,} 次计时请求，全部判定正确，0 次 HTTP 503。\n")
print("| 每组 10 万条策略 | 连接 | 两轮吞吐均值 (req/s) | Allow P99 范围 (ms) | Implicit Deny P99 范围 (ms) | 未命中平均求值条数 |")
print("|---|---:|---:|---:|---:|---:|")
for c in (1,64):
 for name,label in names.items():
    rs=[r for r in rows if r['connections']==c and r['scenario']==name]
    assert len(rs)==2
    print(f"| {label.replace('*',chr(92)+'*')} | {c} | {statistics.mean(x['req_s'] for x in rs):,.0f} | {p99(rs,'allow')} | {p99(rs,'implicit_deny')} | {statistics.mean(x['decisions']['implicit_deny']['evaluated_mean'] for x in rs):,.0f} |")
print("\n### 原千万策略重跑\n")
for r in ten:
    e,p=[r["classes"][n]["http_p99_ms"] for n in ("exact","prefix")]
    print(f"- {r['connections']} 连接，{r['wall_precise_qps']:,.0f} req/s（整组）；精确 P99 {e:.3f} ms，Action 前缀通配 P99 {p:.3f} ms；100,000 次全部正确。")
print(f"- 目标 45,000/s 混合：{mixed['http_completions']:,}/100,000 个实际发送并完成，全部正确，未发送 {100000-mixed['http_completions']:,} 个。")
for k,v in mixed["classes"].items():
    print(f"  - {k}: {v['http_completions']:,} 次，HTTP P99 {v['http_p99_ms']:.3f} ms，最多求值 {v['max_evaluated']:,} 条。")
print("\n结论：候选集仍可缩成 0/1 条时，通配符性能与纯精确匹配接近。共享范围很宽、Condition 模式不符合现有尾锚索引时，未命中必须逐条验证；样本不是生产峰值承诺。")
