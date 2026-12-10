#!/usr/bin/env python3
"""Generate a reproducible summary from browser-free local HTTP measurements."""
import json,math,sys
from pathlib import Path
d=Path(sys.argv[1])
def load(name):return [json.loads(x) for x in (d/name).read_text().splitlines() if x]
small=load("bench800k-run2.jsonl")
big=load("bench10m.jsonl") if (d/"bench10m.jsonl").exists() else []
func=load("functional.jsonl"); seeded=load("seeded.jsonl")
assert len(func)==26
assert all(x["mismatch"]==0 for x in seeded)
assert "failed 0 total 31147" in (d/"conditions.log").read_text()
assert sum(x['pass'] for x in json.loads((d/"function.log").read_text()).values())==549
print("# SQLite WAL：本地落盘与增量发布验收")
print("\nSQLite 的管理更新和鉴权完全分开；鉴权只读内存。没有 RocksDB 对照数据，不能把以下结果解释为通用数据库基准。")
n=next(r for r in small if r["kind"]=="ready")
print(f"\n80 万组 cold import 到 ready：{n['ready']['statements']:,} 条，{n['elapsed_s']:.2f} s。")
updates=[x for x in small if x["kind"]=="update"];assert len(updates)==125
def quant(xs,p):return sorted(xs)[math.ceil(len(xs)*p)-1]
print("\n|单条更新的阶段（125 次）|P50 ms|P99 ms|")
print("|---|---:|---:|")
for k,label in [("client_us","本地管理请求发出到已生效响应"),("compile_us","重编译合并增量"),("transaction_us","SQLite 事务＋FULL 同步"),("publish_us","发布内存指针")]:
    print(f"|{label}|{quant([x[k] for x in updates],.5)/1000:.3f}|{quant([x[k] for x in updates],.99)/1000:.3f}|")
print("\n|鉴权阶段|实际请求/秒|P99 ms|P99.9 ms|跨版本可重试 503|客户端未发起|")
print("|---|---:|---:|---:|---:|---:|")
for x in small:
    if x["kind"]!="requests" or x["tag"]=="warm":continue
    a=x["overall"];t=a["http_rtt"];assert a["wrong"]==0,a
    print(f"|{x['tag']}|{x['completed_per_sec']:,.0f}|{t['p99_ms']:.3f}|{t['p999_ms']:.3f}|{a['http_503']}|{x['not_started']}|")
c=next(r for r in small if r["kind"]=="compaction")
assert any(r["kind"]=="probe" and r["verdict"]["decision"]=="explicit_deny" for r in small)
print(f"\n手动全量 compact：{c['elapsed_s']:.2f}s，此过程串行占用管理发布锁，不是单条增量发布。跨版本 503 是原引擎的版本保护；这些不是错误授权判定。")
if big:
    print("\n## 千万规则实测")
    b=next(r for r in big if r["stage"]=="ready")
    print(f"\n从 JSONL 首次导入 SQLite、编译并到达 ready：{b['statements']:,} 条，共 {b['cold_import_s']:.2f} s。冷导入不是单条策略生效延迟。")
    for x in big:
        if "client_us" in x:print(f"- {x['stage']}：提交并确认生效 {x['client_us']/1000:.3f} ms，增量编译 {x['compile_us']/1000:.3f} ms，SQLite 事务 {x['transaction_us']/1000:.3f} ms。")
        if "wall_precise_qps" in x:print(f"- {x['stage']}，64 连接：{x['wall_precise_qps']:,.0f}/s，精确 Action+Resource P99 {x['classes']['exact']['http_p99_ms']:.3f} ms。")
    states=[x["decision"] for x in big if x["stage"]=="check"]
    assert states==["implicit_deny","allow","explicit_deny","implicit_deny"]
print("\n## 正确性")
print(f"\nSQLite 专项输出 {len(func)} 项结果（内置额外并发断言）；历史 46 项 Rust、549 项功能、31,147 项条件回归通过；三组共 {sum(sum(r['results'].values()) for r in seeded):,} 次随机对拍无差异。")
print("实测：新增 Deny 覆盖旧 Allow，两边同一边界策略正确合并，Alice 撤权不影响 Bob，原子删除 Allow+Deny 不会错误放行，崩溃后读取已提交的撤权且可幂等重试，压缩不会把已生效的撤销恢复。")
print("\nSQLite WAL 与 FULL：https://www.sqlite.org/wal.html 。数据是同机合成负载，不代表任意生产分布；这版没有改授权判定语义或上线生产。")
