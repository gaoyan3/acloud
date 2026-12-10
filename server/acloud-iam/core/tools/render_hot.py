#!/usr/bin/env python3
import json
from pathlib import Path
p=Path(__file__).resolve().parent.parent
lines=[json.loads(s) for s in (p/"benchmark-hot-final.txt").read_text().splitlines() if s.startswith("{")]
assert next(x for x in lines if x["mode"]=="aws")["statements"]==10_000_000
controls=[x for x in lines if x["mode"]=="controlled_slow_body"]
assert [x["status"] for x in controls]==[503,408]
runs=[x for x in lines if "classes" in x]
assert len(runs)==6
def stats(x):
    classes=x["classes"];s={k:0 for k in ("200","408","503")}
    phases={}
    for row in classes.values():
        for k,v in row["statuses"].items():s[k]=s.get(k,0)+v
        for k,v in row["error_phases"].items():phases[k]=phases.get(k,0)+v
    d=sum(a["dropped_arrivals"] for a in classes.values())
    assert d+sum(s.values())==100_000
    assert s["200"]==x["precise"] and x["wrong_or_unexpected"]==0
    return s,d,phases
by_mode={(x["mode"],x["offered_target_qps"]):x for x in runs}
r=by_mode["reference",60_000];i=by_mode["index_only",60_000];q=by_mode["candidate_queued",60_000]
old=stats(r)[0];idx=stats(i)[0];new=stats(q)[0]
ids={"reference":"原路径复现","candidate_queued":"尾部索引＋限时短队列","index_only":"仅尾部索引","closed":"优化后纯选择性（闭环）"}
out=["# 热态授权请求：503 排查与 A/B","",
  "装载单主体 1,000 万条策略后才开始计时；不含快照读取/编译。"
  "同机 Linux HTTP/1.1，64 长连接、6 服务 worker、2 个重请求槽、4,096 条规则预算、请求 deadline 100 ms。"
  "每轮 10 万条不同的合成请求。固定到达混合负载含 95% 精确/前缀请求，2.5% 字面量不命中、1.25% 字面量命中但数字条件失败、1.25% 真正命中显式 Deny。","",
  "| 路径 | 提交目标/s | 精确判决 | HTTP 503 | HTTP 408 | 压测端未发 | 精确类 HTTP P99 | 精确类到达至响应 P99（含排队） |",
  "|---|---:|---:|---:|---:|---:|---:|---:|"]
for x in runs:
    s,d,phases=stats(x);c=x["classes"]["exact"]
    out.append(f"| {ids[x['mode']]} | {x['offered_target_qps'] or '闭环'} | {s['200']:,} | {s['503']:,} | {s['408']:,} | {d:,} | {c['http_p99_ms']:.3f} ms | {c['scheduled_to_response_p99_ms']:.3f} ms |")
out+=["","所有精确判决符合预期，错误或未发都没有算成判决。"
  "P99 为 exact 类，包含该类所有实际 HTTP 响应；明确分开客户端未发与服务失败。"
  "含队列的延迟从理想到达时间算起，包含负载器自身调度。一次单机 A/B，不将少量 P99 波动视为显著。","",
  "## 找到什么","",
  f"**一、规则预算耗尽。** 在 60,000/s 旧路径，{stats(r)[2].get('rule_count',0):,} 次 503 实际击中 4,096 条上限。"
  "宽规则有 500,000 个候选。在一个确定的安全子集里，正向单值的 StringLike 模式为「星号＋必需文本＋固定数量单字符通配」。"
  "只有请求尾部命中该文本才可能匹配；用固定尾部索引后，字面量不命中是 0 个候选，有匹配的最多 500 个，仍执行原来的完整条件。"
  "IfExists、集合、反条件、动态变量等保持原路径；类型不匹配的可能 Deny 也不能被筛掉。",
  f"**二、重请求槽满。** 同速率旧路径，共 {stats(r)[2].get('heavy_slots',0):,} 个请求没有拿到重请求槽，未开始精确评估。"
  f"新版先加索引，不等待时剩 {idx['503']:,} 个 503；再允许至多 8 个重请求异步排队，配置等待预算 1.5 ms，并受原 deadline 约束，剩 {new['503']:,} 个。"
  "排队与普通请求分离，队列满或等超时仍快速失败；它不是扩容，也不是任意宽规则都能在预算内完成。",
  f"**三、读请求体用掉预算。** 人工将小请求体拆成前后两段，第二段延迟 150 ms。旧路径返回 503，"
  f"标记 body_read，实测读体 {controls[0]['body_us']/1000:.1f} ms、建计划 0；"
  f"新路径约 {controls[1]['body_us']/1000:.1f} ms 直接返回 408，且随后正常请求仍返回已知判决。"
  "这是传输截止改善与错误归因，不是把失败变成功。上一个版本四次普通请求的 503 无阶段日志，不能事后推断原始触发器一律是慢上传；"
  "这次可以区分 body_read、decode_or_schedule、plan_or_schedule、重槽、重队超时、规则预算等。","",
  "## 上线建议","",
  "优先发布保守索引，重请求短队列作为有上限、可关闭的配置；监控 exact 和 wide 两类各自的延迟、精确判决率及 503/408 归因。"
  "下一步对真实脱敏策略做宽候选发布检查，对无法索引且必须返回精确结果的规则走独立容量/SLO。"
  "正式生产验收需从真实调用方跨机发压，另计接入认证、mTLS、资源属性获取和网络；本包不承诺这部分延时。"]
(p/"HOT-RESULTS.md").write_text("\n".join(out)+"\n")
print("\n".join(out))

