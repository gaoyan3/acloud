#!/usr/bin/env python3
from pathlib import Path
import sys,json

def read(f):
    return {v["label"]:v for v in map(json.loads,Path(f).read_text().splitlines()) if v["event"]=="phase"}
low,high,conflict=map(read,sys.argv[1:4])
def append_table(lines,phase,names):
    lines.extend(["| 发布方式 | 实际规则/秒 | 失败提交 | 鉴权 P99 | 鉴权 P99.9 | 最多落后版本 | 提交响应到生效 P99 | 最早一条计划到生效 P99 |",
                  "| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |"])
    for k in names:
        p=phase[k];b=p["nodes"]["edge-b"];lat=p["authorization"]["overall"]["rtt_ms"];rate=p["target_change_per_s"]
        active=b.get("response_to_active_ms");offered=b.get("offered_to_active_ms")
        x=f'{active["p99"]:.2f}' if active else "—"
        y=f'{offered["p99"]+(p["batch"]-1)*1000/rate:.2f}' if offered else "—"
        lines.append(f"| {k} | {p['achieved_changes_per_s']:.1f} | {p.get('retry_exhausted',0)} | {lat['p99']:.2f} | {lat['p999']:.2f} | {b['max_lag_at_commit_response']} | {x} | {y} |")
total_rows=[r for m in (low,high,conflict) for r in m.values()]
total=sum(x["authorization"]["overall"]["rows"] for x in total_rows)
errors=sum(x["authorization"]["overall"]["wrong"] for x in total_rows)
p=conflict.get("240-8writers-bounded")
lines=["# 高频策略发布对鉴权的影响：实测与优化","",
"## 环境与方法","",
"- 实际 MySQL 8.4.13、两个控制面、两个独立 SQLite 边缘，全在同一台 Linux 主机。每边缘加载 100 万原有语句和 2,048 条实验用可更新语句，5 万用户、5 千组、500 角色。发布写 A，两个边缘都经 B 订阅；同机 6 个逻辑 CPU 运行边缘，3 个运行压测器。MySQL 和控制面也使用这台主机，但未单独隔离。",
"- 稳定鉴权流量通过真实 /v1/iam/check-user；每轮 10 万条不同的资源/用户请求并核对决策，普通请求不触发上一轮的十万候选长扫描。只测一个边缘承受读压；另一个证明版本同步与 ACK。发布是更新既有绑定，R2/R3 同时抽查正被修改资源的真实判定，并用响应版本核对预期。",
"- 默认 async 鉴权，SQLite 保持 WAL / synchronous=FULL。未增加鉴权队列、限额或改变撤权语义。只对比分批发布与逐条发布两种现有接口用法。未上线、未测跨区网络。",
"- 表内延迟单位为毫秒。提交响应到生效测的是观察到控制面写响应到观察到边缘内存版本切换；若切换先于响应，记 0。计划到生效还包含压测发压等待，批次最早一条另加均匀到达下的凑批窗口（4 条、240/秒最多 12.5 毫秒；8 条、120/秒最多 58.33 毫秒）。落后版本按观察时两个版本号之差，批次和单条版本的变更数不同，不把版本数当规则数。",
"",
"## R1：约 1.2 万鉴权/秒，64 连接",""]
append_table(lines,low,[k for k in ("quiet-1","20-single","120-single","120-batch8") if k in low])
lines+=["","初次额外做了 8 写入者、目标 240 变更/秒，每项最多 256 次版本冲突重试。计划 1,832 条，其中 1,811 条实际提交并分别在两个节点观察到逐版 ACK，21 条尝试耗尽未提交。原 harness 在确认 ACK 后对预期的全部提交做断言，因此这组未保留完整的鉴权统计；不计入下方汇总。R3 用报告失败条目的新 harness 重测。",
"", "## R2：约 3 万鉴权/秒，256 连接，单条/小批倒序复测",""]
append_table(lines,high,[k for k in ("quiet","240-single","240-batch4","240-batch4-repeat","240-single-repeat") if k in high])
lines+=["","这一组每个写入轮次都成功提交 632 条规则。逐条一版需要 632 次提交，4 条一版需要 158 次。小批每轮均改善 P99 和生效积压；P99.9 仍有噪声，有一次批量轮的 P99.9 为 17.02 ms，高于对应逐条轮，不可据此承诺毫秒硬上限。",
"", "## R3：竞争的发布者与单一发布入口",""]
append_table(lines,conflict,list(conflict))
if p:
    post=conflict.get("240-batch4")
    lines.append(f"\n同一版本的 24 并发撞写（各次运行的独立对照）：1 次成功、23 次 409，版本保护正常。R3 的 8 个并发发布者出现 {p['attempt_codes'].get('409',0):,} 次 409，{p.get('retry_exhausted',0):,} 条在测试重试预算内没提交；单发布者小批的冲突数为 {post['attempt_codes'].get('409',0) if post else '—'}。不要在产品里对两次编辑同一条政策的 409 盲目重试；试验只对不同绑定用共享已知版本进行重试。")
    lines.append(f"\nMySQL 状态增量（同机实例总计）并发轮：{p.get('mysql_counter_delta')}。")
lines+=["",f"上述保留完整数据的轮次共 {total:,} 条鉴权，{errors} 条状态/版本/判定不符。管理写的 409 或尝试耗尽不计成鉴权错误，也不计到已生效变更。各轮已提交版本均在两个边缘逐版确认。",
"", "## 原因与优化顺序","",
"1. **写路径先竞争，不是读锁。** 控制提交锁定全局 revision 行，正确拒绝旧版本。无协调的发布者会在相同起点反复争抢。普通鉴权只读内存快照，不拿 SQLite 发布锁；绕开版本冲突或关闭 fsync 都不是优化。",
"2. **边缘按版本串行完成读取、应用和 ACK。** 240 个单条事务/秒意味着约每 4.17 ms 进来一版。实测积压时取事件约 1.4–1.5 ms（中位），ACK HTTP 约 2.5–2.6 ms；本地 SQLite 提交约 0.5 ms，编译约 0.06 ms，再加本地 HTTP、调度。上述是分别测量的阶段中位数，不是精确串行总和。两个逐条轮末尾仍需约 0.73–0.89 秒才确认完。授权探针的准备、索引和求值中位仍约 15 µs；这不支持把尾部上涨归因于规则突然变复杂，但不能把孤立尖峰精准归因于磁盘、CPU 或哪个进程。",
"3. **先用于非紧急、互不冲突的自动化写入：单协调发布者，小批上限 4、等候小窗口。** 240 条/秒时 4 条一批是已实测的形状，减少到约 60 个事务、内存版本发布与 ACK/秒。读压大时能显著减少积压；低频不值得等凑批（120 条/秒下 8 条一批要等最多 58 ms）。紧急撤权立即提交，并用需要的版本验证生效；不把独立人工编辑强行合并。",
"4. **下一步如果还要推高：** 优先复用控制到边缘的 HTTP/TLS 连接，或按顺序批量拉取连续事件；将 ACK 与逐版取事件串行路径解耦前，须确保 ACK 不会超前于本地持久化与内存切换，也不能跳过撤权。与将控制面和数据面放在不同主机一样，这些还没有本轮优化对照数据；不等同已实现。",
"", "原始路径中的数据、身份与凭据均为临时测试；此报告不外推生产 SLA。"]
Path(sys.argv[4]).write_text("\n".join(lines)+"\n")
