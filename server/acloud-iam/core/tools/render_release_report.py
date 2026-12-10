import json, re
from pathlib import Path
from docx import Document
from docx.enum.style import WD_STYLE_TYPE
from docx.enum.table import WD_TABLE_ALIGNMENT, WD_CELL_VERTICAL_ALIGNMENT
from docx.enum.text import WD_ALIGN_PARAGRAPH
from docx.oxml import OxmlElement
from docx.oxml.ns import qn
from docx.shared import Inches, Pt, RGBColor
from docx.opc.constants import RELATIONSHIP_TYPE

E=Path("release-evidence-v311")
raw=[json.loads(l) for l in (E/"perf.jsonl").read_text().splitlines() if l]
closed=[x for x in raw if x.get("mode")=="closed"]
mixed=next(x for x in raw if x.get("offered_target_qps",0)>0)
coarse=next(x for x in raw if x.get("mode")=="coarse_exact_scan")
single=next(x for x in raw if x.get("class")=="exact_tuned")
quals=json.loads((E/"policy-conditions.json").read_text())
fm=json.loads((E/"function-matrix.json").read_text())
meta=(E/"test-environment.txt").read_text()
mem=(E/"server-memory.txt").read_text()
startup=int(re.search(r"startup_to_ready_ms=(\d+)",meta)[1])/1000
rss=int(re.search(r"ready\n(?:VmHWM:[^\n]*\n)?VmRSS:\s*(\d+)",mem)[1])/1024
hwm=max(int(x) for x in re.findall(r"VmHWM:\s*(\d+)",mem))/1024
passed=lambda d:sum(x.get("pass",0) for x in d.values())
assert len(closed)==4 and all(x["precise"]==100000 and x["wrong_or_unexpected"]==0 for x in closed)
assert mixed["http_completions"]==mixed["precise"] and mixed["wrong_or_unexpected"]==0
sent=mixed["precise"]
dropped=sum(c["dropped_arrivals"] for c in mixed["classes"].values())
assert sent+dropped==100000
assert passed(fm["summary"])==549 and passed(quals["summary"])==31147
assert all(x.get("fail",0)==0 for x in [*quals["summary"].values(),*fm["summary"].values()])
def local(v):return f"{v:,}"
def ms(x):return f"{x:.3f}"

doc=Document()
props=doc.core_properties
props.title="IAM Gateway V3.11 功能与性能验收";props.author="";props.subject="内部授权服务验收"
section=doc.sections[0];section.page_width=Inches(8.5);section.page_height=Inches(11)
for side in ["top_margin","bottom_margin","left_margin","right_margin"]:setattr(section,side, Inches(1))
section.footer_distance=Inches(.48)
S=doc.styles
def font(style,size):
    style.font.name="Times New Roman";style.font.size=Pt(size);style.font.color.rgb=RGBColor(0,0,0)
    rf=style.element.get_or_add_rPr().rFonts
    rf.set(qn("w:eastAsia"),"Noto Serif CJK SC")
    for n in ["asciiTheme","hAnsiTheme","eastAsiaTheme","cstheme"]:rf.attrib.pop(qn("w:"+n),None)
for n,size in {"Normal":12,"Title":18,"Heading 1":15,"Heading 2":13,"Caption":10.5,"Footer":10}.items():font(S[n],size)
S["Caption"].font.bold=False
small=S.add_style("Table Text",WD_STYLE_TYPE.PARAGRAPH);font(small,10.5)
code=S.add_style("Command",WD_STYLE_TYPE.PARAGRAPH);font(code,10)
for n in ["Normal","Caption","Table Text","Command"]:
    pf=S[n].paragraph_format;pf.line_spacing=1.1;pf.space_before=Pt(0);pf.space_after=Pt(6 if n=="Normal" else 3)
for n in ["Title","Heading 1","Heading 2"]:
    pf=S[n].paragraph_format;pf.keep_with_next=True;pf.space_before=Pt(11 if n!="Title" else 0);pf.space_after=Pt(6)
for border in S["Title"].element.xpath("./w:pPr/w:pBdr/w:bottom"):border.set(qn("w:val"),"nil")
p=section.footer.paragraphs[0];p.alignment=WD_ALIGN_PARAGRAPH.CENTER
field=OxmlElement("w:fldSimple");field.set(qn("w:instr"),"PAGE");p._p.append(field)

def para(s,st=None):return doc.add_paragraph(s,style=st)
def h(s):doc.add_heading(s,1)
def table(headers,rows,widths,numeric=()):
    t=doc.add_table(rows=1,cols=len(headers)); t.style="Table Grid";t.alignment=WD_TABLE_ALIGNMENT.CENTER;t.autofit=False
    props=t._tbl.tblPr
    borders=OxmlElement("w:tblBorders")
    for side in ["top","left","bottom","right","insideH","insideV"]:
        el=OxmlElement("w:"+side);el.set(qn("w:val"),"single");el.set(qn("w:sz"),"4");el.set(qn("w:color"),"D9D9D9");borders.append(el)
    props.append(borders)
    mar=OxmlElement("w:tblCellMar")
    for side in ["top","left","bottom","right"]:
        el=OxmlElement("w:"+side);el.set(qn("w:w"),"65");el.set(qn("w:type"),"dxa");mar.append(el)
    props.append(mar)
    for i,w in enumerate(widths):t.columns[i].width=Inches(w)
    for j,item in enumerate([headers]+rows):
        row=t.rows[0] if not j else t.add_row()
        tr=row._tr.get_or_add_trPr()
        tr.append(OxmlElement("w:cantSplit"))
        if not j:tr.append(OxmlElement("w:tblHeader"))
        for i,value in enumerate(item):
            c=row.cells[i];c.width=Inches(widths[i]);c.vertical_alignment=WD_CELL_VERTICAL_ALIGNMENT.CENTER
            pp=c.paragraphs[0];pp.style="Table Text";pp.paragraph_format.space_after=Pt(0)
            if i in numeric:pp.alignment=WD_ALIGN_PARAGRAPH.RIGHT
            run=pp.add_run(str(value));run.bold=not j
            if not j:
                pp.paragraph_format.keep_with_next=True
                sh=OxmlElement("w:shd");sh.set(qn("w:fill"),"E9EEF4");c._tc.get_or_add_tcPr().append(sh)
    return t
def link(p,label,url):
    h=OxmlElement("w:hyperlink");h.set(qn("r:id"),p.part.relate_to(url,RELATIONSHIP_TYPE.HYPERLINK,is_external=True))
    r=OxmlElement("w:r");pr=OxmlElement("w:rPr");color=OxmlElement("w:color");color.set(qn("w:val"),"1F4E79");pr.append(color)
    r.append(pr);tt=OxmlElement("w:t");tt.text=label;r.append(tt);h.append(r);p._p.append(h)

doc.add_heading("IAM Gateway V3.11 功能与性能验收",0)
para("2026 年 12 月 4 日。本地验收基线：网关版本 0.3.11，基于 V3.9，未纳入 V3.10 候选复用实验。","Caption")
h("结论")
para("V3.11 通过本地功能回归，可作为后续集成测试的基线。千万策略已预热时，典型请求能被索引缩到极少候选；真正需要逐条核对大量规则的请求仍会占用执行线程。此次结果不是生产 SLA，也不等于完整 AWS 服务兼容。")
h("功能覆盖")
table(["检查项","通过","验证重点"],[
 ("Rust 单测","33 / 33","解析、规则索引、位图筛选、跨资源判决、拒绝优先及解释。"),
 ("全量功能矩阵","549 / 549","129 项条件、38 项策略组合、352 项参考差分，以及语法、输入校验和解释。"),
 ("逐类型 Condition","15,550 / 15,550","十种本地策略形式；27 个基础运算符名及修饰符，另含跨层组合。"),
 ("Condition 参考对照","15,550 / 15,550","同一输入对照粗索引路径，HTTP 状态码与判决一致。"),
 ("解释与非法策略","47 / 47","30 项解释、17 项非法策略校验；独立于上两行。"),
 ("额外 HTTP 回归","通过","认证、热载撤权/旧版本拦截、晚到的第 5,001 条 Deny、5,001 条完整解释流。"),
],[1.65,1.12,3.73],(1,))
para("策略类型：身份、资源、信任、权限边界、会话、SCP、RCP、两种端点策略及本地 ScopeDown。另测缺值、类型错误、多资源、依赖动作和跨账号叠加。")
para("修正：Session 的不完整 ARN 在解析时即拒绝；Identity 的短 ARN 扩展不变。")
p=para("参考：","Caption")
link(p,"AWS ARN 说明","https://docs.aws.amazon.com/IAM/latest/UserGuide/reference-arns.html");p.add_run("；");link(p,"IAM 条件运算符","https://docs.aws.amazon.com/IAM/latest/UserGuide/reference_policies_elements_condition_operators.html")

doc.add_page_break()
h("热态性能")
para(f"同机 Linux x86_64，AMD EPYC 9V74，进程环境可见 9 个 CPU，6 个服务 worker，Rust 1.85.1，HTTP/1.1。单个主体绑定 1,000 万条合成策略（2.53 GB JSONL）。就绪 {startup:.1f} 秒单列；不计入热态延迟。就绪时服务进程 RSS 约 {rss:,.0f} MiB，本轮进程峰值 HWM 约 {hwm:,.0f} MiB；均不含负载器，不代表双快照重载峰值。")
table(["长连接","请求","正确判决/秒","精确选择器\nP50 / P99 (ms)","前缀选择器\nP50 / P99 (ms)"],[
 (x["connections"],local(x["precise"]),f'{x["wall_precise_qps"]:,.0f}',
  f'{ms(x["classes"]["exact"]["http_p50_ms"])} / {ms(x["classes"]["exact"]["precise_http_p99_ms"])}',
  f'{ms(x["classes"]["prefix"]["http_p50_ms"])} / {ms(x["classes"]["prefix"]["precise_http_p99_ms"])}')
 for x in closed],[.76,.88,1.23,1.81,1.82],(0,1,2,3,4))
para("闭环每组 100,000 个不同请求。全部正确，零 503；各组并发数是长连接数，不能等同于线上全部并发形态。P50/P99 分别是中位延迟和第 99 百分位延迟。","Caption")
h("固定速率与最坏类别")
para(f"固定到达混合流量：目标 60,000 次/秒、计划 100,000 条。负载器实际发出 {local(sent)} 条，全部正确，实收 {mixed['wall_precise_qps']:,.0f} 次/秒，零 503；另 {local(dropped)} 条没从负载器发出，不是服务拒绝。")
fc=[("exact","精确"),("prefix","前缀"),("wide_literal_miss","宽规则后缀不命中"),("wide_match","宽规则命中"),("wide_numeric_miss","宽规则数字条件不命中")]
table(["混合类别","实际正确响应","HTTP P99 (ms)"],[(label,local(mixed["classes"][k]["precise"]),ms(mixed["classes"][k]["precise_http_p99_ms"])) for k,label in fc],[3.25,1.50,1.75],(1,2))
para(f"刻意关闭后缀裁剪的参考路径：{coarse['requests']} 个并发各实际核对 {local(coarse['per_request_evaluated'])} 条，均正确返回隐式拒绝。中位 {coarse['p50_ms']:.1f} ms，最慢 {coarse['max_ms']:.1f} ms；不代表正式索引路径的常态。")

doc.add_page_break()
h("瓶颈与发布边界")
met=single["latency"]
m=lambda k:met[k]["p50"]/1000
para(f"轻请求主要花在协议与请求准备。单连接精确请求的分段采样中，JSON 解析中位 {m('parse'):.2f} µs，准备阶段 {m('prep'):.2f} µs，求值及最终版本检查 {m('evaluation_and_final_revision_check'):.2f} µs；正常 HTTP 往返中位 {m('rtt'):.2f} µs。分段和往返分别采样，不相加推断纯网络时延。")
para("重请求的主要成本是尚未排除的规则数量。正式入口没有应用层的等待队列、规则条数预算或主动让步；长请求可占用执行线程，系统调度、连接缓冲和 CPU 饱和仍会影响尾延迟。固定速率未发出的样本也表明这轮不能证明服务持续承接了全部目标流量。")
para("投产前优先验证：跨机真实请求与真实上下文、混合流量的持续 P99、千万策略更新时新旧快照同时驻留、跨节点撤权。撤权演练应保留 Bob 对共享策略的绑定，只撤 Alice，分别延迟网关的主体绑定视图和求值器快照，验证撤权确认后 Alice 不被误放行。")
para("尚未验证：真实 AWS/STS 或 AWS 模拟器，各服务实际可用 Condition Key、S3 ACL、KMS grants、生产多副本与 SLO。此轮未部署生产。")
h("复跑与原始记录")
for cmd in [
"cargo build --locked --release --bins",
"cargo test --locked --release",
"python3 tools/function_matrix.py --report matrix.json",
"python3 tools/policy_condition_matrix.py --report conditions.json",
"python3 tools/generate_10m.py /path/to/ten-million.jsonl",
"bash tools/run_release_perf.sh /path/to/ten-million.jsonl",
]:para(cmd,"Command")
para("复跑脚本及原始日志单独随附。功能矩阵、条件差分、HTTP 回归、测试环境、内存记录和热态结果均可逐项追溯。","Caption")
doc.save("IAM-Gateway-V3.11-验收报告.docx")
