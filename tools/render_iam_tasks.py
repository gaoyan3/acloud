"""Regenerate the assignment document from the CSV, or validate it with --check."""

import argparse
import csv
from pathlib import Path

DOCS = Path(__file__).resolve().parents[1] / "docs"
CSV = DOCS / "iam-tasks.csv"
MD = DOCS / "iam-tasks.md"


def link(key):
    return f"[{key}](#{key.lower()})"


def build(rows):
    items = {row["任务ID"]: row for row in rows}
    if len(items) != len(rows):
        raise ValueError("重复 ID")
    for key, row in items.items():
        if not all(
            row.get(k)
            for k in (
                "任务名称",
                "建议负责人",
                "目标",
                "核心设计方案",
                "注意事项",
                "交付物",
                "验收标准",
                "状态",
            )
        ):
            raise ValueError(f"{key} 任务信息不完整")
        if row["状态"] == "已完成" and not (row["实际负责人"] and row["验收证据"]):
            raise ValueError(f"{key} 缺少完成证据或负责人")
        if row["前置任务"] != "—":
            missing = set(row["前置任务"].split("、")) - items.keys()
            if missing:
                raise ValueError(f"{key} 前置任务不存在 {missing}")
    pending = set(items)
    order = []
    levels = {}
    while pending:
        available = []
        for key in sorted(pending):
            row = items[key]
            deps = [] if row["前置任务"] == "—" else row["前置任务"].split("、")
            active = row["状态"] not in ("已取消", "暂缓")
            if any(
                items[d]["状态"] == "已取消" or (active and items[d]["状态"] == "暂缓")
                for d in deps
            ):
                raise ValueError(f"{key} 依赖已取消或暂缓任务")
            if all(d in levels for d in deps):
                available.append(key)
                row["最早批次"] = (
                    "—" if row["状态"] == "已取消" else "后置" if not active else f"W{len(order)+1}"
                )
                if active and (
                    row["OKR"] not in ("O1", "O2", "O3", "O4", "O5")
                    or not (DOCS / "iam-rfcs" / (row["主规范"] + ".md")).exists()
                ):
                    raise ValueError(f"{key} 缺少规范或目标")
        if not available:
            raise ValueError(f"存在依赖环 {sorted(pending)}")
        for key in available:
            levels[key] = len(order)
            pending.remove(key)
        order.append(available)
    ordered = sorted(
        items.values(),
        key=lambda r: (
            r["最早批次"] in ("后置", "—"),
            r["最早批次"] == "—",
            levels[r["任务ID"]],
            r["任务ID"],
        ),
    )
    batches = {}
    for row in ordered:
        batches.setdefault(row["最早批次"], []).append(row["任务ID"])
    lines = [
        "# ACloud IAM 功能开发任务书",
        "",
        "[架构与 OKR](iam-program.md) · [六份规范](iam-rfcs/README.md) · [资源矩阵](iam-authorization-model.md) · [分工 CSV](iam-tasks.csv)",
        "",
        f'共 {len(rows)} 项，功能任务 {sum(len(v) for k,v in batches.items() if k.startswith("W"))} 项，后置 {len(batches.get("后置",[]))} 项，取消 {len(batches.get("—",[]))} 项。',
        "",
        "CSV 是分工与状态的维护入口。修改后运行 `python3 tools/render_iam_tasks.py`，提交前运行同一命令加 `--check`。不要直接编辑生成的任务书。",
        "",
        "W 表示依赖允许的最早批次，不代表工期。可按前置项独立开工，P0 优先，P1 同步准备。负责团队提交实现版本、命令、正反例、兼容与回退证据，另一人复核后才标为完成。保留授权来源与业务复核，IAM-004 已取消。",
        "",
        "| 批次 | 分配任务 |",
        "| --- | --- |",
    ]
    for batch, keys in batches.items():
        lines.append(
            f'| {batch if batch!="—" else "已取消"} | ' + "、".join(map(link, keys)) + " |"
        )
    lines += [
        "",
        "## 分工索引",
        "",
        "| ID | 任务 | 团队 | 批次 | 目标 | 状态 |",
        "| --- | --- | --- | --- | --- | --- |",
    ]
    for r in ordered:
        lines.append(
            "| "
            + " | ".join(
                [link(r["任务ID"])]
                + [r[k] for k in ("任务名称", "建议负责人", "最早批次", "OKR", "状态")]
            )
            + " |"
        )
    for batch, keys in batches.items():
        lines.extend(["", "## " + ("已取消" if batch == "—" else batch)])
        for key in keys:
            r = items[key]
            ref = r["主规范"]
            spec = f"[{ref}](iam-rfcs/{ref}.md)" if ref != "—" else ref
            pre = "、".join(map(link, r["前置任务"].split("、"))) if r["前置任务"] != "—" else "无"
            lines.extend(
                [
                    "",
                    f'<a id="{key.lower()}"></a>',
                    "",
                    f"### {key} {r['任务名称']}",
                    "",
                    " · ".join(
                        [
                            r["优先级"],
                            batch,
                            r["建议负责人"],
                            r["状态"],
                            spec,
                            r["OKR"],
                            "前置 " + pre,
                        ]
                    ),
                    "",
                ]
            )
            for field in (
                "目标",
                "核心设计方案",
                "注意事项",
                "交付物",
                "验收标准",
                "实际负责人",
                "验收证据",
            ):
                if r[field]:
                    lines.append(f"- **{field}**　{r[field]}")
    return ordered, "\n".join(lines) + "\n"


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--check", action="store_true")
    check = parser.parse_args().check
    with CSV.open(encoding="utf-8-sig", newline="") as f:
        rows = list(csv.DictReader(f))
    original = [r.copy() for r in rows]
    ordered, content = build(rows)
    if check:
        if ordered != original or MD.read_text() != content:
            raise SystemExit("任务依赖或文档不同步，请重新生成")
    else:
        with CSV.open("w", encoding="utf-8-sig", newline="") as f:
            writer = csv.DictWriter(
                f, fieldnames=list(rows[0]), quoting=csv.QUOTE_ALL, lineterminator="\n"
            )
            writer.writeheader()
            writer.writerows(ordered)
        MD.write_text(content)
