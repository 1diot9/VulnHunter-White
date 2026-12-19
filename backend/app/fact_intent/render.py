"""Render graph.html from a replayed fact-intent graph.

The page template and drawing libraries match the offline cytoscape view.
Evidence links point at this app's read API so the page works when opened
from the project log, not only as a file beside the log.
"""

from __future__ import annotations

import html
import json
import re
from pathlib import Path
from urllib.parse import quote

from .graph import Graph, full_ts, headline

_DIR = Path(__file__).resolve().parent
_PAGE = (_DIR / "page.html").read_text(encoding="utf-8")
_VENDOR = _DIR / "vendor"
_LIBS = ("dagre.min.js", "cytoscape.min.js", "cytoscape-dagre.js")


def evidence_href(project_id: int, see: str) -> str:
    if not see or see.startswith(("workspace/", "docs/")):
        return ""
    return f"/api/projects/{project_id}/fact-intent/evidence/{quote(see)}"


def _esc(text: str) -> str:
    return html.escape(text, quote=True)


def _table(headers: list[str], rows: list[list[str]]) -> str:
    head = "<table><thead><tr>" + "".join(f"<th>{cell}</th>" for cell in headers) + "</tr></thead><tbody>"
    body = ["<tr>" + "".join(f"<td>{cell}</td>" for cell in row) + "</tr>" for row in rows]
    return "\n".join([head, *body, "</tbody></table>"])


def html_page(graph: Graph, project_id: int) -> str:
    facts = sorted((fact for fact in graph.facts.values() if fact["state"] == "active"), key=lambda fact: fact["id"])
    facts = [dict(fact, href=evidence_href(project_id, fact["see"])) for fact in facts]
    intents = sorted(
        (it for it in graph.intents.values() if it["state"] in ("open", "proposed", "done")),
        key=lambda it: it["id"],
    )
    data = json.dumps(
        {"goal": graph.goal, "goal_time": graph.goal_time, "facts": facts, "intents": intents},
        ensure_ascii=False,
    ).replace("<", "\\u003c")
    opened = [it for it in intents if it["state"] == "open"]
    proposed = [it for it in intents if it["state"] == "proposed"]
    tables = "\n".join(
        [
            f"<h3>开放意图（{len(opened)}）</h3>",
            _table(
                ["意图", "时间", "轮次", "从哪些事实出发", "意图"],
                [
                    [
                        it["id"],
                        full_ts(it["time"]),
                        f"r{it['round']}",
                        _esc(", ".join(it["src"])),
                        _esc(it["text"] + (f" 见={it['see']}" if it.get("see") else "")),
                    ]
                    for it in opened
                ],
            ),
            f"<h3>待激活意图（{len(proposed)}）</h3>",
            _table(
                ["意图", "时间", "轮次", "从哪些事实出发", "意图"],
                [
                    [
                        it["id"],
                        full_ts(it["time"]),
                        f"r{it['round']}",
                        _esc(", ".join(it["src"])),
                        _esc(it["text"] + (f" 见={it['see']}" if it.get("see") else "")),
                    ]
                    for it in proposed
                ],
            ),
            f"<h3>活跃事实（{len(facts)}）</h3>",
            _table(
                ["事实", "时间", "轮次", "标签", "标记", "来源", "事实", "见"],
                [
                    [
                        fact["id"],
                        full_ts(fact["time"]),
                        f"r{fact['round']}",
                        fact["tag"],
                        (
                            '<span style="color:#c62828;font-weight:600">洞</span>'
                            if fact.get("vuln")
                            else (
                                f'<span style="color:#6b7280">已证伪（漏洞 #{fact["refuted_by_vuln_id"]}）</span>'
                                if fact.get("refuted")
                                else "—"
                            )
                        ),
                        fact["src"],
                        _esc(fact["text"] + (f"（已证伪：{fact['refute_reason']}）" if fact.get("refuted") else "")),
                        _esc(fact["see"]),
                    ]
                    for fact in facts
                ],
            ),
        ]
    )
    parts = {
        "ROUND": str(graph.round),
        "HEADLINE": _esc(headline(graph)),
        "TABLES": tables,
        "DATA": data,
        "ARCHIVE": "",
    }
    page = re.sub(r"__(ROUND|HEADLINE|TABLES|DATA|ARCHIVE)__", lambda match: parts[match.group(1)], _PAGE)
    try:
        libs = [(_VENDOR / name).read_text(encoding="utf-8").replace("</script", "<\\/script") for name in _LIBS]
    except OSError as exc:
        missing = getattr(exc, "filename", "") or ""
        raise FileNotFoundError(f"缺少画图库 {missing}") from exc
    libs_by = dict(zip(("DAGRE", "CY", "PLUGIN"), libs, strict=True))
    return re.sub(r"__(DAGRE|CY|PLUGIN)__", lambda match: libs_by[match.group(1)], page)


EMPTY_HTML = """<!doctype html>
<html lang="zh-CN">
<meta charset="utf-8">
<title>事实-意图图</title>
<style>
body{max-width:42em;margin:12vh auto;padding:1em;font:16px/1.8 "Microsoft YaHei","PingFang SC",system-ui;color:#223043;background:#f6f7f9}
</style>
<main>
<h1>事实-意图图</h1>
<p>无约束扫描还没有写下目标。下一轮开始后，这里会显示从目标长出的事实和开放意图。</p>
</main>
</html>
"""
