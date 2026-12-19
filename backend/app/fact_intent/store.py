"""Project-scoped fact-intent log: one writer, append-only, HTML derived."""

from __future__ import annotations

import re
import threading
from pathlib import Path

from ..services.paths import src_dir, summaries_dir, workspace_dir
from .graph import (
    TAGS,
    VULNERABILITY_TAG,
    STATE,
    Graph,
    clean,
    fact_line,
    headline,
    intents_declared_in_round,
    load,
    load_text,
    next_id,
    now_ts,
    open_intents,
    proposed_intents,
    tree_lines,
)
from .render import EMPTY_HTML, html_page

GOAL_TEXT = (
    "统筹无约束扫描的审计方向：确认项目所选漏洞范围内可利用问题的入口、数据流、防护与排除范围。"
    "图只记录已确认的事实和尚未回答的意图，不代替漏洞提交。"
)
MAX_NEW_INTENTS_PER_ROUND = 5
MAX_OPEN_INTENTS = 8
ROUND_PLAN = "plan"
ROUND_AUDIT = "audit"
_KIND_RE = re.compile(r"\bkind=(plan|audit)\b")
_INTENT_ID_RE = re.compile(r"^I\d+$")
_FACT_ID_RE = re.compile(r"^F\d+$")
_DIGEST_CHARS = 6000
_SHOW_CHARS = 16000

_GUARD = threading.Lock()
_LOCKS: dict[int, threading.Lock] = {}


class FigError(Exception):
    def __init__(self, message: str) -> None:
        super().__init__(message)
        self.message = message


def _lock(project_id: int) -> threading.Lock:
    with _GUARD:
        lock = _LOCKS.get(project_id)
        if lock is None:
            lock = threading.Lock()
            _LOCKS[project_id] = lock
        return lock


def fact_intent_dir(project_id: int) -> Path:
    path = workspace_dir(project_id) / "fact-intent"
    path.mkdir(parents=True, exist_ok=True)
    (path / "evidence").mkdir(parents=True, exist_ok=True)
    return path


def log_path(project_id: int) -> Path:
    return fact_intent_dir(project_id) / "graph.log"


def html_path(project_id: int) -> Path:
    return fact_intent_dir(project_id) / "graph.html"


def evidence_dir(project_id: int) -> Path:
    return fact_intent_dir(project_id) / "evidence"


def read_graph(project_id: int) -> Graph:
    return load(log_path(project_id))


def _snapshot_note(project_id: int, round_id: int, kind: str) -> str:
    sha = ""
    try:
        from ..services.ingest import _git_head_sha

        src = src_dir(project_id)
        if (src / ".git").is_dir():
            sha = _git_head_sha(src) or ""
    except Exception:  # noqa: BLE001
        sha = ""
    snap = sha[:12] if sha else "unknown"
    return (
        f"round_id={round_id} kind={kind} snapshot={snap} "
        "scope=unconstrained limits=static-graph"
    )


def round_kind(graph: Graph) -> str:
    """Kind recorded on the current ROUND line. Empty when the round has no kind."""
    if not graph.rounds or graph.round < 0:
        return ""
    match = _KIND_RE.search(graph.rounds[-1][2] or "")
    return match.group(1) if match else ""


def current_round_kind(project_id: int) -> str:
    """Return the recorded kind for the current round, or an empty string."""
    try:
        graph = read_graph(project_id)
    except OSError:
        return ""
    return round_kind(graph)


def intend_enabled(project_id: int) -> bool:
    """FigIntend is listed only while the current round was opened as a planning round."""
    return current_round_kind(project_id) == ROUND_PLAN


def round_kind_label(kind: str) -> str:
    if kind == ROUND_PLAN:
        return "规划轮"
    if kind == ROUND_AUDIT:
        return "审计轮"
    return ""


def _commit_unlocked(project_id: int, line: str) -> Graph:
    path = log_path(project_id)
    existing = path.read_text(encoding="utf-8") if path.is_file() else ""
    if existing and not existing.endswith("\n"):
        existing += "\n"
    trial = load_text(existing + line + "\n")
    if trial.errors:
        raise FigError(trial.errors[0])
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("a", encoding="utf-8", newline="\n") as handle:
        handle.write(line + "\n")
    html_path(project_id).write_text(html_page(trial, project_id), encoding="utf-8", newline="\n")
    return trial


def _require_clean(graph: Graph) -> None:
    if graph.errors:
        raise FigError("事实意图图已有错误，拒绝继续写入：" + graph.errors[0])


def _require_open_round(graph: Graph) -> None:
    if not graph.rounds or graph.round < 0:
        raise FigError("本轮尚未在图上开轮")
    if graph.round_end:
        raise FigError(f"第 {graph.round} 轮已结束，不能再写节点")


_ROUND_SEE = re.compile(r"^(?:workspace/)?rounds/(unconstrained-round-\d+)\.md$")
_SUMMARY_SEE = re.compile(
    r"^(?:docs/)?summaries/(unconstrained-(?:worker|round)(?:-rescue)?-\d+)\.md$"
)


def _summary_match(text: str) -> tuple[str, str] | None:
    """Canonical see plus filename when `text` names an unconstrained summary."""
    norm = text.strip().replace("\\", "/").lstrip("./")
    round_hit = _ROUND_SEE.fullmatch(norm)
    if round_hit:
        name = f"{round_hit.group(1)}.md"
        return f"workspace/rounds/{name}", name
    summary_hit = _SUMMARY_SEE.fullmatch(norm)
    if summary_hit:
        name = f"{summary_hit.group(1)}.md"
        return f"docs/summaries/{name}", name
    return None


def summary_file(project_id: int, see: str) -> Path | None:
    matched = _summary_match(see)
    if matched is None:
        return None
    canonical, name = matched
    if canonical.startswith("workspace/rounds/"):
        return workspace_dir(project_id) / "rounds" / name
    return summaries_dir(project_id) / name


def check_see(project_id: int, see: str) -> str:
    text = (see or "").strip().replace("\\", "/")
    if not text:
        return ""
    if any(ch.isspace() for ch in text):
        raise FigError("见= 路径不能含空格")
    if text.startswith("/") or ".." in text.split("/"):
        raise FigError("见= 只能是证据目录内的相对路径，或一份已存在的无约束总结")
    matched = _summary_match(text)
    if matched is not None:
        canonical, name = matched
        path = summary_file(project_id, canonical)
        if path is None or not path.is_file():
            raise FigError(f"见= 指向的总结文档不存在：{canonical}")
        return canonical
    if text.startswith(("workspace/", "docs/", "rounds/", "summaries/")):
        raise FigError(
            "见= 总结文档只能是 workspace/rounds/unconstrained-round-N.md，"
            "或 docs/summaries 下已有的无约束总结"
        )
    root = evidence_dir(project_id).resolve()
    path = (root / text).resolve()
    if path != root and root not in path.parents:
        raise FigError("见= 路径越出证据目录")
    if not path.is_file():
        raise FigError(f"见= 指向的证据文件不存在：{text}")
    return text


def open_round(
    project_id: int,
    round_id: int,
    *,
    request_kind: str | None = None,
    intent_id: str | None = None,
) -> dict:
    """Declare GOAL once, then append ROUND for a newly started unconstrained round."""
    requested = (request_kind or "").strip().lower()
    if requested and requested not in (ROUND_PLAN, ROUND_AUDIT):
        raise FigError("轮次类型只能是 plan 或 audit")
    selected_intent = (intent_id or "").strip().upper()
    if selected_intent and not _INTENT_ID_RE.fullmatch(selected_intent):
        raise FigError("intent_id 必须是 I 开头的意图编号")
    with _lock(project_id):
        graph = read_graph(project_id)
        _require_clean(graph)
        if not graph.goal:
            _commit_unlocked(project_id, f"GOAL @{now_ts()} {clean(GOAL_TEXT)}")
            graph = read_graph(project_id)
            _require_clean(graph)
        if graph.rounds and graph.rounds[-1][0] == int(round_id) and not graph.round_end:
            result = {
                "ok": True,
                "round": int(round_id),
                "reused": True,
                "kind": round_kind(graph),
            }
            if selected_intent:
                result["intent_id"] = selected_intent
            return result
        kind = requested or (ROUND_PLAN if not open_intents(graph) else ROUND_AUDIT)
        note = clean(_snapshot_note(project_id, int(round_id), kind))
        if selected_intent:
            note += f" intent_id={selected_intent}"
        _commit_unlocked(project_id, f"ROUND @{now_ts()} {int(round_id)} {note}")
        result = {"ok": True, "round": int(round_id), "reused": False, "kind": kind}
        if selected_intent:
            result["intent_id"] = selected_intent
        return result


def close_round(project_id: int, note: str = "本轮结束") -> dict:
    """Append END for the current round when that round will not be resumed."""
    with _lock(project_id):
        graph = read_graph(project_id)
        if graph.errors:
            raise FigError(graph.errors[0])
        if not graph.rounds or graph.round_end:
            return {"ok": True, "closed": False}
        text = clean(note) or "本轮结束"
        _commit_unlocked(project_id, f"END @{now_ts()} {graph.round} {text}")
        return {"ok": True, "closed": True, "round": graph.round}


def _intent_sources(sources: list[str]) -> list[str]:
    srcs = []
    for raw in sources:
        for part in str(raw).replace("，", ",").split(","):
            item = part.strip()
            if item:
                srcs.append(item)
    if not srcs:
        raise FigError("意图至少要从一条事实出发")
    return srcs


def add_intent(project_id: int, sources: list[str], text: str, see: str = "") -> dict:
    body = clean(text)
    if not body:
        raise FigError("意图文本为空")
    srcs = _intent_sources(sources)
    seen = check_see(project_id, see)
    with _lock(project_id):
        graph = read_graph(project_id)
        _require_clean(graph)
        _require_open_round(graph)
        if round_kind(graph) != ROUND_PLAN:
            raise FigError("FigIntend 只在规划轮可用。当前是审计轮，请用 FigFact 给已有开放意图写结论。")
        declared = intents_declared_in_round(graph, graph.round)
        if len(declared) >= MAX_NEW_INTENTS_PER_ROUND:
            raise FigError(f"本轮新意图已有 {len(declared)} 条，最多 {MAX_NEW_INTENTS_PER_ROUND} 条")
        if len(open_intents(graph)) >= MAX_OPEN_INTENTS:
            raise FigError(f"开放意图已有 {MAX_OPEN_INTENTS} 条，先结论、合并或剪除再声明")
        iid = next_id(graph.intents, "I")
        line = f"INTENT @{now_ts()} {iid} <- {','.join(srcs)}"
        if seen:
            line += f" 见={seen}"
        line += f" {body}"
        _commit_unlocked(project_id, line)
        return {"ok": True, "id": iid, "sources": srcs, "see": seen, "text": body}


def add_proposed_intent(project_id: int, sources: list[str], text: str, see: str = "") -> dict:
    body = clean(text)
    if not body:
        raise FigError("意图文本为空")
    srcs = _intent_sources(sources)
    seen = check_see(project_id, see)
    with _lock(project_id):
        graph = read_graph(project_id)
        _require_clean(graph)
        _require_open_round(graph)
        if round_kind(graph) != ROUND_AUDIT:
            raise FigError("FigPropose 只在审计轮可用。当前是规划轮，请用 FigIntend 声明开放意图。")
        declared = intents_declared_in_round(graph, graph.round)
        if len(declared) >= MAX_NEW_INTENTS_PER_ROUND:
            raise FigError(f"本轮新意图已有 {len(declared)} 条，最多 {MAX_NEW_INTENTS_PER_ROUND} 条")
        iid = next_id(graph.intents, "I")
        line = f"PROPOSE @{now_ts()} {iid} <- {','.join(srcs)}"
        if seen:
            line += f" 见={seen}"
        line += f" {body}"
        _commit_unlocked(project_id, line)
        return {"ok": True, "id": iid, "sources": srcs, "see": seen, "text": body, "state": "proposed"}


def activate_intent(project_id: int, intent_id: str, note: str = "") -> dict:
    iid = (intent_id or "").strip().upper()
    if not _INTENT_ID_RE.fullmatch(iid):
        raise FigError("intent_id 必须是 I 开头的意图编号")
    body = clean(note)
    with _lock(project_id):
        graph = read_graph(project_id)
        _require_clean(graph)
        _require_open_round(graph)
        if round_kind(graph) != ROUND_PLAN:
            raise FigError("FigActivate 只在规划轮可用。当前是审计轮，请下一轮再激活意图。")
        intent = graph.intents.get(iid)
        if intent is None:
            raise FigError(f"意图 {iid} 不存在")
        if intent["state"] != "proposed":
            raise FigError(f"意图 {iid} 不是待激活状态（{STATE[intent['state']]}）")
        bad = [src for src in intent["src"] if not graph.active(src)]
        if not intent["src"] or bad:
            raise FigError(f"意图 {iid} 的来源事实不存在或已失效：{' '.join(bad) or '（空）'}")
        if len(open_intents(graph)) >= MAX_OPEN_INTENTS:
            raise FigError(f"开放意图已有 {MAX_OPEN_INTENTS} 条，先结论、合并或剪除再激活")
        line = f"ACTIVATE @{now_ts()} {iid}"
        if body:
            line += f" {body}"
        _commit_unlocked(project_id, line)
        return {"ok": True, "id": iid, "state": "open", "note": body}


def add_fact(project_id: int, source: str, text: str, tag: str, see: str = "", vuln: bool = False) -> dict:
    body = clean(text)
    if not body:
        raise FigError("事实文本为空")
    src = (source or "").strip()
    if not src:
        raise FigError("事实缺少来源（G0 或一条开放意图）")
    label = (tag or "").strip()
    if label not in TAGS:
        raise FigError("事实标签只能是 静（静态确认）、动（动态确认）或 负（已排除）")
    if not isinstance(vuln, bool):
        raise FigError("漏洞标记必须是布尔值")
    if vuln and label == "负":
        raise FigError("已排除的事实不能标记为漏洞")
    seen = check_see(project_id, see)
    with _lock(project_id):
        graph = read_graph(project_id)
        _require_clean(graph)
        _require_open_round(graph)
        if round_kind(graph) == ROUND_AUDIT and src == "G0":
            raise FigError("审计轮只能用 FigFact 给已有开放意图写结论，不能从 G0 新增事实")
        intent = graph.intents.get(src)
        if intent is not None and intent["state"] != "open":
            raise FigError(f"事实的来源意图 {src} 不是开放状态（{STATE[intent['state']]}）")
        fid = next_id(graph.facts, "F")
        line = fact_line(now_ts(), fid, src, label, seen, body, vuln)
        _commit_unlocked(project_id, line)
        return {
            "ok": True,
            "id": fid,
            "source": src,
            "tag": label,
            "vuln": vuln,
            "see": seen,
            "text": body,
        }


def refute_fact(project_id: int, fact_id: str, vuln_id: int, reason: str, see: str = "") -> dict:
    """Mark a submitted vulnerability fact as false while keeping it active."""
    fid = (fact_id or "").strip().upper()
    if not _FACT_ID_RE.fullmatch(fid):
        raise FigError("fact_id 必须是 F 开头的事实编号")
    try:
        vid = int(vuln_id)
    except (TypeError, ValueError) as exc:
        raise FigError("vuln_id 必须是正整数") from exc
    if vid <= 0:
        raise FigError("vuln_id 必须是正整数")
    body = clean(reason)
    if not body:
        raise FigError("置伪必须附带原因")
    seen = check_see(project_id, see)
    with _lock(project_id):
        graph = read_graph(project_id)
        _require_clean(graph)
        fact = graph.facts.get(fid)
        if fact is None or fact["state"] != "active":
            raise FigError(f"事实 {fid} 不存在或已失效，无法置伪")
        if fact.get("refuted"):
            if fact["refuted_by_vuln_id"] == vid:
                return {
                    "ok": True,
                    "id": fid,
                    "vuln_id": vid,
                    "already_refuted": True,
                    "tag": "负",
                    "state": "active",
                }
            raise FigError(f"事实 {fid} 已被漏洞 #{fact['refuted_by_vuln_id']} 置伪")
        if not fact.get("vuln"):
            raise FigError(f"事实 {fid} 不是漏洞事实，无法按误报置伪")
        line = f"REFUTE @{now_ts()} {fid} vuln={vid}"
        if seen:
            line += f" 见={seen}"
        line += f" {body}"
        _commit_unlocked(project_id, line)
        return {
            "ok": True,
            "id": fid,
            "vuln_id": vid,
            "already_refuted": False,
            "tag": "负",
            "state": "active",
            "reason": body,
            "see": seen,
        }


def merge_nodes(project_id: int, src: str, dst: str, reason: str = "") -> dict:
    left, right = (src or "").strip(), (dst or "").strip()
    if not left or not right:
        raise FigError("合并需要来源节点和保留节点")
    note = clean(reason) or "合并"
    with _lock(project_id):
        graph = read_graph(project_id)
        _require_clean(graph)
        _require_open_round(graph)
        _commit_unlocked(project_id, f"MERGE @{now_ts()} {left} > {right} {note}")
        return {"ok": True, "src": left, "dst": right, "reason": note}


def prune_node(project_id: int, node_id: str, reason: str = "") -> dict:
    nid = (node_id or "").strip()
    if not nid:
        raise FigError("剪除需要节点编号")
    note = clean(reason) or "剪除"
    with _lock(project_id):
        graph = read_graph(project_id)
        _require_clean(graph)
        _require_open_round(graph)
        _commit_unlocked(project_id, f"PRUNE @{now_ts()} {nid} {note}")
        return {"ok": True, "id": nid, "reason": note}


def format_show(graph: Graph) -> str:
    if graph.errors:
        return "图校验失败：\n" + "\n".join(graph.errors)
    kind = round_kind_label(round_kind(graph))
    lines = [headline(graph)]
    if kind:
        lines.append(f"本轮：{kind}")
    lines.extend(["", "目标", f"G0 {graph.goal or '（未声明）'}", "", "开放意图"])
    opened = open_intents(graph)
    if not opened:
        lines.append("（无）")
    else:
        for it in opened:
            cited = f" 见={it['see']}" if it.get("see") else ""
            lines.append(f"{it['id']} <- {','.join(it['src'])}{cited} {it['text']}")
    lines.extend(["", "待激活意图"])
    proposed = proposed_intents(graph)
    if not proposed:
        lines.append("（无）")
    else:
        for it in proposed:
            cited = f" 见={it['see']}" if it.get("see") else ""
            lines.append(f"{it['id']} <- {','.join(it['src'])}{cited} {it['text']}")
    lines.extend(["", "生长树", *tree_lines(graph)])
    text = "\n".join(lines)
    if len(text) > _SHOW_CHARS:
        return text[:_SHOW_CHARS] + "\n…（图已截断）"
    return text


def format_digest(graph: Graph) -> str:
    if graph.errors or (not graph.goal and not graph.facts and not graph.intents):
        return ""
    kind = round_kind_label(round_kind(graph))
    if kind == "规划轮":
        duty = (
            "本轮是规划轮：用 FigIntend 声明要查的问题，或用 FigActivate 激活一条待激活意图。"
            "没有出发点时先 FigFact，source=G0。"
        )
    elif kind == "审计轮":
        duty = (
            "本轮是审计轮：FigIntend/FigActivate 不可用。用 FigFact 给下面的开放意图写结论；"
            "后续方向用 FigPropose 留待下一规划轮激活。"
        )
    else:
        duty = (
            "开轮先读这张图。没有开放意图时下一轮是规划轮，已有开放意图时是审计轮；"
            "待激活意图只在规划轮用 FigActivate 开放。"
        )
    lines = [
        "## 事实-意图图",
        duty,
        "历史轮次报告和压缩总结默认不注入。只有事实或意图的见=指向总结文档时，系统才读入那一份。",
        f"目标：{graph.goal}",
        headline(graph),
        "开放意图：",
    ]
    opened = open_intents(graph)
    if not opened:
        lines.append("- （无）")
    else:
        for it in opened:
            lines.append(f"- {it['id']} <- {','.join(it['src'])} {it['text']}")
    lines.append("待激活意图：")
    proposed = proposed_intents(graph)
    if not proposed:
        lines.append("- （无）")
    else:
        for it in proposed:
            lines.append(f"- {it['id']} <- {','.join(it['src'])} {it['text']}")
    active = sorted((fact for fact in graph.facts.values() if fact["state"] == "active"), key=lambda fact: fact["id"])
    lines.append("近期事实：")
    recent = [fact for fact in active if fact["tag"] != "负"][-6:]
    if not recent:
        lines.append("- （无）")
    else:
        for fact in recent:
            marker = f" [{VULNERABILITY_TAG}]" if fact.get("vuln") else ""
            lines.append(f"- {fact['id']} [{fact['tag']}]{marker} {fact['text'][:240]}")
    lines.append("负事实（不要重复探索）：")
    negatives = [fact for fact in active if fact["tag"] == "负"][-8:]
    if not negatives:
        lines.append("- （无）")
    else:
        for fact in negatives:
            suffix = f"（已证伪：{fact['refute_reason']}）" if fact.get("refuted") else ""
            lines.append(f"- {fact['id']} {fact['text'][:240]}{suffix}")
    text = "\n".join(lines).strip()
    if len(text) > _DIGEST_CHARS:
        return text[:_DIGEST_CHARS] + "\n…（图摘要已截断，用 FigShow 读全图）"
    return text


def show_text(project_id: int) -> str:
    return format_show(read_graph(project_id))


def is_summary_see(see: str) -> bool:
    return see.startswith("workspace/rounds/") or see.startswith("docs/summaries/")


def summary_citations(project_id: int) -> list[tuple[str, str]]:
    """Active facts and visible open/proposed/done intents whose 见= names a summary."""
    graph = read_graph(project_id)
    if graph.errors:
        return []
    rows: list[tuple[str, str]] = []
    facts = sorted(
        (fact for fact in graph.facts.values() if fact["state"] == "active"),
        key=lambda fact: fact["id"],
    )
    for fact in facts:
        see = str(fact.get("see") or "")
        if is_summary_see(see):
            rows.append((fact["id"], see))
    intents = sorted(
        (it for it in graph.intents.values() if it["state"] in ("open", "proposed", "done")),
        key=lambda it: it["id"],
    )
    for it in intents:
        see = str(it.get("see") or "")
        if is_summary_see(see):
            rows.append((it["id"], see))
    return rows


def digest_text(project_id: int) -> str:
    try:
        return format_digest(read_graph(project_id))
    except OSError:
        return ""


def graph_html(project_id: int) -> str:
    if not log_path(project_id).is_file():
        return EMPTY_HTML
    return html_page(read_graph(project_id), project_id)


def resolve_evidence(project_id: int, rel: str) -> Path:
    text = (rel or "").replace("\\", "/").lstrip("/")
    if not text or ".." in text.split("/"):
        raise FigError("证据路径不合法")
    root = evidence_dir(project_id).resolve()
    path = (root / text).resolve()
    if path != root and root not in path.parents:
        raise FigError("证据路径不合法")
    if not path.is_file():
        raise FileNotFoundError(text)
    return path
