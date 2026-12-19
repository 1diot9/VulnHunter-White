"""Fact-intent tools. Unconstrained worker only; the system owns GOAL / ROUND / END."""

from __future__ import annotations

from typing import Any

from ..fact_intent.store import (
    FigError,
    activate_intent,
    add_fact,
    add_intent,
    add_proposed_intent,
    merge_nodes,
    prune_node,
    show_text,
)
from . import ToolSpec, registry


def _sources(args: dict[str, Any]) -> list[str]:
    raw = args.get("sources")
    if raw is None:
        raw = args.get("from") or args.get("src") or ""
    if isinstance(raw, str):
        return [raw] if raw.strip() else []
    if isinstance(raw, list):
        return [str(item) for item in raw if str(item).strip()]
    return []


def _fail(exc: FigError) -> dict[str, Any]:
    return {"ok": False, "error": exc.message}


def _show(ctx, args: dict[str, Any]) -> dict[str, Any]:
    del args
    return {"ok": True, "graph": show_text(ctx.project_id)}


def _intend(ctx, args: dict[str, Any]) -> dict[str, Any]:
    try:
        result = add_intent(
            ctx.project_id,
            _sources(args),
            str(args.get("text") or args.get("intent") or ""),
            str(args.get("see") or ""),
        )
    except FigError as exc:
        return _fail(exc)
    return {**result, "message": f"已声明 {result['id']}。一条意图只结论一次，用 FigFact 写结果。"}


def _propose(ctx, args: dict[str, Any]) -> dict[str, Any]:
    try:
        result = add_proposed_intent(
            ctx.project_id,
            _sources(args),
            str(args.get("text") or args.get("intent") or ""),
            str(args.get("see") or ""),
        )
    except FigError as exc:
        return _fail(exc)
    return {
        **result,
        "message": f"已提出 {result['id']}（待激活）。下一规划轮用 FigActivate 激活后才能写 FigFact。",
    }


def _activate(ctx, args: dict[str, Any]) -> dict[str, Any]:
    try:
        result = activate_intent(
            ctx.project_id,
            str(args.get("id") or args.get("intent_id") or ""),
            str(args.get("note") or args.get("reason") or ""),
        )
    except FigError as exc:
        return _fail(exc)
    return {**result, "message": f"已激活 {result['id']}，现在可以用 FigFact 写结论。"}


def _fact(ctx, args: dict[str, Any]) -> dict[str, Any]:
    try:
        result = add_fact(
            ctx.project_id,
            str(args.get("source") or args.get("from") or ""),
            str(args.get("text") or args.get("fact") or ""),
            str(args.get("tag") or ""),
            str(args.get("see") or ""),
            args.get("vuln", False),
        )
    except FigError as exc:
        return _fail(exc)
    return {
        **result,
        "message": (
            f"已写入 {result['id']}。猜测和下一步方向另开意图，不要写进事实。"
            "未形成漏洞是正常结论，不要为了凑漏洞继续扩查。"
            "动态确认只在确有动态验证证据时使用；漏洞事实可用 vuln=true 加红框。"
        ),
    }


def _merge(ctx, args: dict[str, Any]) -> dict[str, Any]:
    try:
        result = merge_nodes(
            ctx.project_id,
            str(args.get("src") or ""),
            str(args.get("dst") or ""),
            str(args.get("reason") or ""),
        )
    except FigError as exc:
        return _fail(exc)
    return {**result, "message": f"已把 {result['src']} 并入 {result['dst']}"}


def _prune(ctx, args: dict[str, Any]) -> dict[str, Any]:
    try:
        result = prune_node(
            ctx.project_id,
            str(args.get("id") or args.get("node") or ""),
            str(args.get("reason") or ""),
        )
    except FigError as exc:
        return _fail(exc)
    return {**result, "message": f"已剪除 {result['id']}"}


def register_fact_intent_tools() -> None:
    registry.set_group("挖掘")
    registry.register(
        ToolSpec(
            name="FigShow",
            description=(
                "通读当前项目的事实-意图图：目标、开放意图、待激活意图，以及从 G0 长出的事实/意图树。"
                "无约束扫描每轮开始先读图，再决定续做、激活、合并、剪除或新开意图。"
                "图不是漏洞清单，也不要求每轮都有漏洞。审计轮若形成且满足赏金闸门的漏洞，"
                "可以 SubmitVuln；未形成漏洞则正常写事实/排除并 FinishRound。"
            ),
            parameters={"type": "object", "properties": {}},
            handler=_show,
        )
    )
    registry.register(
        ToolSpec(
            name="FigIntend",
            description=(
                "只在规划轮向事实-意图图追加一条开放意图。审计轮没有这个工具。"
                "sources 是仍然有效的事实编号（如 F001 或 F001,F002）。"
                "text 是一个问题，不是步骤清单。本轮最多新声明 5 条，同时开放最多 8 条。"
                "see 可选。优先引用 workspace/fact-intent/evidence/ 下的证据文件；"
                "旧项目已存在的总结仍可引用，但新轮次不创建压缩总结文档。"
                "不要用 Bash 调用 fig.py。"
            ),
            parameters={
                "type": "object",
                "properties": {
                    "sources": {
                        "type": "array",
                        "items": {"type": "string"},
                        "description": "出发事实编号，例如 [\"F001\", \"F002\"]。也可传逗号分隔的字符串。",
                    },
                    "text": {"type": "string", "description": "要确认的问题，一句话。"},
                    "see": {
                        "type": "string",
                        "description": "可选。证据文件相对路径；旧项目已存在的总结仍可引用，新轮次不创建压缩总结。",
                    },
                },
                "required": ["sources", "text"],
            },
            handler=_intend,
        )
    )
    registry.register(
        ToolSpec(
            name="FigPropose",
            description=(
                "只在审计轮向事实-意图图追加一条待激活意图。它不占开放意图名额，"
                "也不能作为 FigFact 的来源；下一规划轮用 FigActivate 激活后才可审计。"
                "sources 是仍然有效的事实编号（如 F001 或 F001,F002）。text 是一个值得后续审计的问题。"
                "see 可选，用于引用证据文件；旧项目已存在的总结仍可引用，新轮次不创建压缩总结。"
                "不要用 Bash 调用 fig.py。"
            ),
            parameters={
                "type": "object",
                "properties": {
                    "sources": {
                        "type": "array",
                        "items": {"type": "string"},
                        "description": "出发事实编号，例如 [\"F001\", \"F002\"]。也可传逗号分隔的字符串。",
                    },
                    "text": {"type": "string", "description": "要确认的问题，一句话。"},
                    "see": {
                        "type": "string",
                        "description": "可选。证据文件相对路径；旧项目已存在的总结仍可引用，新轮次不创建压缩总结。",
                    },
                },
                "required": ["sources", "text"],
            },
            handler=_propose,
        )
    )
    registry.register(
        ToolSpec(
            name="FigActivate",
            description=(
                "只在规划轮把一条待激活意图重新校验来源后开放。只有 proposed -> open；"
                "重复激活、已剪除或来源事实失效时会拒绝。激活后用 FigFact 写结论。"
            ),
            parameters={
                "type": "object",
                "properties": {
                    "id": {"type": "string", "description": "待激活意图编号，例如 I003。"},
                    "note": {"type": "string", "description": "可选激活说明。"},
                },
                "required": ["id"],
            },
            handler=_activate,
        )
    )
    registry.register(
        ToolSpec(
            name="FigFact",
            description=(
                "向事实-意图图追加一条事实。source 为 G0（起点事实）或一条开放意图；待激活意图不能作为来源。"
                "text 只写一句话结论，详细证据、代码片段和分析外置到证据文件，并用 see 引用；"
                "每轮结束前用 FigMerge/FigPrune 整理图，不要把长证据堆进节点。"
                "一条意图只能产生一条事实。tag 只能是 静（静态确认）、动（动态确认）或 负（明确范围内已排除）。"
                "只有本轮确有动态验证证据时才用 动；仅静态审计或只是准备交给 Reviewer 动态验证时用 静。"
                "vuln 为 true 时给对应漏洞事实加红框；仅用于已经形成且本轮会提交的漏洞结论，不要给候选或排除项加标记。"
                "无约束扫描提交时须把返回的事实编号填入 SubmitVuln.fact_node_id。"
                "静态候选写在正文里（状态=静态候选），不要用其它标签。"
                "see 可选，不含空格。优先填写 workspace/fact-intent/evidence/ 下的证据相对路径；"
                "旧项目已存在的无约束总结仍可引用，但新轮次不创建压缩总结文档。未写入见=的历史总结不会注入。"
                "只写已确认的增量。猜测放到新意图。未形成漏洞时正常写静/负事实，"
                "不要为了凑漏洞继续扩查。"
            ),
            parameters={
                "type": "object",
                "properties": {
                    "source": {"type": "string", "description": "G0 或开放意图编号，例如 I001。"},
                    "text": {
                        "type": "string",
                        "description": "一句话结论；详细证据外置到 see 指向的文件。",
                    },
                    "tag": {"type": "string", "enum": ["静", "动", "负"]},
                    "vuln": {
                        "type": "boolean",
                        "description": "是否为已形成并提交的漏洞事实；true 在图中显示红框。默认 false。",
                    },
                    "see": {
                        "type": "string",
                        "description": "证据相对路径；旧项目已存在的总结仍可引用，新轮次不创建压缩总结。可空。",
                    },
                },
                "required": ["source", "text", "tag"],
            },
            handler=_fact,
        )
    )
    registry.register(
        ToolSpec(
            name="FigMerge",
            description=(
                "追加一条合并：事实并入事实，或开放/待激活意图并入开放/待激活意图。src 失效，dst 保留。"
                "开放意图只能并入开放意图；待激活意图可并入开放或待激活意图。"
                "不改旧行。下游不能并入上游。"
            ),
            parameters={
                "type": "object",
                "properties": {
                    "src": {"type": "string", "description": "被并入、随后失效的节点。"},
                    "dst": {"type": "string", "description": "保留的节点。"},
                    "reason": {"type": "string"},
                },
                "required": ["src", "dst"],
            },
            handler=_merge,
        )
    )
    registry.register(
        ToolSpec(
            name="FigPrune",
            description=(
                "剪除低价值的开放/待激活意图，或已被推翻的事实。负事实不可剪除。"
                "追加事件，不改旧行。"
            ),
            parameters={
                "type": "object",
                "properties": {
                    "id": {"type": "string", "description": "要剪除的 F 或 I 编号。"},
                    "reason": {"type": "string"},
                },
                "required": ["id"],
            },
            handler=_prune,
        )
    )
    registry.set_group("")


register_fact_intent_tools()
