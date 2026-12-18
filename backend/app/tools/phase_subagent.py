"""Sub-agent tool for unconstrained scanning.

Harness shape follows Claude Code's Agent tool: isolated context, a narrower
tool list, no nested agents, synchronous result back to the parent, and a
hard cap of two in flight. The parent owns Fig* / SubmitVuln / FinishRound.
"""

from __future__ import annotations

import threading
import time
from typing import Any

from ..services.live_log import live_log
from ..services.llm_settings import ResolvedLlm, clamp_subagent_max_turns, resolve_llm
from . import ToolContext, ToolSpec, registry

MAX_SUBAGENTS = 2
DEFAULT_SUBAGENT_MAX_TURNS = 16
SUBAGENT_RESULT_CHARS = 12000
SUBAGENT_PROMPT_CHARS = 16000
SUBAGENT_ROLE = "unconstrained_subagent"
SUBAGENT_PHASE = "unconstrained-subagent"
_PARENT_ROLES = frozenset({"unconstrained_worker", "unconstrained-worker"})

_SLOT_LOCK = threading.Lock()
_INFLIGHT: dict[tuple[int, int], int] = {}


def reset_subagent_slots() -> None:
    with _SLOT_LOCK:
        _INFLIGHT.clear()


def _slot_key(ctx: ToolContext) -> tuple[int, int]:
    return (int(ctx.project_id or 0), int(ctx.phase_run_id or 0))


def try_acquire_subagent(ctx: ToolContext) -> bool:
    key = _slot_key(ctx)
    with _SLOT_LOCK:
        current = _INFLIGHT.get(key, 0)
        if current >= MAX_SUBAGENTS:
            return False
        _INFLIGHT[key] = current + 1
        return True


def release_subagent(ctx: ToolContext) -> None:
    key = _slot_key(ctx)
    with _SLOT_LOCK:
        current = _INFLIGHT.get(key, 0) - 1
        if current <= 0:
            _INFLIGHT.pop(key, None)
        else:
            _INFLIGHT[key] = current


def inflight_subagents(ctx: ToolContext) -> int:
    with _SLOT_LOCK:
        return _INFLIGHT.get(_slot_key(ctx), 0)


def load_subagent_settings() -> tuple[str, int]:
    from ..models import AppSettings, SessionLocal

    with SessionLocal() as db:
        row = db.query(AppSettings).first()
        model = (getattr(row, "subagent_model", None) or "").strip() if row else ""
        turns = clamp_subagent_max_turns(
            getattr(row, "subagent_max_turns", None) if row else None,
            default=DEFAULT_SUBAGENT_MAX_TURNS,
        )
    return model, turns


def pin_subagent_model(llm: ResolvedLlm, model: str) -> ResolvedLlm:
    """Prefer ``model`` without letting a project-level pin hide it.

    Empty endpoint models then inherit this name. Endpoints that already
    advertise the same model stay preferred via the pool's prefer_model.
    """
    want = (model or "").strip()
    if not want or want == (llm.model or "").strip():
        return llm
    source = (llm.source or "default").replace("+project", "")
    source = source.rstrip(":") or "default"
    if not (source.startswith("provider:") or source.startswith("default")):
        source = "default"
    return ResolvedLlm(
        base_url=llm.base_url,
        wire_api=llm.wire_api,
        model=want,
        api_key=llm.api_key,
        source=source,
        endpoint_id=llm.endpoint_id,
        default_context_window=llm.default_context_window,
    )


def subagent_system_prompt() -> str:
    return (
        "你是无约束扫描主 Agent 派出的子 Agent，只负责用户消息里的这一次调查。\n"
        "你看不到主 Agent 的对话，也不能再派子 Agent。不要 SubmitVuln，不要改事实-意图图"
        "（不要 FigShow / FigFact / FigIntend / FigMerge / FigPrune），不要 FinishRound，不要 Write。\n"
        "用 Read、Grep、Glob、FindSymbol / FindCallers / FindCallees / TraceCalls、"
        "ListBytecode / DecompileJava 收集证据。Grep 必须缩 root 并带 glob。\n"
        "子 Agent 没有 Shell 和 Write 权限，不要尝试修改仓库文件。\n"
        "调查完成后直接用中文给出最终回复，不要再调用工具。回复包含：结论、证据（仓库内路径:行号）、"
        "排除项、未验证项。证据不足就写未证实，不要编造调用链或行号。"
    )


def subagent_timeout_sec(max_turns: int) -> int:
    return max(120, min(900, int(max_turns) * 45))


def _clip(text: str, limit: int) -> tuple[str, bool]:
    raw = text or ""
    if len(raw) <= limit:
        return raw, False
    return raw[:limit] + "\n…（子 Agent 回复已截断）", True


def _fail(message: str) -> dict[str, Any]:
    return {"ok": False, "error": message, "error_class": "call"}


def execute_subagent(ctx: ToolContext, args: dict[str, Any]) -> dict[str, Any]:
    """Run one isolated child loop and return its final text. Tests may patch this."""
    from ..agent.loop import AgentLoop
    from ..services.paths import workspace_dir

    description = str(args.get("description") or "").strip()[:200]
    prompt = str(args.get("prompt") or "").strip()
    override = str(args.get("model") or "").strip()[:256]
    default_model, max_turns = load_subagent_settings()
    model_name = override or default_model
    parent_llm = ctx.llm or resolve_llm("worker", project_id=ctx.project_id or None)
    llm = pin_subagent_model(parent_llm, model_name)
    user = (
        f"任务：{description}\n\n"
        f"{prompt}\n\n"
        "完成后只回复调查结论。不要改图，不要提交漏洞。"
    )
    run_dir = workspace_dir(ctx.project_id) / "subagent-runs" / f"{int(time.time())}-{threading.get_ident()}"
    live_log.system(
        ctx.project_id,
        f"子 Agent 开始：{description}",
        phase="unconstrained-worker",
        role=SUBAGENT_ROLE,
    )
    loop = AgentLoop(
        project_id=ctx.project_id,
        role=SUBAGENT_ROLE,
        phase=SUBAGENT_PHASE,
        system_prompt=subagent_system_prompt(),
        user_prompt=user,
        phase_run_id=None,
        worker_id=ctx.worker_id,
        cancel_event=ctx.cancel_event,
        pause_event=ctx.pause_event,
        timeout_sec=subagent_timeout_sec(max_turns),
        llm=llm,
        silent=True,
        max_turns=max_turns,
        finish_on_text=True,
        summary_dir=run_dir,
    )
    if model_name:
        loop._sticky_model = model_name
    try:
        result = loop.run()
    except Exception as exc:  # noqa: BLE001
        live_log.system(
            ctx.project_id,
            f"子 Agent 失败：{description}（{exc}）",
            phase="unconstrained-worker",
            role=SUBAGENT_ROLE,
        )
        return {
            "ok": False,
            "error": str(exc),
            "error_class": "local",
            "description": description,
        }
    text, truncated = _clip((result.final_text or result.error or "").strip(), SUBAGENT_RESULT_CHARS)
    turns = int(getattr(loop.watchdog, "turn_count", 0) or 0)
    stop = result.stop_reason or ""
    live_log.system(
        ctx.project_id,
        f"子 Agent 结束：{description}（{stop or 'done'}，{turns} 轮）",
        phase="unconstrained-worker",
        role=SUBAGENT_ROLE,
    )
    ok = bool(result.ok and text and not result.cancelled)
    payload: dict[str, Any] = {
        "ok": ok,
        "description": description,
        "result": text,
        "turns": turns,
        "stop_reason": stop,
        "model": (loop.llm.model or "").strip(),
        "truncated": truncated,
    }
    if not ok:
        payload["error"] = (result.error or "").strip() or "子 Agent 没有返回结论"
        payload["error_class"] = "local" if result.error else "call"
    return payload


def _agent(ctx: ToolContext, args: dict[str, Any]) -> dict[str, Any]:
    role = (ctx.role or "").strip()
    if role not in _PARENT_ROLES:
        return _fail("只有无约束扫描主 Agent 可以派子 Agent")
    description = str(args.get("description") or "").strip()
    prompt = str(args.get("prompt") or "").strip()
    if not description:
        return _fail("description 不能为空")
    if not prompt:
        return _fail("prompt 不能为空")
    if len(prompt) > SUBAGENT_PROMPT_CHARS:
        return _fail(f"prompt 超过 {SUBAGENT_PROMPT_CHARS} 字，请拆成更小的调查")
    if not try_acquire_subagent(ctx):
        return _fail(
            f"同时最多启动 {MAX_SUBAGENTS} 个子 Agent。请先收回已派出的结果，再派下一批。"
        )
    try:
        return execute_subagent(ctx, args)
    finally:
        release_subagent(ctx)


def register_subagent_tools() -> None:
    registry.register(
        ToolSpec(
            name="Agent",
            description=(
                "派出一个隔离上下文的子 Agent，调查一块代码后把结论返回给你。"
                f"同一时刻最多 {MAX_SUBAGENTS} 个，同一条助手消息里可以并列调用以并行执行。"
                "子 Agent 看不到当前对话，也不能再派子 Agent，不能 SubmitVuln，不能改事实-意图图，不能 FinishRound。"
                "prompt 必须自洽：写清路径、要回答的问题和不要做的事。"
                "你负责把返回的证据写入事实-意图图或 SubmitVuln。不要把整轮挖掘都丢给子 Agent。"
                "model 可覆盖设置页的默认子 Agent 模型；留空则用该默认，默认也空则跟随主 Agent。"
            ),
            parameters={
                "type": "object",
                "properties": {
                    "description": {
                        "type": "string",
                        "description": "3 到 8 个词的任务名，写入日志。",
                    },
                    "prompt": {
                        "type": "string",
                        "description": "交给子 Agent 的完整任务。它看不到你的对话历史。",
                    },
                    "model": {
                        "type": "string",
                        "description": "可选。覆盖设置里的默认子 Agent 模型。",
                    },
                },
                "required": ["description", "prompt"],
            },
            handler=_agent,
        )
    )


register_subagent_tools()
