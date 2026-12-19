"""Sub-agent tools for unconstrained scanning.

The parent dispatches isolated read-only children in the background, can steer
them with MessageAgent, and receives completed results on its next model turn.
A hard cap of two children keeps the parent in charge of Fig* / SubmitVuln /
FinishRound while still allowing independent investigations to run in parallel.
"""

from __future__ import annotations

import queue
import threading
import time
import uuid
from dataclasses import dataclass, field, replace
from typing import Any, Callable

from ..services.live_log import live_log
from ..services.llm_settings import (
    DEFAULT_SUBAGENT_MAX_TURNS,
    ResolvedLlm,
    clamp_subagent_max_turns,
    resolve_llm,
)
from . import ToolContext, ToolSpec, registry

MAX_SUBAGENTS = 2
MAX_SUBAGENT_HISTORY = 128
SUBAGENT_RESULT_CHARS = 12000
SUBAGENT_PROMPT_CHARS = 16000
SUBAGENT_MESSAGE_CHARS = 8000
SUBAGENT_ROLE = "unconstrained_subagent"
SUBAGENT_PHASE = "unconstrained-subagent"
_PARENT_ROLES = frozenset({"unconstrained_worker", "unconstrained-worker"})

_SLOT_LOCK = threading.Lock()
_INFLIGHT: dict[tuple[int, int], int] = {}
_SUBAGENT_LOCK = threading.Lock()
_SUBAGENTS: dict[str, "SubAgentHandle"] = {}


@dataclass
class SubAgentHandle:
    agent_id: str
    project_id: int
    phase_run_id: int
    description: str
    mailbox: queue.Queue[str] = field(default_factory=queue.Queue)
    done_event: threading.Event = field(default_factory=threading.Event)
    lock: threading.Lock = field(default_factory=threading.Lock)
    result: dict[str, Any] | None = None
    notified: bool = False
    thread: threading.Thread | None = None

    def message_source(self) -> list[str]:
        messages: list[str] = []
        while True:
            try:
                messages.append(self.mailbox.get_nowait())
            except queue.Empty:
                return messages


def reset_subagent_slots() -> None:
    with _SLOT_LOCK:
        _INFLIGHT.clear()
    with _SUBAGENT_LOCK:
        _SUBAGENTS.clear()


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


def _prune_subagents_locked() -> None:
    while len(_SUBAGENTS) > MAX_SUBAGENT_HISTORY:
        for agent_id, handle in list(_SUBAGENTS.items()):
            if handle.done_event.is_set() and handle.notified:
                _SUBAGENTS.pop(agent_id, None)
                break
        else:
            break


def _register_subagent(handle: SubAgentHandle) -> None:
    with _SUBAGENT_LOCK:
        _SUBAGENTS[handle.agent_id] = handle
        _prune_subagents_locked()


def _find_subagent(ctx: ToolContext, agent_id: str) -> SubAgentHandle | None:
    with _SUBAGENT_LOCK:
        handle = _SUBAGENTS.get(agent_id)
    if handle is None:
        return None
    if handle.project_id != int(ctx.project_id or 0):
        return None
    if handle.phase_run_id != int(ctx.phase_run_id or 0):
        return None
    return handle


def consume_subagent_results(project_id: int, phase_run_id: int | None) -> list[dict[str, Any]]:
    """Claim completed child results for one parent run, once each."""
    key = (int(project_id or 0), int(phase_run_id or 0))
    ready: list[dict[str, Any]] = []
    with _SUBAGENT_LOCK:
        for handle in _SUBAGENTS.values():
            if (handle.project_id, handle.phase_run_id) != key:
                continue
            if handle.notified or not handle.done_event.is_set():
                continue
            handle.notified = True
            payload = dict(handle.result or {})
            payload["agent_id"] = handle.agent_id
            payload["description"] = handle.description
            payload["status"] = "completed" if payload.get("ok") else "failed"
            ready.append(payload)
    return ready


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
    return replace(llm, model=want, source=source)


SUBAGENT_SYSTEM_PROMPT = (
    "你是无约束扫描主 Agent 派出的子 Agent，只负责用户消息里的这一次调查。\n"
    "你看不到主 Agent 的对话，也不能再派子 Agent。不要 SubmitVuln，不要改事实-意图图"
    "（不要 FigShow / FigFact / FigIntend / FigMerge / FigPrune），不要 FinishRound，不要 Write。\n"
    "用 Read、Grep、Glob、FindSymbol / FindCallers / FindCallees / TraceCalls 收集证据。"
    "Grep 必须缩 root 并带 glob；需要定位或反编译 jar/class 时，把类名 / jar 路径交给主 Agent。\n"
    "子 Agent 没有 Shell 和 Write 权限，不要尝试修改仓库文件。\n"
    "主 Agent 可以在你运行期间发来消息。若消息要求你立即返回，请停止扩查，不要再调用工具，"
    "立刻按最终回复格式总结已有结论、证据、排除项和未验证项。\n"
    "调查完成后直接用中文给出最终回复，不要再调用工具。回复包含：结论、证据（仓库内路径:行号）、"
    "排除项、未验证项。证据不足就写未证实，不要编造调用链或行号。"
)


def subagent_system_prompt() -> str:
    from ..prompts import read_override

    overridden = read_override("unconstrained_subagent.md")
    if overridden is not None:
        return overridden
    return SUBAGENT_SYSTEM_PROMPT


def subagent_timeout_sec(max_turns: int) -> int:
    """Wall clock for one child loop. 0 turns has no turn cap and uses the worker-round budget."""
    turns = int(max_turns)
    if turns <= 0:
        from ..config import settings

        return int(settings.timeout_worker_round)
    return max(120, min(900, turns * 45))


def _clip(text: str, limit: int) -> tuple[str, bool]:
    raw = text or ""
    if len(raw) <= limit:
        return raw, False
    return raw[:limit] + "\n…（子 Agent 回复已截断）", True


def _fail(message: str) -> dict[str, Any]:
    return {"ok": False, "error": message, "error_class": "call"}


def execute_subagent(
    ctx: ToolContext,
    args: dict[str, Any],
    *,
    message_source: Callable[[], list[str]] | None = None,
) -> dict[str, Any]:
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
    parent_state = getattr(ctx, "state", None) or {}
    parent_meta = {
        "round_id": parent_state.get("round_id"),
        "round_kind": parent_state.get("unconstrained_round_kind"),
        "thread_id": parent_state.get("unconstrained_thread_id"),
    }
    live_log.system(
        ctx.project_id,
        f"子 Agent 开始：{description}",
        phase="unconstrained-worker",
        role=SUBAGENT_ROLE,
        **parent_meta,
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
        persist_summary=False,
        message_source=message_source,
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
            **parent_meta,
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
        **parent_meta,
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


def _run_subagent(ctx: ToolContext, args: dict[str, Any], handle: SubAgentHandle) -> None:
    try:
        payload = execute_subagent(ctx, args, message_source=handle.message_source)
    except Exception as exc:  # noqa: BLE001
        payload = {
            "ok": False,
            "error": str(exc),
            "error_class": "local",
            "description": handle.description,
        }
    finally:
        with handle.lock:
            handle.result = payload
        handle.done_event.set()
        release_subagent(ctx)


def _parent_role_error(ctx: ToolContext) -> dict[str, Any] | None:
    if (ctx.role or "").strip() in _PARENT_ROLES:
        return None
    return _fail("只有无约束扫描主 Agent 可以派子 Agent 或给子 Agent 发消息")


def _agent(ctx: ToolContext, args: dict[str, Any]) -> dict[str, Any]:
    role_error = _parent_role_error(ctx)
    if role_error:
        return role_error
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

    handle = SubAgentHandle(
        agent_id=uuid.uuid4().hex[:12],
        project_id=int(ctx.project_id or 0),
        phase_run_id=int(ctx.phase_run_id or 0),
        description=description[:200],
    )
    _register_subagent(handle)
    thread = threading.Thread(
        target=_run_subagent,
        args=(ctx, args, handle),
        name=f"vh-subagent-{handle.agent_id}",
        daemon=True,
    )
    handle.thread = thread
    try:
        thread.start()
    except Exception as exc:  # noqa: BLE001
        release_subagent(ctx)
        with _SUBAGENT_LOCK:
            _SUBAGENTS.pop(handle.agent_id, None)
        return _fail(f"子 Agent 启动失败：{exc}")
    return {
        "ok": True,
        "agent_id": handle.agent_id,
        "description": handle.description,
        "status": "running",
    }


def _message_agent(ctx: ToolContext, args: dict[str, Any]) -> dict[str, Any]:
    role_error = _parent_role_error(ctx)
    if role_error:
        return role_error
    agent_id = str(args.get("agent_id") or "").strip()
    message = str(args.get("message") or "").strip()
    if not agent_id:
        return _fail("agent_id 不能为空")
    if not message:
        return _fail("message 不能为空")
    if len(message) > SUBAGENT_MESSAGE_CHARS:
        return _fail(f"message 超过 {SUBAGENT_MESSAGE_CHARS} 字，请缩短引导")
    handle = _find_subagent(ctx, agent_id)
    if handle is None:
        return _fail("找不到该子 Agent，或它不属于当前项目/本轮扫描")
    if handle.done_event.is_set():
        return _fail("该子 Agent 已结束，结果会自动注入主对话")
    handle.mailbox.put(message)
    return {
        "ok": True,
        "agent_id": handle.agent_id,
        "status": "queued",
    }


def register_subagent_tools() -> None:
    registry.set_group("挖掘")
    registry.register(
        ToolSpec(
            name="Agent",
            description=(
                "派出一个隔离上下文的子 Agent，在后台调查一块代码，并立即返回 agent_id。"
                f"同一时刻最多 {MAX_SUBAGENTS} 个，同一条助手消息里可以并列调用以并行执行。"
                "子 Agent 看不到当前对话，也不能再派子 Agent，不能 SubmitVuln，不能改事实-意图图，不能 FinishRound。"
                "prompt 必须自洽：写清路径、要回答的问题和不要做的事。"
                "你可以在子 Agent 运行期间继续自己的工作，用 MessageAgent 发引导或要求它立即返回；"
                "子 Agent 完成后，结果会自动注入你的下一轮对话。"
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
    registry.register(
        ToolSpec(
            name="MessageAgent",
            description=(
                "给正在运行的子 Agent 发消息，消息会在它下一次模型调用前注入。"
                "可以补充引导，也可以要求它停止扩查并立即返回已有结论、证据、排除项和未验证项。"
                "子 Agent 完成后结果会自动注入主对话，不需要等待工具。"
            ),
            parameters={
                "type": "object",
                "properties": {
                    "agent_id": {
                        "type": "string",
                        "description": "Agent 工具返回的子 Agent 标识。",
                    },
                    "message": {
                        "type": "string",
                        "description": "发给子 Agent 的完整消息。",
                    },
                },
                "required": ["agent_id", "message"],
            },
            handler=_message_agent,
        )
    )
    registry.set_group("")


register_subagent_tools()
