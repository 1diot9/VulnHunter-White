"""Chat Completions agent loop with AutoPoc-aligned error handling."""

from __future__ import annotations

import json
import threading
import time
import uuid
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Callable

from sqlalchemy.exc import OperationalError

from ..config import ROOT_DIR, settings
from ..models import PhaseRun, SessionLocal, TokenUsage, utcnow
from ..services.http_client import chat_http_client, chat_http_timeout, conclude_http_timeout
from ..services.live_log import bind_log_metadata, live_log
from ..services.llm_gate import llm_gate, llm_slot, resolve_min_request_interval_sec
from ..services.llm_thread import SlotHandle, llm_thread_limiter
from ..services.llm_settings import (
    ResolvedLlm,
    bind_llm_to_endpoint,
    llm_role_for_agent,
    pool_endpoints_resolved,
    resolve_llm,
)
from ..services.paths import (
    agent_runtime_dir,
    agent_runtime_role,
    agent_runtime_temp_dir,
    cleanup_agent_runtime_round,
)
from ..tools import SHELL_TOOLS, ToolContext, registry, tools_allowed_for_role
from ..tools.common import load_todos
from .checkpoint import LoopCheckpoint, save_checkpoint, save_thread_checkpoint
from .anthropic_compat import (
    anthropic_headers,
    anthropic_message_to_openai,
    anthropic_url,
    build_anthropic_body,
    consume_anthropic_stream,
    is_anthropic_wire,
)
from .llm_compat import (
    param_to_drop,
    prepare_chat_body,
    preserves_assistant_reasoning,
    requires_assistant_reasoning,
    sampling_temperature,
    strip_reasoning_fields,
)
from .responses_compat import (
    build_responses_body,
    consume_responses_stream,
    is_responses_wire,
    looks_like_responses_payload,
    responses_headers,
    responses_to_openai,
    responses_url,
)
from .chat_stream import (
    ChatStreamCancelled,
    ChatStreamProviderError,
    consume_chat_stream,
)
from .compression import (
    attach_todo_list,
    build_compressed_messages,
    clip_messages_for_summary,
    drop_orphan_tool_messages,
    estimate_tokens,
    format_todo_list_block,
    needs_compress,
    write_summary,
)
from .review_wrapup import (
    mark_grace_used,
    note_tool_for_wrapup,
    should_grant_wrapup_grace,
    wrapup_grace_nudge,
)
from .watchdog import (
    AgentWatchdog,
    identical_abort_nudge,
    identical_redirect_nudge,
    identical_tool_nudge,
)
from ..services.conversation_archive import db_phase_to_log_phase
from ..services.conversation_steer import (
    STEER_USER_PREFIX,
    consume_steer_messages,
    register_loop,
    unregister_loop,
)

INTERRUPT_RESUME = (
    "刚才因暂停或进程中断。请从中断处继续完成任务，不要无故重来。"
)
TRANSIENT_RESUME = (
    "上一轮模型请求因网络中断失败，请基于已有工具结果继续，不要从头再分析。"
)
CHAT_WAIT_LOG_AFTER = 20.0
CHAT_WAIT_LOG_EVERY = 30.0


def _tool_call_names(tool_calls: list[Any] | None) -> list[str]:
    names: list[str] = []
    for tc in tool_calls or []:
        if not isinstance(tc, dict):
            continue
        fn = tc.get("function") or {}
        n = str(fn.get("name") or "").strip()
        if n:
            names.append(n)
    return names


@dataclass
class LoopResult:
    ok: bool
    stop_reason: str = ""
    timed_out: bool = False
    cancelled: bool = False
    loop_aborted: bool = False
    rate_limited_exhausted: bool = False
    tokens_input: int = 0
    tokens_output: int = 0
    tokens_cached: int = 0
    tokens_total: int = 0
    state: dict[str, Any] = field(default_factory=dict)
    error: str | None = None
    round_summary: str | None = None
    summary_path: str | None = None
    final_text: str = ""


def _last_assistant_text(messages: list[dict[str, Any]] | None) -> str:
    for message in reversed(messages or []):
        if isinstance(message, dict) and message.get("role") == "assistant":
            text = _content_text(message)
            if text:
                return text
    return ""


def _content_text(message: dict[str, Any]) -> str:
    content = message.get("content")
    if isinstance(content, list):
        parts: list[str] = []
        for part in content:
            if isinstance(part, str):
                parts.append(part)
            elif isinstance(part, dict):
                parts.append(str(part.get("text") or part.get("content") or ""))
        return "\n".join(p for p in parts if p).strip()
    if content is None:
        return ""
    return str(content).strip()


def _sanitize_chat_messages(
    messages: list[dict[str, Any]],
    *,
    model: str | None = None,
    preserve_reasoning: bool | None = None,
) -> list[dict[str, Any]]:
    """Coerce null/missing content to empty string for OpenAI-compatible gateways.

    OpenAI allows assistant ``content=null`` with ``tool_calls``. Qwen/DashScope
    and several compatible gateways reject that as "content field is a required
    field" (HTTP 400). Empty string is accepted by both.

    Kimi K2.5+ / K3 require the complete assistant message (including
    ``reasoning_content``) on later turns; other providers may 400 on that field.
    """
    keep_reasoning = (
        preserves_assistant_reasoning(model)
        if preserve_reasoning is None
        else preserve_reasoning
    )
    out: list[dict[str, Any]] = []
    for m in messages:
        if not isinstance(m, dict):
            continue
        nm = dict(m) if keep_reasoning else strip_reasoning_fields(m)
        if nm.get("content") is None:
            nm["content"] = ""
        out.append(nm)
    return drop_orphan_tool_messages(out)


def _reasoning_text(message: dict[str, Any]) -> str:
    for key in ("reasoning_content", "reasoning", "thinking"):
        val = message.get(key)
        if isinstance(val, str) and val.strip():
            return val.strip()
        if isinstance(val, dict):
            text = str(val.get("content") or val.get("text") or "").strip()
            if text:
                return text
    return ""


def _looks_like_rate_limit(text: str) -> bool:
    t = (text or "").lower()
    if not t:
        return False
    if "too many request" in t:
        return True
    if "rate_limit" in t or "ratelimit" in t:
        return True
    if "rate limit" in t and ("exceed" in t or "429" in t or "error" in t):
        return True
    if "429" in t and ("too many" in t or "rate" in t):
        return True
    return False


def _looks_like_quota_exhausted(text: str) -> bool:
    t = (text or "").lower()
    if not t:
        return False
    if "insufficient_quota" in t or "exceeded your current quota" in t:
        return True
    if "quota" in t and ("exceed" in t or "exhaust" in t or "用尽" in t or "不足" in t):
        return True
    if "余额不足" in (text or "") or "额度用尽" in (text or "") or "欠费" in (text or ""):
        return True
    return False


def _is_rate_limit_response(status_code: int, text: str) -> bool:
    """Only HTTP 429, or other 4xx whose body is clearly a rate-limit error.

    Do not treat 200/5xx bodies that happen to mention 429/rate as限流.
    """
    if status_code == 429:
        return True
    if 400 <= status_code < 500:
        return _looks_like_rate_limit(text) and not _looks_like_quota_exhausted(text)
    return False


def _is_quota_response(status_code: int, text: str) -> bool:
    if status_code == 402:
        return True
    if 400 <= status_code < 500:
        return _looks_like_quota_exhausted(text)
    return False


def _interruptible_sleep(seconds: float, cancel_event: threading.Event | None) -> float:
    end = time.time() + max(0.0, seconds)
    slept = 0.0
    while True:
        if cancel_event is not None and cancel_event.is_set():
            break
        remaining = end - time.time()
        if remaining <= 0:
            break
        wait = min(1.0, remaining)
        time.sleep(wait)
        slept += wait
    return slept


class AgentLoop:
    def __init__(
        self,
        *,
        project_id: int,
        role: str,
        phase: str,
        system_prompt: str,
        user_prompt: str,
        phase_run_id: int | None = None,
        worker_id: str | None = None,
        vuln_id: int | None = None,
        cancel_event: threading.Event | None = None,
        pause_event: threading.Event | None = None,
        timeout_sec: int | None = None,
        context_window: int | None = None,
        stop_when: Callable[[dict[str, Any]], bool] | None = None,
        llm: ResolvedLlm | None = None,
        messages: list[dict[str, Any]] | None = None,
        resumed: bool = False,
        file_path: str | None = None,
        silent: bool = False,
        log_path: Path | str | None = None,
        workspace_root: Path | str | None = None,
        max_turns: int | None = None,
        summary_dir: Path | str | None = None,
        persist_summary: bool = True,
        finish_on_text: bool = False,
        message_source: Callable[[], list[str]] | None = None,
    ) -> None:
        self.project_id = project_id
        self.role = role
        self.phase = phase
        self.runtime_role = agent_runtime_role(role)
        self.runtime_round_id = ""
        self.system_prompt = system_prompt
        self.user_prompt = user_prompt
        self.phase_run_id = phase_run_id
        self.worker_id = worker_id
        self.vuln_id = vuln_id
        self.file_path = file_path
        self.silent = bool(silent)
        self.log_path = Path(log_path) if log_path else None
        self.workspace_root = str(workspace_root) if workspace_root else None
        self.max_turns = int(max_turns) if max_turns else None
        self.summary_dir = Path(summary_dir) if summary_dir else None
        self.persist_summary = bool(persist_summary)
        self.finish_on_text = bool(finish_on_text)
        self.message_source = message_source
        self._live_messages: list[dict[str, Any]] = []
        self.cancel_event = cancel_event or threading.Event()
        self.pause_event = pause_event
        self.timeout_sec = timeout_sec or settings.timeout_worker_round
        self.stop_when = stop_when
        self._llm_injected = llm is not None
        self.llm = llm or resolve_llm(llm_role_for_agent(role), project_id=project_id or None)
        self._default_context_window = (
            context_window or self.llm.default_context_window or settings.default_context_window
        )
        self.context_window = self._default_context_window
        self._slot_handle: SlotHandle | None = None
        self._sticky_endpoint = ""
        self._sticky_model = ""
        self._reasoning_echo_key: tuple[str, str, str] | None = None
        self.state: dict[str, Any] = {}
        self.watchdog = AgentWatchdog(phase=phase, project_id=project_id)
        self._last_prompt_tokens = 0
        self._initial_messages = messages
        self._resumed = resumed
        self._announce_next_chat = bool(resumed)
        self._rate_limit_retries = 0
        self._transient_retries = 0
        self._pace_waited = 0.0
        if self.silent and self.log_path:
            from ..services.cli_tool_index import file_event_log

            self._live = file_event_log(self.log_path)
        else:
            self._live = live_log

    def _endpoint_pool(self) -> str:
        if self.role == "unconstrained_subagent" or self.phase == "unconstrained-subagent":
            return "subagent"
        return "default"

    def _pool_failover_enabled(self) -> bool:
        """Whether this loop should bind/rebind across the settings-page endpoint pool.

        Pipeline passes ``resolve_llm()`` into AgentLoop (``source`` is
        ``provider:…`` / ``default``). That must still follow the pool: disable an
        endpoint, add another, or hit 429, and the session has to switch. Only
        test helpers that inject ``source='test'`` pin URL/key and skip failover.
        """
        if not self._llm_injected:
            return True
        src = (self.llm.source or "").strip()
        return src.startswith("provider:") or src.startswith("default")

    def _recon_mark_leftover_nudge(self) -> str:
        """List still-unmarked paths in this 盖章 batch so the model cannot skip them."""
        if self.phase not in ("recon-mark", "recon_mark"):
            return ""
        paths = [str(p) for p in (self.state.get("mark_paths") or []) if p]
        if not paths:
            return ""
        from ..tools.phase_recon import unmarked_paths

        leftover = unmarked_paths(self.project_id, paths)
        if not leftover:
            return ""
        shown = leftover[:80]
        extra = f"\n（另有 {len(leftover) - 80} 个未列出）" if len(leftover) > 80 else ""
        lines = "\n".join(f"- {p}" for p in shown)
        return (
            f"本批仍有 {len(leftover)} 个未盖章文件，请立刻用 MarkWeight / MarkSource / MarkSkip "
            f"处理（路径必须与下列完全一致，不要改扩展名；仅索引找不到才跳过）：\n{lines}{extra}"
        )

    def _bind_slot_endpoint(self, handle: SlotHandle) -> None:
        """Apply acquired pool endpoint credentials onto self.llm."""
        self._slot_handle = handle
        if not self._pool_failover_enabled():
            return
        if self._llm_injected and not handle.endpoint_id.startswith("ep-"):
            # Test / anonymous override bucket — keep injected ResolvedLlm as-is
            if handle.endpoint_id == "_anon":
                return
        bucket = llm_thread_limiter.get_endpoint(handle.endpoint_id)
        self.context_window = self._default_context_window
        if bucket is None or not bucket.base_url:
            # Fall back to resolved pool entry.
            from ..services.llm_settings import subagent_endpoints_resolved

            resolved = pool_endpoints_resolved()
            if self._endpoint_pool() == "subagent":
                resolved = subagent_endpoints_resolved() + resolved
            for ep in resolved:
                if ep.id == handle.endpoint_id:
                    self.llm = bind_llm_to_endpoint(self.llm, ep)
                    self.context_window = ep.context_window or self._default_context_window
                    self._remember_bound_llm(handle)
                    return
            return
        from ..services.llm_settings import PoolEndpoint

        self.llm = bind_llm_to_endpoint(
            self.llm,
            PoolEndpoint(
                id=handle.endpoint_id,
                base_url=bucket.base_url,
                api_key=bucket.api_key or self.llm.api_key,
                model=bucket.model,
                max_inflight=1,
                wire_api=bucket.wire_api or self.llm.wire_api,
            ),
        )
        self.context_window = bucket.context_window or self._default_context_window
        self._remember_bound_llm(handle)

    def _remember_bound_llm(self, handle: SlotHandle) -> None:
        """Keep this round's model/endpoint so pause/resume and failover stay cache-friendly."""
        self._sticky_endpoint = handle.endpoint_id or self._sticky_endpoint
        model = (self.llm.model or "").strip()
        if model:
            self._sticky_model = model

    def _prefer_model(self) -> str | None:
        if not self._pool_failover_enabled():
            return None
        text = (self._sticky_model or "").strip()
        return text or None

    @classmethod
    def from_checkpoint(
        cls,
        cp: LoopCheckpoint,
        *,
        cancel_event: threading.Event | None = None,
        pause_event: threading.Event | None = None,
        stop_when: Callable[[dict[str, Any]], bool] | None = None,
        context_window: int | None = None,
        timeout_sec: int | None = None,
        llm: ResolvedLlm | None = None,
        resumed: bool = True,
        persist_summary: bool = True,
    ) -> AgentLoop:
        loop = cls(
            project_id=cp.project_id,
            role=cp.role,
            phase=cp.phase,
            system_prompt=cp.system_prompt,
            user_prompt=cp.user_prompt,
            phase_run_id=cp.phase_run_id,
            worker_id=cp.worker_id,
            vuln_id=cp.vuln_id,
            cancel_event=cancel_event,
            pause_event=pause_event,
            timeout_sec=timeout_sec or cp.timeout_sec,
            context_window=context_window,
            stop_when=stop_when,
            llm=llm,
            messages=list(cp.messages),
            resumed=resumed,
            file_path=cp.file_path,
            persist_summary=persist_summary,
        )
        loop.state = dict(cp.state or {})
        loop.watchdog = AgentWatchdog.restore(cp.watchdog)
        if not loop.watchdog.project_id:
            loop.watchdog.project_id = cp.project_id
        loop._last_prompt_tokens = cp.last_prompt_tokens
        loop._rate_limit_retries = cp.rate_limit_retries
        loop._transient_retries = cp.transient_retries
        loop._sticky_endpoint = str(cp.llm_endpoint_id or "").strip()
        loop._sticky_model = str(cp.llm_model or "").strip()
        return loop

    def _cancelled(self) -> bool:
        return self.cancel_event.is_set()

    def _paused(self) -> bool:
        return self.pause_event is not None and self.pause_event.is_set()

    def _phase_run_active(self) -> bool:
        """False if this run was cancelled/finished externally (e.g. heuristic reset)."""
        if not self.phase_run_id:
            return True
        try:
            with SessionLocal() as db:
                pr = db.get(PhaseRun, self.phase_run_id)
                if not pr:
                    return False
                return pr.status in ("running", "paused")
        except Exception:  # noqa: BLE001
            return True

    def _wait_while_paused(self) -> bool:
        if self.pause_event is None:
            return True
        while self.pause_event.is_set():
            if self._cancelled():
                return False
            # Event.wait() returns immediately when already set; sleep until cleared.
            time.sleep(0.05)
        return not self._cancelled()

    def _acquire_llm_slot(self) -> bool:
        prefer = None
        if self._pool_failover_enabled():
            prefer = self._sticky_endpoint or self.llm.endpoint_id or None
        handle = llm_thread_limiter.acquire(
            self.cancel_event,
            project_id=self.project_id,
            phase=self.phase,
            role=self.role,
            prefer_endpoint=prefer,
            prefer_model=self._prefer_model(),
            endpoint_pool=self._endpoint_pool(),
        )
        if handle is None:
            return False
        if self._pool_failover_enabled():
            self._bind_slot_endpoint(handle)
        else:
            self._slot_handle = handle
        return True

    def _ensure_llm_slot(self) -> bool:
        if self._slot_handle is not None:
            return True
        return self._acquire_llm_slot()

    def _release_llm_slot(self, *, log: str = "") -> None:
        handle = self._slot_handle
        if handle is None:
            return
        llm_thread_limiter.release(handle)
        self._slot_handle = None
        if not log:
            return
        try:
            self._live.system(
                self.project_id,
                log,
                phase=self.phase,
                role=self.role,
            )
        except Exception:  # noqa: BLE001
            pass

    def _persist(self, messages: list[dict[str, Any]], *, status: str = "running") -> None:
        if not self.phase_run_id:
            return
        from ..services.decompile_store import app_db_write

        try:
            with app_db_write():
                cp = LoopCheckpoint(
                    project_id=self.project_id,
                    phase_run_id=self.phase_run_id,
                    role=self.role,
                    phase=self.phase,
                    system_prompt=self.system_prompt,
                    user_prompt=self.user_prompt,
                    messages=list(messages),
                    state=dict(self.state),
                    worker_id=self.worker_id,
                    vuln_id=self.vuln_id,
                    file_path=self.file_path,
                    watchdog=self.watchdog.snapshot(),
                    last_prompt_tokens=self._last_prompt_tokens,
                    timeout_sec=self.timeout_sec,
                    rate_limit_retries=self._rate_limit_retries,
                    transient_retries=self._transient_retries,
                    llm_endpoint_id=self._sticky_endpoint,
                    llm_model=self._sticky_model,
                )
                save_checkpoint(cp, status=status)
                thread_id = str(self.state.get("unconstrained_thread_id") or "").strip()
                if thread_id:
                    try:
                        save_thread_checkpoint(cp, thread_id)
                    except Exception as exc:  # noqa: BLE001
                        self._live.error(
                            self.project_id,
                            f"稳定线程检查点保存失败（物理检查点已保存）: {exc}",
                            phase=self.phase,
                            role=self.role,
                        )
        except Exception as e:  # noqa: BLE001
            try:
                self._live.system(
                    self.project_id,
                    f"检查点保存失败（已跳过，本轮继续）: {e}",
                    phase=self.phase,
                    role=self.role,
                )
            except Exception:  # noqa: BLE001
                pass

    def _maybe_grant_review_wrapup_grace(
        self, messages: list[dict[str, Any]], remaining: float
    ) -> bool:
        """One-shot deadline extension when reviewer is wrapping up after verify."""
        if not should_grant_wrapup_grace(
            self.state, phase=self.phase, remaining=remaining
        ):
            return False
        grace = max(1, int(getattr(settings, "timeout_reviewer_wrapup_grace", 600) or 600))
        verified = bool(self.state.get("review_verified"))
        mark_grace_used(self.state)
        nudge = wrapup_grace_nudge(verified=verified, grace_sec=grace)
        messages.append({"role": "user", "content": nudge})
        self._live.system(
            self.project_id,
            f"审核收尾宽限 {grace}s（漏洞已验证或文档收尾中，催立刻 ConfirmVuln）",
            phase=self.phase,
            role=self.role,
        )
        return True

    def run(self) -> LoopResult:
        self.runtime_round_id = ""
        if self.project_id and self.project_id > 0:
            business_round = str(self.state.get("round_id") or "").strip()
            phase_run = str(self.phase_run_id or "").strip()
            invocation = uuid.uuid4().hex[:8]
            if business_round:
                self.runtime_round_id = f"round-{business_round}-run-{phase_run or 'none'}-{invocation}"
            elif phase_run:
                self.runtime_round_id = f"run-{phase_run}-{invocation}"
            else:
                self.runtime_round_id = invocation
            agent_runtime_temp_dir(self.project_id, self.runtime_role, self.runtime_round_id)
        try:
            if not self._acquire_llm_slot():
                result = LoopResult(ok=False, state=self.state)
                result.cancelled = True
                result.stop_reason = "cancelled"
                return result
            try:
                meta: dict[str, Any] = {}
                if self._is_unconstrained():
                    meta = {
                        "round_id": self.state.get("round_id"),
                        "round_kind": self.state.get("unconstrained_round_kind"),
                        "thread_id": self.state.get("unconstrained_thread_id"),
                    }
                with bind_log_metadata(**meta):
                    result = self._run_loop()
                if self.finish_on_text and not (result.final_text or "").strip():
                    result.final_text = _last_assistant_text(self._live_messages)
                return result
            finally:
                self._release_llm_slot()
        finally:
            if self.runtime_round_id:
                try:
                    cleanup_agent_runtime_round(
                        self.project_id,
                        self.runtime_role,
                        self.runtime_round_id,
                    )
                except Exception as exc:  # noqa: BLE001
                    try:
                        self._live.error(
                            self.project_id,
                            f"运行时临时目录清理失败: {exc}",
                            phase=self.phase,
                            role=self.role,
                        )
                    except Exception:  # noqa: BLE001
                        pass

    def _run_loop(self) -> LoopResult:
        if not self.silent:
            register_loop(self)
        try:
            return self._run_loop_inner()
        except OperationalError as e:
            if "locked" not in str(e).lower() and "busy" not in str(e).lower():
                raise
            try:
                self._live.system(
                    self.project_id,
                    "数据库忙，本轮保留检查点稍后继续",
                    phase=self.phase,
                    role=self.role,
                )
            except Exception:  # noqa: BLE001
                pass
            result = LoopResult(ok=False, state=self.state)
            result.cancelled = True
            result.error = str(e)
            result.stop_reason = "db_locked"
            return result
        finally:
            if not self.silent:
                unregister_loop(self)

    def _code_intel_prompt_block(self) -> str:
        query_tools = {"FindSymbol", "FindCallers", "FindCallees", "TraceCalls"}
        if not query_tools.intersection(tools_allowed_for_role(self.role)):
            return ""
        from ..code_intelligence.service import index_ready

        if index_ready(self.project_id):
            return ""
        return (
            "【代码库】\n"
            "本项目未启用代码库或 CodeGraph 尚未就绪，禁止调用 "
            "FindSymbol / FindCallers / FindCallees / TraceCalls；"
            "请使用 Read / Grep 核对源码与调用关系。"
        )

    def _runtime_prompt_block(self) -> str:
        if not self.runtime_round_id:
            return ""
        temp = agent_runtime_temp_dir(self.project_id, self.runtime_role, self.runtime_round_id)
        workdir = agent_runtime_dir(self.project_id, self.runtime_role, kind="workdir")
        block = (
            "【运行时目录】\n"
            f"当前角色：{self.runtime_role}\n"
            f"当前阶段：{self.phase}\n"
            f"本轮临时目录：{temp.as_posix()}\n"
            f"角色持久工作目录：{workdir.as_posix()}\n"
            "临时文件只写 temp，轮末自动清理；需要跨轮保留的角色私有文件写 workdir。"
            "不要删除 runtime 根目录或其他角色目录，也不要把临时路径写入持久报告。"
        )
        if SHELL_TOOLS.intersection(tools_allowed_for_role(self.role)):
            cfr = (ROOT_DIR / "tools" / "cfr" / "cfr-0.152.jar").as_posix()
            block += (
                "\n\n【Java 字节码查看（Shell）】\n"
                "按需定位：用 Glob/find 根据依赖或类名找 jar，用 jar tf / unzip -l 查看类清单；不要全量扫描 src。\n"
                "业务/第三方结合 Manifest、META-INF/maven 元数据、包名和源码引用判断，不按 jar 名硬判。\n"
                "优先按类或包缩小范围，不要默认整包反编译。\n"
                "字节码：javap -classpath <jar绝对路径> -c -p -v -s <完整类名>\n"
                "源码：先用 jar xf 把单个 .class 解到本轮 temp，再执行：\n"
                f"java -jar {cfr} <class绝对路径> --outputdir <temp>/cfr --silent true\n"
                "也可用 unzip -p 提取单个 class；所有中间文件只写本轮 temp。"
            )
        return block

    def _inject_runtime_prompt(self, messages: list[dict[str, Any]]) -> None:
        block = "\n\n".join(
            part for part in (self._runtime_prompt_block(), self._code_intel_prompt_block()) if part
        )
        for message in messages:
            if message.get("role") == "system":
                content = str(message.get("content") or "")
                markers = [marker for marker in ("【运行时目录】", "【代码库】") if marker in content]
                if markers:
                    content = content[: min(content.index(marker) for marker in markers)].rstrip()
                if block:
                    content = f"{content}\n\n{block}"
                message["content"] = content
                return
        if block:
            messages.insert(0, {"role": "system", "content": block})

    def _run_loop_inner(self) -> LoopResult:
        deadline = time.time() + max(60, self.timeout_sec)
        if self._initial_messages:
            messages: list[dict[str, Any]] = drop_orphan_tool_messages(self._initial_messages)
        else:
            messages = [
                {"role": "system", "content": self.system_prompt},
                {"role": "user", "content": self.user_prompt},
            ]
        self._inject_runtime_prompt(messages)
        self._live_messages = messages
        if self._resumed:
            last = messages[-1] if messages else {}
            if last.get("role") != "user" or last.get("content") != INTERRUPT_RESUME:
                messages.append({"role": "user", "content": INTERRUPT_RESUME})
            self._resumed = False
        result = LoopResult(ok=False, state=self.state)
        self._persist(messages)

        while True:
            if self._cancelled():
                result.cancelled = True
                result.stop_reason = "cancelled"
                return result
            if self._paused():
                self._persist(messages, status="paused")
                paused_at = time.time()
                self._release_llm_slot(
                    log="已暂停，已释放 LLM 线程名额，续跑后重新排队",
                )
                if not self._wait_while_paused():
                    result.cancelled = True
                    result.stop_reason = "cancelled"
                    return result
                if not self._phase_run_active():
                    result.cancelled = True
                    result.stop_reason = "cancelled"
                    return result
                deadline += time.time() - paused_at
                self._persist(messages, status="running")
                if not self._acquire_llm_slot():
                    result.cancelled = True
                    result.stop_reason = "cancelled"
                    return result
                continue
            if not self._ensure_llm_slot():
                result.cancelled = True
                result.stop_reason = "cancelled"
                return result
            if self._enforce_token_budget():
                continue
            remaining = deadline - time.time()
            if self._maybe_grant_review_wrapup_grace(messages, remaining):
                grace = max(
                    1, int(getattr(settings, "timeout_reviewer_wrapup_grace", 600) or 600)
                )
                deadline += grace
                remaining = deadline - time.time()
                self._persist(messages)
                continue
            if remaining <= 0:
                result.timed_out = True
                result.stop_reason = "timeout"
                self._rescue_conclude(messages)
                return result

            self._compress_if_needed(messages, self._openai_tools())

            tools = self._openai_tools()
            self._maybe_inject_todolist(messages)
            self._maybe_inject_steer(messages)
            self._maybe_inject_agent_messages(messages)
            self._maybe_inject_subagent_results(messages)

            self._pace_waited = 0.0
            try:
                resp, usage, retry_after = self._chat(messages, tools, remaining)
            except AuthError as e:
                eid = self.llm.endpoint_id or (self._slot_handle.endpoint_id if self._slot_handle else "")
                llm_gate.note_error(eid, "auth", message=str(e))
                # Try another endpoint before giving up
                if self._slot_handle is not None and self._pool_failover_enabled():
                    rebound = llm_thread_limiter.rebind(
                        self._slot_handle,
                        cancel_event=self.cancel_event,
                        project_id=self.project_id,
                        phase=self.phase,
                        role=self.role,
                        reason="401 密钥无效",
                        prefer_model=self._prefer_model(),
                        endpoint_pool=self._endpoint_pool(),
                    )
                    if rebound is not None and rebound.endpoint_id != self._slot_handle.endpoint_id:
                        self._bind_slot_endpoint(rebound)
                        self._live.system(
                            self.project_id,
                            f"端点密钥无效，已切换到 {rebound.endpoint_id}",
                            phase=self.phase,
                            role=self.role,
                        )
                        self._persist(messages)
                        continue
                result.error = str(e)
                result.stop_reason = "auth_error"
                self._live.error(self.project_id, str(e), phase=self.phase)
                self._persist(messages, status="paused")
                return result
            except RateLimitError as e:
                eid = self.llm.endpoint_id or (self._slot_handle.endpoint_id if self._slot_handle else "")
                kind = "quota" if getattr(e, "quota", False) else "rate_limit"
                llm_gate.note_error(
                    eid,
                    kind,
                    retry_after=e.retry_after,
                    message=str(e),
                )
                if self._rate_limit_retries >= settings.rate_limit_max_retries:
                    result.rate_limited_exhausted = True
                    result.error = str(e)
                    result.stop_reason = "rate_limit_exhausted"
                    self._rescue_conclude(messages)
                    return result
                self._rate_limit_retries += 1
                # Prefer immediate failover to another healthy endpoint
                if self._slot_handle is not None and self._pool_failover_enabled():
                    rebound = llm_thread_limiter.rebind(
                        self._slot_handle,
                        cancel_event=self.cancel_event,
                        project_id=self.project_id,
                        phase=self.phase,
                        role=self.role,
                        reason="额度用尽" if kind == "quota" else "429 限流",
                        prefer_model=self._prefer_model(),
                        endpoint_pool=self._endpoint_pool(),
                    )
                    if rebound is not None:
                        if rebound.endpoint_id != eid:
                            self._bind_slot_endpoint(rebound)
                        self._persist(messages)
                        continue
                sleep_sec = e.retry_after or settings.rate_limit_sleep_sec
                if kind == "quota":
                    sleep_sec = min(float(sleep_sec), 60.0)
                self._live.system(
                    self.project_id,
                    f"检测到 API {'额度' if kind == 'quota' else '429'}，休眠 {sleep_sec:.0f}s 后继续"
                    f"（{self._rate_limit_retries}/{settings.rate_limit_max_retries}）",
                    phase=self.phase,
                )
                slept = _interruptible_sleep(float(sleep_sec), self.cancel_event)
                deadline += slept
                self._persist(messages)
                continue
            except TransientError as e:
                if self._transient_retries >= settings.request_backoff_retries:
                    result.error = str(e)
                    result.stop_reason = "transient_error"
                    self._live.error(self.project_id, str(e), phase=self.phase)
                    self._rescue_conclude(messages)
                    return result
                self._transient_retries += 1
                self._live.system(
                    self.project_id,
                    (
                        f"模型请求中断，保留上下文继续"
                        f"（{self._transient_retries}/{settings.request_backoff_retries}）: {e}"
                    ),
                    phase=self.phase,
                    role=self.role,
                )
                last = messages[-1] if messages else {}
                if last.get("role") != "user" or last.get("content") != TRANSIENT_RESUME:
                    messages.append({"role": "user", "content": TRANSIENT_RESUME})
                self._persist(messages)
                continue
            finally:
                deadline += float(self._pace_waited or 0.0)

            self._transient_retries = 0
            self._accumulate_tokens(result, usage)
            self._enforce_token_budget()
            self._last_prompt_tokens = usage.get("prompt_tokens", 0)
            self._live.tokens(
                self.project_id,
                input_tokens=usage.get("prompt_tokens", 0),
                output_tokens=usage.get("completion_tokens", 0),
                cached=usage.get("cached_tokens", 0),
                total=usage.get("total_tokens", 0),
                cost_usd=self._usage_cost_usd(usage),
                phase=self.phase,
                role=self.role,
            )

            choice = (resp.get("choices") or [None])[0]
            if not choice:
                self._live.system(self.project_id, "空 choices，重试一次", phase=self.phase)
                messages.append({"role": "user", "content": "上一轮模型返回空 choices，请继续任务。"})
                self._persist(messages)
                continue

            message = choice.get("message") or {}
            content = _content_text(message)
            reasoning = _reasoning_text(message)
            tool_calls = message.get("tool_calls") or []
            tool_names = _tool_call_names(tool_calls)
            if reasoning:
                self._live.reasoning(self.project_id, reasoning, phase=self.phase, role=self.role)
            if content:
                self._live.agent(self.project_id, content, phase=self.phase, role=self.role)
            if tool_names:
                self._live.agent(
                    self.project_id,
                    "调用工具: " + ", ".join(tool_names),
                    phase=self.phase,
                    role=self.role,
                )
            assistant_msg: dict[str, Any] = {"role": "assistant", "content": content}
            if tool_calls:
                assistant_msg["tool_calls"] = tool_calls
            if reasoning:
                assistant_msg["reasoning_content"] = reasoning
            messages.append(assistant_msg)
            self._persist(messages)
            persist_nudge = self.watchdog.note_turn(tool_names)

            if not tool_calls:
                if self.finish_on_text and content:
                    result.ok = True
                    result.stop_reason = "subagent_done"
                    result.final_text = content
                    result.state = self.state
                    return result
                if self.stop_when and self.stop_when(self.state):
                    result.ok = True
                    result.stop_reason = "stop_when"
                    return result
                leftover = self._recon_mark_leftover_nudge()
                nudge, kind = self.watchdog.nudge_for_text_turn()
                if leftover:
                    nudge = f"{leftover}\n\n{nudge}"
                self._live.system(
                    self.project_id,
                    leftover.split("\n", 1)[0] if leftover else self.watchdog.text_turn_log(kind),
                    phase=self.phase,
                    role=self.role,
                )
                if persist_nudge:
                    nudge = f"{nudge}\n\n{persist_nudge}"
                    self._live.system(
                        self.project_id,
                        self.watchdog.persist_nudge_log(),
                        phase=self.phase,
                        role=self.role,
                    )
                messages.append({"role": "user", "content": nudge})
                self._persist(messages)
                continue

            parsed_calls = []
            parse_failed = False
            for tc in tool_calls:
                fn = tc.get("function") or {}
                name = fn.get("name") or ""
                raw_args = fn.get("arguments") or "{}"
                try:
                    args = json.loads(raw_args) if isinstance(raw_args, str) else (raw_args or {})
                except json.JSONDecodeError:
                    parse_failed = True
                    args = {}
                    tool_result = {"ok": False, "error": "tool arguments JSON 无效"}
                    self._live.cmd(
                        self.project_id,
                        f"{name} {raw_args}",
                        output="tool arguments JSON 无效",
                        exit_code=1,
                        phase=self.phase,
                        tool=name or None,
                        role=self.role,
                    )
                    messages.append(
                        {
                            "role": "tool",
                            "tool_call_id": tc.get("id") or name,
                            "content": json.dumps(tool_result, ensure_ascii=False),
                        }
                    )
                    self._persist(messages)
                    continue
                parsed_calls.append({"name": name, "arguments": args, "id": tc.get("id")})

            loop_reason = self.watchdog.observe_tools(parsed_calls)
            if loop_reason:
                tool_name = (loop_reason.split(":")[-1] or "").strip() or (
                    parsed_calls[0]["name"] if parsed_calls else "unknown"
                )
                err_text = identical_tool_nudge(tool_name, self.watchdog.max_same_tool_calls)
                hit = self.watchdog.identical_threshold_hits
                max_hits = self.watchdog.max_identical_threshold_hits
                aborting = self.watchdog.identical_loop_exhausted()
                self._live.system(
                    self.project_id,
                    (
                        f"看门狗终止：{loop_reason}，本轮已 {hit} 次触达阈值，结束本轮"
                        if aborting
                        else (
                            f"看门狗导向：{loop_reason}（本轮第 {hit}/{max_hits} 次），"
                            "已重置拦截窗口"
                        )
                    ),
                    phase=self.phase,
                    role=self.role,
                )
                tool_result = {"ok": False, "error": err_text}
                for call in parsed_calls:
                    self._live.cmd(
                        self.project_id,
                        f"{call['name']} {json.dumps(call.get('arguments') or {}, ensure_ascii=False)}",
                        output=err_text,
                        exit_code=1,
                        phase=self.phase,
                        tool=call["name"] or None,
                        role=self.role,
                    )
                    messages.append(
                        {
                            "role": "tool",
                            "tool_call_id": call.get("id") or call["name"],
                            "content": json.dumps(tool_result, ensure_ascii=False),
                        }
                    )
                if aborting:
                    abort_text = identical_abort_nudge(tool_name, hit)
                    messages.append({"role": "user", "content": abort_text})
                    self._persist(messages)
                    result.ok = False
                    result.loop_aborted = True
                    result.stop_reason = "identical_tool_loop"
                    result.error = abort_text
                    self._rescue_conclude(messages)
                    return result
                redirect = identical_redirect_nudge(tool_name, hit, max_hits)
                if persist_nudge:
                    self._live.system(
                        self.project_id,
                        self.watchdog.persist_nudge_log(),
                        phase=self.phase,
                        role=self.role,
                    )
                    redirect = f"{redirect}\n\n{persist_nudge}"
                self.watchdog.note_tool_results(failed=True)
                messages.append({"role": "user", "content": redirect})
                self._persist(messages)
                continue

            # Agent calls in one turn run together, at most two. Other tools stay serial.
            any_failed = parse_failed
            ctx = ToolContext(
                project_id=self.project_id,
                role=self.role,
                phase=self.phase,
                phase_run_id=self.phase_run_id,
                worker_id=self.worker_id,
                vuln_id=self.vuln_id,
                file_path=self.file_path,
                workspace_root=self.workspace_root,
                silent=self.silent,
                log_path=str(self.log_path) if self.log_path else None,
                cancel_requested=self._cancelled,
                cancel_event=self.cancel_event,
                pause_event=self.pause_event,
                state=self.state,
                llm=self.llm,
                runtime_role=self.runtime_role,
                runtime_round_id=self.runtime_round_id,
            )
            runcode_park = False

            def _consume(call: dict[str, Any], tr: dict[str, Any]) -> str | None:
                nonlocal any_failed, runcode_park
                if ctx.state.get("awaiting_user") and call["name"] == "AskUser":
                    self._persist(messages, status="awaiting_user")
                    self._live.system(
                        self.project_id,
                        f"等待用户确认 vuln={self.vuln_id}",
                        phase=self.phase,
                        role=self.role,
                    )
                    result.ok = True
                    result.stop_reason = "awaiting_user"
                    result.state = self.state
                    return "awaiting_user"
                if self.phase == "reviewer":
                    note_tool_for_wrapup(
                        self.state,
                        name=call["name"],
                        arguments=call.get("arguments") or {},
                        result=tr if isinstance(tr, dict) else {},
                        vuln_id=self.vuln_id,
                    )
                if self.phase == "reviewer" and call["name"] == "RunCode" and isinstance(tr, dict):
                    from ..services.runcode_feedback import note_runcode_result

                    if note_runcode_result(
                        self.state,
                        tr,
                        threshold=int(getattr(settings, "runcode_fail_ask_after", 3) or 3),
                    ):
                        runcode_park = True
                if isinstance(tr, dict) and tr.get("ok") is False:
                    any_failed = True
                messages.append(
                    {
                        "role": "tool",
                        "tool_call_id": call.get("id") or call["name"],
                        "content": json.dumps(tr, ensure_ascii=False),
                    }
                )
                return None

            call_index = 0
            while call_index < len(parsed_calls):
                if self._cancelled():
                    result.cancelled = True
                    result.stop_reason = "cancelled"
                    return result
                if parsed_calls[call_index]["name"] != "Agent":
                    call = parsed_calls[call_index]
                    tr = registry.dispatch(ctx, call["name"], call["arguments"])
                    if _consume(call, tr) == "awaiting_user":
                        return result
                    call_index += 1
                    continue
                batch: list[dict[str, Any]] = []
                while (
                    call_index < len(parsed_calls)
                    and parsed_calls[call_index]["name"] == "Agent"
                    and len(batch) < 2
                ):
                    batch.append(parsed_calls[call_index])
                    call_index += 1
                extras: list[dict[str, Any]] = []
                while call_index < len(parsed_calls) and parsed_calls[call_index]["name"] == "Agent":
                    extras.append(parsed_calls[call_index])
                    call_index += 1
                for call, tr in zip(batch, self._dispatch_subagents(ctx, batch)):
                    if _consume(call, tr) == "awaiting_user":
                        return result
                overflow = {
                    "ok": False,
                    "error": "同时最多启动 2 个子 Agent。请先收回已派出的结果，再派下一批。",
                    "error_class": "call",
                }
                for call in extras:
                    if _consume(call, overflow) == "awaiting_user":
                        return result
            self._persist(messages)
            self.watchdog.note_tool_results(failed=any_failed)
            if runcode_park:
                parked = self._park_runcode_ask(messages)
                if parked is not None:
                    return parked

            if self.stop_when and self.stop_when(self.state):
                result.ok = True
                result.stop_reason = "stop_when"
                result.state = self.state
                if self.state.get("round_finished") and self.phase in (
                    "worker",
                    "unconstrained-worker",
                ):
                    path, summary = self._conclude_round(messages)
                    result.summary_path = path
                    result.round_summary = summary
                    result.stop_reason = "round_finished"
                return result

            leftover = self._recon_mark_leftover_nudge()
            if leftover:
                self._live.system(
                    self.project_id,
                    leftover.split("\n", 1)[0],
                    phase=self.phase,
                    role=self.role,
                )
                messages.append({"role": "user", "content": leftover})
                self._persist(messages)

            # Terminal tool flags
            if self.state.get("recon_finished") or self.state.get("audit_finished") or self.state.get("review_done") or self.state.get("fix_finished") or self.state.get("round_finished") or self.state.get("index_done"):
                # round_finished alone shouldn't end entire worker process — scheduler decides
                if self.state.get("round_finished") and self.phase in (
                    "worker",
                    "unconstrained-worker",
                ):
                    result.ok = True
                    result.stop_reason = "round_finished"
                    path, summary = self._conclude_round(messages)
                    result.summary_path = path
                    result.round_summary = summary
                    return result
                if self.state.get("recon_finished") or self.state.get("audit_finished") or self.state.get("review_done") or self.state.get("fix_finished") or self.state.get("index_done"):
                    result.ok = True
                    result.stop_reason = "phase_tool_finished"
                    return result

            if persist_nudge:
                self._live.system(
                    self.project_id,
                    self.watchdog.persist_nudge_log(),
                    phase=self.phase,
                    role=self.role,
                )
                messages.append({"role": "user", "content": persist_nudge})
                self._persist(messages)

            if self.max_turns:
                self.state["index_rounds"] = self.watchdog.turn_count
                left = self.max_turns - self.watchdog.turn_count
                if self.watchdog.turn_count >= self.max_turns:
                    if self.stop_when and self.stop_when(self.state):
                        result.ok = True
                        result.stop_reason = "stop_when"
                        result.state = self.state
                        return result
                    result.ok = False
                    result.stop_reason = "max_turns"
                    result.error = f"超过 {self.max_turns} 轮仍未完成"
                    result.state = self.state
                    self._rescue_conclude(messages)
                    conclude = (self.summary_dir / "conclude.md") if self.summary_dir else None
                    if conclude and conclude.is_file():
                        result.summary_path = str(conclude)
                        result.round_summary = conclude.read_text(encoding="utf-8", errors="replace")
                    return result
                if left in (5, 1):
                    if self.finish_on_text:
                        warn = f"还剩 {left} 轮。请停止扩查，把已有证据写成最终结论。"
                    elif self.phase in ("reviewer-lab", "reviewer_lab"):
                        warn = (
                            f"还剩 {left} 轮。若靶场仍不可用，FinishLab(skipped=true, reason=...)；"
                            "否则 FinishLab() 结束搭建。"
                        )
                    else:
                        warn = (
                            f"还剩 {left} 轮，请立刻 FinishIndex(description=..., entry=...)。"
                            "超时将 conclude 并落盘失败原因。"
                        )
                    self._live.system(self.project_id, warn, phase=self.phase, role=self.role)
                    messages.append({"role": "user", "content": warn})
                    self._persist(messages)

    def _dispatch_subagents(self, ctx: ToolContext, calls: list[dict[str, Any]]) -> list[dict[str, Any]]:
        """Start up to two background children without blocking the parent turn."""
        results = [registry.dispatch(ctx, call["name"], call["arguments"]) for call in calls]
        if any(isinstance(item, dict) and item.get("status") == "running" for item in results):
            self._release_llm_slot(log="已派出子 Agent，暂时释放 LLM 名额供子 Agent 运行")
        return results

    def _chat_endpoint_label(self) -> str:
        eid = self.llm.endpoint_id or (
            self._slot_handle.endpoint_id if self._slot_handle else ""
        )
        return eid or "default"

    def _rebuild_chat_request(
        self,
        messages: list[dict[str, Any]],
        tools: list[dict[str, Any]],
        *,
        preserve_reasoning: bool | None = None,
    ) -> tuple[bool, str, dict[str, str], dict[str, Any], Any]:
        messages = _sanitize_chat_messages(
            messages,
            model=self.llm.model,
            preserve_reasoning=preserve_reasoning,
        )
        anthropic = is_anthropic_wire(self.llm.wire_api)
        if anthropic:
            url = anthropic_url(self.llm.base_url)
            headers = anthropic_headers(self.llm.api_key)
            body = build_anthropic_body(
                model=self.llm.model,
                messages=messages,
                tools=tools,
                stream=True,
                temperature=sampling_temperature(self.llm.model, settings.temperature),
            )
            return True, url, headers, body, consume_anthropic_stream
        if is_responses_wire(self.llm.wire_api):
            url = responses_url(self.llm.base_url)
            headers = responses_headers(self.llm.api_key)
            body = build_responses_body(
                model=self.llm.model,
                messages=messages,
                tools=tools,
                stream=True,
                temperature=sampling_temperature(self.llm.model, settings.temperature),
            )
            return False, url, headers, body, consume_responses_stream
        url = self.llm.base_url.rstrip("/") + "/chat/completions"
        headers = {
            "Authorization": f"Bearer {self.llm.api_key}",
            "Content-Type": "application/json",
        }
        body = {
            "model": self.llm.model,
            "messages": messages,
            "tools": tools,
            "tool_choice": "auto",
            "stream": True,
            "stream_options": {"include_usage": True},
        }
        prepare_chat_body(body, self.llm.model, temperature=settings.temperature)
        return False, url, headers, body, consume_chat_stream

    def _try_rebind_endpoint(self, reason: str) -> bool:
        """Cool current endpoint already noted; switch slot to another if possible."""
        if self._slot_handle is None or not self._pool_failover_enabled():
            return False
        old_id = self._slot_handle.endpoint_id
        rebound = llm_thread_limiter.rebind(
            self._slot_handle,
            cancel_event=self.cancel_event,
            project_id=self.project_id,
            phase=self.phase,
            role=self.role,
            reason=reason,
            prefer_model=self._prefer_model(),
            endpoint_pool=self._endpoint_pool(),
        )
        if rebound is None:
            return False
        if rebound.endpoint_id != old_id:
            self._bind_slot_endpoint(rebound)
        # Same endpoint after cooldown wait: still retry the request
        return True

    def _chat(
        self,
        messages: list[dict[str, Any]],
        tools: list[dict[str, Any]],
        remaining: float,
    ) -> tuple[dict[str, Any], dict[str, int], float | None]:
        last_err: Exception | None = None
        self._pace_waited = 0.0
        est_tokens = estimate_tokens(messages, tools)
        checked_window = self.context_window
        # Allow extra attempts when failing over across endpoints.
        pool_size = len(pool_endpoints_resolved())
        if self._endpoint_pool() == "subagent":
            from ..services.llm_settings import subagent_endpoints_resolved

            pool_size += len(subagent_endpoints_resolved())
        max_attempts = max(
            settings.request_backoff_retries,
            settings.request_backoff_retries + max(0, pool_size - 1),
        )
        for attempt in range(max_attempts):
            if self._cancelled():
                raise TransientError("cancelled")
            if (
                self._pool_failover_enabled()
                and self._slot_handle is not None
                and llm_thread_limiter.get_endpoint(self._slot_handle.endpoint_id) is None
            ):
                if self._try_rebind_endpoint("当前端点已禁用或已移出模型商池"):
                    continue
            if self.context_window < checked_window:
                self._compress_if_needed(messages, tools)
                est_tokens = estimate_tokens(messages, tools)
            checked_window = self.context_window
            eid = self._chat_endpoint_label()
            reasoning_echo_key = (eid, self.llm.model, self.llm.wire_api)
            force_reasoning = self._reasoning_echo_key == reasoning_echo_key
            _anthropic, url, headers, body, consume = self._rebuild_chat_request(
                messages,
                tools,
                preserve_reasoning=True if force_reasoning else None,
            )
            for drop_key in list(self.state.get("_chat_drop_keys") or []):
                body.pop(drop_key, None)
            try:
                timeout = chat_http_timeout(remaining, est_tokens)
                cd = llm_gate.cooldown_remaining(eid)
                if cd > 0 and cd != float("inf"):
                    # Prefer failover over waiting when another endpoint is free
                    if self._try_rebind_endpoint("当前端点冷却中"):
                        continue
                    self._live.system(
                        self.project_id,
                        f"端点 {eid} 冷却中，约 {cd:.0f}s 后请求模型",
                        phase=self.phase,
                        role=self.role,
                    )
                waited, queued = llm_gate.wait_request_interval(
                    eid,
                    resolve_min_request_interval_sec(),
                    self.cancel_event,
                )
                self._pace_waited += waited
                if self._cancelled():
                    raise TransientError("cancelled")
                if waited >= 0.2:
                    interval = resolve_min_request_interval_sec()
                    extra = f"，前方 {queued} 个" if queued else ""
                    self._live.system(
                        self.project_id,
                        (
                            f"端点 {eid} 最小请求间隔 {interval:g}s，排队等待 {waited:.1f}s{extra}"
                            "（不计入阶段超时与读超时）"
                        ),
                        phase=self.phase,
                        role=self.role,
                    )
                if attempt > 0:
                    self._live.system(
                        self.project_id,
                        f"正在重新请求模型（{attempt + 1}/{max_attempts}，端点 {eid}）",
                        phase=self.phase,
                        role=self.role,
                    )
                    self._announce_next_chat = False
                if self._announce_next_chat:
                    self._live.system(
                        self.project_id,
                        f"正在请求模型（流式，端点 {eid}，估计 {est_tokens} token，读超时 {timeout.read:.0f}s）",
                        phase=self.phase,
                        role=self.role,
                    )
                    self._announce_next_chat = False
                with llm_slot(self.cancel_event) as got_slot:
                    if not got_slot:
                        raise TransientError("cancelled")
                    with chat_http_client(timeout=timeout) as client:
                        status, header_map, data, err_text = self._stream_chat_with_heartbeat(
                            client, url, headers, body, est_tokens, consume=consume
                        )
                if status == 401:
                    llm_gate.note_error(eid, "auth", message=err_text or "")
                    if self._try_rebind_endpoint("401 密钥无效"):
                        continue
                    raise AuthError("401 密钥无效，请检查设置页模型配置")
                if _is_quota_response(status, err_text or ""):
                    self._live.system(
                        self.project_id,
                        f"LLM HTTP {status} 额度用尽：{(err_text or '')[:240]}",
                        phase=self.phase,
                        role=self.role,
                    )
                    llm_gate.note_error(eid, "quota", message=err_text or "")
                    if self._try_rebind_endpoint("额度用尽"):
                        continue
                    raise RateLimitError("quota exhausted", quota=True)
                if _is_rate_limit_response(status, err_text or ""):
                    retry_after = None
                    ra = header_map.get("retry-after") or header_map.get("Retry-After")
                    if ra:
                        try:
                            retry_after = float(ra)
                        except ValueError:
                            retry_after = None
                    self._live.system(
                        self.project_id,
                        f"LLM HTTP {status} 限流：{(err_text or '')[:240]}",
                        phase=self.phase,
                        role=self.role,
                    )
                    llm_gate.note_error(
                        eid, "rate_limit", retry_after=retry_after, message=err_text or ""
                    )
                    if self._try_rebind_endpoint("429 限流"):
                        continue
                    raise RateLimitError("429 rate limited", retry_after=retry_after)
                if status >= 500:
                    llm_gate.note_error(
                        eid, "transient", message=f"HTTP {status}: {(err_text or '')[:200]}"
                    )
                    if self._try_rebind_endpoint(f"HTTP {status}"):
                        continue
                    raise TransientError(f"HTTP {status}: {(err_text or '')[:300]}")
                if status == 400:
                    if (
                        requires_assistant_reasoning(err_text)
                        and not force_reasoning
                        and isinstance(body.get("messages"), list)
                        and any(_reasoning_text(m) for m in messages)
                        and not any(_reasoning_text(m) for m in body["messages"])
                    ):
                        self._reasoning_echo_key = reasoning_echo_key
                        self._live.system(
                            self.project_id,
                            "HTTP 400，端点要求回传 reasoning_content，保留推理内容后重试",
                            phase=self.phase,
                            role=self.role,
                        )
                        continue
                    drop_key = param_to_drop(body, err_text)
                    if drop_key:
                        # Mutate for next rebuild — prepare_chat_body may re-add; strip after rebuild
                        self._live.system(
                            self.project_id,
                            f"HTTP 400，去掉 {drop_key} 后重试：{(err_text or '')[:180]}",
                            phase=self.phase,
                            role=self.role,
                        )
                        # Retry same endpoint with stripped field via body patch on next loop:
                        # apply strip after rebuild by stashing
                        self.state.setdefault("_chat_drop_keys", [])
                        if drop_key not in self.state["_chat_drop_keys"]:
                            self.state["_chat_drop_keys"].append(drop_key)
                        continue
                if status >= 400:
                    raise TransientError(f"HTTP {status}: {(err_text or '')[:300]}")
                if not data:
                    raise TransientError(err_text or "empty chat response")
                llm_gate.note_success(eid)
                usage_raw = data.get("usage") or {}
                cached = 0
                details = usage_raw.get("prompt_tokens_details") or {}
                if isinstance(details, dict):
                    cached = int(details.get("cached_tokens") or 0)
                if not cached:
                    cached = int(usage_raw.get("cached_tokens") or 0)
                usage = {
                    "prompt_tokens": int(usage_raw.get("prompt_tokens") or 0),
                    "completion_tokens": int(usage_raw.get("completion_tokens") or 0),
                    "cached_tokens": cached,
                    "total_tokens": int(usage_raw.get("total_tokens") or 0),
                }
                return data, usage, None
            except (AuthError, RateLimitError):
                raise
            except ChatStreamCancelled:
                raise TransientError("cancelled")
            except ChatStreamProviderError as e:
                text = str(e)
                if _looks_like_quota_exhausted(text):
                    llm_gate.note_error(eid, "quota", message=text)
                    if self._try_rebind_endpoint("额度用尽"):
                        continue
                    raise RateLimitError("quota exhausted", quota=True) from e
                if _looks_like_rate_limit(text):
                    self._live.system(
                        self.project_id,
                        f"LLM 流式限流：{text[:240]}",
                        phase=self.phase,
                        role=self.role,
                    )
                    llm_gate.note_error(eid, "rate_limit", message=text)
                    if self._try_rebind_endpoint("429 限流"):
                        continue
                    raise RateLimitError("429 rate limited") from e
                llm_gate.note_error(eid, "transient", message=text)
                if self._try_rebind_endpoint("流式错误"):
                    continue
                last_err = e
                backoff = 1 * (4 ** min(attempt, 3))
                self._live.system(
                    self.project_id,
                    f"请求失败，{backoff}s 后重试（{attempt + 1}/{max_attempts}）: {e}",
                    phase=self.phase,
                    role=self.role,
                )
                _interruptible_sleep(float(backoff), self.cancel_event)
            except Exception as e:  # noqa: BLE001
                last_err = e
                backoff = 1 * (4 ** min(attempt, 3))
                self._live.system(
                    self.project_id,
                    f"请求失败，{backoff}s 后重试（{attempt + 1}/{max_attempts}）: {e}",
                    phase=self.phase,
                    role=self.role,
                )
                _interruptible_sleep(float(backoff), self.cancel_event)
        raise TransientError(str(last_err) if last_err else "chat failed")

    def _stream_chat_with_heartbeat(
        self,
        client,
        url: str,
        headers: dict[str, str],
        body: dict[str, Any],
        est_tokens: int,
        *,
        consume=consume_chat_stream,
    ) -> tuple[int, dict[str, str], dict[str, Any] | None, str]:
        stop_hb = threading.Event()
        first_payload = threading.Event()
        started = time.time()

        def _hb() -> None:
            if stop_hb.wait(CHAT_WAIT_LOG_AFTER):
                return
            while not stop_hb.is_set():
                elapsed = int(time.time() - started)
                if first_payload.is_set():
                    self._live.system(
                        self.project_id,
                        f"仍在接收流式响应（已 {elapsed}s）",
                        phase=self.phase,
                        role=self.role,
                    )
                else:
                    self._live.system(
                        self.project_id,
                        f"仍在等待模型响应（已 {elapsed}s，估计 {est_tokens} token）",
                        phase=self.phase,
                        role=self.role,
                    )
                if stop_hb.wait(CHAT_WAIT_LOG_EVERY):
                    return

        def _on_first_payload() -> None:
            first_payload.set()
            elapsed = time.time() - started
            if elapsed >= CHAT_WAIT_LOG_AFTER:
                self._live.system(
                    self.project_id,
                    f"已开始接收流式响应（已 {int(elapsed)}s）",
                    phase=self.phase,
                    role=self.role,
                )

        hb = threading.Thread(
            target=_hb,
            name=f"vh-chat-hb-{self.project_id}-{self.phase}",
            daemon=True,
        )
        hb.start()
        try:
            with client.stream("POST", url, headers=headers, json=body) as r:
                header_map = {str(k): str(v) for k, v in r.headers.items()}
                status = int(r.status_code)
                if status != 200:
                    err_text = r.read().decode("utf-8", errors="replace")
                    return status, header_map, None, err_text
                data = consume(
                    r.iter_lines(),
                    cancel_check=self._cancelled,
                    on_first_payload=_on_first_payload,
                )
                return status, header_map, data, ""
        finally:
            first_payload.set()
            stop_hb.set()

    def _usage_cost_usd(self, usage: dict[str, int]) -> float | None:
        try:
            from ..services.llm_pricing import load_llm_model_prices, usage_cost_usd

            model = (getattr(self.llm, "model", None) or "").strip()
            return usage_cost_usd(
                usage.get("prompt_tokens", 0),
                usage.get("completion_tokens", 0),
                usage.get("cached_tokens", 0),
                model=model,
                prices=load_llm_model_prices(),
                fallback_model=model,
            )
        except Exception:  # noqa: BLE001
            return None

    def _enforce_token_budget(self) -> bool:
        """Pause the project when input+output spend hits the configured cap."""
        if self.silent or not self.project_id:
            return False
        try:
            from ..services.token_budget import maybe_pause_for_token_budget

            return maybe_pause_for_token_budget(self.project_id, role=self.role)
        except Exception:  # noqa: BLE001
            return False

    def _accumulate_tokens(self, result: LoopResult, usage: dict[str, int]) -> None:
        result.tokens_input += usage.get("prompt_tokens", 0)
        result.tokens_output += usage.get("completion_tokens", 0)
        result.tokens_cached += usage.get("cached_tokens", 0)
        result.tokens_total = result.tokens_input + result.tokens_output
        if self.silent or not self.project_id:
            return
        from ..services.decompile_store import app_db_write

        try:
            with app_db_write():
                with SessionLocal() as db:
                    db.add(
                        TokenUsage(
                            project_id=self.project_id,
                            phase=self.phase,
                            role=self.role,
                            model=(self.llm.model or "").strip() or None,
                            tokens_input=usage.get("prompt_tokens", 0),
                            tokens_output=usage.get("completion_tokens", 0),
                            tokens_cached=usage.get("cached_tokens", 0),
                            tokens_total=usage.get("total_tokens", 0)
                            or (usage.get("prompt_tokens", 0) + usage.get("completion_tokens", 0)),
                        )
                    )
                    if self.phase_run_id:
                        pr = db.get(PhaseRun, self.phase_run_id)
                        if pr:
                            pr.tokens_input = (pr.tokens_input or 0) + usage.get("prompt_tokens", 0)
                            pr.tokens_output = (pr.tokens_output or 0) + usage.get("completion_tokens", 0)
                            pr.tokens_cached = (pr.tokens_cached or 0) + usage.get("cached_tokens", 0)
                            pr.tokens_total = (pr.tokens_input or 0) + (pr.tokens_output or 0)
                    db.commit()
        except Exception:  # noqa: BLE001
            pass

    def _store_summary(self, name: str, summary: str) -> str:
        if not self.persist_summary:
            return ""
        if self.summary_dir is not None:
            self.summary_dir.mkdir(parents=True, exist_ok=True)
            filename = "conclude.md" if "rescue" in name or name == "conclude" else f"{name}.md"
            path = self.summary_dir / filename
            path.write_text(summary or "", encoding="utf-8")
            return str(path)
        return write_summary(
            self.project_id,
            name,
            summary,
            vuln_id=self.vuln_id if self._summary_scoped() else None,
        )

    def _park_runcode_ask(self, messages: list[dict[str, Any]]) -> LoopResult | None:
        if self.phase != "reviewer" or not self.vuln_id or self.silent:
            return None
        from ..services.harness_ask import format_runcode_ask_reason, park_harness_ask_user

        streak = int(self.state.get("runcode_fail_streak") or 0)
        reason = format_runcode_ask_reason(self.state, streak=streak)
        parked = park_harness_ask_user(self.project_id, int(self.vuln_id), reason=reason)
        if not parked.get("ok"):
            return None
        tool_id = f"ask-runcode-{int(self.vuln_id)}-{int(time.time() * 1000)}"
        messages.append(
            {
                "role": "assistant",
                "content": "",
                "tool_calls": [
                    {
                        "id": tool_id,
                        "type": "function",
                        "function": {
                            "name": "AskUser",
                            "arguments": json.dumps(
                                {"reason": reason, "vuln_id": int(self.vuln_id)},
                                ensure_ascii=False,
                            ),
                        },
                    }
                ],
            }
        )
        self.state["awaiting_user"] = True
        self.state["ask_kind"] = "runcode_fail"
        self.state["runcode_fail_streak"] = 0
        self._persist(messages, status="awaiting_user")
        self._live.system(
            self.project_id,
            f"RunCode 连续失败，等待用户确认局部验证 vuln={self.vuln_id}",
            phase=self.phase,
            role=self.role,
        )
        return LoopResult(ok=True, stop_reason="awaiting_user", state=self.state)

    def _summary_scoped(self) -> bool:
        from .compression import VULN_SCOPED_SUMMARY_PHASES

        return self.phase in VULN_SCOPED_SUMMARY_PHASES and self.vuln_id is not None

    def _attach_current_todos(self, summary: str) -> str:
        return attach_todo_list(summary, load_todos(self), include_empty=True)

    def _maybe_inject_steer(self, messages: list[dict[str, Any]]) -> None:
        if self.silent:
            return
        log_phase = db_phase_to_log_phase(self.phase)
        pending = consume_steer_messages(self.project_id, log_phase)
        if not pending:
            return
        for text in pending:
            block = f"{STEER_USER_PREFIX}{text}\n\n请按以上用户引导调整后续行动，不要无故重来。"
            messages.append({"role": "user", "content": block})
            preview = text[:120] + ("…" if len(text) > 120 else "")
            self._live.system(
                self.project_id,
                f"用户引导：{preview}",
                phase=self.phase,
                role=self.role,
            )
        self._persist(messages)

    def _maybe_inject_agent_messages(self, messages: list[dict[str, Any]]) -> None:
        if self.message_source is None:
            return
        try:
            pending = self.message_source() or []
        except Exception as exc:  # noqa: BLE001
            self._live.system(
                self.project_id,
                f"读取主 Agent 消息失败（已跳过）: {exc}",
                phase=self.phase,
                role=self.role,
            )
            return
        for text in pending:
            message = str(text or "").strip()
            if not message:
                continue
            messages.append(
                {
                    "role": "user",
                    "content": (
                        f"## 主 Agent 消息\n{message}\n\n"
                        "请按以上消息调整后续行动；若主 Agent 要求立即返回，请停止扩查并马上总结。"
                    ),
                }
            )
            self._live.system(
                self.project_id,
                f"收到主 Agent 消息：{message[:120]}{'…' if len(message) > 120 else ''}",
                phase=self.phase,
                role=self.role,
            )
        if pending:
            self._persist(messages)

    def _maybe_inject_subagent_results(self, messages: list[dict[str, Any]]) -> None:
        if not self._is_unconstrained():
            return
        from ..tools.phase_subagent import consume_subagent_results

        ready = consume_subagent_results(self.project_id, self.phase_run_id)
        for payload in ready:
            agent_id = str(payload.get("agent_id") or "")
            description = str(payload.get("description") or "")
            messages.append(
                {
                    "role": "user",
                    "content": (
                        f"## 子 Agent 结果（{agent_id}，{description}）\n"
                        "以下内容由系统自动注入，请核验证据后写入事实-意图图或用于提交：\n"
                        f"{json.dumps(payload, ensure_ascii=False)}"
                    ),
                }
            )
            self._live.system(
                self.project_id,
                f"子 Agent 结果已回传：{description}（{agent_id}）",
                phase=self.phase,
                role=self.role,
            )
        if ready:
            self._persist(messages)

    def _maybe_inject_todolist(self, messages: list[dict[str, Any]]) -> None:
        interval = max(0, int(getattr(settings, "todo_inject_interval", 50) or 0))
        n = int(self.watchdog.turn_count or 0)
        if interval <= 0 or n <= 0 or n % interval != 0:
            return
        if int(self.state.get("todo_injected_turn") or 0) == n:
            return
        block = format_todo_list_block(load_todos(self), include_empty=True)
        messages.append(
            {
                "role": "user",
                "content": (
                    f"当前 TodoList（每 {interval} 轮自动注入，请按此待办继续，不要丢项）：\n"
                    f"{block}"
                ),
            }
        )
        self.state["todo_injected_turn"] = n
        self._live.system(
            self.project_id,
            f"已注入 TodoList（第 {n} 轮）",
            phase=self.phase,
            role=self.role,
        )
        self._persist(messages)

    def _is_unconstrained(self) -> bool:
        role = (self.role or "").strip().lower()
        if role in ("unconstrained_subagent", "unconstrained-subagent"):
            return False
        phase = (self.phase or "").strip().lower()
        return role in ("unconstrained_worker", "unconstrained-worker") or phase in (
            "unconstrained-worker",
            "unconstrained_worker",
        )

    def _openai_tools(self) -> list[dict[str, Any]]:
        return registry.openai_tools_for_role(
            self.role,
            project_id=self.project_id,
            vuln_id=self.vuln_id,
            round_kind=str(self.state.get("unconstrained_round_kind") or ""),
        )

    def _compress_if_needed(self, messages: list[dict[str, Any]], tools: list[dict[str, Any]]) -> None:
        if not needs_compress(
            messages,
            self.context_window,
            tools=tools,
            last_prompt_tokens=self._last_prompt_tokens,
            compress_ratio=self.llm.context_compress_ratio,
        ):
            return
        est = estimate_tokens(messages, tools)
        suffix = (
            "，摘要已注入并保存检查点"
            if not self.persist_summary
            else "，已落盘并新开上下文"
        )
        self._live.system(
            self.project_id,
            (
                f"上下文压缩：估计 {est} token / 窗口 {self.context_window}"
                f"（上回 API prompt {self._last_prompt_tokens}）{suffix}"
            ),
            phase=self.phase,
            activity="compression",
        )
        messages[:] = self._compress(messages)
        self._live_messages = messages
        self._last_prompt_tokens = 0
        self._persist(messages)

    def _compress(self, messages: list[dict[str, Any]], force_summary: str | None = None) -> list[dict[str, Any]]:
        # Ask model briefly, or synthesize
        summary = self._attach_current_todos(force_summary or self._request_summary(messages))
        path = self._store_summary("compress" if self.silent else self.phase, summary)
        if path:
            self._live.system(self.project_id, f"总结已落盘: {path}", phase=self.phase)
        else:
            self._live.system(
                self.project_id,
                "压缩摘要已注入本轮上下文，不生成总结文档",
                phase=self.phase,
                activity="compression",
            )
        self.state["compress_count"] = int(self.state.get("compress_count") or 0) + 1
        if self._is_unconstrained():
            round_id = self.state.get("round_id")
            kind = self.state.get("unconstrained_round_kind") or "audit"
            intent_id = self.state.get("active_intent_id") or ""
            bootstrap = (
                "无约束扫描续接：以事实-意图图作为跨轮记忆，先 FigShow 查看活跃事实、"
                "开放意图和待激活意图。不要重复已排除方向；只完成当前轮次职责。"
                f" round_id={round_id or '?'} round_kind={kind} active_intent={intent_id or '-'}。"
            )
        else:
            bootstrap = self.user_prompt[:4000]
        return build_compressed_messages(self.system_prompt, summary, bootstrap, messages)

    def _summary_system_prompt(self) -> str:
        if self.phase in ("unconstrained-worker", "unconstrained_worker"):
            return (
                "你是无约束扫描的轮次总结助手。用中文，按这些标题输出，没有内容就写「无」："
                "## 本轮结论、## 静态发现、## 排除项、## 未验证项、## 图维护、## 下一步。"
                "下一步只列事实-意图图上已有的开放意图编号，不要写建议后续方向。"
                "必须先阅读上面的 TodoList，把全部条目与状态写入摘要，不要省略。"
                "压缩失败也不要编造图上不存在的编号。"
            )
        return (
            "你是上下文压缩助手。用中文输出结构化摘要，保留关键路径、已完成工作、未完成待办、当前焦点。"
            "必须先阅读上面的 TodoList，把全部条目与状态写入摘要，不要省略。"
        )

    def _request_summary(self, messages: list[dict[str, Any]], *, rescue: bool = False) -> str:
        todos = load_todos(self)
        todo_block = format_todo_list_block(todos, include_empty=True)
        try:
            clipped = clip_messages_for_summary(messages)
            dumped = json.dumps(clipped, ensure_ascii=False)
            user_content = (
                f"请总结以下对话。已保留最近 {len(clipped)} 条消息，过长内容已按条截断：\n{dumped}"
                "\n\n当前 Agent 的 TodoList 如下，必须写入摘要并保留全部条目与状态：\n"
                f"{todo_block}"
            )
            prompt_msgs = [
                {
                    "role": "system",
                    "content": self._summary_system_prompt(),
                },
                {"role": "user", "content": user_content},
            ]
            timeout_budget = float(
                settings.timeout_conclude_rescue if rescue else settings.timeout_conclude
            )
            try:
                self._live.system(
                    self.project_id,
                    "正在压缩上下文",
                    phase=self.phase,
                    role=self.role,
                    activity="compression",
                )
            except Exception:  # noqa: BLE001
                pass
            if is_anthropic_wire(self.llm.wire_api):
                url = anthropic_url(self.llm.base_url)
                headers = anthropic_headers(self.llm.api_key)
                payload: dict[str, Any] = build_anthropic_body(
                    model=self.llm.model,
                    messages=prompt_msgs,
                    temperature=sampling_temperature(self.llm.model, 0.2),
                    max_tokens=1024,
                )
            elif is_responses_wire(self.llm.wire_api):
                url = responses_url(self.llm.base_url)
                headers = responses_headers(self.llm.api_key)
                payload = build_responses_body(
                    model=self.llm.model,
                    messages=prompt_msgs,
                    temperature=sampling_temperature(self.llm.model, 0.2),
                    max_output_tokens=1024,
                )
            else:
                url = self.llm.base_url.rstrip("/") + "/chat/completions"
                headers = {
                    "Authorization": f"Bearer {self.llm.api_key}",
                    "Content-Type": "application/json",
                }
                payload = {"model": self.llm.model, "messages": prompt_msgs}
                prepare_chat_body(payload, self.llm.model, temperature=0.2)
            with llm_slot(self.cancel_event) as got_slot:
                if not got_slot:
                    return self._attach_current_todos("（自动摘要取消）")
                with chat_http_client(timeout=conclude_http_timeout(timeout_budget)) as client:
                    r = client.post(url, headers=headers, json=payload)
                    r.raise_for_status()
                    data = r.json()
            if is_anthropic_wire(self.llm.wire_api) or (
                isinstance(data, dict) and data.get("type") == "message"
            ):
                data = anthropic_message_to_openai(data if isinstance(data, dict) else {})
            elif is_responses_wire(self.llm.wire_api) or looks_like_responses_payload(
                data if isinstance(data, dict) else None
            ):
                data = responses_to_openai(data if isinstance(data, dict) else {})
            summary = ((data.get("choices") or [{}])[0].get("message") or {}).get("content") or "（空摘要）"
            return self._attach_current_todos(summary)
        except Exception as e:  # noqa: BLE001
            return self._attach_current_todos(
                f"（自动摘要失败: {e}）\n最近消息数: {len(messages)}，估算 token: {estimate_tokens(messages)}"
            )

    def _conclude_round(self, messages: list[dict[str, Any]]) -> tuple[str | None, str | None]:
        """Compress finished worker round for next-round handoff."""
        try:
            if self._is_unconstrained():
                summary = str(self.state.get("round_report") or "").strip()
                if not summary:
                    summary = self._request_summary(messages)
                self.state["round_summary_inline"] = summary
                self._persist(messages)
                self._live.system(
                    self.project_id,
                    "本轮报告已保存到检查点，未生成压缩总结文档",
                    phase=self.phase,
                    activity="round_summary",
                )
                return "", summary
            summary = self._request_summary(messages)
            prefix = "unconstrained-round" if self.phase == "unconstrained-worker" else "worker-round"
            path = self._store_summary("conclude" if self.silent else prefix, summary)
            self._live.system(self.project_id, f"本轮结束，上下文已压缩落盘: {path}", phase=self.phase)
            return path, summary
        except Exception as e:  # noqa: BLE001
            self._live.error(self.project_id, f"轮次压缩失败: {e}", phase=self.phase)
            return None, None

    def _rescue_conclude(self, messages: list[dict[str, Any]]) -> None:
        try:
            summary = self._request_summary(messages, rescue=True)
            if not self.persist_summary:
                self.state["rescue_summary"] = summary
                self._persist(messages)
                self._live.system(self.project_id, "失败摘要已保存到检查点，未生成总结文档", phase=self.phase)
                return
            self._store_summary("conclude" if self.silent else f"{self.phase}-rescue", summary)
            self._live.system(self.project_id, "失败后已执行 conclude 抢救落盘", phase=self.phase)
        except Exception as e:  # noqa: BLE001
            self._live.error(self.project_id, f"conclude 抢救失败: {e}", phase=self.phase)
            if not self.persist_summary:
                return
            try:
                fallback = json.dumps(clip_messages_for_summary(messages), ensure_ascii=False)
                self._store_summary(
                    "conclude" if self.silent else f"{self.phase}-rescue",
                    self._attach_current_todos(f"（抢救摘要失败，按条截断消息）\n{fallback}"),
                )
            except Exception:  # noqa: BLE001
                pass


class AuthError(Exception):
    pass


class RateLimitError(Exception):
    def __init__(
        self,
        msg: str,
        retry_after: float | None = None,
        *,
        quota: bool = False,
    ) -> None:
        super().__init__(msg)
        self.retry_after = retry_after
        self.quota = quota


class TransientError(Exception):
    pass
