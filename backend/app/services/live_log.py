"""Live event log — aligned with AutoPoc live_log shapes."""

from __future__ import annotations

import json
import threading
import time
from contextlib import contextmanager
from contextvars import ContextVar
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any, Iterator

from .paths import iter_project_ids, live_events_path, project_dir

# worker=挖掘页全部；mine=启发式 Worker；fast=快速扫描；fix=仅修复 Worker
PHASE_GROUPS: dict[str, frozenset[str]] = {
    "recon": frozenset(
        {
            "recon",
            "recon-attack-surface",
            "recon_attack_surface",
            "recon-mark",
            "recon_mark",
            "recon-old-vuln",
            "recon_old_vuln",
            "recon-old-vuln-ghsa",
            "recon_old_vuln_ghsa",
            "recon-source-ext",
            "recon_source_ext",
        }
    ),
    "recon-map": frozenset({"recon"}),
    "recon-attack-surface": frozenset({"recon-attack-surface", "recon_attack_surface"}),
    "recon-source-ext": frozenset({"recon-source-ext", "recon_source_ext"}),
    "recon-old-vuln": frozenset(
        {"recon-old-vuln", "recon_old_vuln", "recon-old-vuln-ghsa", "recon_old_vuln_ghsa"}
    ),
    "recon-mark": frozenset({"recon-mark", "recon_mark"}),
    "code-intel": frozenset({"code_intel", "code-intel"}),
    "code_intel": frozenset({"code_intel", "code-intel"}),
    "worker": frozenset({"worker", "fix", "fast-worker", "fast_worker", "sink-triage", "sink_triage", "bypass-worker", "bypass_worker", "unconstrained-worker", "unconstrained_worker"}),
    "mine": frozenset({"worker"}),
    "fast": frozenset({"fast-worker", "fast_worker", "sink-triage", "sink_triage"}),
    "fast-worker": frozenset({"fast-worker", "fast_worker"}),
    "sink-triage": frozenset({"sink-triage", "sink_triage"}),
    "bypass": frozenset({"bypass-worker", "bypass_worker"}),
    "bypass-worker": frozenset({"bypass-worker", "bypass_worker"}),
    "unconstrained": frozenset({"unconstrained-worker", "unconstrained_worker"}),
    "unconstrained-worker": frozenset({"unconstrained-worker", "unconstrained_worker"}),
    "fix": frozenset({"fix"}),
    "reviewer": frozenset({"reviewer", "reviewer-lab", "reviewer_lab"}),
    "reviewer-lab": frozenset({"reviewer-lab", "reviewer_lab"}),
    "reviewer-review": frozenset({"reviewer"}),
    "verifier": frozenset({"verifier"}),
    "attack_chain": frozenset({"attack_chain", "attack-chain"}),
    "vuln_dedup": frozenset({"vuln_dedup", "vuln-dedup"}),
}

# 日志轮次按小阶段独立计数；recon / worker 目录历史上可能混有子阶段事件。
LOG_PHASES = (
    "recon",
    "recon-attack-surface",
    "recon-source-ext",
    "recon-old-vuln",
    "recon-old-vuln-ghsa",
    "recon-mark",
    "code_intel",
    "worker",
    "fast-worker",
    "sink-triage",
    "bypass-worker",
    "unconstrained-worker",
    "fix",
    "reviewer-lab",
    "reviewer",
    "verifier",
    "attack_chain",
    "vuln_dedup",
)
CONTROL_LOG_PHASES: dict[str, tuple[str, ...]] = {
    "recon": (
        "recon",
        "recon-attack-surface",
        "recon-source-ext",
        "recon-old-vuln",
        "recon-old-vuln-ghsa",
        "recon-mark",
    ),
    "code_intel": ("code_intel",),
    "worker": ("worker", "fast-worker", "sink-triage", "bypass-worker", "unconstrained-worker", "fix"),
    "reviewer": ("reviewer-lab", "reviewer"),
    "verifier": ("verifier",),
    "attack_chain": ("attack_chain",),
    "vuln_dedup": ("vuln_dedup",),
}
_SESSION_START_MARK = "新开对话"
# 最新一轮若只有 kickoff 系统日志，体积通常远小于对话页；超过此阈值视为已占用。
_PREAMBLE_ROUND_MAX_BYTES = 8192

_CST = timezone(timedelta(hours=8))
_lock = threading.Lock()
_session_lock = threading.Lock()
_cache_lock = threading.Lock()
_sessions: dict[tuple[int, str], int] = {}
_session_used: dict[tuple[int, str], bool] = {}
_hydrated_paths: set[str] = set()
_event_cache: dict[str, _EventCache] = {}
_seq_cache: dict[str, int] = {}
_log_metadata_context: ContextVar[dict[str, Any]] = ContextVar(
    "vulnhunter_log_metadata", default={}
)
_CMD_OUTPUT_LIMIT = 4000
_CMD_ARGS_LIMIT = 1500


@dataclass
class _EventCache:
    mtime_ns: int = 0
    size: int = 0
    byte_offset: int = 0
    file_end: int = 0
    line_count: int = 0
    events: list[tuple[int, dict[str, Any]]] = field(default_factory=list)
    session_max: dict[str, int] = field(default_factory=dict)


def _event_claims_session(ev: dict[str, Any]) -> bool:
    """Kickoff 系统/错误日志不占用页码，好并进随后的 Agent 轮。"""
    kind = str(ev.get("kind") or "")
    if kind == "system":
        return bool(ev.get("session_start"))
    if kind == "error":
        return False
    return True


def _ts() -> str:
    return datetime.now(_CST).strftime("%H:%M:%S")


def _clip(text: str, limit: int) -> str:
    t = text or ""
    if len(t) <= limit:
        return t
    return t[: limit - 1] + "…"


def format_tool_command(name: str, arguments: dict[str, Any] | None = None) -> str:
    args = arguments or {}
    if name in ("Bash", "PowerShell"):
        cmd = str(args.get("command") or args.get("cmd") or "").strip()
        return f"{name} {cmd}".strip() if cmd else name
    compact = json.dumps(args, ensure_ascii=False, separators=(",", ":"))
    return f"{name} {_clip(compact, _CMD_ARGS_LIMIT)}"


def format_tool_output(result: Any) -> str:
    if isinstance(result, str):
        return _clip(result, _CMD_OUTPUT_LIMIT)
    try:
        text = json.dumps(result, ensure_ascii=False)
    except TypeError:
        text = str(result)
    return _clip(text, _CMD_OUTPUT_LIMIT)


def _with_log_metadata(event: dict[str, Any], metadata: dict[str, Any]) -> dict[str, Any]:
    """Merge context defaults and explicit fields without dropping unknown event data."""
    ev = {**_log_metadata_context.get(), **event}
    nested = metadata.get("log_meta")
    if isinstance(nested, dict):
        ev.update({key: value for key, value in nested.items() if value is not None})
    ev.update({key: value for key, value in metadata.items() if key != "log_meta" and value is not None})
    return ev


@contextmanager
def bind_log_metadata(**metadata: Any) -> Iterator[None]:
    """Bind default structured fields for all live-log helpers in this context."""
    merged = _with_log_metadata({}, metadata)
    token = _log_metadata_context.set(merged)
    try:
        yield
    finally:
        _log_metadata_context.reset(token)


def _tool_log_metadata(ctx: Any, name: str, metadata: dict[str, Any]) -> dict[str, Any]:
    if ctx is None:
        return metadata
    state = getattr(ctx, "state", None)
    if not isinstance(state, dict):
        return metadata
    derived: dict[str, Any] = {}
    round_id = state.get("round_id")
    if round_id is not None:
        derived["round_id"] = round_id
    round_kind = state.get("unconstrained_round_kind") or state.get("round_kind")
    if round_kind:
        derived["round_kind"] = round_kind
    thread_id = state.get("unconstrained_thread_id") or state.get("thread_id")
    if thread_id:
        derived["thread_id"] = thread_id
    if name == "FinishRound":
        derived["activity"] = "round_summary"
    nested = metadata.get("log_meta")
    if isinstance(nested, dict):
        derived.update(nested)
    derived.update({key: value for key, value in metadata.items() if key != "log_meta"})
    return derived


class LiveLog:
    def reset_runtime_state(self) -> None:
        with _session_lock:
            _sessions.clear()
            _session_used.clear()
            _hydrated_paths.clear()
        with _cache_lock:
            _event_cache.clear()
            _seq_cache.clear()

    def _events_path(self, project_id: int, phase: str, session: int) -> Path:
        return _phase_session_events_path(project_id, phase, session)

    def begin_session(self, project_id: int, phase: str, *, if_used: bool = False) -> int:
        """该小阶段进入下一轮日志页。

        if_used=True 时：当前页还没有任何事件则保持页码（第一轮对话留在第 1 页）。
        调度器 / 侦察子阶段重跑新开 AgentLoop 时走 if_used。
        """
        lp = log_phase_of(phase)
        if not lp:
            return 1
        self._hydrate_sessions(project_id)
        with _session_lock:
            key = (project_id, lp)
            cur = _sessions.get(key, 1)
            if if_used and not _session_used.get(key, False):
                return cur
            nxt = cur + 1
            _sessions[key] = nxt
            _session_used[key] = False
            return nxt

    def mark_session_used(self, project_id: int, phase: str | None) -> None:
        """调度器正式开轮后占用当前页，避免下一轮 if_used 误并进同一页。"""
        lp = log_phase_of(phase)
        if not lp:
            return
        self._hydrate_sessions(project_id)
        with _session_lock:
            _session_used[(project_id, lp)] = True

    def current_session(self, project_id: int, phase: str | None) -> int:
        lp = log_phase_of(phase)
        if not lp:
            return 1
        self._hydrate_sessions(project_id)
        with _session_lock:
            return _sessions.get((project_id, lp), 1)

    def _hydrate_sessions(self, project_id: int) -> None:
        """Restore per-phase page numbers from round-*.jsonl names, not file contents.

        Loading every historical jsonl on process start blocked Worker emit for minutes
        on large projects (thousands of rounds) and looked like mining died after one round.
        """
        path_key = str(_live_events_dir(project_id))
        with _session_lock:
            if path_key in _hydrated_paths:
                return
        maxes, used = _session_state_from_disk(project_id)
        with _session_lock:
            if path_key in _hydrated_paths:
                return
            for key in [k for k in _sessions if k[0] == project_id]:
                del _sessions[key]
            for key in [k for k in _session_used if k[0] == project_id]:
                del _session_used[key]
            for lp, n in maxes.items():
                _sessions[(project_id, lp)] = n
                _session_used[(project_id, lp)] = lp in used
            _hydrated_paths.add(path_key)

    def emit(self, project_id: int, event: dict[str, Any]) -> None:
        ev = dict(event)
        ev.setdefault("ts", _ts())
        phase = ev.get("phase") or ev.get("role")
        if "session" not in ev and phase:
            ev["session"] = self.current_session(project_id, str(phase))
        lp = log_phase_of(str(phase or ""))
        if lp and _event_claims_session(ev):
            with _session_lock:
                _session_used[(project_id, lp)] = True
        split_phase = lp or "system"
        session = int(ev.get("session") or 1)
        with _lock:
            ev["seq"] = _next_event_seq(project_id)
            path = self._events_path(project_id, split_phase, session)
            line = json.dumps(ev, ensure_ascii=False) + "\n"
            path.parent.mkdir(parents=True, exist_ok=True)
            try:
                before_size = path.stat().st_size
            except FileNotFoundError:
                before_size = 0
            with path.open("a", encoding="utf-8") as f:
                f.write(line)
                byte_offset = f.tell()
            stat = path.stat()
        _append_cached_event(str(path), before_size, stat.st_size, stat.st_mtime_ns, byte_offset, ev)

    def agent(
        self,
        project_id: int,
        text: str,
        *,
        phase: str | None = None,
        role: str | None = None,
        **metadata: Any,
    ) -> None:
        body = (text or "").strip()
        if not body:
            return
        ev: dict[str, Any] = {"kind": "agent", "text": body, "phase": phase}
        if role:
            ev["role"] = role
        self.emit(project_id, _with_log_metadata(ev, metadata))

    def reasoning(
        self,
        project_id: int,
        text: str,
        *,
        phase: str | None = None,
        role: str | None = None,
        **metadata: Any,
    ) -> None:
        body = (text or "").strip()
        if not body:
            return
        ev: dict[str, Any] = {"kind": "reasoning", "text": body, "phase": phase}
        if role:
            ev["role"] = role
        self.emit(project_id, _with_log_metadata(ev, metadata))

    def system(
        self,
        project_id: int,
        text: str,
        *,
        source: str = "system",
        phase: str | None = None,
        role: str | None = None,
        session_start: bool = False,
        **metadata: Any,
    ) -> None:
        ev: dict[str, Any] = {"kind": "system", "text": text, "source": source, "phase": phase}
        if role:
            ev["role"] = role
        if session_start:
            ev["session_start"] = True
        self.emit(project_id, _with_log_metadata(ev, metadata))

    def error(
        self,
        project_id: int,
        text: str,
        *,
        phase: str | None = None,
        role: str | None = None,
        **metadata: Any,
    ) -> None:
        ev: dict[str, Any] = {"kind": "error", "text": text, "phase": phase}
        if role:
            ev["role"] = role
        self.emit(project_id, _with_log_metadata(ev, metadata))

    def cmd(
        self,
        project_id: int,
        command: str,
        output: str = "",
        exit_code: int | None = None,
        *,
        phase: str | None = None,
        tool: str | None = None,
        role: str | None = None,
        **metadata: Any,
    ) -> None:
        ev: dict[str, Any] = {
            "kind": "cmd",
            "command": command,
            "output": _clip(output, _CMD_OUTPUT_LIMIT) if output else "",
            "exit_code": exit_code,
            "phase": phase,
        }
        if tool:
            ev["tool"] = tool
        if role:
            ev["role"] = role
        self.emit(project_id, _with_log_metadata(ev, metadata))

    def tokens(
        self,
        project_id: int,
        *,
        input_tokens: int = 0,
        output_tokens: int = 0,
        cached: int = 0,
        total: int = 0,
        cost_usd: float | None = None,
        phase: str | None = None,
        role: str | None = None,
        **metadata: Any,
    ) -> None:
        ev: dict[str, Any] = {
            "kind": "tokens",
            "input": input_tokens,
            "output": output_tokens,
            "cached": cached,
            "total": total or (input_tokens + output_tokens),
            "phase": phase,
        }
        if cost_usd is not None:
            ev["cost_usd"] = round(float(cost_usd), 6)
        if role:
            ev["role"] = role
        self.emit(project_id, _with_log_metadata(ev, metadata))

    def tool_exec_error(
        self,
        project_id: int,
        name: str,
        arguments: dict[str, Any] | None = None,
        result: Any = None,
        *,
        phase: str | None = None,
        role: str | None = None,
        duration_ms: float | None = None,
        phase_run_id: int | None = None,
        ctx: Any | None = None,
        **metadata: Any,
    ) -> None:
        """Dedicated live event for local tool execution failures."""
        err = ""
        tb = ""
        if isinstance(result, dict):
            err = str(result.get("error") or "")
            tb = str(result.get("traceback") or "")
        ev: dict[str, Any] = {
            "kind": "tool_exec_error",
            "tool": name,
            "command": format_tool_command(name, arguments),
            "text": err or format_tool_output(result),
            "output": format_tool_output(result),
            "exit_code": 1,
            "phase": phase,
        }
        if role:
            ev["role"] = role
        if duration_ms is not None:
            ev["duration_ms"] = duration_ms
        if phase_run_id is not None:
            ev["phase_run_id"] = phase_run_id
        if tb:
            ev["traceback"] = _clip(tb, 2000)
        self.emit(project_id, _with_log_metadata(ev, _tool_log_metadata(ctx, name, metadata)))

    def tool(
        self,
        project_id: int,
        name: str,
        arguments: dict[str, Any] | None = None,
        result: Any = None,
        *,
        phase: str | None = None,
        role: str | None = None,
        started: bool = False,
        ctx: Any | None = None,
        **metadata: Any,
    ) -> None:
        """Log a tool invocation in AutoPoc cmd shape: command + output + exit_code."""
        command = format_tool_command(name, arguments)
        metadata = _tool_log_metadata(ctx, name, metadata)
        if started:
            self.cmd(
                project_id,
                command,
                output="",
                phase=phase,
                tool=name,
                role=role,
                **metadata,
            )
            return
        ok = True
        if isinstance(result, dict) and "ok" in result:
            ok = bool(result.get("ok"))
        self.cmd(
            project_id,
            command,
            output=format_tool_output(result),
            exit_code=0 if ok else 1,
            phase=phase,
            tool=name,
            role=role,
            **metadata,
        )

    def read_events(
        self,
        project_id: int,
        offset: int = 0,
        limit: int = 500,
        *,
        tail: bool = False,
        before: int | None = None,
        phase: str | None = None,
        session: int | None = None,
        all_sessions: bool = False,
        round_id: int | None = None,
        round_kind: str | None = None,
        activity: str | None = None,
        thread_id: str | None = None,
    ) -> EventsPage:
        session_count = 0 if all_sessions else _session_count_for_filter(project_id, phase)
        structured_filter = any(value is not None for value in (round_id, round_kind, activity, thread_id))
        if all_sessions:
            all_events = _load_project_events(project_id, phase)
        elif phase and not structured_filter:
            wanted = session_count if session is None else session
            all_events = _load_project_events(project_id, phase, wanted)
        elif phase:
            all_events = _load_project_events(project_id, phase)
            wanted = session
        else:
            all_events = _load_project_events(project_id, phase)
            session_max = _annotate_sessions(all_events)
            session_count = max(session_max.values(), default=1)
            wanted = session
        if not all_events:
            return EventsPage(
                session=session or (0 if all_sessions else session_count),
                session_count=session_count,
            )
        session_max = _annotate_sessions(all_events)
        file_end = max((idx + 1 for idx, _ in all_events), default=0)
        if not phase and not all_sessions:
            session_count = max(session_max.values(), default=session_count)
        parsed = [
            (idx, ev)
            for idx, ev in all_events
            if event_matches_phase(ev, phase)
            and event_matches_log_meta(ev, round_id, round_kind, activity, thread_id)
        ]
        if all_sessions:
            if session is not None:
                parsed = [(idx, ev) for idx, ev in parsed if int(ev.get("session") or 0) == session]
            session_count = len({_log_session_key(ev) for _, ev in parsed})
            wanted = session or 1
        elif structured_filter:
            # Filtered pagination is ordinal: page 1 is the first session that
            # actually contains matching events, so planning sessions do not leave
            # blank pages in the mining log pager.
            available = sorted({int(ev.get("session") or 1) for _, ev in parsed})
            session_count = len(available)
            wanted = min(max(int(session or session_count or 1), 1), session_count or 1)
            if available:
                actual_session = available[wanted - 1]
                parsed = [(idx, ev) for idx, ev in parsed if int(ev.get("session") or 1) == actual_session]
            else:
                parsed = []
        elif wanted is not None:
            parsed = [(idx, ev) for idx, ev in parsed if int(ev.get("session") or 0) == wanted]
        else:
            wanted = session_count
        total = len(parsed)
        if not parsed:
            return EventsPage(
                total=0,
                done=True,
                file_end=file_end,
                session=wanted,
                session_count=session_count,
            )

        if tail:
            start = max(0, total - max(1, limit))
            chunk = parsed[start:]
        elif before is not None:
            end = 0
            for i, (idx, _) in enumerate(parsed):
                if idx >= before:
                    end = i
                    break
            else:
                end = total
            start = max(0, end - max(1, limit))
            chunk = parsed[start:end]
        else:
            start = 0
            for i, (idx, _) in enumerate(parsed):
                if idx >= offset:
                    start = i
                    break
            else:
                start = total
            chunk = parsed[start : start + max(1, limit)]

        events = [ev for _, ev in chunk]
        oldest = chunk[0][0] if chunk else 0
        # 追平文件末尾时保持 offset，绝不能回 0，否则 SSE 会从文件头重放。
        newest = chunk[-1][0] + 1 if chunk else max(offset, file_end)
        first_idx = parsed[0][0]
        last_idx = parsed[-1][0]
        has_older = bool(chunk) and oldest > first_idx
        done = not chunk or newest > last_idx
        return EventsPage(
            events=events,
            offset=newest,
            done=done,
            oldest=oldest,
            has_older=has_older,
            total=total,
            file_end=file_end,
            session=wanted,
            session_count=session_count,
        )

    def purge_older_than(self, days: int) -> dict[str, int]:
        """Delete SSE live-event files whose mtime is older than ``days`` days.

        days=0 deletes every live-event file. Recent/current rounds are kept when
        days>=1 because they are still being appended and have a fresh mtime.
        """
        n_days = int(days)
        if n_days < 0:
            raise ValueError("天数须 >= 0")
        cutoff = None if n_days == 0 else time.time() - n_days * 86400
        files_removed = 0
        bytes_removed = 0
        projects_touched = 0
        for pid in iter_project_ids():
            removed, nbytes = self._purge_project_files(pid, cutoff)
            if removed:
                projects_touched += 1
                files_removed += removed
                bytes_removed += nbytes
        return {
            "older_than_days": n_days,
            "projects": projects_touched,
            "files": files_removed,
            "bytes": bytes_removed,
        }

    def _purge_project_files(self, project_id: int, cutoff: float | None) -> tuple[int, int]:
        to_delete: list[tuple[Path, int]] = []
        for path in _on_disk_event_files(project_id):
            try:
                st = path.stat()
            except OSError:
                continue
            if cutoff is None or st.st_mtime < cutoff:
                to_delete.append((path, int(st.st_size)))
        if not to_delete:
            return 0, 0

        removed = 0
        nbytes = 0
        with _lock:
            for path, size in to_delete:
                try:
                    path.unlink()
                except OSError:
                    continue
                removed += 1
                nbytes += size
                with _cache_lock:
                    _event_cache.pop(str(path), None)
            if removed:
                _invalidate_project_runtime(project_id)
                _prune_empty_event_dirs(project_id)
        return removed, nbytes


def event_matches_phase(ev: dict[str, Any], phase: str | None) -> bool:
    """phase 为空不过滤。recon=侦察子阶段；worker=挖掘+修复；mine=启发式；fast=快速扫描；bypass=历史漏洞绕过；unconstrained=无约束扫描。"""
    if not phase:
        return True
    wanted = PHASE_GROUPS.get(phase, frozenset({phase}))
    p = str(ev.get("phase") or ev.get("role") or "").strip()
    return p in wanted


def event_matches_log_meta(
    ev: dict[str, Any],
    round_id: int | None,
    round_kind: str | None,
    activity: str | None,
    thread_id: str | None,
) -> bool:
    """Structured filters are exact; legacy events without a field do not match it."""
    if round_id is not None and ev.get("round_id") != round_id:
        return False
    if round_kind is not None and ev.get("round_kind") != round_kind:
        return False
    if activity is not None and ev.get("activity") != activity:
        return False
    if thread_id is not None and ev.get("thread_id") != thread_id:
        return False
    return True


def _log_session_key(ev: dict[str, Any]) -> tuple[str, int]:
    phase = str(ev.get("phase") or ev.get("role") or "system")
    log_phase = log_phase_of(phase) or phase
    try:
        session = int(ev.get("session") or 1)
    except (TypeError, ValueError):
        session = 1
    return log_phase, session


def log_phase_of(phase: str | None) -> str | None:
    """事件/过滤相位 → 独立轮次目录名。"""
    p = (phase or "").strip()
    if p in ("recon", "recon-map"):
        return "recon"
    if p in ("recon-attack-surface", "recon_attack_surface"):
        return "recon-attack-surface"
    if p in ("recon-source-ext", "recon_source_ext"):
        return "recon-source-ext"
    if p in ("recon-old-vuln", "recon_old_vuln", "recon-old-vuln-ghsa", "recon_old_vuln_ghsa"):
        # 爬虫落盘与 WebSearch 补漏同属「历史漏洞」Tab，共用轮次目录。
        return "recon-old-vuln"
    if p in ("recon-mark", "recon_mark"):
        return "recon-mark"
    if p in ("code_intel", "code-intel"):
        return "code_intel"
    if p in ("worker", "mine"):
        return "worker"
    if p in ("fast-worker", "fast_worker", "fast"):
        return "fast-worker"
    if p in ("sink-triage", "sink_triage"):
        return "sink-triage"
    if p in ("bypass-worker", "bypass_worker", "bypass"):
        return "bypass-worker"
    if p in ("unconstrained-worker", "unconstrained_worker", "unconstrained"):
        return "unconstrained-worker"
    if p == "fix":
        return "fix"
    if p in ("reviewer-lab", "reviewer_lab"):
        return "reviewer-lab"
    if p in ("reviewer", "reviewer-review"):
        return "reviewer"
    if p == "verifier":
        return "verifier"
    if p in ("attack_chain", "attack-chain"):
        return "attack_chain"
    if p in ("vuln_dedup", "vuln-dedup"):
        return "vuln_dedup"
    return None


def log_phases_for_filter(phase: str | None) -> tuple[str, ...] | None:
    """过滤相位对应的日志目录；None 表示全部。"""
    if not phase:
        return None
    if phase == "recon":
        return CONTROL_LOG_PHASES["recon"]
    if phase in ("code-intel", "code_intel"):
        return CONTROL_LOG_PHASES["code_intel"]
    if phase == "worker":
        return CONTROL_LOG_PHASES["worker"]
    if phase == "reviewer":
        return CONTROL_LOG_PHASES["reviewer"]
    if phase == "verifier":
        return CONTROL_LOG_PHASES["verifier"]
    if phase in ("attack_chain", "attack-chain"):
        return CONTROL_LOG_PHASES["attack_chain"]
    if phase in ("recon-old-vuln", "recon_old_vuln", "recon-old-vuln-ghsa", "recon_old_vuln_ghsa"):
        # 仍读旧的 recon-old-vuln-ghsa/ 目录，新事件写入 recon-old-vuln/。
        return ("recon-old-vuln", "recon-old-vuln-ghsa")
    if phase == "fast":
        return ("fast-worker", "sink-triage")
    if phase in ("bypass", "bypass-worker", "bypass_worker"):
        return ("bypass-worker",)
    if phase in ("unconstrained", "unconstrained-worker", "unconstrained_worker"):
        return ("unconstrained-worker",)
    lp = log_phase_of(phase)
    if lp:
        return (lp,)
    return (phase,)


def control_phase_of(phase: str | None) -> str | None:
    p = (phase or "").strip()
    if p in PHASE_GROUPS["recon"]:
        return "recon"
    if p in PHASE_GROUPS["worker"]:
        return "worker"
    if p in PHASE_GROUPS["reviewer"]:
        return "reviewer"
    if p in PHASE_GROUPS["verifier"]:
        return "verifier"
    if p in PHASE_GROUPS["attack_chain"]:
        return "attack_chain"
    if p in PHASE_GROUPS["vuln_dedup"]:
        return "vuln_dedup"
    return None


def control_phase_of_filter(phase: str | None) -> str | None:
    if not phase:
        return None
    if phase in (
        "recon",
        "recon-map",
        "recon-attack-surface",
        "recon-source-ext",
        "recon-old-vuln",
        "recon-old-vuln-ghsa",
        "recon-mark",
    ):
        return "recon"
    if phase in ("worker", "mine", "fix", "fast", "fast-worker", "fast_worker", "sink-triage", "sink_triage", "bypass", "bypass-worker", "bypass_worker", "unconstrained", "unconstrained-worker", "unconstrained_worker"):
        return "worker"
    if phase in ("reviewer", "reviewer-lab", "reviewer_lab", "reviewer-review"):
        return "reviewer"
    if phase == "verifier":
        return "verifier"
    return control_phase_of(phase)


def is_session_start(ev: dict[str, Any]) -> bool:
    if ev.get("session_start"):
        return True
    if ev.get("kind") != "system":
        return False
    return _SESSION_START_MARK in str(ev.get("text") or "")


def _live_events_dir(project_id: int) -> Path:
    return live_events_path(project_id).parent / "live-events"


def _on_disk_event_files(project_id: int) -> list[Path]:
    """SSE files already on disk. Does not create project/log directories."""
    root = project_dir(project_id)
    files: list[Path] = []
    legacy = root / "logs" / "live.events.jsonl"
    if legacy.is_file():
        files.append(legacy)
    base = root / "logs" / "live-events"
    if base.is_dir():
        files.extend(path for path in base.glob("*/round-*.jsonl") if path.is_file())
    return files


def _invalidate_project_runtime(project_id: int) -> None:
    path_key = str(_live_events_dir(project_id))
    with _session_lock:
        _hydrated_paths.discard(path_key)
        for key in [k for k in _sessions if k[0] == project_id]:
            del _sessions[key]
        for key in [k for k in _session_used if k[0] == project_id]:
            del _session_used[key]


def _prune_empty_event_dirs(project_id: int) -> None:
    base = project_dir(project_id) / "logs" / "live-events"
    if not base.is_dir():
        return
    for child in list(base.iterdir()):
        if not child.is_dir():
            continue
        try:
            empty = not any(child.iterdir())
        except OSError:
            continue
        if empty:
            try:
                child.rmdir()
            except OSError:
                pass


def _event_seq_path(project_id: int) -> Path:
    return _live_events_dir(project_id) / ".seq"


def _safe_phase_dir(phase: str) -> str:
    cleaned = "".join(ch if ch.isalnum() or ch in ("-", "_") else "-" for ch in phase.strip().lower())
    return cleaned or "system"


def _phase_session_events_path(project_id: int, phase: str, session: int) -> Path:
    n = max(1, int(session or 1))
    return _live_events_dir(project_id) / _safe_phase_dir(phase) / f"round-{n}.jsonl"


def _round_no(path: Path) -> int | None:
    stem = path.stem
    if not stem.startswith("round-"):
        return None
    try:
        n = int(stem.removeprefix("round-"))
    except ValueError:
        return None
    return n if n > 0 else None


def _split_event_paths(project_id: int, phase: str | None, session: int | None = None) -> list[Path]:
    base = _live_events_dir(project_id)
    if not base.exists():
        return []
    wanted = log_phases_for_filter(phase)
    if wanted is None:
        if session is not None:
            return sorted(base.glob(f"*/round-{max(1, int(session))}.jsonl"))
        return sorted(base.glob("*/round-*.jsonl"))
    dir_names = list(wanted)
    if len(wanted) == 1:
        lp = wanted[0]
        control = control_phase_of(lp)
        if control and control != lp and control not in dir_names:
            dir_names.append(control)
    # 修复前 fast-worker / sink-triage 曾落入 system/，读快速扫描日志时一并扫入。
    if any(name in ("fast-worker", "sink-triage") for name in wanted) and "system" not in dir_names:
        dir_names.append("system")
    paths: list[Path] = []
    seen: set[str] = set()
    for name in dir_names:
        root = base / _safe_phase_dir(name)
        if not root.exists():
            continue
        if session is not None:
            path = root / f"round-{max(1, int(session))}.jsonl"
            candidates = [path] if path.exists() else []
        else:
            candidates = sorted(root.glob("round-*.jsonl"))
        for path in candidates:
            key = str(path)
            if key in seen:
                continue
            seen.add(key)
            paths.append(path)
    return paths


def _legacy_session_max(project_id: int, log_phase: str) -> int:
    legacy = live_events_path(project_id)
    if not legacy.exists():
        return 1
    _, parsed, _ = _load_cached_events(legacy)
    return _annotate_sessions(parsed).get(log_phase, 1)


def _round_file_claims_session(path: Path) -> bool:
    """最新一轮是否已有对话事件。大文件直接视为占用，避免 hydrate 读完整历史页。"""
    try:
        size = path.stat().st_size
    except OSError:
        return False
    if size <= 0:
        return False
    if size > _PREAMBLE_ROUND_MAX_BYTES:
        return True
    _, parsed, _ = _load_cached_events(path)
    return any(_event_claims_session(ev) for _, ev in parsed)


def _round_max_in_dir(root: Path) -> int:
    if not root.exists():
        return 1
    return max((_round_no(path) or 1 for path in root.glob("round-*.jsonl")), default=1)


def _matching_session_max_in_dir(root: Path, log_phase: str) -> int:
    if not root.exists():
        return 1
    events: list[tuple[int, dict[str, Any]]] = []
    for path in root.glob("round-*.jsonl"):
        _, parsed, _ = _load_cached_events(path)
        events.extend(parsed)
    if not events:
        return 1
    events.sort(key=lambda item: item[0])
    return _annotate_sessions(events).get(log_phase, 1)


def _session_state_from_disk(project_id: int) -> tuple[dict[str, int], set[str]]:
    """Max session per log phase + which phases already have conversation events."""
    maxes = {lp: 1 for lp in LOG_PHASES}
    used: set[str] = set()
    base = _live_events_dir(project_id)
    if base.is_dir():
        try:
            children = list(base.iterdir())
        except OSError:
            children = []
        for child in children:
            if not child.is_dir():
                continue
            lp = log_phase_of(child.name) or (child.name if child.name in LOG_PHASES else None)
            if not lp:
                continue
            n = _round_max_in_dir(child)
            maxes[lp] = max(maxes.get(lp, 1), n)
            latest = child / f"round-{n}.jsonl"
            try:
                if latest.is_file() and latest.stat().st_size > 0 and _round_file_claims_session(latest):
                    used.add(lp)
            except OSError:
                pass
    legacy = live_events_path(project_id)
    if legacy.is_file():
        _, parsed, _ = _load_cached_events(legacy)
        annotated = _annotate_sessions(parsed)
        seen_lp: set[str] = set()
        for _, ev in parsed:
            lp = log_phase_of(str(ev.get("phase") or ev.get("role") or ""))
            if lp:
                seen_lp.add(lp)
        for lp, n in annotated.items():
            if lp not in LOG_PHASES:
                continue
            maxes[lp] = max(maxes.get(lp, 1), n)
            if lp in seen_lp:
                used.add(lp)
    return maxes, used


def _session_count_log_phase(project_id: int, log_phase: str) -> int:
    base = _live_events_dir(project_id)
    dedicated = base / _safe_phase_dir(log_phase)
    n = max(1, _round_max_in_dir(dedicated))
    control = control_phase_of(log_phase)
    if control and control != log_phase:
        parent = base / _safe_phase_dir(control)
        dedicated_has = False
        try:
            dedicated_has = dedicated.is_dir() and any(dedicated.glob("round-*.jsonl"))
        except OSError:
            dedicated_has = False
        if not dedicated_has and parent.is_dir():
            n = max(n, _matching_session_max_in_dir(parent, log_phase))
    if log_phase in ("fast-worker", "sink-triage", "bypass-worker"):
        n = max(n, _matching_session_max_in_dir(base / "system", log_phase))
    return max(n, _legacy_session_max(project_id, log_phase))


def _session_count_for_filter(project_id: int, phase: str | None) -> int:
    wanted = log_phases_for_filter(phase)
    if wanted is None:
        wanted = LOG_PHASES
    n = 1
    for lp in wanted:
        n = max(n, _session_count_log_phase(project_id, lp))
    return n


def _session_count(project_id: int, control: str) -> int:
    return _session_count_for_filter(project_id, control)


def _load_project_events(
    project_id: int,
    phase: str | None,
    session: int | None = None,
) -> list[tuple[int, dict[str, Any]]]:
    paths = _split_event_paths(project_id, phase, session)
    legacy = live_events_path(project_id)
    if legacy.exists():
        paths.append(legacy)

    events: list[tuple[int, dict[str, Any]]] = []
    seen_paths: set[str] = set()
    for path in paths:
        key = str(path)
        if key in seen_paths:
            continue
        seen_paths.add(key)
        _, parsed, _ = _load_cached_events(path)
        events.extend(parsed)
    events.sort(key=lambda item: item[0])
    return events


def _project_next_seq_from_files(project_id: int) -> int:
    events = _load_project_events(project_id, None)
    return max((idx + 1 for idx, _ in events), default=0)


def _next_event_seq(project_id: int) -> int:
    seq_path = _event_seq_path(project_id)
    key = str(seq_path)
    cached = _seq_cache.get(key)
    if cached is None:
        try:
            cached = int(seq_path.read_text(encoding="utf-8").strip())
        except (FileNotFoundError, ValueError, OSError):
            cached = _project_next_seq_from_files(project_id)
    seq = max(0, cached)
    _seq_cache[key] = seq + 1
    try:
        seq_path.parent.mkdir(parents=True, exist_ok=True)
        seq_path.write_text(str(seq + 1), encoding="utf-8")
    except OSError:
        pass
    return seq


def _parse_event_line(raw: str, idx: int) -> dict[str, Any] | None:
    line = raw.strip()
    if not line:
        return None
    try:
        ev = json.loads(line)
    except json.JSONDecodeError:
        return None
    if not isinstance(ev, dict):
        return None
    item = dict(ev)
    raw_seq = item.get("seq")
    item["seq"] = raw_seq if isinstance(raw_seq, int) and raw_seq >= 0 else idx
    return item


def _default_session_max() -> dict[str, int]:
    return {lp: 1 for lp in LOG_PHASES}


def _read_events_from_start(path) -> tuple[int, int, int, list[tuple[int, dict[str, Any]]]]:
    events: list[tuple[int, dict[str, Any]]] = []
    file_end = 0
    line_count = 0
    with path.open("r", encoding="utf-8") as f:
        while True:
            raw = f.readline()
            if not raw:
                break
            ev = _parse_event_line(raw, line_count)
            if ev:
                seq = int(ev["seq"])
                events.append((seq, ev))
                file_end = max(file_end, seq + 1)
            line_count += 1
        byte_offset = f.tell()
    return file_end, line_count, byte_offset, events


def _load_cached_events(path) -> tuple[int, list[tuple[int, dict[str, Any]]], dict[str, int]]:
    path_key = str(path)
    if not path.exists():
        with _cache_lock:
            _event_cache[path_key] = _EventCache(session_max=_default_session_max())
            cached = _event_cache[path_key]
            return cached.file_end, cached.events, cached.session_max

    stat = path.stat()
    with _cache_lock:
        cached = _event_cache.get(path_key)
        if cached and cached.size == stat.st_size and cached.mtime_ns == stat.st_mtime_ns:
            return cached.file_end, cached.events, cached.session_max

        if cached and stat.st_size >= cached.size:
            events = list(cached.events)
            file_end = cached.file_end
            line_count = cached.line_count
            try:
                with path.open("r", encoding="utf-8") as f:
                    f.seek(cached.byte_offset)
                    while True:
                        raw = f.readline()
                        if not raw:
                            break
                        ev = _parse_event_line(raw, line_count)
                        if ev:
                            seq = int(ev["seq"])
                            events.append((seq, ev))
                            file_end = max(file_end, seq + 1)
                        line_count += 1
                    byte_offset = f.tell()
            except OSError:
                file_end, line_count, byte_offset, events = _read_events_from_start(path)
        else:
            file_end, line_count, byte_offset, events = _read_events_from_start(path)

        session_max = _annotate_sessions(events)
        cached = _EventCache(
            mtime_ns=stat.st_mtime_ns,
            size=stat.st_size,
            byte_offset=byte_offset,
            file_end=file_end,
            line_count=line_count,
            events=events,
            session_max=session_max,
        )
        _event_cache[path_key] = cached
        return cached.file_end, cached.events, cached.session_max


def _append_cached_event(
    path_key: str,
    before_size: int,
    size: int,
    mtime_ns: int,
    byte_offset: int,
    ev: dict[str, Any],
) -> None:
    with _cache_lock:
        cached = _event_cache.get(path_key)
        if not cached:
            return
        if cached.size != before_size:
            _event_cache.pop(path_key, None)
            return
        item = dict(ev)
        seq = int(item.get("seq") if isinstance(item.get("seq"), int) else cached.file_end)
        item["seq"] = seq
        cached.events.append((seq, item))
        cached.file_end = max(cached.file_end, seq + 1)
        cached.line_count += 1
        cached.session_max = dict(cached.session_max or _default_session_max())
        lp = log_phase_of(str(item.get("phase") or item.get("role") or ""))
        if lp:
            cached.session_max[lp] = max(cached.session_max.get(lp, 1), int(item.get("session") or 1))
        cached.mtime_ns = mtime_ns
        cached.size = size
        cached.byte_offset = byte_offset


def _annotate_sessions(parsed: list[tuple[int, dict[str, Any]]]) -> dict[str, int]:
    """给每条事件补 session；返回各小阶段当前最大轮次。"""
    curs = {lp: 1 for lp in LOG_PHASES}
    for _, ev in parsed:
        lp = log_phase_of(str(ev.get("phase") or ev.get("role") or ""))
        if not lp:
            continue
        raw = ev.get("session")
        if isinstance(raw, int) and raw > 0:
            curs[lp] = max(curs[lp], raw)
            continue
        if is_session_start(ev):
            curs[lp] += 1
        ev["session"] = curs[lp]
    return curs


@dataclass
class EventsPage:
    events: list[dict[str, Any]] = field(default_factory=list)
    offset: int = 0
    done: bool = False
    oldest: int = 0
    has_older: bool = False
    total: int = 0
    file_end: int = 0
    session: int = 1
    session_count: int = 1


live_log = LiveLog()
