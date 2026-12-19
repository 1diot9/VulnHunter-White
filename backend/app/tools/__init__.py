"""Tool registry, ACL, dispatch, and logging."""

from __future__ import annotations

import json
import os
import queue
import shutil
import sys
import threading
import time
import traceback
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Callable

from ..models import SessionLocal, ToolLog
from ..services.live_log import live_log

ToolHandler = Callable[["ToolContext", dict[str, Any]], dict[str, Any]]

# Tools that may run in parallel within one assistant turn
PARALLEL_SAFE = frozenset(
    {
        "Read",
        "Grep",
        "Glob",
        "SearchOldVuln",
        "SearchTools",
        "WebSearch",
        "MarkCodeIntel",
        "FindSymbol",
        "FindCallers",
        "FindCallees",
        "TraceCalls",
    }
)

SHELL_TOOLS = frozenset({"Bash", "PowerShell"})
_CODE_INTEL_QUERY_TOOLS = frozenset({"FindSymbol", "FindCallers", "FindCallees", "TraceCalls"})
UNCONSTRAINED_PLAN_TOOLS = frozenset(
    {
        "FigShow",
        "FigFact",
        "FigIntend",
        "FigActivate",
        "FigMerge",
        "FigPrune",
        "FinishRound",
        "Read",
        "Grep",
        "Glob",
        "Write",
    }
)
# Hidden and rejected when a pending vuln has hit consecutive reviewer timeouts.
_STATIC_FORCED_BLOCKED_TOOLS = frozenset(
    {"Bash", "PowerShell", "CollectLabFingerprints", "RunCode"}
)
_SHELL_DISPATCH_TIMEOUT_DEFAULT = 120
_SHELL_DISPATCH_TIMEOUT_MAX = 180
_SHELL_DISPATCH_TIMEOUT_GRACE = 10


def native_shell_tool() -> str:
    """Detect the host-native shell tool. Inject exactly one of Bash / PowerShell."""
    windows = os.name == "nt" or sys.platform.startswith(("win", "cygwin"))
    has_powershell = bool(shutil.which("powershell") or shutil.which("pwsh"))
    has_bash = bool(Path("/bin/bash").exists() or shutil.which("bash"))
    if windows:
        if has_powershell:
            return "PowerShell"
        if has_bash:
            return "Bash"
        return "PowerShell"
    if has_bash:
        return "Bash"
    if has_powershell:
        return "PowerShell"
    return "Bash"


def tools_allowed_for_role(role: str) -> frozenset[str]:
    """Role ACL with the non-native shell stripped so the model only sees one."""
    allowed = ROLE_ACL.get(role, frozenset())
    native = native_shell_tool()
    return frozenset(name for name in allowed if name not in SHELL_TOOLS or name == native)


def _unconstrained_round_kind(
    role: str,
    project_id: int | None,
    round_kind: str | None = None,
) -> str:
    if role not in ("unconstrained_worker", "unconstrained-worker"):
        return ""
    kind = str(round_kind or "").strip().lower()
    if kind in ("plan", "audit"):
        return kind
    if project_id is not None:
        from ..fact_intent.store import current_round_kind

        return current_round_kind(project_id) or "audit"
    return "audit"


ROLE_ACL: dict[str, frozenset[str]] = {
    "recon": frozenset(
        {
            "Read",
            "Grep",
            "Glob",
            "Write",
            "Bash",
            "PowerShell",
            "TodoWrite",
            "MarkSource",
            "FinishReconMap",
            "MarkCodeIntel",
        }
    ),
    "recon_attack_surface": frozenset(
        {
            "Read",
            "Grep",
            "Glob",
            "Write",
            "Bash",
            "PowerShell",
            "TodoWrite",
                "FinishAttackSurface",
        }
    ),
    "recon_source_ext": frozenset(
        {
            "Read",
            "Grep",
            "Glob",
            "TodoWrite",
            "AddSourceExt",
        }
    ),
    "recon_old_vuln": frozenset(
        {
            "Read",
            "TodoWrite",
            "SearchOldVuln",
            "WriteOldVuln",
        }
    ),
    "recon_old_vuln_ghsa": frozenset(
        {
            "Read",
            "TodoWrite",
            "WebSearch",
            "SearchOldVuln",
            "WriteOldVuln",
            "SearchGHSA",
            "SearchGitHubIssues",
        }
    ),
    "recon_mark": frozenset(
        {
            "MarkSource",
            "MarkWeight",
            "MarkSkip",
        }
    ),
    "worker": frozenset(
        {
            "Read",
            "Grep",
            "Glob",
            "Write",
            "Bash",
            "PowerShell",
            "TodoWrite",
            "SearchOldVuln",
            "SubmitVuln",
            "RunCode",
            "ReadCveRecord",
            "SetCveRecordField",
            "AppendAffectedLocations",
            "FinishFile",
            "FinishRound",
            "FinishFix",
                "FindSymbol",
            "FindCallers",
            "FindCallees",
            "TraceCalls",
        }
    ),
    "fast_worker": frozenset(
        {
            "Read",
            "Grep",
            "Glob",
            "Write",
            "Bash",
            "PowerShell",
            "SearchOldVuln",
            "SubmitVuln",
            "RunCode",
            "ReadCveRecord",
            "SetCveRecordField",
            "AppendAffectedLocations",
            "FinishSink",
            "FindSymbol",
            "FindCallers",
            "FindCallees",
            "TraceCalls",
        }
    ),
    "bypass_worker": frozenset(
        {
            "Read",
            "Grep",
            "Glob",
            "Write",
            "Bash",
            "PowerShell",
            "SearchOldVuln",
            "SubmitVuln",
            "RunCode",
            "ReadCveRecord",
            "SetCveRecordField",
            "AppendAffectedLocations",
            "FinishBypass",
            "FindSymbol",
            "FindCallers",
            "FindCallees",
            "TraceCalls",
        }
    ),
    "unconstrained_worker": frozenset(
        {
            "Read",
            "Grep",
            "Glob",
            "Write",
            "Bash",
            "PowerShell",
            "TodoWrite",
            "SearchOldVuln",
            "SubmitVuln",
            "RunCode",
            "ReadCveRecord",
            "SetCveRecordField",
            "AppendAffectedLocations",
            "FinishRound",
                "FindSymbol",
            "FindCallers",
            "FindCallees",
            "TraceCalls",
            "FigShow",
            "FigIntend",
            "FigPropose",
            "FigActivate",
            "FigFact",
            "FigMerge",
            "FigPrune",
            "Agent",
            "MessageAgent",
        }
    ),
    "unconstrained_subagent": frozenset(
        {
            "Read",
            "Grep",
            "Glob",
                "FindSymbol",
            "FindCallers",
            "FindCallees",
            "TraceCalls",
        }
    ),
    "sink_triage": frozenset({"FinishSinkTriage"}),
    "reviewer": frozenset(
        {
            "Read",
            "Grep",
            "Glob",
            "Write",
            "Bash",
            "PowerShell",
            "TodoWrite",
            "SearchOldVuln",
            "SearchTools",
            "SearchGHSA",
            "ConfirmVuln",
            "CollectLabFingerprints",
            "MergeIntoVuln",
            "MarkFalsePositive",
            "ReturnToWorker",
            "RequestLabRebuild",
            "RecordLabRepair",
            "RunCode",
            "ReadCveRecord",
            "SetCveRecordField",
                "FindSymbol",
            "FindCallers",
            "FindCallees",
            "TraceCalls",
        }
    ),
    "reviewer_lab": frozenset(
        {
            "Read",
            "Grep",
            "Glob",
            "Write",
            "Bash",
            "PowerShell",
            "TodoWrite",
            "FinishLab",
        }
    ),
    "fix": frozenset(
        {
            "Read",
            "Grep",
            "Glob",
            "Write",
            "Bash",
            "PowerShell",
            "TodoWrite",
            "SearchOldVuln",
                "FinishFix",
            "SubmitVuln",
            "ReadCveRecord",
            "SetCveRecordField",
            "AppendAffectedLocations",
        }
    ),
    "verifier": frozenset(
        {
            "Read",
            "Grep",
            "Glob",
            "Write",
            "Bash",
            "PowerShell",
            "TodoWrite",
            "FofaSearch",
            "AskUser",
            "FinishVerifier",
        }
    ),
    "attack_chain": frozenset(
        {
            "Read",
            "Grep",
            "Write",
            "Bash",
            "PowerShell",
            "TodoWrite",
            "SearchOldVuln",
            "SubmitAttackChain",
            "IndexAttackChain",
            "FinishAttackChain",
        }
    ),
    "vuln_dedup": frozenset(
        {
            "Read",
            "Grep",
            "Glob",
            "TodoWrite",
            "SearchOldVuln",
            "RecordVulnDedup",
            "FinishVulnDedup",
        }
    ),
    "cli_indexer": frozenset(
        {
            "Read",
            "Grep",
            "Glob",
            "Bash",
            "PowerShell",
            "FinishIndex",
        }
    ),
}


@dataclass
class ToolContext:
    project_id: int
    role: str
    phase: str
    phase_run_id: int | None = None
    worker_id: str | None = None
    vuln_id: int | None = None
    file_path: str | None = None
    workspace_root: str | None = None
    silent: bool = False
    log_path: str | None = None
    cancel_requested: Callable[[], bool] = field(default=lambda: False)
    cancel_event: threading.Event | None = None
    pause_event: threading.Event | None = None
    state: dict[str, Any] = field(default_factory=dict)
    llm: Any | None = None
    runtime_role: str = ""
    runtime_round_id: str = ""


@dataclass
class ToolSpec:
    name: str
    description: str
    parameters: dict[str, Any]
    handler: ToolHandler
    parallel_safe: bool = False
    group: str = ""


def _unconstrained_finish_round_parameters(parameters: dict[str, Any]) -> dict[str, Any]:
    note = (
        "本轮总结（中文）。须含 ## 本轮结论、## 静态发现、## 排除项、"
        "## 未验证项、## 图维护、## 下一步。下一步只列图上已有开放意图编号；"
        "审计轮只总结系统指定意图，新分支写入待激活意图。"
    )
    props = dict(parameters.get("properties") or {})
    for key in ("report", "summary"):
        if key in props and isinstance(props[key], dict):
            props[key] = {**props[key], "description": note}
    return {**parameters, "properties": props}


class ToolRegistry:
    def __init__(self) -> None:
        self._tools: dict[str, ToolSpec] = {}
        self._register_group = ""

    def set_group(self, group: str) -> None:
        """Tag tools registered until the next set_group('')."""
        self._register_group = group or ""

    def register(self, spec: ToolSpec) -> None:
        if self._register_group and not spec.group:
            spec.group = self._register_group
        self._tools[spec.name] = spec

    def get(self, name: str) -> ToolSpec | None:
        return self._tools.get(name)

    def specs(self) -> list[ToolSpec]:
        return [self._tools[name] for name in sorted(self._tools)]

    def _shell_dispatch_timeout(self, arguments: dict[str, Any]) -> int:
        try:
            requested = int(arguments.get("timeout") or _SHELL_DISPATCH_TIMEOUT_DEFAULT)
        except (TypeError, ValueError):
            requested = _SHELL_DISPATCH_TIMEOUT_DEFAULT
        return max(1, min(requested, _SHELL_DISPATCH_TIMEOUT_MAX)) + _SHELL_DISPATCH_TIMEOUT_GRACE

    def _dispatch_shell_with_hard_timeout(
        self,
        spec: ToolSpec,
        ctx: ToolContext,
        arguments: dict[str, Any],
    ) -> dict[str, Any]:
        """Keep AgentLoop moving even if a shell child process defeats the shell runner."""
        timeout = self._shell_dispatch_timeout(arguments)
        done: queue.Queue[tuple[str, Any]] = queue.Queue(maxsize=1)

        def _target() -> None:
            try:
                done.put(("result", spec.handler(ctx, arguments)), block=False)
            except Exception as e:  # noqa: BLE001
                done.put(("error", (e, traceback.format_exc()[-2000:])), block=False)

        t = threading.Thread(
            target=_target,
            name=f"vh-tool-{spec.name}-{ctx.project_id}-{ctx.phase_run_id or 'na'}",
            daemon=True,
        )
        t.start()
        t.join(timeout)
        if t.is_alive():
            return {
                "ok": False,
                "error": (
                    f"工具调用硬超时 ({timeout}s)，已返回失败让 Agent 继续；"
                    "底层 shell 可能仍在系统回收中。请给 curl/docker/网络命令设置自身超时后重试。"
                ),
                "error_class": "local",
                "hard_timeout": True,
            }
        try:
            kind, payload = done.get_nowait()
        except queue.Empty:
            return {"ok": False, "error": "工具线程无结果返回", "error_class": "local"}
        if kind == "error":
            err, tb = payload
            return {
                "ok": False,
                "error": str(err),
                "error_class": "local",
                "traceback": tb,
            }
        return payload

    def openai_tools_for_role(
        self,
        role: str,
        *,
        project_id: int | None = None,
        vuln_id: int | None = None,
        round_kind: str | None = None,
    ) -> list[dict[str, Any]]:
        from .phase_worker import unconstrained_finish_round_description

        allowed = tools_allowed_for_role(role)
        if project_id is not None:
            from ..code_intelligence.service import index_ready, status_payload

            code_intel = status_payload(project_id)
            if not code_intel.get("enabled"):
                allowed = allowed - _CODE_INTEL_QUERY_TOOLS - {"MarkCodeIntel"}
            elif not index_ready(project_id):
                allowed = allowed - _CODE_INTEL_QUERY_TOOLS
        miner_roles = {"worker", "fast_worker", "bypass_worker", "unconstrained_worker"}
        hide_run_code = role == "reviewer"
        hide_dynamic_tools = False
        if project_id is not None and role in miner_roles:
            from ..dynamic_verify import project_is_harness

            hide_run_code = not project_is_harness(project_id)
        unconstrained = role in ("unconstrained_worker", "unconstrained-worker")
        resolved_kind = _unconstrained_round_kind(role, project_id, round_kind)
        if unconstrained and resolved_kind == "plan":
            allowed = allowed & UNCONSTRAINED_PLAN_TOOLS
        hide_intend = unconstrained and resolved_kind != "plan"
        hide_activate = unconstrained and resolved_kind != "plan"
        hide_propose = unconstrained and resolved_kind == "plan"
        if role == "reviewer" and project_id is not None:
            from ..dynamic_verify import project_is_harness, vuln_forces_static_review

            hide_run_code = not project_is_harness(project_id)
            hide_dynamic_tools = vuln_forces_static_review(project_id=project_id, vuln_id=vuln_id)
            if hide_dynamic_tools:
                hide_run_code = True
        out: list[dict[str, Any]] = []
        for name in sorted(allowed):
            if name == "RunCode" and hide_run_code:
                continue
            if hide_dynamic_tools and name in _STATIC_FORCED_BLOCKED_TOOLS:
                continue
            if hide_intend and name == "FigIntend":
                continue
            if hide_activate and name == "FigActivate":
                continue
            if hide_propose and name == "FigPropose":
                continue
            spec = self._tools.get(name)
            if not spec:
                continue
            description = spec.description
            parameters = spec.parameters
            if unconstrained and name == "FinishRound":
                description = unconstrained_finish_round_description()
                parameters = _unconstrained_finish_round_parameters(spec.parameters)
            out.append(
                {
                    "type": "function",
                    "function": {
                        "name": spec.name,
                        "description": description,
                        "parameters": parameters,
                    },
                }
            )
        return out

    def _event_log(self, ctx: ToolContext):
        if getattr(ctx, "silent", False) and getattr(ctx, "log_path", None):
            from ..services.cli_tool_index import file_event_log

            return file_event_log(Path(str(ctx.log_path)))
        return live_log

    def dispatch(self, ctx: ToolContext, name: str, arguments: dict[str, Any] | str) -> dict[str, Any]:
        allowed = tools_allowed_for_role(ctx.role)
        events = self._event_log(ctx)
        if name not in allowed:
            if name in SHELL_TOOLS:
                result = {
                    "ok": False,
                    "error": f"当前系统仅注入 {native_shell_tool()}，未提供 {name}",
                    "error_class": "call",
                }
            else:
                result = {
                    "ok": False,
                    "error": f"角色 {ctx.role} 无权调用工具 {name}",
                    "error_class": "call",
                }
            events.tool(ctx.project_id, name, {}, result, phase=ctx.phase, role=ctx.role, ctx=ctx)
            return result
        if name in _CODE_INTEL_QUERY_TOOLS or name == "MarkCodeIntel":
            from ..code_intelligence.service import index_ready, status_payload

            code_intel = status_payload(ctx.project_id)
            if name == "MarkCodeIntel" and not code_intel.get("enabled"):
                result = {
                    "ok": False,
                    "error": "本项目未开启代码库；不要调用 MarkCodeIntel",
                    "error_class": "call",
                }
            elif name in _CODE_INTEL_QUERY_TOOLS and not index_ready(ctx.project_id):
                result = {
                    "ok": False,
                    "error": (
                        "本项目未启用代码库或 CodeGraph 尚未就绪，禁止调用 "
                        f"{name}；请使用 Read / Grep"
                    ),
                    "error_class": "call",
                }
            else:
                result = None
            if result is not None:
                events.tool(ctx.project_id, name, {}, result, phase=ctx.phase, role=ctx.role, ctx=ctx)
                return result
        state = getattr(ctx, "state", {}) or {}
        round_kind = _unconstrained_round_kind(
            ctx.role,
            ctx.project_id,
            str(state.get("unconstrained_round_kind") or ""),
        )
        if round_kind == "plan" and name == "FigPropose":
            result = {
                "ok": False,
                "error": "FigPropose 只在审计轮可用；规划轮请用 FigIntend 或 FigActivate。",
                "error_class": "call",
            }
            events.tool(ctx.project_id, name, {}, result, phase=ctx.phase, role=ctx.role, ctx=ctx)
            return result
        if round_kind == "plan" and name not in UNCONSTRAINED_PLAN_TOOLS:
            result = {
                "ok": False,
                "error": "当前是规划轮，只能确认事实、声明或激活意图、整理图和结束本轮；请下一轮审计意图。",
                "error_class": "call",
            }
            events.tool(ctx.project_id, name, {}, result, phase=ctx.phase, role=ctx.role, ctx=ctx)
            return result
        if round_kind == "audit" and name in ("FigIntend", "FigActivate"):
            result = {
                "ok": False,
                "error": f"{name} 只在规划轮可用；审计轮请用 FigFact 或 FigPropose。",
                "error_class": "call",
            }
            events.tool(ctx.project_id, name, {}, result, phase=ctx.phase, role=ctx.role, ctx=ctx)
            return result
        if ctx.role == "reviewer" and name in _STATIC_FORCED_BLOCKED_TOOLS:
            from ..dynamic_verify import vuln_forces_static_review

            if vuln_forces_static_review(project_id=ctx.project_id, vuln_id=ctx.vuln_id):
                result = {
                    "ok": False,
                    "error": (
                        "本条漏洞已连续超时，本轮仅允许静态审核"
                        "（禁止 Shell / poc.py / docker / CollectLabFingerprints / RunCode）"
                    ),
                    "error_class": "call",
                }
                events.tool(
                    ctx.project_id,
                    name,
                    arguments if isinstance(arguments, dict) else {},
                    result,
                    phase=ctx.phase,
                    role=ctx.role,
                    ctx=ctx,
                )
                return result
        spec = self._tools.get(name)
        if not spec:
            result = {"ok": False, "error": f"未知工具: {name}", "error_class": "call"}
            events.tool(ctx.project_id, name, {}, result, phase=ctx.phase, role=ctx.role, ctx=ctx)
            return result
        if isinstance(arguments, str):
            try:
                arguments = json.loads(arguments) if arguments.strip() else {}
            except json.JSONDecodeError as e:
                result = {"ok": False, "error": f"参数 JSON 无效: {e}", "error_class": "call"}
                events.tool(ctx.project_id, name, {}, result, phase=ctx.phase, role=ctx.role, ctx=ctx)
                return result
        if not isinstance(arguments, dict):
            result = {"ok": False, "error": "参数必须是对象", "error_class": "call"}
            events.tool(ctx.project_id, name, {}, result, phase=ctx.phase, role=ctx.role, ctx=ctx)
            return result

        if not getattr(ctx, "silent", False):
            events.tool(ctx.project_id, name, arguments, None, phase=ctx.phase, role=ctx.role, started=True, ctx=ctx)

        started = time.time()
        try:
            if name in SHELL_TOOLS:
                result = self._dispatch_shell_with_hard_timeout(spec, ctx, arguments)
            else:
                result = spec.handler(ctx, arguments)
            if not isinstance(result, dict):
                result = {"ok": True, "result": result}
            if "ok" not in result:
                result = {"ok": True, **result}
        except Exception as e:  # noqa: BLE001
            result = {
                "ok": False,
                "error": str(e),
                "error_class": "local",
                "traceback": traceback.format_exc()[-2000:],
            }
        duration_ms = (time.time() - started) * 1000
        if not result.get("ok") and result.get("error_class") == "local":
            self._log_local_exec_error(ctx, name, arguments, result, duration_ms)
            events.tool_exec_error(
                ctx.project_id,
                name,
                arguments,
                result,
                phase=ctx.phase,
                role=ctx.role,
                duration_ms=duration_ms,
                phase_run_id=ctx.phase_run_id,
                ctx=ctx,
            )
        self._log(ctx, name, arguments, result, duration_ms)
        events.tool(
            ctx.project_id,
            name,
            arguments,
            result,
            phase=ctx.phase,
            role=ctx.role,
            ctx=ctx,
        )
        return result

    def _log_local_exec_error(
        self,
        ctx: ToolContext,
        name: str,
        arguments: dict[str, Any],
        result: dict[str, Any],
        duration_ms: float,
    ) -> None:
        if getattr(ctx, "silent", False) or not ctx.project_id:
            return
        try:
            from ..services.paths import tool_exec_errors_path

            path = tool_exec_errors_path(ctx.project_id)
            path.parent.mkdir(parents=True, exist_ok=True)
            row = {
                "ts": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
                "phase": ctx.phase,
                "role": ctx.role,
                "tool": name,
                "args": json.dumps(arguments, ensure_ascii=False)[:4000],
                "error": str(result.get("error") or "")[:2000],
                "traceback": str(result.get("traceback") or "")[:2000],
                "duration_ms": duration_ms,
                "phase_run_id": ctx.phase_run_id,
            }
            with path.open("a", encoding="utf-8") as f:
                f.write(json.dumps(row, ensure_ascii=False) + "\n")
        except Exception:  # noqa: BLE001
            pass

    def _log(
        self,
        ctx: ToolContext,
        name: str,
        arguments: dict[str, Any],
        result: dict[str, Any],
        duration_ms: float,
    ) -> None:
        if getattr(ctx, "silent", False) or not ctx.project_id:
            return
        try:
            error_class = result.get("error_class")
            if result.get("ok"):
                error_class = None
            elif error_class not in ("local", "call"):
                error_class = None
            with SessionLocal() as db:
                db.add(
                    ToolLog(
                        project_id=ctx.project_id,
                        phase_run_id=ctx.phase_run_id,
                        tool_name=name,
                        role=ctx.role,
                        input_json=json.dumps(arguments, ensure_ascii=False)[:20000],
                        output_json=json.dumps(result, ensure_ascii=False)[:50000],
                        success=bool(result.get("ok", False)),
                        error=str(result.get("error") or "")[:2000] or None,
                        error_class=error_class,
                        duration_ms=duration_ms,
                    )
                )
                db.commit()
        except Exception:  # noqa: BLE001
            pass


registry = ToolRegistry()


def register_all_tools() -> None:
    """Import tool modules so they self-register."""
    from . import common  # noqa: F401
    from . import phase_recon  # noqa: F401
    from . import phase_worker  # noqa: F401
    from . import phase_fast  # noqa: F401
    from . import phase_bypass  # noqa: F401
    from . import phase_reviewer  # noqa: F401
    from . import phase_cli_index  # noqa: F401
    from . import phase_verifier  # noqa: F401
    from . import phase_attack_chain  # noqa: F401
    from . import phase_vuln_dedup  # noqa: F401
    from . import run_code  # noqa: F401
    from . import phase_cve_record  # noqa: F401
    from . import phase_code_intel  # noqa: F401
    from . import phase_fact_intent  # noqa: F401
    from . import phase_subagent  # noqa: F401
