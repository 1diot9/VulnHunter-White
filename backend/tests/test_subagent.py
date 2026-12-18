"""Unconstrained sub-agent tools: ACL, background dispatch, messaging, results."""

from __future__ import annotations

import json
import queue
import threading
import time

from app.agent.loop import AgentLoop, LoopResult
from app.services.llm_settings import ResolvedLlm, clamp_subagent_max_turns
from app.services.llm_thread import llm_thread_limiter
from app.tools import ROLE_ACL, ToolContext, registry
from app.tools.phase_subagent import (
    _agent,
    _message_agent,
    consume_subagent_results,
    execute_subagent,
    inflight_subagents,
    pin_subagent_model,
    reset_subagent_slots,
)


def _ctx(project: int, role: str = "unconstrained_worker", phase_run_id: int = 7) -> ToolContext:
    return ToolContext(
        project_id=project,
        role=role,
        phase="unconstrained-worker",
        phase_run_id=phase_run_id,
    )


def _llm(model: str = "test-model") -> ResolvedLlm:
    return ResolvedLlm(
        base_url="http://example.invalid/v1",
        wire_api="chat",
        model=model,
        api_key="test",
        source="test",
    )


def _wait_inflight(ctx: ToolContext, expected: int = 0, timeout: float = 3.0) -> None:
    deadline = time.monotonic() + timeout
    while inflight_subagents(ctx) != expected and time.monotonic() < deadline:
        time.sleep(0.01)
    assert inflight_subagents(ctx) == expected


def test_agent_tool_only_on_unconstrained_parent(tmp_env):
    assert "Agent" in ROLE_ACL["unconstrained_worker"]
    assert "MessageAgent" in ROLE_ACL["unconstrained_worker"]
    assert "Agent" not in ROLE_ACL["unconstrained_subagent"]
    assert "MessageAgent" not in ROLE_ACL["unconstrained_subagent"]
    assert "Agent" not in ROLE_ACL["worker"]
    assert "MessageAgent" not in ROLE_ACL["worker"]
    assert "Agent" not in ROLE_ACL["fast_worker"]
    assert "MessageAgent" not in ROLE_ACL["fast_worker"]
    assert "Agent" not in ROLE_ACL["bypass_worker"]
    assert "MessageAgent" not in ROLE_ACL["bypass_worker"]
    assert "Agent" not in ROLE_ACL["reviewer"]
    assert "MessageAgent" not in ROLE_ACL["reviewer"]
    assert "SubmitVuln" not in ROLE_ACL["unconstrained_subagent"]
    assert "FigFact" not in ROLE_ACL["unconstrained_subagent"]
    assert "Write" not in ROLE_ACL["unconstrained_subagent"]
    assert "Bash" not in ROLE_ACL["unconstrained_subagent"]
    assert "PowerShell" not in ROLE_ACL["unconstrained_subagent"]
    assert "Read" in ROLE_ACL["unconstrained_subagent"]
    parent = {t["function"]["name"] for t in registry.openai_tools_for_role("unconstrained_worker")}
    assert {"Agent", "MessageAgent"} <= parent
    assert "StopAgent" not in parent
    assert "WaitAgent" not in parent
    child = {t["function"]["name"] for t in registry.openai_tools_for_role("unconstrained_subagent")}
    assert "Agent" not in child
    assert "MessageAgent" not in child
    assert "SubmitVuln" not in child
    denied = registry.dispatch(_ctx(1, role="worker"), "Agent", {"description": "x", "prompt": "y"})
    assert denied["ok"] is False
    assert "无权" in denied["error"]


def test_subagent_cap_and_nested_reject(tmp_env, project, monkeypatch):
    reset_subagent_slots()
    release = threading.Event()
    ready = threading.Event()
    seen: list[int] = []
    arrived = {"n": 0}
    arrive_lock = threading.Lock()

    def fake(ctx, args, *, message_source=None):
        seen.append(inflight_subagents(ctx))
        with arrive_lock:
            arrived["n"] += 1
            if arrived["n"] >= 2:
                ready.set()
        assert release.wait(timeout=3)
        return {"ok": True, "description": args.get("description"), "result": "结论 A"}

    monkeypatch.setattr("app.tools.phase_subagent.execute_subagent", fake)
    ctx = _ctx(project)
    first = _agent(ctx, {"description": "查认证", "prompt": "读 auth 过滤器"})
    second = _agent(ctx, {"description": "查入口", "prompt": "读 controller"})
    assert first["ok"] is True and first["status"] == "running"
    assert second["ok"] is True and second["status"] == "running"
    assert first["agent_id"] != second["agent_id"]
    assert ready.wait(timeout=2)
    third = _agent(ctx, {"description": "第三个", "prompt": "不应该启动"})
    assert third["ok"] is False
    assert "最多" in third["error"]
    release.set()
    _wait_inflight(ctx)
    assert sorted(seen) == [1, 2] or sorted(seen) == [2, 2]
    results = consume_subagent_results(project, ctx.phase_run_id)
    assert len(results) == 2
    assert all(item.get("ok") for item in results)
    nested = _agent(
        _ctx(project, role="unconstrained_subagent"),
        {"description": "嵌套", "prompt": "再派一个"},
    )
    assert nested["ok"] is False
    assert "主 Agent" in nested["error"]
    empty = _agent(ctx, {"description": "", "prompt": "x"})
    assert empty["ok"] is False
    assert inflight_subagents(ctx) == 0


def test_execute_subagent_returns_child_text(tmp_env, project, monkeypatch):
    reset_subagent_slots()

    class _Watch:
        turn_count = 3

    class _FakeLoop:
        def __init__(self, **kwargs):
            self.kwargs = kwargs
            self.llm = kwargs["llm"]
            self.watchdog = _Watch()
            self._sticky_model = ""

        def run(self):
            assert self.kwargs["role"] == "unconstrained_subagent"
            assert self.kwargs["phase_run_id"] is None
            assert self.kwargs["silent"] is True
            assert self.kwargs["finish_on_text"] is True
            assert self.kwargs["message_source"] is None
            from app.config import settings

            assert self.kwargs["max_turns"] == 0
            assert self.kwargs["timeout_sec"] == settings.timeout_worker_round
            out = LoopResult(ok=True, state={})
            out.stop_reason = "subagent_done"
            out.final_text = "结论：匿名过滤器放行 /api/ping。证据：src/Auth.java:12"
            return out

    monkeypatch.setattr("app.agent.loop.AgentLoop", _FakeLoop)
    parent_llm = ResolvedLlm(
        base_url="http://127.0.0.1/v1",
        wire_api="chat",
        model="bound-parent-model",
        api_key="k",
        source="provider:default",
        endpoint_id="ep-bound",
        default_context_window=32000,
    )
    ctx = _ctx(project)
    ctx.llm = parent_llm
    out = execute_subagent(ctx, {"description": "查过滤器", "prompt": "Auth.java 是否匿名放行 /api/ping"})
    assert out["ok"] is True
    assert "Auth.java:12" in out["result"]
    assert out["turns"] == 3
    assert out["stop_reason"] == "subagent_done"
    assert out["model"] == "bound-parent-model"
    assert inflight_subagents(ctx) == 0


def test_execute_subagent_does_not_mark_failed_partial_text_as_success(tmp_env, project, monkeypatch):
    reset_subagent_slots()

    class _Watch:
        turn_count = 2

    class _FakeLoop:
        def __init__(self, **kwargs):
            self.llm = kwargs["llm"]
            self.watchdog = _Watch()
            self._sticky_model = ""

        def run(self):
            return LoopResult(
                ok=False,
                state={},
                stop_reason="timeout",
                final_text="只查到一半",
                error="子 Agent 超时",
            )

    monkeypatch.setattr("app.agent.loop.AgentLoop", _FakeLoop)
    out = execute_subagent(_ctx(project), {"description": "查过滤器", "prompt": "继续调查"})
    assert out["ok"] is False
    assert out["result"] == "只查到一半"
    assert out["error"] == "子 Agent 超时"


def test_message_agent_is_queued_and_injected_into_child_loop(tmp_env, project, monkeypatch):
    reset_subagent_slots()
    release = threading.Event()
    started = threading.Event()

    def fake(ctx, args, *, message_source=None):
        started.set()
        assert release.wait(timeout=3)
        messages = message_source() if message_source else []
        return {"ok": True, "description": args.get("description"), "result": "\n".join(messages)}

    monkeypatch.setattr("app.tools.phase_subagent.execute_subagent", fake)
    ctx = _ctx(project)
    started_child = _agent(ctx, {"description": "查认证", "prompt": "读 auth 过滤器"})
    assert started.wait(timeout=2)
    wrong_project = _message_agent(
        _ctx(project + 1),
        {"agent_id": started_child["agent_id"], "message": "不应送达"},
    )
    wrong_round = _message_agent(
        _ctx(project, phase_run_id=ctx.phase_run_id + 1),
        {"agent_id": started_child["agent_id"], "message": "不应送达"},
    )
    assert wrong_project["ok"] is False
    assert wrong_round["ok"] is False
    queued = _message_agent(
        ctx,
        {"agent_id": started_child["agent_id"], "message": "请立即返回已有线索"},
    )
    assert queued["ok"] is True and queued["status"] == "queued"
    release.set()
    _wait_inflight(ctx)
    results = consume_subagent_results(project, ctx.phase_run_id)
    assert len(results) == 1
    assert results[0]["result"] == "请立即返回已有线索"
    finished = _message_agent(
        ctx,
        {"agent_id": started_child["agent_id"], "message": "太晚了"},
    )
    assert finished["ok"] is False
    assert "已结束" in finished["error"]


def test_child_loop_receives_parent_message_before_model_call(tmp_env, project, monkeypatch):
    inbox: queue.Queue[str] = queue.Queue()
    inbox.put("请立即停止扩查并返回")
    captured: list[list[dict]] = []

    def source() -> list[str]:
        items: list[str] = []
        while not inbox.empty():
            items.append(inbox.get_nowait())
        return items

    def fake_chat(self, messages, tools, remaining):
        captured.append(list(messages))
        return (
            {"choices": [{"message": {"role": "assistant", "content": "已有线索总结"}}]},
            {"prompt_tokens": 0, "completion_tokens": 0, "total_tokens": 0},
            None,
        )

    monkeypatch.setattr(AgentLoop, "_acquire_llm_slot", lambda self: True)
    monkeypatch.setattr(AgentLoop, "_release_llm_slot", lambda self, log="": None)
    monkeypatch.setattr(AgentLoop, "_chat", fake_chat)
    loop = AgentLoop(
        project_id=project,
        role="unconstrained_subagent",
        phase="unconstrained-subagent",
        system_prompt="sys",
        user_prompt="task",
        llm=_llm(),
        silent=True,
        finish_on_text=True,
        message_source=source,
    )
    result = loop.run()
    assert result.ok is True
    assert result.final_text == "已有线索总结"
    assert any("请立即停止扩查并返回" in str(item.get("content") or "") for item in captured[0])


def test_completed_child_result_is_auto_injected_once(tmp_env, project, monkeypatch):
    reset_subagent_slots()

    def fake(ctx, args, *, message_source=None):
        return {
            "ok": True,
            "description": args.get("description"),
            "result": "结论：src/Auth.java:12 匿名放行",
            "stop_reason": "subagent_done",
        }

    monkeypatch.setattr("app.tools.phase_subagent.execute_subagent", fake)
    ctx = _ctx(project)
    child = _agent(ctx, {"description": "查认证", "prompt": "读 auth 过滤器"})
    _wait_inflight(ctx)
    loop = AgentLoop(
        project_id=project,
        role="unconstrained_worker",
        phase="unconstrained-worker",
        system_prompt="sys",
        user_prompt="task",
        phase_run_id=ctx.phase_run_id,
        llm=_llm(),
        silent=True,
    )
    monkeypatch.setattr(loop, "_persist", lambda *args, **kwargs: None)
    messages: list[dict] = []
    loop._maybe_inject_subagent_results(messages)
    assert len(messages) == 1
    assert child["agent_id"] in messages[0]["content"]
    assert "src/Auth.java:12" in messages[0]["content"]
    loop._maybe_inject_subagent_results(messages)
    assert len(messages) == 1


def test_parent_loop_continues_while_child_is_running(tmp_env, project, monkeypatch):
    reset_subagent_slots()
    release = threading.Event()
    started = threading.Event()
    chat_calls = {"n": 0}

    def fake_child(ctx, args, *, message_source=None):
        started.set()
        assert release.wait(timeout=3)
        return {"ok": True, "description": args.get("description"), "result": "子 Agent 结论"}

    def fake_chat(self, messages, tools, remaining):
        chat_calls["n"] += 1
        if chat_calls["n"] == 1:
            return (
                {
                    "choices": [
                        {
                            "message": {
                                "role": "assistant",
                                "content": "",
                                "tool_calls": [
                                    {
                                        "id": "agent-call-1",
                                        "type": "function",
                                        "function": {
                                            "name": "Agent",
                                            "arguments": json.dumps(
                                                {"description": "查认证", "prompt": "读 auth 过滤器"},
                                                ensure_ascii=False,
                                            ),
                                        },
                                    }
                                ],
                            }
                        }
                    ]
                },
                {"prompt_tokens": 0, "completion_tokens": 0, "total_tokens": 0},
                None,
            )
        self.state["done"] = True
        return (
            {"choices": [{"message": {"role": "assistant", "content": "主 Agent 继续工作"}}]},
            {"prompt_tokens": 0, "completion_tokens": 0, "total_tokens": 0},
            None,
        )

    monkeypatch.setattr("app.tools.phase_subagent.execute_subagent", fake_child)
    monkeypatch.setattr(AgentLoop, "_acquire_llm_slot", lambda self: True)
    monkeypatch.setattr(AgentLoop, "_release_llm_slot", lambda self, log="": None)
    monkeypatch.setattr(AgentLoop, "_chat", fake_chat)
    loop = AgentLoop(
        project_id=project,
        role="unconstrained_worker",
        phase="unconstrained-worker",
        system_prompt="sys",
        user_prompt="task",
        phase_run_id=7,
        llm=_llm(),
        silent=True,
        stop_when=lambda state: bool(state.get("done")),
    )
    monkeypatch.setattr(loop, "_persist", lambda *args, **kwargs: None)
    try:
        result = loop.run()
        assert result.ok is True
        assert result.stop_reason == "stop_when"
        assert chat_calls["n"] == 2
        assert started.wait(timeout=1)
        assert not release.is_set()
        assert inflight_subagents(_ctx(project)) == 1
    finally:
        release.set()
        _wait_inflight(_ctx(project))


def test_parent_releases_llm_slot_for_background_children(tmp_env, project, monkeypatch):
    reset_subagent_slots()
    llm_thread_limiter.set_limit_override(1)
    handle = llm_thread_limiter.acquire(None)
    assert handle is not None
    loop = AgentLoop(
        project_id=project,
        role="unconstrained_worker",
        phase="unconstrained-worker",
        system_prompt="sys",
        user_prompt="task",
        phase_run_id=7,
        llm=_llm(),
        silent=True,
    )
    loop._slot_handle = handle
    monkeypatch.setattr(
        registry,
        "dispatch",
        lambda ctx, name, arguments: {"ok": True, "status": "running", "agent_id": "child-1"},
    )
    try:
        results = loop._dispatch_subagents(_ctx(project), [{"name": "Agent", "arguments": {}}])
        assert results[0]["status"] == "running"
        assert loop._slot_handle is None
        assert llm_thread_limiter.snapshot()[0] == 0
        assert loop._ensure_llm_slot() is True
        assert loop._slot_handle is not None
    finally:
        loop._release_llm_slot()
        llm_thread_limiter.set_limit_override(None)


def test_subagent_settings_roundtrip(tmp_env):
    from fastapi.testclient import TestClient

    from app.main import app

    assert clamp_subagent_max_turns(None) == 0
    assert clamp_subagent_max_turns(0) == 0
    assert clamp_subagent_max_turns(-3) == 0
    assert clamp_subagent_max_turns(1) == 4
    assert clamp_subagent_max_turns(99) == 40
    pinned = pin_subagent_model(
        ResolvedLlm(
            base_url="http://127.0.0.1/v1",
            wire_api="chat",
            model="parent-model",
            api_key="k",
            source="provider:default+project",
            endpoint_id="ep-1",
        ),
        "cheap-model",
    )
    assert pinned.model == "cheap-model"
    assert pinned.source == "provider:default"
    with TestClient(app) as client:
        body = client.get("/api/settings").json()
        assert body["subagent_model"] == ""
        assert body["subagent_max_turns"] == 0
        unlimited = client.put(
            "/api/settings",
            json={"subagent_model": "gpt-sub", "subagent_max_turns": 0},
        )
        assert unlimited.status_code == 200
        assert unlimited.json()["subagent_max_turns"] == 0
        updated = client.put(
            "/api/settings",
            json={"subagent_model": "gpt-sub", "subagent_max_turns": 2},
        )
        assert updated.status_code == 200
        saved = updated.json()
        assert saved["subagent_model"] == "gpt-sub"
        assert saved["subagent_max_turns"] == 4
