"""Unconstrained sub-agent tool: ACL, concurrency cap, settings, isolated result."""

from __future__ import annotations

import threading

from app.services.llm_settings import ResolvedLlm, clamp_subagent_max_turns
from app.tools import ROLE_ACL, ToolContext, registry
from app.tools.phase_subagent import (
    _agent,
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


def test_agent_tool_only_on_unconstrained_parent(tmp_env):
    assert "Agent" in ROLE_ACL["unconstrained_worker"]
    assert "Agent" not in ROLE_ACL["unconstrained_subagent"]
    assert "Agent" not in ROLE_ACL["worker"]
    assert "Agent" not in ROLE_ACL["fast_worker"]
    assert "Agent" not in ROLE_ACL["bypass_worker"]
    assert "Agent" not in ROLE_ACL["reviewer"]
    assert "SubmitVuln" not in ROLE_ACL["unconstrained_subagent"]
    assert "FigFact" not in ROLE_ACL["unconstrained_subagent"]
    assert "Write" not in ROLE_ACL["unconstrained_subagent"]
    assert "Bash" not in ROLE_ACL["unconstrained_subagent"]
    assert "PowerShell" not in ROLE_ACL["unconstrained_subagent"]
    assert "Read" in ROLE_ACL["unconstrained_subagent"]
    parent = {t["function"]["name"] for t in registry.openai_tools_for_role("unconstrained_worker")}
    assert "Agent" in parent
    child = {t["function"]["name"] for t in registry.openai_tools_for_role("unconstrained_subagent")}
    assert "Agent" not in child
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

    def fake(ctx, args):
        seen.append(inflight_subagents(ctx))
        with arrive_lock:
            arrived["n"] += 1
            if arrived["n"] >= 2:
                ready.set()
        assert release.wait(timeout=2)
        return {"ok": True, "description": args.get("description"), "result": "结论 A"}

    monkeypatch.setattr("app.tools.phase_subagent.execute_subagent", fake)
    ctx = _ctx(project)
    errors: list[str] = []
    results: list[dict] = []

    def run():
        results.append(_agent(ctx, {"description": "查认证", "prompt": "读 auth 过滤器"}))

    threads = [threading.Thread(target=run), threading.Thread(target=run)]
    for thread in threads:
        thread.start()
    assert ready.wait(timeout=2)
    third = _agent(ctx, {"description": "第三个", "prompt": "不应该启动"})
    release.set()
    for thread in threads:
        thread.join(timeout=3)
    assert third["ok"] is False
    assert "最多" in third["error"]
    assert inflight_subagents(ctx) == 0
    assert sorted(seen) == [1, 2] or sorted(seen) == [2, 2]
    assert all(item.get("ok") for item in results)
    nested = _agent(
        _ctx(project, role="unconstrained_subagent"),
        {"description": "嵌套", "prompt": "再派一个"},
    )
    assert nested["ok"] is False
    assert "主 Agent" in nested["error"]
    empty = _agent(ctx, {"description": "", "prompt": "x"})
    assert empty["ok"] is False
    errors.append(empty["error"])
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
            from app.agent.loop import LoopResult

            assert self.kwargs["role"] == "unconstrained_subagent"
            assert self.kwargs["phase_run_id"] is None
            assert self.kwargs["silent"] is True
            assert self.kwargs["finish_on_text"] is True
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
    out = _agent(ctx, {"description": "查过滤器", "prompt": "Auth.java 是否匿名放行 /api/ping"})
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
            from app.agent.loop import LoopResult

            return LoopResult(
                ok=False,
                state={},
                stop_reason="timeout",
                final_text="只查到一半",
                error="子 Agent 超时",
            )

    monkeypatch.setattr("app.agent.loop.AgentLoop", _FakeLoop)
    out = _agent(_ctx(project), {"description": "查过滤器", "prompt": "继续调查"})
    assert out["ok"] is False
    assert out["result"] == "只查到一半"
    assert out["error"] == "子 Agent 超时"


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
