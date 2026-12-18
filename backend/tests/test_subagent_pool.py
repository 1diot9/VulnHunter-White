"""Dedicated sub-agent endpoint pool: settings, routing, fallback, and queueing."""

from __future__ import annotations

import threading
import time

from fastapi.testclient import TestClient

from app.agent.loop import AgentLoop
from app.services.llm_gate import llm_gate
from app.services.llm_settings import ResolvedLlm, resolve_probe_target
from app.services.llm_thread import LlmThreadLimiter, llm_thread_limiter


def _wait_until(pred, timeout: float = 2.0) -> bool:
    deadline = time.time() + timeout
    while time.time() < deadline:
        if pred():
            return True
        time.sleep(0.02)
    return False


def _default_endpoint(cap: int = 1) -> dict:
    return {
        "id": "ep-1",
        "base_url": "https://default.example/v1",
        "api_key": "sk-default",
        "model": "default-model",
        "wire_api": "chat",
        "max_inflight": cap,
    }


def _subagent_endpoint(cap: int = 1, suffix: str = "1") -> dict:
    return {
        "id": f"sub-ep-{suffix}",
        "base_url": f"https://sub-{suffix}.example/v1",
        "api_key": f"sk-sub-{suffix}",
        "model": f"sub-model-{suffix}",
        "wire_api": "chat",
        "max_inflight": cap,
    }


def _limiter(default_cap: int = 1, subagent_cap: int = 1) -> LlmThreadLimiter:
    limiter = LlmThreadLimiter()
    limiter.refresh_pool(
        [_default_endpoint(default_cap)],
        [_subagent_endpoint(subagent_cap)],
    )
    return limiter


def test_subagent_pool_settings_roundtrip_and_clear(tmp_env):
    from app.main import app

    with TestClient(app) as client:
        assert client.get("/api/settings").json()["subagent_endpoints"] == []
        saved = client.put(
            "/api/settings",
            json={
                "subagent_endpoints": [
                    {
                        "id": "ep-1",
                        "base_url": "https://sub-a.example/v1",
                        "api_key": "sk-sub-a",
                        "model": "sub-model-a",
                        "max_inflight": 2,
                        "weight": 0.4,
                    },
                    {
                        "id": "ep-2",
                        "base_url": "https://sub-b.example/v1",
                        "api_key": "sk-sub-b",
                        "model": "sub-model-b",
                        "wire_api": "anthropic",
                        "max_inflight": 1,
                        "disabled": True,
                    },
                ]
            },
        )
        assert saved.status_code == 200, saved.text
        body = saved.json()
        assert [ep["id"] for ep in body["subagent_endpoints"]] == ["sub-ep-1", "sub-ep-2"]
        assert body["subagent_endpoints"][0]["api_key_set"] is True
        assert body["subagent_endpoints"][0]["base_url"] == "https://sub-a.example/v1"
        assert body["subagent_endpoints"][0]["model"] == "sub-model-a"
        assert body["subagent_endpoints"][0]["weight"] == 0.4
        assert body["subagent_endpoints"][1]["wire_api"] == "anthropic"
        assert body["subagent_endpoints"][1]["disabled"] is True
        assert body["llm_thread_limit"] == 6
        assert llm_thread_limiter.current_limit() == 8

        kept = client.put(
            "/api/settings",
            json={
                "subagent_endpoints": [
                    {
                        "id": "sub-ep-1",
                        "base_url": "https://sub-a.example/v1",
                        "api_key": None,
                        "model": "sub-model-a",
                        "max_inflight": 3,
                    },
                    {
                        "id": "sub-ep-2",
                        "base_url": "https://sub-b.example/v1",
                        "api_key": None,
                        "model": "sub-model-b",
                        "wire_api": "anthropic",
                        "disabled": True,
                    },
                ]
            },
        )
        assert kept.status_code == 200, kept.text
        assert kept.json()["subagent_endpoints"][0]["api_key_set"] is True
        assert kept.json()["subagent_endpoints"][0]["max_inflight"] == 3
        assert llm_thread_limiter.current_limit() == 9

        cleared = client.put("/api/settings", json={"subagent_endpoints": []})
        assert cleared.status_code == 200
        assert cleared.json()["subagent_endpoints"] == []
        assert llm_thread_limiter.current_limit() == 6


def test_subagent_pool_rejects_nonempty_all_disabled(tmp_env):
    from app.main import app

    with TestClient(app) as client:
        response = client.put(
            "/api/settings",
            json={
                "subagent_endpoints": [
                    {
                        "id": "sub-ep-1",
                        "base_url": "https://sub-a.example/v1",
                        "disabled": True,
                    }
                ]
            },
        )
    assert response.status_code == 400
    assert "至少保留一个未禁用的端点" in response.json()["detail"]


def test_subagent_acquire_prefers_pool_then_falls_back_immediately():
    limiter = _limiter(default_cap=2, subagent_cap=1)
    preferred = limiter.acquire(endpoint_pool="subagent")
    fallback = limiter.acquire(endpoint_pool="subagent")
    assert preferred is not None and preferred.endpoint_id == "sub-ep-1"
    assert fallback is not None and fallback.endpoint_id == "ep-1"
    assert limiter.snapshot() == (2, 3, 0)
    limiter.release(preferred)
    limiter.release(fallback)
    assert limiter.snapshot() == (0, 3, 0)


def test_subagent_without_dedicated_pool_uses_default():
    limiter = LlmThreadLimiter()
    limiter.refresh_pool([_default_endpoint(1)])
    handle = limiter.acquire(endpoint_pool="subagent")
    assert handle is not None and handle.endpoint_id == "ep-1"
    limiter.release(handle)


def test_parent_never_uses_subagent_pool():
    limiter = _limiter(default_cap=1, subagent_cap=1)
    parent = limiter.acquire()
    assert parent is not None and parent.endpoint_id == "ep-1"
    child = limiter.acquire(endpoint_pool="subagent")
    assert child is not None and child.endpoint_id == "sub-ep-1"
    limiter.release(parent)
    limiter.release(child)


def test_subagent_pool_slot_bypasses_parent_queue_head():
    limiter = _limiter(default_cap=1, subagent_cap=1)
    held_default = limiter.acquire()
    assert held_default is not None
    parent_result: list[object] = []

    def parent_waiter() -> None:
        parent_result.append(limiter.acquire())

    parent_thread = threading.Thread(target=parent_waiter)
    parent_thread.start()
    assert _wait_until(lambda: limiter.snapshot()[2] == 1)

    child_result: list[object] = []

    def child_waiter() -> None:
        child_result.append(limiter.acquire(endpoint_pool="subagent"))

    child_thread = threading.Thread(target=child_waiter)
    child_thread.start()
    child_thread.join(timeout=1)
    assert not child_thread.is_alive()
    assert child_result and child_result[0].endpoint_id == "sub-ep-1"
    limiter.release(child_result[0])
    limiter.release(held_default)
    parent_thread.join(timeout=2)
    assert parent_result and parent_result[0].endpoint_id == "ep-1"
    limiter.release(parent_result[0])
    assert limiter.snapshot() == (0, 2, 0)


def test_subagent_waits_when_both_pools_full_then_takes_preferred_slot():
    limiter = _limiter(default_cap=1, subagent_cap=1)
    held_default = limiter.acquire()
    held_subagent = limiter.acquire(endpoint_pool="subagent")
    assert held_default is not None and held_subagent is not None
    result: list[object] = []

    def waiter() -> None:
        result.append(limiter.acquire(endpoint_pool="subagent"))

    thread = threading.Thread(target=waiter)
    thread.start()
    assert _wait_until(lambda: limiter.snapshot()[2] == 1)
    limiter.release(held_subagent)
    thread.join(timeout=2)
    assert result and result[0].endpoint_id == "sub-ep-1"
    limiter.release(result[0])
    limiter.release(held_default)
    assert limiter.snapshot() == (0, 2, 0)


def test_subagent_rebind_prefers_pool_before_default():
    llm_gate.reset()
    limiter = LlmThreadLimiter()
    limiter.refresh_pool(
        [_default_endpoint(1)],
        [_subagent_endpoint(1, "1"), _subagent_endpoint(1, "2")],
    )
    handle = limiter.acquire(endpoint_pool="subagent")
    assert handle is not None and handle.endpoint_id == "sub-ep-1"
    llm_gate.note_error("sub-ep-1", "rate_limit", retry_after=60, message="429")
    rebound = limiter.rebind(handle, reason="429", endpoint_pool="subagent")
    assert rebound is not None and rebound.endpoint_id == "sub-ep-2"
    llm_gate.note_error("sub-ep-2", "rate_limit", retry_after=60, message="429")
    fallback = limiter.rebind(rebound, reason="429", endpoint_pool="subagent")
    assert fallback is not None and fallback.endpoint_id == "ep-1"
    limiter.release(fallback)
    llm_gate.reset()


def test_agent_loop_selects_pool_from_role():
    llm_thread_limiter.reset()
    llm_thread_limiter.refresh_pool(
        [_default_endpoint(1)],
        [_subagent_endpoint(1)],
    )
    llm = ResolvedLlm(
        base_url="https://default.example/v1",
        wire_api="chat",
        model="default-model",
        api_key="sk-default",
        source="provider:default",
        endpoint_id="ep-1",
    )
    child = AgentLoop(
        project_id=1,
        role="unconstrained_subagent",
        phase="unconstrained-subagent",
        system_prompt="sys",
        user_prompt="task",
        llm=llm,
        silent=True,
    )
    parent = AgentLoop(
        project_id=1,
        role="unconstrained_worker",
        phase="unconstrained-worker",
        system_prompt="sys",
        user_prompt="task",
        llm=llm,
        silent=True,
    )
    try:
        assert child._acquire_llm_slot() is True
        assert child._slot_handle is not None
        assert child._slot_handle.endpoint_id == "sub-ep-1"
        assert child.llm.endpoint_id == "sub-ep-1"
        assert parent._acquire_llm_slot() is True
        assert parent._slot_handle is not None
        assert parent._slot_handle.endpoint_id == "ep-1"
    finally:
        child._release_llm_slot()
        parent._release_llm_slot()
        llm_thread_limiter.reset()


def test_subagent_probe_target_uses_dedicated_pool(tmp_env):
    from app.main import app

    with TestClient(app) as client:
        saved = client.put(
            "/api/settings",
            json={
                "subagent_endpoints": [
                    {
                        "id": "sub-ep-1",
                        "base_url": "https://sub-a.example/v1",
                        "api_key": "sk-sub-a",
                        "model": "sub-model-a",
                        "wire_api": "responses",
                    }
                ]
            },
        )
        assert saved.status_code == 200, saved.text

    url, key, model, wire = resolve_probe_target(
        pool="subagent",
        endpoint_id="sub-ep-1",
    )
    assert url == "https://sub-a.example/v1"
    assert key == "sk-sub-a"
    assert model == "sub-model-a"
    assert wire == "responses"
