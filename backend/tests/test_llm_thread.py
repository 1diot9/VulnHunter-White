"""Per-endpoint LLM thread limiter: FIFO queue + sticky/rebind across Base URLs."""

from __future__ import annotations

import threading
import time

from app.agent.loop import AgentLoop, LoopResult
from app.services.llm_gate import llm_gate
from app.services.llm_settings import PoolEndpoint, ResolvedLlm
from app.services.llm_thread import (
    DEFAULT_LLM_THREAD_LIMIT,
    LlmThreadLimiter,
    llm_thread_limiter,
    llm_thread_slot,
)
from app.services import pipeline


def _wait_until(pred, timeout: float = 2.0) -> bool:
    deadline = time.time() + timeout
    while time.time() < deadline:
        if pred():
            return True
        time.sleep(0.02)
    return False


def test_default_limit_is_six():
    assert DEFAULT_LLM_THREAD_LIMIT == 6
    lim = LlmThreadLimiter()
    lim.set_limit_override(6)
    assert lim.current_limit() == 6


def test_fifo_releases_waiters_in_arrival_order():
    lim = LlmThreadLimiter()
    lim.set_limit_override(1)
    order: list[str] = []
    hold_a = threading.Event()

    def hold() -> None:
        h = lim.acquire()
        assert h is not None
        order.append("a")
        hold_a.wait(timeout=3)
        lim.release(h)

    def waiter(name: str) -> None:
        h = lim.acquire()
        assert h is not None
        order.append(name)
        lim.release(h)

    t_a = threading.Thread(target=hold)
    t_a.start()
    assert _wait_until(lambda: lim.snapshot()[0] == 1)

    t_b = threading.Thread(target=waiter, args=("b",))
    t_b.start()
    assert _wait_until(lambda: lim.snapshot()[2] == 1)

    t_c = threading.Thread(target=waiter, args=("c",))
    t_c.start()
    assert _wait_until(lambda: lim.snapshot()[2] == 2)

    hold_a.set()
    t_a.join(timeout=3)
    t_b.join(timeout=3)
    t_c.join(timeout=3)
    assert order == ["a", "b", "c"]
    assert lim.snapshot() == (0, 1, 0)


def test_cancel_while_queued_does_not_take_slot():
    lim = LlmThreadLimiter()
    lim.set_limit_override(1)
    h0 = lim.acquire()
    assert h0 is not None
    cancel = threading.Event()
    result: list[object] = []

    def waiter() -> None:
        result.append(lim.acquire(cancel))

    t = threading.Thread(target=waiter)
    t.start()
    assert _wait_until(lambda: lim.snapshot()[2] == 1)
    cancel.set()
    t.join(timeout=3)
    assert result == [None]
    assert lim.snapshot() == (1, 1, 0)
    lim.release(h0)
    assert lim.snapshot() == (0, 1, 0)


def test_raising_limit_unblocks_queue():
    lim = LlmThreadLimiter()
    lim.set_limit_override(1)
    h0 = lim.acquire()
    assert h0 is not None
    got: list[bool] = []

    def waiter() -> None:
        h = lim.acquire()
        got.append(h is not None)
        if h is not None:
            lim.release(h)

    t = threading.Thread(target=waiter)
    t.start()
    assert _wait_until(lambda: lim.snapshot()[2] == 1)
    lim.set_limit_override(2)
    t.join(timeout=3)
    assert got == [True]
    lim.release(h0)
    assert lim.snapshot() == (0, 2, 0)


def test_acquire_releases_after_exception():
    lim = LlmThreadLimiter()
    lim.set_limit_override(2)

    def _slot() -> None:
        h = lim.acquire()
        try:
            if h is None:
                return
            raise RuntimeError("boom")
        finally:
            if h is not None:
                lim.release(h)

    try:
        _slot()
    except RuntimeError:
        pass
    assert lim.snapshot()[0] == 0


def test_multi_endpoint_parallel_capacity():
    lim = LlmThreadLimiter()
    lim.refresh_pool(
        [
            {"id": "ep-a", "base_url": "https://a.example/v1", "api_key": "ka", "max_inflight": 2},
            {"id": "ep-b", "base_url": "https://b.example/v1", "api_key": "kb", "max_inflight": 3},
        ]
    )
    assert lim.current_limit() == 5
    handles = []
    for _ in range(5):
        h = lim.acquire()
        assert h is not None
        handles.append(h)
    assert lim.snapshot()[0] == 5
    ids = {h.endpoint_id for h in handles}
    assert ids == {"ep-a", "ep-b"}
    # Spread by utilization until both are full: ep-a cap 2, ep-b cap 3
    assert sum(1 for h in handles if h.endpoint_id == "ep-a") == 2
    assert sum(1 for h in handles if h.endpoint_id == "ep-b") == 3
    for h in handles:
        lim.release(h)
    assert lim.snapshot()[0] == 0


def test_disabled_endpoint_is_skipped_by_pool():
    lim = LlmThreadLimiter()
    lim.refresh_pool(
        [
            {
                "id": "ep-a",
                "base_url": "https://a.example/v1",
                "api_key": "ka",
                "max_inflight": 4,
                "disabled": True,
            },
            {"id": "ep-b", "base_url": "https://b.example/v1", "api_key": "kb", "max_inflight": 2},
        ]
    )
    assert lim.current_limit() == 2
    handles = [lim.acquire() for _ in range(2)]
    assert all(h is not None and h.endpoint_id == "ep-b" for h in handles)
    for h in handles:
        lim.release(h)
    assert lim.snapshot()[0] == 0


def test_pipeline_resolved_llm_still_binds_and_failsover_when_endpoint_disabled():
    """resolve_llm() injected by pipeline must follow the pool (not pin like tests)."""
    llm_thread_limiter.reset()
    llm_thread_limiter.refresh_pool(
        [
            {
                "id": "ep-1",
                "base_url": "https://old.example/v1",
                "api_key": "k-old",
                "model": "old-model",
                "max_inflight": 1,
                "context_window": 32000,
            },
            {
                "id": "ep-2",
                "base_url": "https://new.example/v1",
                "api_key": "k-new",
                "model": "new-model",
                "max_inflight": 1,
            },
        ]
    )
    loop = AgentLoop(
        project_id=1,
        role="recon",
        phase="recon",
        system_prompt="s",
        user_prompt="u",
        llm=ResolvedLlm(
            base_url="https://old.example/v1",
            wire_api="chat",
            model="old-model",
            api_key="k-old",
            source="provider:default",
            endpoint_id="ep-1",
            default_context_window=96000,
        ),
    )
    assert loop._acquire_llm_slot()
    assert loop.llm.endpoint_id == "ep-1"
    assert loop.context_window == 32000
    llm_thread_limiter.refresh_pool(
        [
            {
                "id": "ep-1",
                "base_url": "https://old.example/v1",
                "api_key": "k-old",
                "model": "old-model",
                "max_inflight": 1,
                "disabled": True,
            },
            {
                "id": "ep-2",
                "base_url": "https://new.example/v1",
                "api_key": "k-new",
                "model": "new-model",
                "max_inflight": 1,
            },
        ]
    )
    assert loop._try_rebind_endpoint("端点已禁用")
    assert loop.llm.endpoint_id == "ep-2"
    assert loop.llm.base_url == "https://new.example/v1"
    assert loop.llm.api_key == "k-new"
    assert loop.context_window == 96000
    loop._release_llm_slot()
    llm_thread_limiter.reset()


def test_test_injected_llm_does_not_rebind_off_pinned_url():
    llm_thread_limiter.reset()
    llm_thread_limiter.refresh_pool(
        [
            {"id": "ep-1", "base_url": "https://a.example/v1", "api_key": "ka", "max_inflight": 1},
            {"id": "ep-2", "base_url": "https://b.example/v1", "api_key": "kb", "max_inflight": 1},
        ]
    )
    loop = AgentLoop(
        project_id=1,
        role="worker",
        phase="worker",
        system_prompt="s",
        user_prompt="u",
        llm=ResolvedLlm(
            base_url="http://llm.test/v1",
            wire_api="chat",
            model="pin",
            api_key="k",
            source="test",
        ),
    )
    assert loop._acquire_llm_slot()
    assert loop.llm.base_url == "http://llm.test/v1"
    llm_gate.note_error(loop._slot_handle.endpoint_id, "rate_limit", retry_after=120)
    assert loop._try_rebind_endpoint("429 限流") is False
    assert loop.llm.base_url == "http://llm.test/v1"
    loop._release_llm_slot()
    llm_thread_limiter.reset()


def test_acquire_spreads_evenly_even_when_preferring_first():
    """New sessions must not fill the sticky first endpoint before using others."""
    lim = LlmThreadLimiter()
    lim.refresh_pool(
        [
            {"id": "ep-a", "base_url": "https://a.example/v1", "api_key": "ka", "max_inflight": 4},
            {"id": "ep-b", "base_url": "https://b.example/v1", "api_key": "kb", "max_inflight": 4},
            {"id": "ep-c", "base_url": "https://c.example/v1", "api_key": "kc", "max_inflight": 4},
        ]
    )
    handles = [lim.acquire(prefer_endpoint="ep-a") for _ in range(6)]
    assert all(h is not None for h in handles)
    counts = {"ep-a": 0, "ep-b": 0, "ep-c": 0}
    for h in handles:
        counts[h.endpoint_id] += 1
    assert counts == {"ep-a": 2, "ep-b": 2, "ep-c": 2}
    # Intermediate prefix must already be spread, not 4-on-a then overflow
    prefix = [h.endpoint_id for h in handles[:3]]
    assert set(prefix) == {"ep-a", "ep-b", "ep-c"}
    for h in handles:
        lim.release(h)
    assert lim.snapshot()[0] == 0


def test_prefer_wins_only_when_loads_are_equal():
    lim = LlmThreadLimiter()
    lim.refresh_pool(
        [
            {"id": "ep-a", "base_url": "https://a.example/v1", "api_key": "ka", "max_inflight": 4},
            {"id": "ep-b", "base_url": "https://b.example/v1", "api_key": "kb", "max_inflight": 4},
        ]
    )
    h0 = lim.acquire(prefer_endpoint="ep-b")
    assert h0 is not None and h0.endpoint_id == "ep-b"
    h1 = lim.acquire(prefer_endpoint="ep-b")
    assert h1 is not None and h1.endpoint_id == "ep-a"
    lim.release(h0)
    lim.release(h1)


def test_prefer_model_beats_lower_utilization_other_model():
    """Same-conversation model stickiness ranks above spreading to another model."""
    lim = LlmThreadLimiter()
    lim.refresh_pool(
        [
            {"id": "ep-a", "base_url": "https://a.example/v1", "api_key": "ka", "model": "model-a", "max_inflight": 4},
            {"id": "ep-b", "base_url": "https://b.example/v1", "api_key": "kb", "model": "model-b", "max_inflight": 4},
        ]
    )
    occupied = lim.acquire(prefer_endpoint="ep-a")
    assert occupied is not None and occupied.endpoint_id == "ep-a"
    h = lim.acquire(prefer_model="model-a")
    assert h is not None and h.endpoint_id == "ep-a"
    assert h.endpoint_id != "ep-b"
    lim.release(occupied)
    lim.release(h)


def test_prefer_model_falls_back_when_same_model_full():
    lim = LlmThreadLimiter()
    lim.refresh_pool(
        [
            {"id": "ep-a", "base_url": "https://a.example/v1", "api_key": "ka", "model": "model-a", "max_inflight": 1},
            {"id": "ep-b", "base_url": "https://b.example/v1", "api_key": "kb", "model": "model-b", "max_inflight": 1},
        ]
    )
    occupied = lim.acquire(prefer_endpoint="ep-a")
    assert occupied is not None and occupied.endpoint_id == "ep-a"
    h = lim.acquire(prefer_model="model-a")
    assert h is not None and h.endpoint_id == "ep-b"
    lim.release(occupied)
    lim.release(h)


def test_same_model_endpoints_still_spread_by_util():
    lim = LlmThreadLimiter()
    lim.refresh_pool(
        [
            {"id": "ep-a", "base_url": "https://a.example/v1", "api_key": "ka", "model": "same", "max_inflight": 4},
            {"id": "ep-b", "base_url": "https://b.example/v1", "api_key": "kb", "model": "same", "max_inflight": 4},
        ]
    )
    handles = [lim.acquire(prefer_model="same", prefer_endpoint="ep-a") for _ in range(4)]
    assert all(h is not None for h in handles)
    counts = {"ep-a": 0, "ep-b": 0}
    for h in handles:
        counts[h.endpoint_id] += 1
    assert counts == {"ep-a": 2, "ep-b": 2}
    for h in handles:
        lim.release(h)


def test_higher_weight_is_filled_before_lower_weight():
    lim = LlmThreadLimiter()
    lim.refresh_pool(
        [
            {
                "id": "ep-a",
                "base_url": "https://a.example/v1",
                "api_key": "ka",
                "max_inflight": 3,
                "weight": 2,
            },
            {
                "id": "ep-b",
                "base_url": "https://b.example/v1",
                "api_key": "kb",
                "max_inflight": 3,
                "weight": 10,
            },
        ]
    )
    handles = [lim.acquire() for _ in range(4)]
    assert all(h is not None for h in handles)
    assert [h.endpoint_id for h in handles[:3]] == ["ep-b", "ep-b", "ep-b"]
    assert handles[3].endpoint_id == "ep-a"
    for h in handles:
        lim.release(h)


def test_omitted_weight_defaults_to_one_and_explicit_higher_wins():
    lim = LlmThreadLimiter()
    lim.refresh_pool(
        [
            {"id": "ep-a", "base_url": "https://a.example/v1", "api_key": "ka", "max_inflight": 2},
            {
                "id": "ep-b",
                "base_url": "https://b.example/v1",
                "api_key": "kb",
                "max_inflight": 2,
                "weight": 0.3,
            },
            {
                "id": "ep-c",
                "base_url": "https://c.example/v1",
                "api_key": "kc",
                "max_inflight": 2,
                "weight": 2,
            },
        ]
    )
    endpoint = lim.get_endpoint("ep-a")
    assert endpoint is not None and endpoint.weight == 1.0
    handles = [lim.acquire() for _ in range(2)]
    assert all(h is not None and h.endpoint_id == "ep-c" for h in handles)
    for h in handles:
        lim.release(h)


def test_explicit_pool_does_not_inherit_same_id_settings_weight(monkeypatch):
    monkeypatch.setattr(
        "app.services.llm_settings.pool_endpoints_resolved",
        lambda: [
            PoolEndpoint(
                id="ep-1",
                base_url="https://settings.example/v1",
                api_key="settings-key",
                model="settings-model",
                wire_api="chat",
                weight=10,
            )
        ],
    )
    monkeypatch.setattr("app.services.llm_settings.subagent_endpoints_resolved", lambda: [])
    lim = LlmThreadLimiter()
    lim.refresh_pool(
        [
            {
                "id": "ep-1",
                "base_url": "https://explicit.example/v1",
                "api_key": "explicit-key",
                "model": "explicit-model",
                "max_inflight": 1,
            }
        ]
    )
    endpoint = lim.get_endpoint("ep-1")
    assert endpoint is not None
    assert endpoint.weight == 1.0
    assert endpoint.base_url == "https://explicit.example/v1"
    assert endpoint.model == "explicit-model"


def test_prefer_model_still_beats_higher_weight_other_model():
    lim = LlmThreadLimiter()
    lim.refresh_pool(
        [
            {
                "id": "ep-a",
                "base_url": "https://a.example/v1",
                "api_key": "ka",
                "model": "model-a",
                "max_inflight": 4,
                "weight": 0.4,
            },
            {
                "id": "ep-b",
                "base_url": "https://b.example/v1",
                "api_key": "kb",
                "model": "model-b",
                "max_inflight": 4,
                "weight": 1,
            },
        ]
    )
    occupied = lim.acquire(prefer_model="model-a")
    assert occupied is not None and occupied.endpoint_id == "ep-a"
    h = lim.acquire(prefer_model="model-a")
    assert h is not None and h.endpoint_id == "ep-a"
    lim.release(occupied)
    lim.release(h)


def test_empty_endpoint_model_matches_prefer_model():
    lim = LlmThreadLimiter()
    lim.refresh_pool(
        [
            {"id": "ep-named", "base_url": "https://a.example/v1", "api_key": "ka", "model": "other", "max_inflight": 4},
            {"id": "ep-empty", "base_url": "https://b.example/v1", "api_key": "kb", "model": "", "max_inflight": 4},
        ]
    )
    occupied = lim.acquire(prefer_endpoint="ep-empty")
    assert occupied is not None and occupied.endpoint_id == "ep-empty"
    h = lim.acquire(prefer_model="want-this")
    assert h is not None and h.endpoint_id == "ep-empty"
    lim.release(occupied)
    lim.release(h)


def test_rebind_prefers_same_model_endpoint():
    llm_gate.reset()
    lim = LlmThreadLimiter()
    lim.refresh_pool(
        [
            {"id": "ep-c", "base_url": "https://c.example/v1", "api_key": "kc", "model": "model-c", "max_inflight": 4},
            {"id": "ep-a", "base_url": "https://a.example/v1", "api_key": "ka", "model": "model-a", "max_inflight": 4},
            {"id": "ep-b", "base_url": "https://b.example/v1", "api_key": "kb", "model": "model-a", "max_inflight": 4},
        ]
    )
    h = lim.acquire(prefer_endpoint="ep-a")
    assert h is not None and h.endpoint_id == "ep-a"
    llm_gate.note_error("ep-a", "rate_limit", retry_after=60, message="429")
    rebound = lim.rebind(h, reason="429", prefer_model="model-a")
    assert rebound is not None
    assert rebound.endpoint_id == "ep-b"
    lim.release(rebound)
    llm_gate.reset()


def test_loop_reacquire_keeps_same_model():
    llm_thread_limiter.reset()
    llm_thread_limiter.refresh_pool(
        [
            {
                "id": "ep-a",
                "base_url": "https://a.example/v1",
                "api_key": "ka",
                "model": "model-a",
                "max_inflight": 4,
            },
            {
                "id": "ep-b",
                "base_url": "https://b.example/v1",
                "api_key": "kb",
                "model": "model-b",
                "max_inflight": 4,
            },
        ]
    )
    loop = AgentLoop(
        project_id=1,
        role="worker",
        phase="worker",
        system_prompt="s",
        user_prompt="u",
        llm=ResolvedLlm(
            base_url="https://a.example/v1",
            wire_api="chat",
            model="model-a",
            api_key="ka",
            source="default",
            endpoint_id="ep-a",
        ),
    )
    assert loop._acquire_llm_slot()
    assert loop.llm.model == "model-a"
    assert loop.llm.endpoint_id == "ep-a"
    loop._release_llm_slot()
    occupied = llm_thread_limiter.acquire(prefer_endpoint="ep-a")
    assert occupied is not None and occupied.endpoint_id == "ep-a"
    try:
        assert loop._acquire_llm_slot()
        assert loop.llm.model == "model-a"
        assert loop.llm.endpoint_id == "ep-a"
    finally:
        loop._release_llm_slot()
        llm_thread_limiter.release(occupied)
        llm_thread_limiter.reset()


def test_from_checkpoint_restores_model_preference():
    from app.agent.checkpoint import LoopCheckpoint

    llm_thread_limiter.reset()
    llm_thread_limiter.refresh_pool(
        [
            {
                "id": "ep-c",
                "base_url": "https://c.example/v1",
                "api_key": "kc",
                "model": "model-c",
                "max_inflight": 4,
            },
            {
                "id": "ep-a",
                "base_url": "https://a.example/v1",
                "api_key": "ka",
                "model": "model-a",
                "max_inflight": 4,
            },
        ]
    )
    cp = LoopCheckpoint(
        project_id=1,
        phase_run_id=1,
        role="worker",
        phase="worker",
        system_prompt="s",
        user_prompt="u",
        messages=[{"role": "user", "content": "hi"}],
        llm_endpoint_id="ep-a",
        llm_model="model-a",
    )
    loop = AgentLoop.from_checkpoint(
        cp,
        llm=ResolvedLlm(
            base_url="https://c.example/v1",
            wire_api="chat",
            model="model-c",
            api_key="kc",
            source="default",
            endpoint_id="ep-c",
        ),
    )
    occupied = llm_thread_limiter.acquire(prefer_endpoint="ep-a")
    assert occupied is not None and occupied.endpoint_id == "ep-a"
    try:
        assert loop._acquire_llm_slot()
        assert loop.llm.model == "model-a"
        assert loop.llm.endpoint_id == "ep-a"
    finally:
        loop._release_llm_slot()
        llm_thread_limiter.release(occupied)
        llm_thread_limiter.reset()


def test_rebind_moves_off_cooled_endpoint():
    lim = LlmThreadLimiter()
    lim.refresh_pool(
        [
            {"id": "ep-a", "base_url": "https://a.example/v1", "api_key": "ka", "max_inflight": 1},
            {"id": "ep-b", "base_url": "https://b.example/v1", "api_key": "kb", "max_inflight": 1},
        ]
    )
    h = lim.acquire(prefer_endpoint="ep-a")
    assert h is not None
    assert h.endpoint_id == "ep-a"
    llm_gate.note_error("ep-a", "rate_limit", retry_after=60, message="429")
    rebound = lim.rebind(h, reason="429")
    assert rebound is not None
    assert rebound.endpoint_id == "ep-b"
    assert lim.snapshot()[0] == 1
    snap = lim.detailed_snapshot()
    by_id = {ep["id"]: ep for ep in snap["endpoints"]}
    assert by_id["ep-a"]["used"] == 0
    assert by_id["ep-a"]["cooldown_sec"] > 0
    assert by_id["ep-a"]["last_error"] == "429"
    assert by_id["ep-a"]["error_kind"] == "rate_limit"
    assert by_id["ep-b"]["used"] == 1
    lim.release(rebound)


def test_cooldown_on_one_endpoint_does_not_block_other():
    lim = LlmThreadLimiter()
    lim.refresh_pool(
        [
            {"id": "ep-a", "base_url": "https://a.example/v1", "api_key": "ka", "max_inflight": 1},
            {"id": "ep-b", "base_url": "https://b.example/v1", "api_key": "kb", "max_inflight": 1},
        ]
    )
    llm_gate.note_error("ep-a", "rate_limit", retry_after=120, message="429")
    h = lim.acquire()
    assert h is not None
    assert h.endpoint_id == "ep-b"
    lim.release(h)


def _expire_cooldown(eid: str) -> None:
    with llm_gate._lock:
        h = llm_gate._by_id.get(eid)
        if h is not None:
            h.cooldown_until = 0.0


def test_quota_exhausted_skipped_during_cooldown_then_reenters():
    """Quota endpoints cool down like 429, then re-enter the pool."""
    lim = LlmThreadLimiter()
    lim.refresh_pool(
        [
            {"id": "ep-1", "base_url": "https://a.example/v1", "api_key": "ka", "max_inflight": 4},
            {"id": "ep-2", "base_url": "https://b.example/v1", "api_key": "kb", "max_inflight": 4},
        ]
    )
    busy = lim.acquire(prefer_endpoint="ep-1")
    assert busy is not None and busy.endpoint_id == "ep-1"
    llm_gate.note_error("ep-2", "quota", message="insufficient_quota")
    assert not llm_gate.is_available("ep-2")
    h = lim.acquire()
    assert h is not None
    assert h.endpoint_id == "ep-1"
    _expire_cooldown("ep-2")
    assert llm_gate.is_available("ep-2")
    recovered = lim.acquire()
    assert recovered is not None
    assert recovered.endpoint_id == "ep-2"
    idle = lim.pick_idle_endpoint()
    assert idle == "ep-2"
    lim.release(recovered)
    lim.release(h)
    lim.release(busy)


def test_quota_exhausted_is_usable_when_others_full():
    lim = LlmThreadLimiter()
    lim.refresh_pool(
        [
            {"id": "ep-1", "base_url": "https://a.example/v1", "api_key": "ka", "max_inflight": 1},
            {"id": "ep-2", "base_url": "https://b.example/v1", "api_key": "kb", "max_inflight": 1},
        ]
    )
    llm_gate.note_error("ep-2", "quota", message="insufficient_quota")
    _expire_cooldown("ep-2")
    h1 = lim.acquire()
    assert h1 is not None and h1.endpoint_id == "ep-1"
    h2 = lim.acquire()
    assert h2 is not None and h2.endpoint_id == "ep-2"
    lim.release(h1)
    lim.release(h2)


def test_rebind_wait_false_returns_none_when_no_other_endpoint():
    lim = LlmThreadLimiter()
    lim.refresh_pool(
        [
            {"id": "ep-1", "base_url": "https://a.example/v1", "api_key": "ka", "max_inflight": 1},
        ]
    )
    h = lim.acquire()
    assert h is not None
    llm_gate.note_error("ep-1", "quota", message="insufficient_quota")
    rebound = lim.rebind(h, reason="额度用尽", wait=False)
    assert rebound is None
    lim.release(h)


def test_agent_loop_run_occupies_one_slot(tmp_env, project, monkeypatch):
    llm_thread_limiter.set_limit_override(1)
    held = threading.Event()
    release = threading.Event()

    def fake_loop(self) -> LoopResult:
        held.set()
        release.wait(timeout=3)
        return LoopResult(ok=True, state=self.state)

    monkeypatch.setattr(AgentLoop, "_run_loop", fake_loop)
    run_id = pipeline._new_phase_run(project, "worker", "worker")
    loop = AgentLoop(
        project_id=project,
        role="worker",
        phase="worker",
        system_prompt="sys",
        user_prompt="u",
        phase_run_id=run_id,
        stop_when=lambda st: True,
    )

    t = threading.Thread(target=loop.run)
    t.start()
    assert held.wait(timeout=3)
    assert llm_thread_limiter.snapshot()[0] == 1

    second_started = threading.Event()
    second_got: list[bool] = []

    def second() -> None:
        second_started.set()
        with llm_thread_slot() as handle:
            second_got.append(handle is not None)

    t2 = threading.Thread(target=second)
    t2.start()
    assert second_started.wait(timeout=3)
    assert _wait_until(lambda: llm_thread_limiter.snapshot()[2] >= 1)
    release.set()
    t.join(timeout=3)
    t2.join(timeout=3)
    assert second_got == [True]
    assert llm_thread_limiter.snapshot()[0] == 0


def test_paused_loop_releases_llm_slot(tmp_env, project, monkeypatch):
    from app.models import PhaseRun, SessionLocal

    llm_thread_limiter.reset()
    llm_thread_limiter.set_limit_override(1)
    pause = threading.Event()
    pause.set()
    chatting = threading.Event()

    def fake_chat(self, messages, tools, remaining):
        chatting.set()
        return (
            {"choices": [{"message": {"content": "done", "tool_calls": []}}]},
            {"prompt_tokens": 1, "completion_tokens": 1, "cached_tokens": 0, "total_tokens": 2},
            None,
        )

    monkeypatch.setattr(AgentLoop, "_chat", fake_chat)
    run_id = pipeline._new_phase_run(project, "worker", "worker")
    loop = AgentLoop(
        project_id=project,
        role="worker",
        phase="worker",
        system_prompt="sys",
        user_prompt="u",
        phase_run_id=run_id,
        pause_event=pause,
        stop_when=lambda st: True,
    )

    def _phase_paused() -> bool:
        with SessionLocal() as db:
            pr = db.get(PhaseRun, run_id)
            return bool(pr and pr.status == "paused")

    t = threading.Thread(target=loop.run)
    t.start()
    try:
        assert _wait_until(lambda: _phase_paused() and llm_thread_limiter.snapshot()[0] == 0)
        assert t.is_alive()
        assert not chatting.is_set()

        second_got: list[bool] = []

        def second() -> None:
            with llm_thread_slot() as handle:
                second_got.append(handle is not None)

        t2 = threading.Thread(target=second)
        t2.start()
        t2.join(timeout=3)
        assert second_got == [True]
        assert llm_thread_limiter.snapshot()[0] == 0

        pause.clear()
        assert chatting.wait(timeout=3)
        t.join(timeout=3)
        assert not t.is_alive()
        assert llm_thread_limiter.snapshot()[0] == 0
    finally:
        pause.clear()
        t.join(timeout=3)
        llm_thread_limiter.reset()


def _followup_pool(monkeypatch):
    from contextlib import contextmanager

    from app.services.llm_settings import PoolEndpoint, ResolvedLlm
    import app.services.llm_settings as llm_settings
    import app.services.vuln_followup as vf

    llm_thread_limiter.reset()
    llm_thread_limiter.refresh_pool(
        [
            {
                "id": "ep-1",
                "base_url": "https://a.example/v1",
                "api_key": "ka",
                "model": "m",
                "max_inflight": 2,
            },
            {
                "id": "ep-2",
                "base_url": "https://b.example/v1",
                "api_key": "kb",
                "model": "m",
                "max_inflight": 2,
            },
        ]
    )
    eps = [
        PoolEndpoint(id="ep-1", base_url="https://a.example/v1", api_key="ka", model="m", max_inflight=2),
        PoolEndpoint(id="ep-2", base_url="https://b.example/v1", api_key="kb", model="m", max_inflight=2),
    ]
    monkeypatch.setattr(
        vf,
        "resolve_llm",
        lambda *a, **k: ResolvedLlm(
            base_url="https://a.example/v1",
            wire_api="chat",
            model="m",
            api_key="ka",
            source="test",
            endpoint_id="ep-1",
        ),
    )
    monkeypatch.setattr(llm_settings, "pool_endpoints_resolved", lambda: eps)
    seen: list[str] = []

    class _Resp:
        def __init__(self, status, body=b"", lines=None):
            self.status_code = status
            self._body = body
            self._lines = lines or []
            self.headers = {}

        def read(self):
            return self._body

        def iter_lines(self):
            yield from self._lines

        def __enter__(self):
            return self

        def __exit__(self, *a):
            return False

    class _Client:
        def stream(self, method, url, headers=None, json=None):
            seen.append(url)
            if "b.example" in url:
                return _Resp(
                    429,
                    b'{"error":{"message":"You exceeded your current quota","type":"insufficient_quota"}}',
                )
            return _Resp(
                200,
                lines=[
                    'data: {"choices":[{"message":{"content":"ok-from-ep-1"}}]}',
                    "data: [DONE]",
                ],
            )

    @contextmanager
    def fake_client(timeout=None):
        yield _Client()

    monkeypatch.setattr(vf, "chat_http_client", fake_client)
    return seen


def test_call_reviewer_llm_fails_over_quota_endpoint(monkeypatch):
    from app.services.vuln_followup import _call_reviewer_llm

    seen = _followup_pool(monkeypatch)
    busy = llm_thread_limiter.acquire(prefer_endpoint="ep-1")
    assert busy is not None and busy.endpoint_id == "ep-1"
    try:
        answer = _call_reviewer_llm(1, [{"role": "user", "content": "q"}])
        assert answer == "ok-from-ep-1"
        assert any("b.example" in u for u in seen)
        assert any("a.example" in u for u in seen)
        assert llm_gate.last_error_kind("ep-2") == "quota"
    finally:
        llm_thread_limiter.release(busy)
        llm_thread_limiter.reset()


def test_call_reviewer_llm_skips_quota_endpoint_while_cooling(monkeypatch):
    from app.services.vuln_followup import _call_reviewer_llm

    seen = _followup_pool(monkeypatch)
    llm_gate.note_error("ep-2", "quota", message="insufficient_quota")
    try:
        answer = _call_reviewer_llm(1, [{"role": "user", "content": "q"}])
        assert answer == "ok-from-ep-1"
        assert seen
        assert all("a.example" in u for u in seen)
        assert not any("b.example" in u for u in seen)
    finally:
        llm_thread_limiter.reset()
