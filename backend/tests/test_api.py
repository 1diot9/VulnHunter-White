from __future__ import annotations

from fastapi.testclient import TestClient


def _vuln_items(resp):
    body = resp.json()
    assert "items" in body
    return body["items"]


def test_health_and_settings(tmp_env):
    from app.main import app

    with TestClient(app) as client:
        assert client.get("/api/health").json()["ok"] is True
        s = client.get("/api/settings")
        assert s.status_code == 200
        body = s.json()
        assert "llm_providers" in body
        assert "llm_endpoints" in body
        assert "worker_concurrency" not in body
        assert "fix_concurrency" not in body
        assert "llm_thread_limit" in body
        assert body["llm_thread_limit"] == 6
        assert all(ep.get("weight") == 1.0 for ep in body["llm_endpoints"])
        assert body["llm_min_request_interval_sec"] == 0.0
        assert body["http_proxy"] == ""
        assert body["chat_proxy"] == ""
        assert "cli_tools_dir" in body
        assert body["access_token_set"] is False

        upd = client.put(
            "/api/settings",
            json={
                "llm_thread_limit": 8,
                "default_model": "gpt-test",
                "http_proxy": "http://127.0.0.1:19999",
                "chat_proxy": "http://127.0.0.1:19998",
            },
        )
        assert upd.status_code == 200
        assert upd.json()["llm_thread_limit"] == 8
        assert upd.json()["default_model"] == "gpt-test"
        from app.services.llm_thread import llm_thread_limiter

        assert llm_thread_limiter.current_limit() == 8
        assert upd.json()["http_proxy"] == "http://127.0.0.1:19999"
        assert upd.json()["chat_proxy"] == "http://127.0.0.1:19998"
        usage = client.get("/api/settings/llm-threads")
        assert usage.status_code == 200
        assert usage.json()["limit"] == 8
        assert usage.json()["used"] == 0
        assert usage.json()["waiting"] == 0
        assert "endpoints" in usage.json()
        cleared = client.put("/api/settings", json={"http_proxy": "", "chat_proxy": ""})
        assert cleared.json()["http_proxy"] == ""
        assert cleared.json()["chat_proxy"] == ""


def test_llm_min_request_interval_roundtrip(tmp_env):
    from app.main import app

    with TestClient(app) as client:
        upd = client.put("/api/settings", json={"llm_min_request_interval_sec": 2})
        assert upd.status_code == 200
        assert upd.json()["llm_min_request_interval_sec"] == 2.0
        got = client.get("/api/settings")
        assert got.json()["llm_min_request_interval_sec"] == 2.0
        off = client.put("/api/settings", json={"llm_min_request_interval_sec": 0})
        assert off.json()["llm_min_request_interval_sec"] == 0.0
        capped = client.put("/api/settings", json={"llm_min_request_interval_sec": 99})
        assert capped.json()["llm_min_request_interval_sec"] == 60.0


def test_llm_endpoints_pool_save_and_read(tmp_env):
    from app.main import app
    from app.services.llm_thread import llm_thread_limiter

    with TestClient(app) as client:
        upd = client.put(
            "/api/settings",
            json={
                "default_model": "gpt-pool",
                "llm_endpoints": [
                    {
                        "id": "ep-1",
                        "base_url": "https://pool-a.example/v1",
                        "api_key": "sk-a",
                        "max_inflight": 2,
                    },
                    {
                        "id": "ep-2",
                        "base_url": "https://pool-b.example/v1",
                        "api_key": "sk-b",
                        "max_inflight": 4,
                    },
                ],
                "llm_providers": [
                    {
                        "id": "default",
                        "name": "Default",
                        "base_url": "https://pool-a.example/v1",
                        "wire_api": "chat",
                        "env_key": "OPENAI_API_KEY",
                        "api_key": "sk-a",
                    }
                ],
                "llm_roles": {
                    "recon": {"provider_id": "default", "model": "gpt-pool", "reasoning_effort": ""},
                    "worker": {"provider_id": "default", "model": "gpt-pool", "reasoning_effort": ""},
                    "reviewer": {"provider_id": "default", "model": "gpt-pool", "reasoning_effort": ""},
                    "verifier": {"provider_id": "default", "model": "gpt-pool", "reasoning_effort": ""},
                },
            },
        )
        assert upd.status_code == 200, upd.text
        body = upd.json()
        assert body["llm_thread_limit"] == 6
        assert len(body["llm_endpoints"]) == 2
        assert body["llm_endpoints"][0]["base_url"] == "https://pool-a.example/v1"
        assert body["llm_endpoints"][0]["api_key_set"] is True
        assert body["llm_endpoints"][0]["max_inflight"] == 2
        assert body["llm_endpoints"][0]["weight"] == 1.0
        assert body["llm_endpoints"][1]["max_inflight"] == 4
        assert body["llm_endpoints"][1]["weight"] == 1.0
        assert body["default_base_url"] == "https://pool-a.example/v1"
        assert llm_thread_limiter.current_limit() == 6

        with_models = client.put(
            "/api/settings",
            json={
                "default_model": "fallback-model",
                "llm_endpoints": [
                    {
                        "id": "ep-1",
                        "base_url": "https://pool-a.example/v1",
                        "api_key": None,
                        "model": "model-a",
                        "max_inflight": 2,
                    },
                    {
                        "id": "ep-2",
                        "base_url": "https://pool-b.example/v1",
                        "api_key": None,
                        "model": "model-b",
                        "max_inflight": 4,
                    },
                ],
            },
        )
        assert with_models.status_code == 200
        models_body = with_models.json()["llm_endpoints"]
        assert models_body[0]["model"] == "model-a"
        assert models_body[1]["model"] == "model-b"

        from app.services.llm_settings import (
            PoolEndpoint,
            ResolvedLlm,
            bind_llm_to_endpoint,
            pool_endpoints_resolved,
        )

        pool = pool_endpoints_resolved()
        by_id = {ep.id: ep for ep in pool}
        assert by_id["ep-1"].model == "model-a"
        assert by_id["ep-2"].model == "model-b"
        base = ResolvedLlm(
            base_url="https://x",
            wire_api="chat",
            model="fallback-model",
            api_key="k",
            source="provider:default",
        )
        assert bind_llm_to_endpoint(base, by_id["ep-2"]).model == "model-b"
        project_llm = ResolvedLlm(
            base_url="https://x",
            wire_api="chat",
            model="project-model",
            api_key="k",
            source="provider:default+project",
        )
        assert bind_llm_to_endpoint(project_llm, by_id["ep-2"]).model == "project-model"

        # Blank api_key keeps previous
        keep = client.put(
            "/api/settings",
            json={
                "llm_endpoints": [
                    {
                        "id": "ep-1",
                        "base_url": "https://pool-a.example/v1",
                        "api_key": None,
                        "model": "model-a",
                        "max_inflight": 2,
                    },
                    {
                        "id": "ep-2",
                        "base_url": "https://pool-b.example/v1",
                        "api_key": None,
                        "model": "model-b",
                        "max_inflight": 3,
                    },
                ],
            },
        )
        assert keep.status_code == 200
        assert keep.json()["llm_thread_limit"] == 5
        assert keep.json()["llm_endpoints"][0]["api_key_set"] is True
        assert keep.json()["llm_endpoints"][1]["max_inflight"] == 3


def test_llm_endpoint_wire_api_override_and_inherit(tmp_env):
    from app.main import app
    from app.services.llm_settings import (
        ResolvedLlm,
        bind_llm_to_endpoint,
        pool_endpoints_resolved,
        resolve_probe_target,
    )

    with TestClient(app) as client:
        upd = client.put(
            "/api/settings",
            json={
                "default_model": "fallback-model",
                "llm_endpoints": [
                    {
                        "id": "ep-1",
                        "base_url": "https://pool-a.example/v1",
                        "api_key": "sk-a",
                        "max_inflight": 2,
                    },
                    {
                        "id": "ep-2",
                        "base_url": "https://pool-b.example/v1",
                        "api_key": "sk-b",
                        "wire_api": "anthropic",
                        "max_inflight": 2,
                    },
                ],
                "llm_providers": [
                    {
                        "id": "default",
                        "name": "Default",
                        "base_url": "https://pool-a.example/v1",
                        "wire_api": "responses",
                        "env_key": "OPENAI_API_KEY",
                        "api_key": "sk-a",
                    }
                ],
            },
        )
        assert upd.status_code == 200, upd.text
        body = upd.json()
        assert body["llm_providers"][0]["wire_api"] == "responses"
        assert body["llm_endpoints"][0]["wire_api"] == ""
        assert body["llm_endpoints"][1]["wire_api"] == "anthropic"

        pool = {ep.id: ep for ep in pool_endpoints_resolved()}
        assert pool["ep-1"].wire_api == "responses"
        assert pool["ep-2"].wire_api == "anthropic"

        base = ResolvedLlm(
            base_url="https://x",
            wire_api="responses",
            model="fallback-model",
            api_key="k",
            source="provider:default",
        )
        assert bind_llm_to_endpoint(base, pool["ep-2"]).wire_api == "anthropic"
        assert bind_llm_to_endpoint(base, pool["ep-1"]).wire_api == "responses"

        _url, _key, _model, wire = resolve_probe_target(endpoint_id="ep-2")
        assert wire == "anthropic"
        _url, _key, _model, wire = resolve_probe_target(endpoint_id="ep-1")
        assert wire == "responses"


def test_llm_context_window_override_roundtrip(tmp_env):
    from app.main import app
    from app.services.llm_settings import pool_endpoints_resolved, resolve_llm
    from app.services.llm_thread import llm_thread_limiter

    endpoint = {"id": "ep-1", "base_url": "https://pool.example/v1"}
    with TestClient(app) as client:
        saved = client.put("/api/settings", json={
            "context_window": 128000,
            "llm_endpoints": [endpoint],
        })
        assert saved.status_code == 200, saved.text
        assert saved.json()["llm_endpoints"][0]["context_window"] is None

        saved = client.put("/api/settings", json={
            "context_window": 96000,
            "llm_endpoints": [{**endpoint, "context_window": 32000}],
        })
        assert saved.status_code == 200, saved.text
        settings = client.get("/api/settings").json()
        assert settings["context_window"] == 96000
        assert settings["llm_endpoints"][0]["context_window"] == 32000
        assert settings["llm_providers"][0]["endpoints"][0]["context_window"] == 32000
        assert resolve_llm().default_context_window == 96000
        assert pool_endpoints_resolved()[0].context_window == 32000
        assert llm_thread_limiter.get_endpoint("ep-1").context_window == 32000

        saved = client.put("/api/settings", json={"llm_endpoints": [endpoint]})
        assert saved.json()["llm_endpoints"][0]["context_window"] == 32000

        invalid = client.put("/api/settings", json={
            "llm_endpoints": [{**endpoint, "context_window": -1}],
        })
        assert invalid.status_code == 422
        assert client.put("/api/settings", json={"context_window": 0}).status_code == 422

        cleared = client.put("/api/settings", json={
            "llm_endpoints": [{**endpoint, "context_window": None}],
        })
        assert cleared.status_code == 200, cleared.text
        assert cleared.json()["llm_endpoints"][0]["context_window"] is None
        assert pool_endpoints_resolved()[0].context_window is None
        assert llm_thread_limiter.get_endpoint("ep-1").context_window is None


def test_context_compression_ratio_is_global(tmp_env):
    from app.main import app
    from app.services.llm_settings import bind_llm_to_endpoint, pool_endpoints_resolved, resolve_llm

    with TestClient(app) as client:
        defaults = client.get("/api/settings").json()
        assert defaults["context_window"] == 300_000
        assert defaults["context_compress_ratio"] == 0.75

        saved = client.put("/api/settings", json={
            "context_compress_ratio": 0.8,
            "llm_endpoints": [{"base_url": "https://pool.example/v1", "context_window": 64_000}],
        })
        assert saved.status_code == 200, saved.text
        assert client.get("/api/settings").json()["context_compress_ratio"] == 0.8
        bound_llm = bind_llm_to_endpoint(resolve_llm(), pool_endpoints_resolved()[0])
        assert bound_llm.context_compress_ratio == 0.8
        assert client.put("/api/settings", json={"context_compress_ratio": 0}).status_code == 422
        assert client.put("/api/settings", json={"context_compress_ratio": 1.01}).status_code == 422


def test_llm_endpoint_disabled_skips_pool(tmp_env):
    from app.main import app
    from app.services.llm_settings import pool_endpoints_resolved
    from app.services.llm_thread import llm_thread_limiter

    with TestClient(app) as client:
        upd = client.put(
            "/api/settings",
            json={
                "default_model": "gpt-pool",
                "llm_endpoints": [
                    {
                        "id": "ep-1",
                        "base_url": "https://pool-a.example/v1",
                        "api_key": "sk-a",
                        "max_inflight": 2,
                        "disabled": True,
                    },
                    {
                        "id": "ep-2",
                        "base_url": "https://pool-b.example/v1",
                        "api_key": "sk-b",
                        "max_inflight": 3,
                    },
                ],
            },
        )
        assert upd.status_code == 200, upd.text
        body = upd.json()
        assert body["llm_endpoints"][0]["disabled"] is True
        assert body["llm_endpoints"][1]["disabled"] is False
        assert body["llm_thread_limit"] == 3
        ids = {ep.id for ep in pool_endpoints_resolved()}
        assert ids == {"ep-2"}
        assert llm_thread_limiter.current_limit() == 3

        rejected = client.put(
            "/api/settings",
            json={
                "llm_endpoints": [
                    {
                        "id": "ep-1",
                        "base_url": "https://pool-a.example/v1",
                        "api_key": None,
                        "max_inflight": 2,
                        "disabled": True,
                    },
                    {
                        "id": "ep-2",
                        "base_url": "https://pool-b.example/v1",
                        "api_key": None,
                        "max_inflight": 3,
                        "disabled": True,
                    },
                ],
            },
        )
        assert rejected.status_code == 400
        assert "未禁用" in rejected.json()["detail"]


def test_llm_endpoint_weight_roundtrip_and_normalize(tmp_env):
    from app.main import app
    from app.services.llm_settings import pool_endpoints_resolved

    with TestClient(app) as client:
        upd = client.put(
            "/api/settings",
            json={
                "default_model": "gpt-pool",
                "llm_endpoints": [
                    {
                        "id": "ep-1",
                        "base_url": "https://pool-a.example/v1",
                        "api_key": "sk-a",
                        "max_inflight": 2,
                        "weight": 0.5,
                    },
                    {
                        "id": "ep-2",
                        "base_url": "https://pool-b.example/v1",
                        "api_key": "sk-b",
                        "max_inflight": 2,
                        "weight": 100,
                    },
                    {
                        "id": "ep-3",
                        "base_url": "https://pool-c.example/v1",
                        "api_key": "sk-c",
                        "max_inflight": 2,
                        "weight": 0.001,
                    },
                    {
                        "id": "ep-4",
                        "base_url": "https://pool-d.example/v1",
                        "api_key": "sk-d",
                        "max_inflight": 2,
                        "weight": 0,
                    },
                ],
            },
        )
        assert upd.status_code == 200, upd.text
        weights = {ep["id"]: ep["weight"] for ep in upd.json()["llm_endpoints"]}
        assert weights == {"ep-1": 0.5, "ep-2": 100.0, "ep-3": 0.001, "ep-4": 1.0}
        pool = {ep.id: ep.weight for ep in pool_endpoints_resolved()}
        assert pool == {"ep-1": 0.5, "ep-2": 100.0, "ep-3": 0.001, "ep-4": 1.0}


def test_llm_thread_usage_api(tmp_env):
    import threading
    import time

    from app.main import app
    from app.services.llm_thread import llm_thread_limiter

    llm_thread_limiter.reset()
    cancel = threading.Event()
    t: threading.Thread | None = None
    handle = None
    try:
        llm_thread_limiter.set_limit_override(1)
        handle = llm_thread_limiter.acquire()
        assert handle is not None

        queued = threading.Event()

        def waiter() -> None:
            queued.set()
            llm_thread_limiter.acquire(cancel)

        t = threading.Thread(target=waiter)
        t.start()
        assert queued.wait(timeout=3)
        deadline = time.time() + 2
        while time.time() < deadline:
            if llm_thread_limiter.snapshot()[2] >= 1:
                break
            time.sleep(0.02)
        else:
            raise AssertionError("waiter did not queue")

        with TestClient(app) as client:
            body = client.get("/api/settings/llm-threads").json()
            assert body["used"] == 1
            assert body["limit"] == 1
            assert body["waiting"] >= 1
    finally:
        cancel.set()
        if t is not None:
            t.join(timeout=3)
        if handle is not None:
            llm_thread_limiter.release(handle)
        llm_thread_limiter.reset()


def test_purge_live_logs_api(tmp_env, project):
    import os
    import time

    from app.main import app
    from app.services.live_log import live_log
    from app.services.paths import logs_dir

    live_log.reset_runtime_state()
    live_log.agent(project, "old", phase="worker", role="worker")
    live_log.agent(project, "recent", phase="recon", role="recon")
    old_path = logs_dir(project) / "live-events" / "worker" / "round-1.jsonl"
    recent = logs_dir(project) / "live-events" / "recon" / "round-1.jsonl"
    os.utime(old_path, (time.time() - 10 * 86400, time.time() - 10 * 86400))

    with TestClient(app) as client:
        bad = client.post("/api/settings/logs/purge", json={"older_than_days": -1})
        assert bad.status_code == 422
        r = client.post("/api/settings/logs/purge", json={"older_than_days": 7})
        assert r.status_code == 200
        body = r.json()
        assert body["ok"] is True
        assert body["files"] == 1
        assert body["projects"] == 1
        assert body["older_than_days"] == 7
        assert body["bytes"] > 0
        empty = client.post("/api/settings/logs/purge", json={"older_than_days": 7})
        assert empty.json()["files"] == 0
    assert not old_path.exists()
    assert recent.exists()


def test_project_events_tail_and_before(tmp_env, project, monkeypatch, tmp_path):
    from app.main import app
    from app.services.live_log import live_log

    path = tmp_path / "live.events.jsonl"
    monkeypatch.setattr("app.services.live_log.live_events_path", lambda _pid: path)
    for i in range(6):
        live_log.agent(project, f"e{i}", phase="worker", role="worker")
    live_log.agent(project, "fix-1", phase="fix", role="fix")
    live_log.agent(project, "fast-1", phase="fast-worker", role="fast_worker")

    with TestClient(app) as client:
        tail = client.get(f"/api/projects/{project}/events?tail=true&limit=3&phase=worker")
        assert tail.status_code == 200
        body = tail.json()
        assert [e["text"] for e in body["events"]] == ["e5", "fix-1", "fast-1"]
        assert body["has_older"] is True
        older = client.get(
            f"/api/projects/{project}/events?before={body['oldest']}&limit=3&phase=worker"
        )
        assert [e["text"] for e in older.json()["events"]] == ["e2", "e3", "e4"]
        mine = client.get(f"/api/projects/{project}/events?tail=true&limit=10&phase=mine")
        assert [e["text"] for e in mine.json()["events"]] == ["e0", "e1", "e2", "e3", "e4", "e5"]
        fast = client.get(f"/api/projects/{project}/events?tail=true&limit=10&phase=fast")
        assert [e["text"] for e in fast.json()["events"]] == ["fast-1"]
        fix = client.get(f"/api/projects/{project}/events?tail=true&limit=10&phase=fix")
        assert [e["text"] for e in fix.json()["events"]] == ["fix-1"]


def test_project_events_session_pages(tmp_env, project, monkeypatch, tmp_path):
    from app.main import app
    from app.services.live_log import live_log

    path = tmp_path / "live.events.jsonl"
    monkeypatch.setattr("app.services.live_log.live_events_path", lambda _pid: path)
    live_log.reset_runtime_state()
    live_log.agent(project, "round-1", phase="worker", role="worker")
    live_log.begin_session(project, "worker")
    live_log.system(project, "挖掘阶段新跑，新开对话", phase="worker", session_start=True)
    live_log.agent(project, "round-2", phase="worker", role="worker")

    with TestClient(app) as client:
        latest = client.get(f"/api/projects/{project}/events?tail=true&limit=10&phase=worker")
        body = latest.json()
        assert body["session"] == 2
        assert body["session_count"] == 2
        assert [e["text"] for e in body["events"]] == ["挖掘阶段新跑，新开对话", "round-2"]
        hist = client.get(f"/api/projects/{project}/events?tail=true&limit=10&phase=worker&session=1")
        assert [e["text"] for e in hist.json()["events"]] == ["round-1"]


def test_project_events_subphase_session_pages(tmp_env, project, monkeypatch, tmp_path):
    from app.main import app
    from app.services.live_log import live_log

    path = tmp_path / "live.events.jsonl"
    monkeypatch.setattr("app.services.live_log.live_events_path", lambda _pid: path)
    live_log.reset_runtime_state()
    live_log.agent(project, "map-1", phase="recon", role="recon")
    live_log.agent(project, "mark-1", phase="recon-mark", role="recon_mark")
    live_log.begin_session(project, "recon-mark")
    live_log.system(project, "侦察新开对话（盖章）", phase="recon-mark", session_start=True)
    live_log.agent(project, "mark-2", phase="recon-mark", role="recon_mark")

    with TestClient(app) as client:
        mapped = client.get(f"/api/projects/{project}/events?tail=true&limit=10&phase=recon-map")
        assert mapped.json()["session_count"] == 1
        assert [e["text"] for e in mapped.json()["events"]] == ["map-1"]
        mark = client.get(f"/api/projects/{project}/events?tail=true&limit=10&phase=recon-mark")
        body = mark.json()
        assert body["session"] == 2
        assert body["session_count"] == 2
        assert [e["text"] for e in body["events"]] == ["侦察新开对话（盖章）", "mark-2"]
        mark_first = client.get(
            f"/api/projects/{project}/events?tail=true&limit=10&phase=recon-mark&session=1"
        )
        assert [e["text"] for e in mark_first.json()["events"]] == ["mark-1"]


def test_project_events_structured_filters(tmp_env, project):
    from app.main import app
    from app.services.live_log import live_log

    live_log.reset_runtime_state()
    phase = "unconstrained-worker"
    live_log.agent(project, "legacy", phase=phase)
    live_log.agent(
        project,
        "audit-2",
        phase=phase,
        round_id=2,
        round_kind="audit",
        activity="normal",
        thread_id="thread-a",
    )
    live_log.begin_session(project, phase)
    live_log.agent(project, "plan-3", phase=phase, round_id=3, round_kind="plan", activity="normal")
    live_log.agent(
        project,
        "audit-3",
        phase=phase,
        round_id=3,
        round_kind="audit",
        activity="normal",
        thread_id="thread-a",
    )

    with TestClient(app) as client:
        latest = client.get(f"/api/projects/{project}/events", params={"phase": phase, "tail": "true"})
        assert latest.status_code == 200
        assert [event["text"] for event in latest.json()["events"]] == ["plan-3", "audit-3"]

        filtered = client.get(
            f"/api/projects/{project}/events",
            params={
                "phase": phase,
                "all_sessions": "true",
                "round_id": 3,
                "round_kind": "audit",
                "activity": "normal",
                "thread_id": "thread-a",
            },
        )
        assert filtered.status_code == 200
        assert [event["text"] for event in filtered.json()["events"]] == ["audit-3"]
        assert filtered.json()["session_count"] == 1

        audits = client.get(
            f"/api/projects/{project}/events",
            params={"phase": phase, "all_sessions": "true", "round_kind": "audit"},
        )
        assert [event["text"] for event in audits.json()["events"]] == ["audit-2", "audit-3"]
        assert audits.json()["session_count"] == 2


def test_project_stream_passes_structured_filters(tmp_env, project, monkeypatch):
    from app.main import app
    from app.services.live_log import EventsPage

    captured = {}

    def fake_read_events(project_id, offset=0, limit=500, **kwargs):
        captured.update({"project_id": project_id, "offset": offset, "limit": limit, **kwargs})
        return EventsPage()

    async def stop_after_one_poll(_seconds):
        return True

    monkeypatch.setattr("app.api.projects.live_log.read_events", fake_read_events)
    monkeypatch.setattr("app.api.projects.is_shutting_down", lambda: False)
    monkeypatch.setattr("app.api.projects.wait_or_shutdown", stop_after_one_poll)

    with TestClient(app) as client:
        with client.stream(
            "GET",
            f"/api/projects/{project}/stream",
            params={
                "phase": "unconstrained-worker",
                "all_sessions": "true",
                "round_id": 3,
                "round_kind": "audit",
                "activity": "normal",
                "thread_id": "thread-a",
            },
        ) as response:
            assert response.status_code == 200
            b"".join(response.iter_bytes())

    assert captured == {
        "project_id": project,
        "offset": 0,
        "limit": 200,
        "phase": "unconstrained-worker",
        "session": None,
        "all_sessions": True,
        "round_id": 3,
        "round_kind": "audit",
        "activity": "normal",
        "thread_id": "thread-a",
    }


def test_conversation_contract_passes_structured_metadata(tmp_env, project, monkeypatch):
    from app.main import app

    captured = {}

    def fake_request(project_id, log_phase, action, message, **kwargs):
        captured.update(
            {
                "project_id": project_id,
                "log_phase": log_phase,
                "action": action,
                "message": message,
                **kwargs,
            }
        )
        return {"ok": True}

    monkeypatch.setattr("app.api.projects.request_conversation", fake_request)
    with TestClient(app) as client:
        response = client.post(
            f"/api/projects/{project}/conversation",
            json={
                "log_phase": "unconstrained-worker",
                "action": "steer",
                "message": "continue",
                "thread_id": "thread-a",
                "round_id": 3,
                "activity": "normal",
            },
        )
        assert response.status_code == 200
    assert captured == {
        "project_id": project,
        "log_phase": "unconstrained-worker",
        "action": "steer",
        "message": "continue",
        "thread_id": "thread-a",
        "round_id": 3,
        "activity": "normal",
    }


def test_get_conversation_passes_structured_query_metadata(tmp_env, project, monkeypatch):
    from app.main import app

    captured = {}

    def fake_state(project_id, log_phase, **kwargs):
        captured.update({"project_id": project_id, "log_phase": log_phase, **kwargs})
        return {
            "log_phase": log_phase,
            "running": False,
            "can_continue": True,
            "can_new": False,
            "can_steer": False,
            "has_archived": False,
            "activity": "normal",
            "round_id": 3,
            "thread_id": "thread-a",
        }

    monkeypatch.setattr("app.api.projects.get_conversation_state", fake_state)
    with TestClient(app) as client:
        response = client.get(
            f"/api/projects/{project}/conversation",
            params={
                "log_phase": "unconstrained-worker",
                "thread_id": "thread-a",
                "round_id": 3,
                "activity": "normal",
            },
        )
        assert response.status_code == 200
        assert response.json()["thread_id"] == "thread-a"
        assert response.json()["round_id"] == 3
        assert response.json()["activity"] == "normal"
    assert captured == {
        "project_id": project,
        "log_phase": "unconstrained-worker",
        "thread_id": "thread-a",
        "round_id": 3,
        "activity": "normal",
    }


def test_projects_list_empty(tmp_env):
    from app.main import app

    with TestClient(app) as client:
        r = client.get("/api/projects")
        assert r.status_code == 200
        body = r.json()
        assert body["items"] == []
        assert body["total"] == 0
        assert body["limit"] == 5
        assert body["status_counts"] == {
            "all": 0,
            "running": 0,
            "paused": 0,
            "completed": 0,
        }


def test_projects_list_pagination(tmp_env, monkeypatch):
    from app.main import app
    from app.models import SessionLocal, Project

    monkeypatch.setattr("app.api.projects.start_ingest_and_audit", lambda *a, **k: None)

    with SessionLocal() as db:
        for i in range(7):
            db.add(
                Project(
                    name=f"proj-{i}",
                    source_type="zip",
                    status="pending",
                )
            )
        db.commit()

    with TestClient(app) as client:
        first = client.get("/api/projects", params={"limit": 5, "offset": 0}).json()
        assert len(first["items"]) == 5
        assert first["total"] == 7
        assert first["limit"] == 5
        assert first["offset"] == 0
        assert first["status_counts"]["all"] == 7

        second = client.get("/api/projects", params={"limit": 5, "offset": 5}).json()
        assert len(second["items"]) == 2
        assert second["total"] == 7
        assert second["offset"] == 5

        over = client.get("/api/projects", params={"limit": 200})
        assert over.status_code == 422


def test_projects_list_run_status_skips_phase_states(tmp_env, monkeypatch):
    from app.main import app
    from app.models import Project, SessionLocal
    from app.services import pipeline

    def boom(*_a, **_k):
        raise AssertionError("list_projects should not call get_phase_states")

    monkeypatch.setattr("app.api.projects.get_phase_states", boom)
    monkeypatch.setattr("app.api.projects.start_ingest_and_audit", lambda *a, **k: None)

    with SessionLocal() as db:
        running = Project(name="run-live", source_type="zip", status="auditing")
        paused = Project(name="paused-db", source_type="zip", status="paused")
        done = Project(name="done", source_type="zip", status="completed")
        db.add_all([running, paused, done])
        db.commit()
        db.refresh(running)
        running_id = running.id
        paused_id = paused.id
        done_id = done.id

    pipeline._pause_event(running_id).set()

    with TestClient(app) as client:
        body = client.get("/api/projects", params={"limit": 100}).json()
        assert body["status_counts"] == {
            "all": 3,
            "running": 0,
            "paused": 2,
            "completed": 1,
        }
        paused_rows = client.get(
            "/api/projects", params={"run_status": "paused", "limit": 100}
        ).json()
        names = {p["name"] for p in paused_rows["items"]}
        assert names == {"run-live", "paused-db"}
        by_name = {p["name"]: p for p in paused_rows["items"]}
        assert by_name["run-live"]["project_paused"] is True
        assert by_name["paused-db"]["status"] == "paused"

        names_body = client.get("/api/projects/names").json()
        by_id = {row["id"]: row for row in names_body}
        assert set(by_id) == {running_id, paused_id, done_id}
        assert by_id[running_id]["name"] == "run-live"
        assert by_id[running_id]["target_kind"] == "web"
        assert "dynamic_verify_mode" in by_id[running_id]
        assert "custom_audit_prompt" not in by_id[running_id]
        from app.models import SessionLocal, Project

        with SessionLocal() as db:
            proj = db.get(Project, running_id)
            assert proj is not None
            proj.target_kind = "library"
            db.commit()
        names_lib = client.get("/api/projects/names").json()
        assert {row["id"]: row["target_kind"] for row in names_lib}[running_id] == "library"

        listed = client.get("/api/projects", params={"limit": 100})
        assert listed.status_code == 200
        slim = listed.json()["items"][0]
        assert "worker_hint" not in slim
        assert "recon_hint" not in slim
        assert "custom_audit_prompt" not in slim
        assert "manual_lab_prompt" not in slim
        assert "phase_states" not in slim
        assert "manual_lab" in slim
        stamp = listed.json()["etag"]
        assert stamp
        again = client.get(
            "/api/projects",
            params={"limit": 100, "since": stamp},
        )
        assert again.status_code == 200
        assert again.json()["unchanged"] is True
        paused_again = client.get(
            "/api/projects",
            params={"run_status": "paused", "limit": 100, "since": stamp},
        )
        assert paused_again.status_code == 200
        assert paused_again.json()["unchanged"] is False
        assert {p["name"] for p in paused_again.json()["items"]} == {"run-live", "paused-db"}


def test_projects_list_map_gate_ignores_bytecode(tmp_env, monkeypatch):
    from app.main import app
    from app.models import Project, SessionLocal
    from app.services.paths import docs_dir

    monkeypatch.setattr("app.api.projects.start_ingest_and_audit", lambda *a, **k: None)

    with SessionLocal() as db:
        row = Project(name="mapped", source_type="zip", status="auditing", recon_done=True)
        db.add(row)
        db.commit()
        db.refresh(row)
        pid = row.id

    docs = docs_dir(pid)
    docs.mkdir(parents=True, exist_ok=True)
    (docs / "code-map.md").write_text("# map\n", encoding="utf-8")
    (docs / "auth.md").write_text("# auth\n", encoding="utf-8")

    with TestClient(app) as client:
        body = client.get("/api/projects", params={"limit": 5}).json()
        assert body["total"] == 1
        assert body["items"][0]["name"] == "mapped"
        subs = {s["id"]: s["done"] for s in body["items"][0]["recon_subphases"]}
        assert subs["map"] is True
        assert subs["attack_surface"] is False


def test_projects_list_skips_recon_frontmatter(tmp_env, monkeypatch):
    from app.main import app
    from app.models import Project, SessionLocal
    from app.services.paths import docs_dir

    def boom(*_a, **_k):
        raise AssertionError("list_projects should not parse recon frontmatter")

    monkeypatch.setattr("app.tools.phase_recon.recon_source_ext_ready", boom)
    monkeypatch.setattr("app.tools.phase_recon.recon_old_vulns_ready", boom)
    monkeypatch.setattr("app.api.projects.start_ingest_and_audit", lambda *a, **k: None)

    with SessionLocal() as db:
        row = Project(name="docs-only", source_type="zip", status="auditing")
        db.add(row)
        db.commit()
        db.refresh(row)
        pid = row.id

    docs = docs_dir(pid)
    docs.mkdir(parents=True, exist_ok=True)
    (docs / "source-exts.md").write_text("---\ncomplete: true\n---\n", encoding="utf-8")
    (docs / "old-vulns").mkdir(parents=True, exist_ok=True)
    (docs / "old-vulns" / "index.md").write_text("---\ncomplete: true\n---\n", encoding="utf-8")

    with TestClient(app) as client:
        body = client.get("/api/projects", params={"limit": 5}).json()
        assert body["total"] == 1
        subs = {s["id"]: s["done"] for s in body["items"][0]["recon_subphases"]}
        assert subs["source_ext"] is True
        assert subs["old_vulns"] is True
        detail = client.get(f"/api/projects/{pid}").json()
        detail_subs = {s["id"]: s["done"] for s in detail["recon_subphases"]}
        assert detail_subs["source_ext"] is True
        assert detail_subs["old_vulns"] is True


def test_projects_list_etag_ignores_fileweight_mtime(tmp_env, monkeypatch):
    from datetime import datetime, timezone

    from app.main import app
    from app.models import FileWeight, Project, SessionLocal

    monkeypatch.setattr("app.api.projects.start_ingest_and_audit", lambda *a, **k: None)

    with SessionLocal() as db:
        row = Project(name="etag-fw", source_type="zip", status="paused")
        db.add(row)
        db.commit()
        db.refresh(row)
        pid = row.id
        db.add(FileWeight(project_id=pid, path="app/Main.java", weight=80))
        db.commit()

    with TestClient(app) as client:
        first = client.get("/api/projects", params={"limit": 5})
        assert first.status_code == 200
        stamp = first.json()["etag"]
        assert stamp
        with SessionLocal() as db:
            fw = db.query(FileWeight).filter(FileWeight.project_id == pid).one()
            fw.updated_at = datetime.now(timezone.utc)
            db.commit()
        again = client.get("/api/projects", params={"limit": 5, "since": stamp})
        assert again.status_code == 200
        assert again.json()["unchanged"] is True
        assert again.json()["etag"] == stamp


def test_project_detail_since_skips_summaries(tmp_env, monkeypatch):
    from app.main import app
    from app.models import Project, SessionLocal

    def boom(*_a, **_k):
        raise AssertionError("unchanged get_project should not scan FileWeight")

    monkeypatch.setattr("app.api.projects.start_ingest_and_audit", lambda *a, **k: None)

    with SessionLocal() as db:
        row = Project(name="detail-etag", source_type="zip", status="paused")
        db.add(row)
        db.commit()
        db.refresh(row)
        pid = row.id

    with TestClient(app) as client:
        first = client.get(f"/api/projects/{pid}")
        assert first.status_code == 200
        stamp = first.json()["etag"]
        assert stamp
        assert first.json()["unchanged"] is False
        monkeypatch.setattr("app.api.projects._project_summaries", boom)
        monkeypatch.setattr("app.api.projects.indexed_weight_exts", boom)
        again = client.get(f"/api/projects/{pid}", params={"since": stamp})
        assert again.status_code == 200
        assert again.json()["unchanged"] is True
        assert again.json()["etag"] == stamp


def test_create_github_audit_mode_defaults_bounty(tmp_env, monkeypatch):
    from app.main import app

    monkeypatch.setattr("app.api.projects.start_ingest_and_audit", lambda *a, **k: None)
    with TestClient(app) as client:
        created = client.post(
            "/api/projects",
            json={"source_type": "github", "source_url": "https://github.com/owner/demo"},
        )
        assert created.status_code == 200
        assert created.json()["audit_mode"] == "bounty"
        assert created.json()["manual_lab"] is False
        assert created.json()["manual_lab_prompt"] == ""
        assert created.json()["verifier_enabled"] is False
        assert created.json()["code_intel_enabled"] is False
        assert created.json()["code_intel_status"] == "skipped"
        assert created.json()["dynamic_verify_enabled"] is False
        assert created.json()["llm_model"] == ""
        assert created.json()["worker_hint"] == ""
        assert created.json()["recon_hint"] == ""
        assert created.json()["max_llm_spend_usd"] == 0
        full = client.post(
            "/api/projects",
            json={
                "source_type": "github",
                "source_url": "https://github.com/owner/full",
                "audit_mode": "full",
            },
        )
        assert full.status_code == 200
        assert full.json()["audit_mode"] == "full"
        bad = client.post(
            "/api/projects",
            json={
                "source_type": "github",
                "source_url": "https://github.com/owner/bad",
                "audit_mode": "nope",
            },
        )
        assert bad.status_code == 422


def test_create_zip_audit_mode_and_invalid(tmp_env, monkeypatch):
    import io
    import zipfile

    from app.main import app

    monkeypatch.setattr("app.api.projects.start_ingest_and_audit", lambda *a, **k: None)
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as zf:
        zf.writestr("a.txt", "x")
    raw = buf.getvalue()
    with TestClient(app) as client:
        created = client.post(
            "/api/projects/upload",
            files={"file": ("src.zip", raw, "application/zip")},
            data={"audit_mode": "full"},
        )
        assert created.status_code == 200
        assert created.json()["audit_mode"] == "full"
        assert created.json()["heuristic_enabled"] is False
        assert created.json()["unconstrained_enabled"] is True
        assert created.json()["recon_source_ext_enabled"] is False
        assert created.json()["recon_old_vuln_enabled"] is False
        assert created.json()["recon_mark_enabled"] is False
        assert created.json()["heuristic_lite"] is False
        lite = client.post(
            "/api/projects/upload",
            files={"file": ("src.zip", raw, "application/zip")},
            data={
                "heuristic_enabled": "true",
                "heuristic_lite": "true",
                "unconstrained_enabled": "false",
                "recon_mark_enabled": "true",
            },
        )
        assert lite.status_code == 200
        assert lite.json()["heuristic_lite"] is True
        assert lite.json()["heuristic_enabled"] is True
        bad = client.post(
            "/api/projects/upload",
            files={"file": ("src.zip", raw, "application/zip")},
            data={"audit_mode": "nope"},
        )
        assert bad.status_code == 400


def test_upload_zip_stem_uses_basename_only():
    from app.api.projects import _upload_zip_stem

    assert _upload_zip_stem("src.zip") == "src"
    assert _upload_zip_stem("../../../evil.py") == "evil"
    assert _upload_zip_stem("..\\..\\..\\evil.py") == "evil"
    assert _upload_zip_stem("..") == "upload"
    assert _upload_zip_stem("") == "upload"
    assert _upload_zip_stem(None) == "upload"


def test_create_zip_ignores_path_in_filename(tmp_env, monkeypatch):
    import io
    import zipfile
    from pathlib import Path

    from app.main import app

    captured: dict[str, object] = {}

    def fake_start(pid, source_type="zip", zip_path=None, **kwargs):
        captured["zip_path"] = zip_path
        captured["pid"] = pid

    monkeypatch.setattr("app.api.projects.start_ingest_and_audit", fake_start)
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as zf:
        zf.writestr("a.txt", "x")
    raw = buf.getvalue()
    with TestClient(app) as client:
        created = client.post(
            "/api/projects/upload",
            files={"file": ("../../../evil.py", raw, "application/zip")},
        )
    assert created.status_code == 200
    assert created.json()["name"] == "evil"
    zip_path = captured["zip_path"]
    assert isinstance(zip_path, Path)
    assert zip_path.name == "src.zip"
    assert zip_path.parent.name.startswith("vh-zip-")
    assert zip_path.is_file()
    assert zip_path.resolve().is_relative_to(zip_path.parent.resolve())


def test_upload_zip_stream_preserves_content(tmp_env, monkeypatch):
    import io
    import zipfile
    from pathlib import Path

    from app.main import app

    captured: dict[str, object] = {}

    def fake_start(pid, source_type="zip", zip_path=None, **kwargs):
        captured["zip_path"] = zip_path

    monkeypatch.setattr("app.api.projects.start_ingest_and_audit", fake_start)
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as zf:
        zf.writestr("a.txt", "stream-check")
    raw = buf.getvalue()
    with TestClient(app) as client:
        created = client.post(
            "/api/projects/upload",
            files={"file": ("src.zip", raw, "application/zip")},
        )
    assert created.status_code == 200
    zip_path = captured["zip_path"]
    assert isinstance(zip_path, Path)
    assert zip_path.read_bytes() == raw


async def _fail_save_upload(*args, **kwargs):
    raise OSError("disk full")


def test_upload_zip_save_failure_rolls_back_project(tmp_env, monkeypatch):
    import io
    import zipfile

    from app.main import app
    from app.models import Project, SessionLocal

    monkeypatch.setattr("app.api.projects.start_ingest_and_audit", lambda *a, **k: None)
    monkeypatch.setattr("app.api.projects._save_upload_to_path", _fail_save_upload)
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as zf:
        zf.writestr("a.txt", "x")
    raw = buf.getvalue()
    with TestClient(app) as client:
        with SessionLocal() as db:
            before_ids = {p.id for p in db.query(Project).all()}
        failed = client.post(
            "/api/projects/upload",
            files={"file": ("src.zip", raw, "application/zip")},
        )
        with SessionLocal() as db:
            after_ids = {p.id for p in db.query(Project).all()}
    assert failed.status_code == 500
    assert "zip 保存失败" in failed.json()["detail"]
    assert after_ids == before_ids
    with SessionLocal() as db:
        assert db.query(Project).filter(Project.name == "src").count() == 0


def test_patch_audit_mode_while_running_defers_to_next_round(tmp_env, project):
    from app.main import app
    from app.models import Project, SessionLocal
    from app.services import pipeline

    pipeline.reset_runtime_state()
    with SessionLocal() as db:
        p = db.get(Project, project)
        p.status = "auditing"
        db.commit()
    with TestClient(app) as client:
        running = client.patch(f"/api/projects/{project}", json={"audit_mode": "full"})
        assert running.status_code == 200
        assert running.json()["audit_mode"] == "full"
        assert running.json()["status"] == "auditing"
    assert pipeline._phase_generation.get((project, "worker"), 0) == 0
    assert (project, "worker") not in pipeline._force_new_run
    assert (project, "reviewer") not in pipeline._force_new_run

    with SessionLocal() as db:
        p = db.get(Project, project)
        p.status = "paused"
        db.commit()
    with TestClient(app) as client:
        paused = client.patch(f"/api/projects/{project}", json={"audit_mode": "bounty"})
        assert paused.status_code == 200
        assert paused.json()["audit_mode"] == "bounty"
        assert paused.json()["status"] == "paused"
    assert pipeline._phase_generation.get((project, "worker"), 0) == 1
    assert (project, "worker") in pipeline._force_new_run
    assert (project, "reviewer") in pipeline._force_new_run

    with SessionLocal() as db:
        p = db.get(Project, project)
        p.status = "completed"
        p.audit_mode = "bounty"
        db.commit()
    pipeline.reset_runtime_state()
    with TestClient(app) as client:
        done = client.patch(f"/api/projects/{project}", json={"audit_mode": "full"})
        assert done.status_code == 200
        assert done.json()["audit_mode"] == "full"
        assert done.json()["status"] == "completed"


def test_patch_recon_option_invalidates_inflight_recon(tmp_env, project):
    from app.main import app
    from app.models import Project, SessionLocal
    from app.services import pipeline

    pipeline.reset_runtime_state()
    with SessionLocal() as db:
        p = db.get(Project, project)
        p.status = "paused"
        db.commit()

    old_cancel = pipeline._loop_cancel(project, "recon")
    assert old_cancel.is_set() is False
    with TestClient(app) as client:
        changed = client.patch(
            f"/api/projects/{project}",
            json={"recon_old_vuln_enabled": False},
        )
        assert changed.status_code == 200
        assert changed.json()["recon_old_vuln_enabled"] is False
    assert old_cancel.is_set() is True


def test_create_and_patch_manual_lab_prompt_while_running(tmp_env, monkeypatch):
    from app.main import app
    from app.models import Project, SessionLocal

    monkeypatch.setattr("app.api.projects.start_ingest_and_audit", lambda *a, **k: None)
    with TestClient(app) as client:
        created = client.post(
            "/api/projects",
            json={
                "source_type": "github",
                "source_url": "https://github.com/owner/lab",
                "manual_lab": True,
                "manual_lab_prompt": "  http://127.0.0.1:8080 admin/admin  ",
            },
        )
        assert created.status_code == 200
        body = created.json()
        assert body["manual_lab"] is True
        assert body["manual_lab_prompt"] == "http://127.0.0.1:8080 admin/admin"
        pid = body["id"]
        with SessionLocal() as db:
            p = db.get(Project, pid)
            assert p.status != "paused"
        empty = client.patch(f"/api/projects/{pid}", json={})
        assert empty.status_code == 400
        updated = client.patch(
            f"/api/projects/{pid}",
            json={"manual_lab_prompt": "http://10.0.0.8:9000 user/pass"},
        )
        assert updated.status_code == 200
        assert updated.json()["manual_lab"] is True
        assert updated.json()["manual_lab_prompt"] == "http://10.0.0.8:9000 user/pass"
        assert updated.json()["audit_mode"] == "bounty"


def test_create_zip_manual_lab(tmp_env, monkeypatch):
    import io
    import zipfile

    from app.main import app

    monkeypatch.setattr("app.api.projects.start_ingest_and_audit", lambda *a, **k: None)
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as zf:
        zf.writestr("a.txt", "x")
    raw = buf.getvalue()
    with TestClient(app) as client:
        created = client.post(
            "/api/projects/upload",
            files={"file": ("src.zip", raw, "application/zip")},
            data={
                "audit_mode": "bounty",
                "manual_lab": "true",
                "manual_lab_prompt": "http://127.0.0.1:18080",
            },
        )
        assert created.status_code == 200
        assert created.json()["manual_lab"] is True
        assert created.json()["manual_lab_prompt"] == "http://127.0.0.1:18080"


def test_create_and_patch_dynamic_verify_enabled(tmp_env, monkeypatch):
    from app.main import app

    monkeypatch.setattr("app.api.projects.start_ingest_and_audit", lambda *a, **k: None)
    monkeypatch.setattr("app.api.projects.start_audit", lambda *a, **k: None)
    with TestClient(app) as client:
        created = client.post(
            "/api/projects",
            json={"source_type": "github", "source_url": "https://github.com/owner/demo"},
        )
        assert created.status_code == 200
        assert created.json()["dynamic_verify_enabled"] is False
        assert created.json()["dynamic_verify_mode"] == "off"
        pid = created.json()["id"]
        enabled = client.patch(f"/api/projects/{pid}", json={"dynamic_verify_enabled": True})
        assert enabled.status_code == 200
        assert enabled.json()["dynamic_verify_enabled"] is True
        assert enabled.json()["dynamic_verify_mode"] == "lab"
        harness = client.patch(f"/api/projects/{pid}", json={"dynamic_verify_mode": "harness"})
        assert harness.status_code == 200
        assert harness.json()["dynamic_verify_mode"] == "harness"
        assert harness.json()["dynamic_verify_enabled"] is True
        disabled = client.patch(f"/api/projects/{pid}", json={"dynamic_verify_mode": "off"})
        assert disabled.status_code == 200
        assert disabled.json()["dynamic_verify_enabled"] is False
        assert disabled.json()["dynamic_verify_mode"] == "off"
        on = client.post(
            "/api/projects",
            json={
                "source_type": "github",
                "source_url": "https://github.com/owner/dyn",
                "dynamic_verify_enabled": True,
            },
        )
        assert on.status_code == 200
        assert on.json()["dynamic_verify_enabled"] is True
        assert on.json()["dynamic_verify_mode"] == "lab"
        local = client.post(
            "/api/projects",
            json={
                "source_type": "github",
                "source_url": "https://github.com/owner/harness",
                "dynamic_verify_mode": "harness",
            },
        )
        assert local.status_code == 200
        assert local.json()["dynamic_verify_mode"] == "harness"
        assert local.json()["dynamic_verify_enabled"] is True


def test_project_llm_model_create_patch_and_clear(tmp_env, monkeypatch):
    from app.main import app

    monkeypatch.setattr("app.api.projects.start_ingest_and_audit", lambda *a, **k: None)
    monkeypatch.setattr("app.api.projects.start_audit", lambda *a, **k: None)
    with TestClient(app) as client:
        created = client.post(
            "/api/projects",
            json={
                "source_type": "github",
                "source_url": "https://github.com/owner/model",
                "llm_model": "  project-model  ",
            },
        )
        assert created.status_code == 200
        assert created.json()["llm_model"] == "project-model"
        pid = created.json()["id"]
        cleared = client.patch(f"/api/projects/{pid}", json={"llm_model": "  "})
        assert cleared.status_code == 200
        assert cleared.json()["llm_model"] == ""
        updated = client.patch(f"/api/projects/{pid}", json={"llm_model": "other-model"})
        assert updated.status_code == 200
        assert updated.json()["llm_model"] == "other-model"


def test_create_zip_llm_model(tmp_env, monkeypatch):
    import io
    import zipfile

    from app.main import app

    monkeypatch.setattr("app.api.projects.start_ingest_and_audit", lambda *a, **k: None)
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as zf:
        zf.writestr("a.txt", "x")
    raw = buf.getvalue()
    with TestClient(app) as client:
        created = client.post(
            "/api/projects/upload",
            files={"file": ("src.zip", raw, "application/zip")},
            data={"llm_model": " zip-model "},
        )
        assert created.status_code == 200
        assert created.json()["llm_model"] == "zip-model"


def test_project_worker_hint_create_patch_and_clear(tmp_env, monkeypatch):
    from app.main import app
    from app.models import Project, SessionLocal

    monkeypatch.setattr("app.api.projects.start_ingest_and_audit", lambda *a, **k: None)
    monkeypatch.setattr("app.api.projects.start_audit", lambda *a, **k: None)
    with TestClient(app) as client:
        created = client.post(
            "/api/projects",
            json={
                "source_type": "github",
                "source_url": "https://github.com/owner/hint",
                "worker_hint": "  重点看导出接口  ",
            },
        )
        assert created.status_code == 200
        assert created.json()["worker_hint"] == "重点看导出接口"
        pid = created.json()["id"]
        with SessionLocal() as db:
            p = db.get(Project, pid)
            assert p.status != "paused"
        updated = client.patch(
            f"/api/projects/{pid}",
            json={"worker_hint": "忽略演示账号\n鉴权以 JWT 为准"},
        )
        assert updated.status_code == 200
        assert updated.json()["worker_hint"] == "忽略演示账号\n鉴权以 JWT 为准"
        cleared = client.patch(f"/api/projects/{pid}", json={"worker_hint": "  "})
        assert cleared.status_code == 200
        assert cleared.json()["worker_hint"] == ""
        too_long = client.patch(f"/api/projects/{pid}", json={"worker_hint": "x" * 20001})
        assert too_long.status_code == 422


def test_create_zip_worker_hint(tmp_env, monkeypatch):
    import io
    import zipfile

    from app.main import app

    monkeypatch.setattr("app.api.projects.start_ingest_and_audit", lambda *a, **k: None)
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as zf:
        zf.writestr("a.txt", "x")
    raw = buf.getvalue()
    with TestClient(app) as client:
        created = client.post(
            "/api/projects/upload",
            files={"file": ("src.zip", raw, "application/zip")},
            data={"worker_hint": "  zip 提示  "},
        )
        assert created.status_code == 200
        assert created.json()["worker_hint"] == "zip 提示"


def test_project_recon_hint_create_patch_and_clear(tmp_env, monkeypatch):
    from app.main import app
    from app.models import Project, SessionLocal

    monkeypatch.setattr("app.api.projects.start_ingest_and_audit", lambda *a, **k: None)
    monkeypatch.setattr("app.api.projects.start_audit", lambda *a, **k: None)
    with TestClient(app) as client:
        created = client.post(
            "/api/projects",
            json={
                "source_type": "github",
                "source_url": "https://github.com/owner/recon-hint",
                "recon_hint": "  重点画 SSO 与后台路由  ",
            },
        )
        assert created.status_code == 200
        assert created.json()["recon_hint"] == "重点画 SSO 与后台路由"
        pid = created.json()["id"]
        with SessionLocal() as db:
            p = db.get(Project, pid)
            assert p.status != "paused"
        updated = client.patch(
            f"/api/projects/{pid}",
            json={"recon_hint": "忽略演示模块\n鉴权以 JWT 为准"},
        )
        assert updated.status_code == 200
        assert updated.json()["recon_hint"] == "忽略演示模块\n鉴权以 JWT 为准"
        cleared = client.patch(f"/api/projects/{pid}", json={"recon_hint": "  "})
        assert cleared.status_code == 200
        assert cleared.json()["recon_hint"] == ""
        too_long = client.patch(f"/api/projects/{pid}", json={"recon_hint": "x" * 20001})
        assert too_long.status_code == 422


def test_create_zip_recon_hint(tmp_env, monkeypatch):
    import io
    import zipfile

    from app.main import app

    monkeypatch.setattr("app.api.projects.start_ingest_and_audit", lambda *a, **k: None)
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as zf:
        zf.writestr("a.txt", "x")
    raw = buf.getvalue()
    with TestClient(app) as client:
        created = client.post(
            "/api/projects/upload",
            files={"file": ("src.zip", raw, "application/zip")},
            data={"recon_hint": "  zip 侦察提示  "},
        )
        assert created.status_code == 200
        assert created.json()["recon_hint"] == "zip 侦察提示"


def test_project_file_progress_counts(tmp_env, project):
    from app.main import app
    from app.models import FileWeight, PhaseRun, SessionLocal

    with SessionLocal() as db:
        db.add_all(
            [
                FileWeight(project_id=project, path="a.java", weight=None, skipped=False, audited=False),
                FileWeight(project_id=project, path="b.java", weight=0, skipped=True, audited=True),
                FileWeight(project_id=project, path="c.java", weight=50, skipped=False, audited=False),
                FileWeight(project_id=project, path="d.java", weight=100, skipped=False, audited=True),
                PhaseRun(project_id=project, phase="worker", role="worker"),
                PhaseRun(project_id=project, phase="worker", role="worker"),
                PhaseRun(project_id=project, phase="fix", role="fix"),
                PhaseRun(project_id=project, phase="unconstrained-worker", role="unconstrained_worker"),
            ]
        )
        db.commit()

    with TestClient(app) as client:
        body = client.get(f"/api/projects/{project}").json()
        assert body["audit_mode"] == "bounty"
        assert body["lab_setup_done"] is False
        assert body["manual_lab"] is False
        assert body["manual_lab_prompt"] == ""
        assert body["verifier_enabled"] is False
        assert body["dynamic_verify_enabled"] is False
        assert body["files_total"] == 4
        assert body["files_weighted"] == 2
        assert body["files_skipped"] == 1
        assert body["files_audited"] == 1
        assert body["files_weight100"] == 1
        assert body["files_weight100_audited"] == 1
        assert body["heuristic_lite"] is False
        assert body["worker_rounds"] == 2
        assert body["unconstrained_rounds"] == 1
        assert body["unconstrained_running"] is False
        assert body["weight_exts"] == [{"ext": ".java", "agent_added": False, "files": 4}]
        subs = body["recon_subphases"]
        assert [s["id"] for s in subs] == ["map", "attack_surface", "source_ext", "old_vulns", "mark"]
        assert all("label" in s and "done" in s for s in subs)
        subs = body["recon_subphases"]
        assert [s["id"] for s in subs] == ["map", "attack_surface", "source_ext", "old_vulns", "mark"]
        assert all("label" in s and "done" in s for s in subs)


def test_unconstrained_rounds_count_distinct_audit_rounds_and_graph_legacy(tmp_env, project):
    from app.main import app
    from app.models import PhaseRun, SessionLocal
    from app.services.paths import project_dir

    graph_path = project_dir(project) / "workspace" / "fact-intent" / "graph.log"
    graph_path.parent.mkdir(parents=True, exist_ok=True)
    graph_path.write_text(
        "\n".join(
            [
                "ROUND @2026-12-19T10:00:00+08:00 1 round_id=1 kind=audit snapshot=unknown",
                "ROUND @2026-12-19T10:01:00+08:00 2 round_id=2 kind=plan snapshot=unknown",
                "ROUND @2026-12-19T10:02:00+08:00 4 round_id=4 kind=audit snapshot=unknown",
            ]
        )
        + "\n",
        encoding="utf-8",
    )
    with SessionLocal() as db:
        db.add_all(
            [
                PhaseRun(
                    project_id=project,
                    phase="unconstrained-worker",
                    role="unconstrained_worker",
                    round_id=1,
                    round_kind="audit",
                ),
                PhaseRun(
                    project_id=project,
                    phase="unconstrained-worker",
                    role="unconstrained_worker",
                    round_id=1,
                    round_kind="audit",
                    thread_id="continued-thread",
                ),
                PhaseRun(
                    project_id=project,
                    phase="unconstrained-worker",
                    role="unconstrained_worker",
                    round_id=3,
                    round_kind="plan",
                ),
                PhaseRun(
                    project_id=project,
                    phase="unconstrained-worker",
                    role="unconstrained_worker",
                    round_id=5,
                    round_kind="audit",
                ),
                PhaseRun(project_id=project, phase="unconstrained-worker", role="unconstrained_worker"),
                PhaseRun(project_id=project, phase="unconstrained-worker", role="unconstrained_worker"),
            ]
        )
        db.commit()

    with TestClient(app) as client:
        body = client.get(f"/api/projects/{project}").json()
    # Structured audit rounds {1, 5} union graph audit rounds {1, 4}; plan and
    # legacy continuation rows do not add rounds.
    assert body["unconstrained_rounds"] == 3


def test_unconstrained_rounds_legacy_fallback_excludes_explicit_plan(tmp_env, project):
    from app.main import app
    from app.models import PhaseRun, SessionLocal
    from app.services.paths import project_dir

    graph_path = project_dir(project) / "workspace" / "fact-intent" / "graph.log"
    graph_path.parent.mkdir(parents=True, exist_ok=True)
    graph_path.write_text(
        "ROUND @2026-12-19T10:00:00+08:00 1 round_id=1 snapshot=unknown\n",
        encoding="utf-8",
    )
    with SessionLocal() as db:
        db.add_all(
            [
                PhaseRun(
                    project_id=project,
                    phase="unconstrained-worker",
                    role="unconstrained_worker",
                    round_id=7,
                    round_kind="audit",
                ),
                PhaseRun(
                    project_id=project,
                    phase="unconstrained-worker",
                    role="unconstrained_worker",
                    round_id=7,
                    round_kind="audit",
                ),
                PhaseRun(project_id=project, phase="unconstrained-worker", role="unconstrained_worker"),
                PhaseRun(project_id=project, phase="unconstrained-worker", role="unconstrained_worker"),
                PhaseRun(
                    project_id=project,
                    phase="unconstrained-worker",
                    role="unconstrained_worker",
                    round_kind="plan",
                ),
            ]
        )
        db.commit()

    with TestClient(app) as client:
        body = client.get(f"/api/projects/{project}").json()
    assert body["unconstrained_rounds"] == 3


def test_project_weight_exts_marks_agent_added(tmp_env, project):
    from app.main import app
    from app.models import FileWeight, SessionLocal

    with SessionLocal() as db:
        db.add_all(
            [
                FileWeight(project_id=project, path="app/Main.java", weight=80, skipped=False),
                FileWeight(project_id=project, path="app/util.py", weight=40, skipped=False),
                FileWeight(project_id=project, path="app/job.ftl", weight=None, skipped=False),
                FileWeight(project_id=project, path="app/mapper.xml", weight=None, skipped=False),
                FileWeight(project_id=project, path="tests/job.ftl", weight=0, skipped=True),
            ]
        )
        db.commit()

    with TestClient(app) as client:
        body = client.get(f"/api/projects/{project}").json()
        assert body["weight_exts"] == [
            {"ext": ".java", "agent_added": False, "files": 1},
            {"ext": ".py", "agent_added": False, "files": 1},
            {"ext": ".ftl", "agent_added": True, "files": 2},
            {"ext": ".xml", "agent_added": True, "files": 1},
        ]
        listed = client.get("/api/projects", params={"limit": 100}).json()
        row = next(p for p in listed["items"] if p["id"] == project)
        assert row["weight_exts"] == body["weight_exts"]


def test_project_source_sync_notice_in_detail_and_list(tmp_env, project):
    from app.main import app
    from app.models import Project, SessionLocal

    notice = "2026-09-10 10:00 已同步上游最新代码 aaaaaaa → bbbbbbb：变更 1 个路径，新索引 0，删除 0，待重审 1"
    with SessionLocal() as db:
        p = db.get(Project, project)
        p.source_sync_notice = notice
        p.source_sync_error = None
        db.commit()

    with TestClient(app) as client:
        body = client.get(f"/api/projects/{project}").json()
        assert body["source_sync_notice"] == notice
        assert body["source_sync_error"] is None
        listed = client.get("/api/projects", params={"limit": 100}).json()
        row = next(p for p in listed["items"] if p["id"] == project)
        assert row["source_sync_notice"] == notice
        assert row.get("source_sync_error") in (None, "")


def test_project_token_usage_counts(tmp_env, project):
    from app.main import app
    from app.models import SessionLocal, TokenUsage

    with SessionLocal() as db:
        db.add_all(
            [
                TokenUsage(
                    project_id=project,
                    phase="recon",
                    role="recon",
                    tokens_input=1000,
                    tokens_output=200,
                    tokens_cached=400,
                    tokens_total=1200,
                ),
                TokenUsage(
                    project_id=project,
                    phase="worker",
                    role="worker",
                    tokens_input=500,
                    tokens_output=100,
                    tokens_cached=50,
                    tokens_total=600,
                ),
            ]
        )
        db.commit()

    with TestClient(app) as client:
        body = client.get(f"/api/projects/{project}").json()
        assert body["tokens_input"] == 1500
        assert body["tokens_output"] == 300
        assert body["tokens_cached"] == 450
        assert body["tokens_total"] == 1800


def test_vulns_list_and_download(tmp_env, project):
    from app.main import app
    from app.tools import ToolContext, registry

    payload = {
        "title": "远程代码执行演示",
        "vuln_type": "rce",
        "cwe": "CWE-78",
        "file_path": "app/Main.java",
        "line_no": 10,
        "source_sink": "a->b",
        "auth_premise": "none",
        "http_request": "POST /x HTTP/1.1\n",
        "poc_code": "print('x')\n",
        "expected_evidence": "shell",
        "config_premise": "default",
    }
    out = registry.dispatch(
        ToolContext(project_id=project, role="worker", phase="worker"),
        "SubmitVuln",
        payload,
    )
    assert out.get("ok") is True, out
    vid = out["vuln_id"]

    with TestClient(app) as client:
        lst = client.get(f"/api/vulns?project_id={project}")
        assert lst.status_code == 200
        hit = next(v for v in _vuln_items(lst) if v["id"] == vid)
        assert hit["project_name"] == "demo"
        assert hit["project_target_kind"] == "web"
        assert hit["mining_path"] == "heuristic"
        assert hit["config_premise"] == "default"
        detail = client.get(f"/api/vulns/{vid}")
        assert detail.status_code == 200
        body = detail.json()
        assert body["title"] == "远程代码执行演示"
        assert body["project_name"] == "demo"
        assert body["project_target_kind"] == "web"
        assert body["mining_path"] == "heuristic"
        assert body["config_premise"] == "default"
        assert body["created_at"]
        assert body["attack_surface"] is None
        assert body["required_account"] is None
        assert body["submission_tier"] is None
        assert body["submission_reason"] is None
        assert body["root_cause_key"] is None
        assert body["tracking_status"] == "none"
        assert body.get("fp_kind") in (None, "")
        assert "**产出时间**：" in (body.get("report_md") or "")
        assert "GitHub Security Advisory" in (body.get("advisory_md") or "")
        assert "## Title" in (body.get("advisory_md") or "")
        assert body.get("cve_json")
        assert "CVE_RECORD" in (body.get("cve_json") or "")
        dl = client.post("/api/vulns/download", json={"ids": [vid]})
        assert dl.status_code == 200
        assert dl.headers["content-type"].startswith("application/zip")
        assert len(dl.content) > 20
        import io
        import zipfile
        from urllib.parse import quote

        names = zipfile.ZipFile(io.BytesIO(dl.content)).namelist()
        assert f"vuln-{vid}/report.md" in names
        assert f"vuln-{vid}/advisory.md" in names
        assert f"vuln-{vid}/cve.json" in names
        assert f"vuln-{vid}/poc.py" in names
        assert f"vuln-{vid}/request.http" in names
        one = client.get(f"/api/vulns/{vid}/download")
        assert one.status_code == 200
        assert one.headers["content-type"].startswith("application/zip")
        one_disp = one.headers["content-disposition"]
        assert "attachment" in one_disp
        assert f'filename="vuln-{vid}.zip"' in one_disp
        encoded = quote(f"vuln-{vid}-远程代码执行演示", safe="-.")
        assert f"{encoded}.zip" in one_disp
        one_names = zipfile.ZipFile(io.BytesIO(one.content)).namelist()
        assert one_names == names
        report = client.get(f"/api/vulns/{vid}/download?kind=report")
        assert report.status_code == 200
        assert report.headers["content-type"].startswith("text/markdown")
        disposition = report.headers["content-disposition"]
        assert "attachment" in disposition
        assert f'filename="vuln-{vid}.md"' in disposition
        assert f"{encoded}.md" in disposition
        assert "**产出时间**：" in report.text
        advisory = client.get(f"/api/vulns/{vid}/download?kind=advisory")
        assert advisory.status_code == 200
        assert "GitHub Security Advisory" in advisory.text
        assert f'filename="vuln-{vid}-advisory.md"' in advisory.headers["content-disposition"]
        cve = client.get(f"/api/vulns/{vid}/download?kind=cve")
        assert cve.status_code == 200
        assert cve.headers["content-type"].startswith("application/json")
        assert "CVE_RECORD" in cve.text
        assert f'filename="vuln-{vid}-cve.json"' in cve.headers["content-disposition"]
        assert client.get(f"/api/vulns/{vid}/download?kind=nope").status_code == 400
        assert client.get("/api/vulns/999999/download").status_code == 404
        from app.models import Project, SessionLocal

        with SessionLocal() as db:
            proj = db.get(Project, project)
            assert proj is not None
            proj.target_kind = "library"
            db.commit()
        lst_lib = client.get(f"/api/vulns?project_id={project}")
        assert lst_lib.status_code == 200
        hit_lib = next(v for v in _vuln_items(lst_lib) if v["id"] == vid)
        assert hit_lib["project_target_kind"] == "library"


def test_download_single_vuln_report_missing_file(tmp_env, project):
    from app.main import app
    from app.api.vulns import _report_download_filename
    from app.models import SessionLocal, Vuln

    assert _report_download_filename(3, 'a/b:c*?"<>|') == "vuln-3-a_b_c.md"
    assert _report_download_filename(3, "  ..  ") == "vuln-3.md"
    assert _report_download_filename(3, "RCE demo", "zip") == "vuln-3-RCE demo.zip"

    with SessionLocal() as db:
        v = Vuln(project_id=project, title="No report", vuln_type="xss", severity="low", status="pending_review")
        db.add(v)
        db.commit()
        vid = v.id

    with TestClient(app) as client:
        missing = client.get(f"/api/vulns/{vid}/download?kind=report")
        assert missing.status_code == 404
        assert "报告不存在" in missing.text
        bundle = client.get(f"/api/vulns/{vid}/download")
        assert bundle.status_code == 200
        assert bundle.headers["content-type"].startswith("application/zip")


def test_vuln_timeout_fp_kind_in_api(tmp_env, project):
    from app.main import app
    from app.models import SessionLocal, Vuln

    with SessionLocal() as db:
        timeout = Vuln(
            project_id=project,
            title="timeout fp",
            vuln_type="sqli",
            status="false_positive",
            fp_kind="timeout",
        )
        judged = Vuln(
            project_id=project,
            title="judged fp",
            vuln_type="xss",
            status="false_positive",
        )
        db.add_all([timeout, judged])
        db.commit()
        timeout_id, judged_id = timeout.id, judged.id

    with TestClient(app) as client:
        timeout_row = client.get(f"/api/vulns/{timeout_id}").json()
        judged_row = client.get(f"/api/vulns/{judged_id}").json()
        assert timeout_row["fp_kind"] == "timeout"
        assert judged_row.get("fp_kind") in (None, "")
        listed = {v["id"]: v for v in _vuln_items(client.get(f"/api/vulns?project_id={project}"))}
        assert listed[timeout_id]["fp_kind"] == "timeout"
        assert listed[judged_id].get("fp_kind") in (None, "")


def test_vuln_tracking_status_mark_and_filter(tmp_env, project):
    from app.main import app
    from app.models import SessionLocal, Vuln

    with SessionLocal() as db:
        a = Vuln(project_id=project, title="A", vuln_type="idor", severity="high", status="confirmed")
        b = Vuln(project_id=project, title="B", vuln_type="xss", severity="low", status="confirmed")
        c = Vuln(project_id=project, title="C", vuln_type="ssrf", severity="medium", status="static_only")
        db.add_all([a, b, c])
        db.commit()
        db.refresh(a)
        db.refresh(b)
        db.refresh(c)
        aid, bid, cid = a.id, b.id, c.id

    with TestClient(app) as client:
        marked = client.patch(f"/api/vulns/{aid}", json={"tracking_status": "submitted"})
        assert marked.status_code == 200
        assert marked.json()["tracking_status"] == "submitted"
        assert marked.json()["status"] == "confirmed"

        ignored = client.patch(f"/api/vulns/{bid}", json={"tracking_status": "ignored"})
        assert ignored.status_code == 200
        assert ignored.json()["tracking_status"] == "ignored"

        submitted = _vuln_items(client.get(f"/api/vulns?project_id={project}&tracking_status=submitted"))
        assert [v["id"] for v in submitted] == [aid]
        ignored_rows = _vuln_items(client.get(f"/api/vulns?project_id={project}&tracking_status=ignored"))
        assert [v["id"] for v in ignored_rows] == [bid]
        unmarked = _vuln_items(client.get(f"/api/vulns?project_id={project}&tracking_status=none"))
        assert [v["id"] for v in unmarked] == [cid]

        batch = client.post(
            "/api/vulns/mark",
            json={"ids": [aid, cid, 999999], "tracking_status": "ignored"},
        )
        assert batch.status_code == 200
        assert {v["id"]: v["tracking_status"] for v in batch.json()} == {
            aid: "ignored",
            cid: "ignored",
        }

        cleared = client.patch(f"/api/vulns/{aid}", json={"tracking_status": "none"})
        assert cleared.status_code == 200
        assert cleared.json()["tracking_status"] == "none"

        missing = client.patch("/api/vulns/999999", json={"tracking_status": "submitted"})
        assert missing.status_code == 404
        bad = client.patch(f"/api/vulns/{aid}", json={"tracking_status": "nope"})
        assert bad.status_code == 422
        bad_filter = client.get(f"/api/vulns?project_id={project}&tracking_status=nope")
        assert bad_filter.status_code == 400
        empty_batch = client.post("/api/vulns/mark", json={"ids": [], "tracking_status": "submitted"})
        assert empty_batch.status_code == 422


def test_vuln_followups_continue_archived_reviewer_context(tmp_env, project, monkeypatch):
    from app.agent.checkpoint import LoopCheckpoint, checkpoint_exists, save_checkpoint
    from app.main import app
    from app.models import PhaseRun, SessionLocal, Vuln
    from app.services import pipeline
    from app.services.paths import vuln_dir

    with SessionLocal() as db:
        vuln = Vuln(
            project_id=project,
            title="IDOR demo",
            vuln_type="idor",
            severity="high",
            status="confirmed",
        )
        db.add(vuln)
        db.commit()
        db.refresh(vuln)
        vuln.report_path = f"vulns/{vuln.id}/report.md"
        run = PhaseRun(project_id=project, phase="reviewer", role="reviewer", vuln_id=vuln.id)
        db.add(run)
        db.commit()
        db.refresh(run)
        vid = vuln.id
        run_id = run.id

    (vuln_dir(project, vid) / "report.md").write_text("# IDOR demo\n\nReviewer 已确认。\n", encoding="utf-8")
    save_checkpoint(
        LoopCheckpoint(
            project_id=project,
            phase_run_id=run_id,
            role="reviewer",
            phase="reviewer",
            system_prompt="Reviewer system",
            user_prompt="请审核漏洞",
            messages=[
                {"role": "system", "content": "Reviewer system"},
                {"role": "user", "content": "请审核漏洞"},
                {"role": "assistant", "content": "Reviewer 原始判断：可越权读取订单。"},
            ],
            state={"review_done": True},
            vuln_id=vid,
        )
    )

    seen: dict[str, object] = {}

    def fake_llm(project_id: int, messages: list[dict[str, str]]) -> str:
        seen["project_id"] = project_id
        seen["messages"] = messages
        return "追问答复：应重点说明对象归属校验缺失。"

    monkeypatch.setattr("app.services.vuln_followup._call_reviewer_llm", fake_llm)
    pipeline._finish_phase_run(run_id, "completed")
    assert not checkpoint_exists(project, run_id)
    assert (vuln_dir(project, vid) / f"reviewer-context-{run_id}.json").is_file()

    with TestClient(app) as client:
        initial = client.get(f"/api/vulns/{vid}/follow-ups")
        assert initial.status_code == 200
        assert initial.json()["reviewer_context_available"] is True
        assert initial.json()["reviewer_phase_run_id"] == run_id
        assert initial.json()["messages"] == []

        asked = client.post(f"/api/vulns/{vid}/follow-ups", json={"question": "根因是什么？"})
        assert asked.status_code == 200
        body = asked.json()
        assert [m["role"] for m in body["messages"]] == ["user", "assistant"]
        assert body["messages"][1]["content"].startswith("追问答复")

        messages = seen["messages"]
        assert isinstance(messages, list)
        context = messages[1]["content"]
        assert "Reviewer 轮次上下文" in context
        assert "Reviewer 原始判断" in context
        assert "IDOR demo" in context
        assert "已有追问记录" not in context

        persisted = client.get(f"/api/vulns/{vid}/follow-ups").json()
        assert len(persisted["messages"]) == 2

        asked2 = client.post(f"/api/vulns/{vid}/follow-ups", json={"question": "刚才说的校验具体缺在哪？"})
        assert asked2.status_code == 200
        assert [m["role"] for m in asked2.json()["messages"]] == ["user", "assistant", "user", "assistant"]

        followup_messages = seen["messages"]
        assert isinstance(followup_messages, list)
        followup_context = followup_messages[1]["content"]
        joined = "\n".join(str(m.get("content") or "") for m in followup_messages)
        assert "已有追问记录" in followup_context
        assert "根因是什么？" in joined
        assert "追问答复：应重点说明对象归属校验缺失。" in joined
        assert "刚才说的校验具体缺在哪？" in joined
        assert followup_messages[-1]["role"] == "user"
        assert followup_messages[-1]["content"] == "刚才说的校验具体缺在哪？"


def test_vuln_report_revision_preview_and_apply(tmp_env, project, monkeypatch):
    from app.agent.checkpoint import LoopCheckpoint, save_checkpoint
    from app.main import app
    from app.models import PhaseRun, SessionLocal, Vuln
    from app.services import pipeline
    from app.services.paths import vuln_dir

    with SessionLocal() as db:
        vuln = Vuln(
            project_id=project,
            title="CSRF report",
            vuln_type="csrf",
            severity="high",
            status="confirmed",
        )
        db.add(vuln)
        db.commit()
        db.refresh(vuln)
        vuln.report_path = f"vulns/{vuln.id}/report.md"
        run = PhaseRun(project_id=project, phase="reviewer", role="reviewer", vuln_id=vuln.id)
        db.add(run)
        db.commit()
        db.refresh(run)
        vid = vuln.id
        run_id = run.id

    report_path = vuln_dir(project, vid) / "report.md"
    report_path.write_text("# CSRF report\n\nold impact\n", encoding="utf-8")
    save_checkpoint(
        LoopCheckpoint(
            project_id=project,
            phase_run_id=run_id,
            role="reviewer",
            phase="reviewer",
            system_prompt="Reviewer system",
            user_prompt="请审核漏洞",
            messages=[
                {"role": "system", "content": "Reviewer system"},
                {"role": "assistant", "content": "Reviewer 原始判断：CSRF 可触发敏感操作。"},
            ],
            state={"review_done": True},
            vuln_id=vid,
        )
    )
    pipeline._finish_phase_run(run_id, "completed")

    seen: dict[str, object] = {}

    def fake_llm(project_id: int, messages: list[dict[str, str]]) -> str:
        seen["messages"] = messages
        return '{"summary":"补充影响描述","revised_text":"# CSRF report\\n\\nnew impact\\n"}'

    monkeypatch.setattr("app.services.vuln_followup._call_reviewer_llm", fake_llm)

    with TestClient(app) as client:
        draft = client.post(
            f"/api/vulns/{vid}/report-revisions",
            json={"kind": "report", "instruction": "补充危害"},
        )
        assert draft.status_code == 200
        body = draft.json()
        assert body["kind"] == "report"
        assert body["summary"] == "补充影响描述"
        assert body["revised_text"] == "# CSRF report\n\nnew impact"
        assert body["reviewer_context_available"] is True
        assert "Reviewer 原始判断" in seen["messages"][1]["content"]
        system = seen["messages"][0]["content"]
        assert "报告 / Advisory / CVE 格式" in system
        assert "必须为中文" in system
        assert "templates/vuln-report.md" in system

        (vuln_dir(project, vid) / "advisory.md").write_text(
            "# GitHub Security Advisory\n\n## Title\n\n```\nold title\n```\n",
            encoding="utf-8",
        )
        draft_adv = client.post(
            f"/api/vulns/{vid}/report-revisions",
            json={"kind": "advisory", "instruction": "补充 Impact"},
        )
        assert draft_adv.status_code == 200
        adv_system = seen["messages"][0]["content"]
        assert "必须为英文 GitHub Advisory 填表稿" in adv_system
        assert "不要把中文报告粘进去" in adv_system
        assert "修订稿正文必须保持英文" in seen["messages"][-1]["content"]

        applied = client.post(
            f"/api/vulns/{vid}/report-revisions/apply",
            json={"kind": "report", "content": body["revised_text"], "note": body["summary"]},
        )
        assert applied.status_code == 200
        assert applied.json()["ok"] is True
        assert "new impact" in report_path.read_text(encoding="utf-8")

        detail = client.get(f"/api/vulns/{vid}").json()
        assert "new impact" in detail["report_md"]

        bad_cve = client.post(
            f"/api/vulns/{vid}/report-revisions/apply",
            json={"kind": "cve", "content": "{bad"},
        )
        assert bad_cve.status_code == 400


def test_dynamic_verify_continues_archived_reviewer_round(tmp_env, project, monkeypatch):
    from app.agent.checkpoint import LoopCheckpoint, load_checkpoint, save_checkpoint
    from app.main import app
    from app.models import PhaseRun, Project, SessionLocal, Vuln
    from app.services import pipeline
    from app.services.paths import vuln_dir

    monkeypatch.setattr(pipeline, "start_audit", lambda pid: None)
    monkeypatch.setattr(pipeline, "_ensure_reviewer", lambda pid, cancel: None)

    with SessionLocal() as db:
        vuln = Vuln(
            project_id=project,
            title="Static SQLI",
            vuln_type="sqli",
            severity="high",
            status="static_only",
            evidence_level="static_only",
        )
        db.add(vuln)
        db.commit()
        db.refresh(vuln)
        run = PhaseRun(project_id=project, phase="reviewer", role="reviewer", vuln_id=vuln.id)
        db.add(run)
        db.commit()
        db.refresh(run)
        vid = vuln.id
        run_id = run.id

    (vuln_dir(project, vid) / "report.md").write_text("# Static SQLI\n\n静态已确认。\n", encoding="utf-8")
    save_checkpoint(
        LoopCheckpoint(
            project_id=project,
            phase_run_id=run_id,
            role="reviewer",
            phase="reviewer",
            system_prompt="仅静态 Reviewer",
            user_prompt="请审核漏洞",
            messages=[
                {"role": "system", "content": "仅静态 Reviewer"},
                {"role": "user", "content": "请审核漏洞"},
                {"role": "assistant", "content": "静态结论：默认可利用。"},
            ],
            state={"review_done": True, "review_verdict": "static_only"},
            vuln_id=vid,
        )
    )
    pipeline._finish_phase_run(run_id, "completed")

    with TestClient(app) as client:
        off = client.get(f"/api/vulns/{vid}")
        assert off.status_code == 200
        assert off.json()["can_dynamic_verify"] is False
        blocked = client.post(f"/api/vulns/{vid}/dynamic-verify")
        assert blocked.status_code == 400
        assert "靶场动态或局部验证" in blocked.json()["detail"]

        with SessionLocal() as db:
            proj = db.get(Project, project)
            proj.dynamic_verify_enabled = True
            proj.status = "completed"
            db.commit()

        ready = client.get(f"/api/vulns/{vid}")
        assert ready.json()["can_dynamic_verify"] is True
        assert ready.json()["dynamic_verify_queued"] is False

        queued = client.post(f"/api/vulns/{vid}/dynamic-verify")
        assert queued.status_code == 200
        body = queued.json()
        assert body["ok"] is True
        assert body["vuln_id"] == vid
        new_run = body["phase_run_id"]
        assert new_run != run_id

        cp = load_checkpoint(project, new_run)
        assert cp is not None
        assert cp.vuln_id == vid
        assert cp.state["dynamic_followup"] is True
        assert cp.state["review_done"] is False
        assert any("静态结论：默认可利用" in str(m.get("content") or "") for m in cp.messages)

        with SessionLocal() as db:
            proj = db.get(Project, project)
            assert proj.status == "reviewing"
            assert proj.phase == "reviewer"

        again = client.post(f"/api/vulns/{vid}/dynamic-verify")
        assert again.status_code == 409
        detail = client.get(f"/api/vulns/{vid}")
        assert detail.json()["dynamic_verify_queued"] is True
        assert detail.json()["can_dynamic_verify"] is True


def test_harness_vuln_can_append_lab_dynamic_verify(tmp_env, project, monkeypatch):
    from app.agent.checkpoint import LoopCheckpoint, load_checkpoint, save_checkpoint
    from app.dynamic_verify import VERIFY_MODE_HARNESS, VERIFY_MODE_LAB
    from app.main import app
    from app.models import PhaseRun, Project, SessionLocal, Vuln
    from app.services import pipeline
    from app.services.paths import vuln_dir

    monkeypatch.setattr(pipeline, "start_audit", lambda pid: None)
    monkeypatch.setattr(pipeline, "_ensure_reviewer", lambda pid, cancel: None)

    with SessionLocal() as db:
        vuln = Vuln(
            project_id=project,
            title="Harness SQLI",
            vuln_type="sqli",
            severity="high",
            status="confirmed",
            evidence_level="harness",
        )
        db.add(vuln)
        db.commit()
        db.refresh(vuln)
        run = PhaseRun(project_id=project, phase="reviewer", role="reviewer", vuln_id=vuln.id)
        db.add(run)
        db.commit()
        db.refresh(run)
        vid = vuln.id
        run_id = run.id
        proj = db.get(Project, project)
        proj.dynamic_verify_mode = VERIFY_MODE_HARNESS
        proj.dynamic_verify_enabled = True
        proj.status = "completed"
        db.commit()

    (vuln_dir(project, vid) / "report.md").write_text("# Harness SQLI\n\n局部已确认。\n", encoding="utf-8")
    save_checkpoint(
        LoopCheckpoint(
            project_id=project,
            phase_run_id=run_id,
            role="reviewer",
            phase="reviewer",
            system_prompt="局部验证 Reviewer",
            user_prompt="请审核漏洞",
            messages=[
                {"role": "system", "content": "局部验证 Reviewer"},
                {"role": "user", "content": "请审核漏洞"},
                {"role": "assistant", "content": "局部验证结论：默认可利用。"},
            ],
            state={"review_done": True, "review_verdict": "confirmed"},
            vuln_id=vid,
        )
    )
    pipeline._finish_phase_run(run_id, "completed")

    with TestClient(app) as client:
        still_harness = client.get(f"/api/vulns/{vid}")
        assert still_harness.status_code == 200
        assert still_harness.json()["can_dynamic_verify"] is False
        blocked = client.post(f"/api/vulns/{vid}/dynamic-verify")
        assert blocked.status_code == 400

        (vuln_dir(project, vid) / "poc.py").write_text(
            '#!/usr/bin/env python3\nimport argparse\n'
            'p=argparse.ArgumentParser()\n'
            'p.add_argument("-u","--url",required=True)\n'
            'p.add_argument("--proxy",default="")\n'
            'args=p.parse_args()\n',
            encoding="utf-8",
        )
        with SessionLocal() as db:
            v = db.get(Vuln, vid)
            v.poc_code = (vuln_dir(project, vid) / "poc.py").read_text(encoding="utf-8")
            db.commit()

        ready = client.get(f"/api/vulns/{vid}")
        assert ready.json()["can_dynamic_verify"] is True
        queued = client.post(f"/api/vulns/{vid}/dynamic-verify")
        assert queued.status_code == 200
        body = queued.json()
        cp = load_checkpoint(project, body["phase_run_id"])
        assert cp is not None
        assert cp.state.get("followup_kind") == "integration"
        assert cp.state["prior_evidence_level"] == "harness"
        pipeline._finish_phase_run(body["phase_run_id"], "completed")

        with SessionLocal() as db:
            proj = db.get(Project, project)
            proj.dynamic_verify_mode = VERIFY_MODE_LAB
            proj.dynamic_verify_enabled = True
            db.commit()

        lab_ready = client.get(f"/api/vulns/{vid}")
        assert lab_ready.json()["can_dynamic_verify"] is True
        lab_queued = client.post(f"/api/vulns/{vid}/dynamic-verify")
        assert lab_queued.status_code == 200
        lab_cp = load_checkpoint(project, lab_queued.json()["phase_run_id"])
        assert lab_cp.state["dynamic_followup"] is True
        assert any(
            "局部验证结论：默认可利用" in str(m.get("content") or "")
            for m in lab_cp.messages
        )


def test_vulns_list_filters_attack_surface_and_score(tmp_env, project):
    from app.main import app
    from app.models import SessionLocal, Vuln
    from app.services.paths import vuln_dir

    with SessionLocal() as db:
        front = Vuln(
            project_id=project,
            title="Frontend SQLI",
            vuln_type="sqli",
            severity="high",
            severity_score=4,
            status="confirmed",
            attack_surface="frontend",
            submission_tier="cve_candidate",
            submission_reason="未认证 SQLI",
        )
        back = Vuln(
            project_id=project,
            title="Backend IDOR",
            vuln_type="idor",
            severity="medium",
            severity_score=2,
            status="confirmed",
            attack_surface="backend",
            required_account="user",
            submission_tier="low_impact",
            submission_reason="低权限 IDOR，低危害难利用",
            root_cause_key="idor:UserController",
        )
        legacy = Vuln(
            project_id=project,
            title="Legacy Report Score",
            vuln_type="xss",
            severity="low",
            status="confirmed",
            attack_surface="frontend",
        )
        hard = Vuln(
            project_id=project,
            title="CORS hardening",
            vuln_type="other",
            severity="low",
            severity_score=0,
            status="confirmed",
            attack_surface="frontend",
            submission_tier="hardening",
            submission_reason="CORS 低危害难利用",
        )
        db.add_all([front, back, legacy, hard])
        db.commit()
        db.refresh(front)
        db.refresh(back)
        db.refresh(legacy)
        db.refresh(hard)
        legacy.report_path = f"vulns/{legacy.id}/report.md"
        db.commit()
        front_id = front.id
        back_id = back.id
        legacy_id = legacy.id
        hard_id = hard.id

    (vuln_dir(project, legacy_id) / "report.md").write_text(
        "## 审核标注\n- 校准得分：-1\n",
        encoding="utf-8",
    )

    with TestClient(app) as client:
        front_rows = _vuln_items(client.get(f"/api/vulns?project_id={project}&attack_surface=frontend"))
        front_ids = {v["id"] for v in front_rows}
        assert front_id in front_ids
        assert legacy_id in front_ids
        assert hard_id in front_ids
        assert back_id not in front_ids
        assert next(v for v in front_rows if v["id"] == front_id)["severity_score"] == 4
        assert next(v for v in front_rows if v["id"] == legacy_id)["severity_score"] is None
        detail = client.get(f"/api/vulns/{legacy_id}").json()
        assert detail["severity_score"] == -1

        back_rows = _vuln_items(client.get(f"/api/vulns?project_id={project}&attack_surface=backend"))
        assert [v["id"] for v in back_rows] == [back_id]

        bad = client.get(f"/api/vulns?project_id={project}&attack_surface=internal")
        assert bad.status_code == 400

        cve_rows = _vuln_items(client.get(f"/api/vulns?project_id={project}&submission_tier=cve_candidate"))
        assert [v["id"] for v in cve_rows] == [front_id]
        assert cve_rows[0]["submission_reason"] == "未认证 SQLI"

        low_rows = _vuln_items(client.get(f"/api/vulns?project_id={project}&submission_tier=low_impact"))
        assert {v["id"] for v in low_rows} == {back_id, hard_id}
        alias_rows = _vuln_items(client.get(f"/api/vulns?project_id={project}&submission_tier=hardening"))
        assert {v["id"] for v in alias_rows} == {back_id, hard_id}

        untiered = _vuln_items(client.get(f"/api/vulns?project_id={project}&submission_tier=untiered"))
        assert [v["id"] for v in untiered] == [legacy_id]

        sqli_rows = _vuln_items(client.get(f"/api/vulns?project_id={project}&vuln_type=sqli"))
        assert [v["id"] for v in sqli_rows] == [front_id]
        xss_rows = _vuln_items(client.get(f"/api/vulns?project_id={project}&vuln_type=xss"))
        assert [v["id"] for v in xss_rows] == [legacy_id]
        bad_type = client.get(f"/api/vulns?project_id={project}&vuln_type=nope")
        assert bad_type.status_code == 400

        grouped = _vuln_items(
            client.get(f"/api/vulns?project_id={project}&root_cause_key=idor:UserController")
        )
        assert [v["id"] for v in grouped] == [back_id]

        bad_tier = client.get(f"/api/vulns?project_id={project}&submission_tier=nope")
        assert bad_tier.status_code == 400


def test_vulns_list_pagination_and_search(tmp_env, project):
    from app.main import app
    from app.models import SessionLocal, Vuln

    with SessionLocal() as db:
        for i in range(7):
            db.add(
                Vuln(
                    project_id=project,
                    title=f"page-item-{i}",
                    vuln_type="xss",
                    status="confirmed",
                    file_path=f"app/File{i}.java",
                )
            )
        db.commit()

    with TestClient(app) as client:
        first = client.get("/api/vulns", params={"project_id": project, "limit": 5, "offset": 0}).json()
        assert first["total"] == 7
        assert first["limit"] == 5
        assert first["offset"] == 0
        assert len(first["items"]) == 5

        second = client.get("/api/vulns", params={"project_id": project, "limit": 5, "offset": 5}).json()
        assert second["total"] == 7
        assert second["offset"] == 5
        assert len(second["items"]) == 2

        defaulted = client.get("/api/vulns", params={"project_id": project}).json()
        assert defaulted["limit"] == 50
        assert len(defaulted["items"]) == 7

        over = client.get("/api/vulns", params={"limit": 500})
        assert over.status_code == 422

        found = client.get("/api/vulns", params={"project_id": project, "q": "page-item-6"}).json()
        assert found["total"] == 1
        assert found["items"][0]["title"] == "page-item-6"


def test_phase_control_endpoints(tmp_env, project, monkeypatch):
    from app.main import app
    from app.services import pipeline
    from app.services.paths import docs_dir, old_vulns_dir
    from app.tools.phase_recon import mark_old_vuln_search_complete

    monkeypatch.setattr(pipeline, "_run_recon_map_refresh", lambda pid, cancel: True)
    monkeypatch.setattr(pipeline, "_run_recon_old_vulns", lambda pid, cancel: True)
    docs = docs_dir(project)
    (docs / "code-map.md").write_text("# 地图\n", encoding="utf-8")
    (docs / "auth.md").write_text("# 鉴权\n", encoding="utf-8")
    old = old_vulns_dir(project)
    old.mkdir(parents=True, exist_ok=True)
    mark_old_vuln_search_complete(project, note="seed")

    with TestClient(app) as client:
        body = client.get(f"/api/projects/{project}").json()
        assert "phase_states" in body
        assert "worker" in body["phase_states"]
        assert "verifier" in body["phase_states"]
        bad = client.post(f"/api/projects/{project}/recon-subphases/mark/rerun")
        assert bad.status_code == 400
        map_rerun = client.post(f"/api/projects/{project}/recon-subphases/map/rerun")
        assert map_rerun.status_code == 200
        assert map_rerun.json()["subphase"] == "map"
        t = pipeline._recon_rerun_threads.get(project)
        if t is not None:
            t.join(timeout=5)
        old_rerun = client.post(f"/api/projects/{project}/recon-subphases/old_vulns/rerun")
        assert old_rerun.status_code == 200
        assert old_rerun.json()["subphase"] == "old_vulns"
        t2 = pipeline._recon_rerun_threads.get(project)
        if t2 is not None:
            t2.join(timeout=5)
        gone = client.post(f"/api/projects/{project}/phases/worker/pause")
        # The SPA's catch-all GET route can match the path when a build exists.
        assert gone.status_code in (404, 405)
        if gone.status_code == 405:
            assert gone.headers["allow"] == "GET"


def test_lab_setup_retry_api(tmp_env, project, monkeypatch):
    from app.main import app
    from app.models import Project, SessionLocal
    from app.services import pipeline
    from app.services.lab import mark_lab_setup_finished

    monkeypatch.setattr(pipeline, "_ensure_reviewer", lambda pid, cancel: None)
    with SessionLocal() as db:
        p = db.get(Project, project)
        p.dynamic_verify_enabled = True
        p.dynamic_verify_mode = "lab"
        db.commit()
    mark_lab_setup_finished(project, skipped=True, notes="环境搭建轮次重试用尽", via="test")

    with TestClient(app) as client:
        body = client.get(f"/api/projects/{project}").json()
        assert body["lab_setup_retryable"] is True
        bad = client.post(f"/api/projects/{project}/lab-setup/retry", json={})
        assert bad.status_code == 200
        assert bad.json()["ok"] is True
        after = client.get(f"/api/projects/{project}").json()
        assert after["lab_setup_retryable"] is False
        assert after["lab_setup_done"] is False
        with_msg = client.post(
            f"/api/projects/{project}/lab-setup/retry",
            json={"user_message": "优先 compose"},
        )
        assert with_msg.status_code == 400


def test_completed_project_can_change_mode_but_not_pause(tmp_env, project, monkeypatch):
    from app.main import app
    from app.models import Project, SessionLocal
    from app.services import pipeline

    monkeypatch.setattr(pipeline, "start_audit", lambda pid: None)
    with SessionLocal() as db:
        p = db.get(Project, project)
        p.recon_done = True
        p.status = "completed"
        p.phase = "done"
        db.commit()
    with TestClient(app) as client:
        mode = client.patch(f"/api/projects/{project}", json={"audit_mode": "full"})
        assert mode.status_code == 200
        assert mode.json()["audit_mode"] == "full"
        assert mode.json()["status"] == "completed"
        paused = client.post(f"/api/projects/{project}/pause")
        assert paused.status_code == 400
        assert "不可暂停" in paused.json()["detail"]
        shown = client.get(f"/api/projects/{project}").json()
        assert shown["status"] == "completed"
        assert shown["project_paused"] is False


def test_reset_progress_endpoint(tmp_env, project, monkeypatch):
    from app.main import app
    from app.models import BypassTarget, FileWeight, Project, SessionLocal, Sink, Vuln
    from app.services import pipeline
    from app.services.paths import docs_dir, workspace_dir

    monkeypatch.setattr(pipeline, "start_audit", lambda pid: None)
    docs_dir(project).mkdir(parents=True, exist_ok=True)
    (docs_dir(project) / "code-map.md").write_text("# 地图\n", encoding="utf-8")
    rounds = workspace_dir(project) / "rounds"
    rounds.mkdir(parents=True, exist_ok=True)
    (rounds / "round-2.md").write_text("旧轮次\n", encoding="utf-8")
    (rounds / "fast-round-2.md").write_text("Sink 轮次\n", encoding="utf-8")
    (rounds / "bypass-round-2.md").write_text("绕过轮次\n", encoding="utf-8")
    with SessionLocal() as db:
        db.add(FileWeight(project_id=project, path="app/Main.java", weight=80, skipped=False, audited=True))
        db.add(Vuln(project_id=project, title="保留洞", vuln_type="xss", status="confirmed"))
        db.add(Sink(project_id=project, file_path="app/Main.java", line_start=1, status="done", verdict="noise"))
        db.add(
            BypassTarget(
                project_id=project,
                file_path="docs/old-vulns/cve.md",
                title="旧洞",
                status="done",
                verdict="still_patched",
            )
        )
        p = db.get(Project, project)
        p.status = "auditing"
        p.recon_done = True
        db.commit()

    with TestClient(app) as client:
        missing = client.post("/api/projects/99999/reset-progress")
        assert missing.status_code == 404
        denied = client.post(f"/api/projects/{project}/reset-progress")
        assert denied.status_code == 400
        assert "暂停" in denied.json()["detail"]
        with SessionLocal() as db:
            p = db.get(Project, project)
            p.status = "paused"
            db.commit()
        ok = client.post(f"/api/projects/{project}/reset-progress")
        assert ok.status_code == 200
        body = ok.json()
        assert body["status"] == "paused"
        assert body["files_audited"] == 0
        assert body["vuln_confirmed"] == 1
        assert body["project_paused"] is True

    assert (docs_dir(project) / "code-map.md").is_file()
    assert not (rounds / "round-2.md").exists()
    assert (rounds / "fast-round-2.md").is_file()
    assert (rounds / "bypass-round-2.md").is_file()
    with SessionLocal() as db:
        fw = db.query(FileWeight).filter(FileWeight.project_id == project, FileWeight.path == "app/Main.java").one()
        assert fw.audited is False
        assert fw.weight == 80
        assert db.query(Vuln).filter(Vuln.project_id == project, Vuln.title == "保留洞").one().status == "confirmed"
        sink = db.query(Sink).filter(Sink.project_id == project).one()
        assert sink.status == "done"
        bypass = db.query(BypassTarget).filter(BypassTarget.project_id == project).one()
        assert bypass.status == "done"


def test_project_phase_reports(tmp_env, project):
    from app.main import app
    from app.services.paths import docs_dir, summaries_dir, workspace_dir

    docs = docs_dir(project)
    (docs / "code-map.md").write_text("# 地图\n\n入口在 Main.java。\n", encoding="utf-8")
    (docs / "auth.md").write_text("# 鉴权\n\nJWT 过滤器。\n", encoding="utf-8")
    (docs / "attack-surface.md").write_text("# 攻击面梳理\n\nAS-1 POST /login\n", encoding="utf-8")
    (docs / "old-vulns" / "index.md").write_text("# 历史漏洞\n\nCVE-1\n", encoding="utf-8")
    rounds = workspace_dir(project) / "rounds"
    rounds.mkdir(parents=True, exist_ok=True)
    (rounds / "round-1.md").write_text("## 第1轮审计报告\n\n审计了 Main.java。\n", encoding="utf-8")
    summaries = summaries_dir(project)
    (summaries / "worker-round-1.md").write_text("压缩：Main.java 已审完。\n", encoding="utf-8")
    (summaries / "fix-1.md").write_text("修复上下文压缩。\n", encoding="utf-8")
    (summaries / "recon-mark-rescue-1.md").write_text("盖章超时抢救。\n", encoding="utf-8")
    (summaries / "recon-attack-surface-rescue-1.md").write_text("攻击面梳理抢救。\n", encoding="utf-8")
    (summaries / "reviewer-rescue-1.md").write_text("审核抢救摘要。\n", encoding="utf-8")
    (summaries / "ignored.txt").write_text("nope", encoding="utf-8")

    with TestClient(app) as client:
        missing = client.get("/api/projects/99999/reports")
        assert missing.status_code == 404
        body = client.get(f"/api/projects/{project}/reports").json()
        assert body["count"] == 8
        by_phase = {g["phase"]: g for g in body["phases"]}
        assert by_phase["recon"]["count"] == 6
        assert by_phase["worker"]["count"] == 1
        assert by_phase["reviewer"]["count"] == 1
        ids = {item["id"] for g in body["phases"] for item in g["reports"]}
        assert "workspace/rounds/round-1.md" in ids
        assert "docs/attack-surface.md" in ids
        assert "docs/summaries/recon-attack-surface-rescue-1.md" in ids
        assert "docs/summaries/worker-round-1.md" not in ids
        assert "docs/summaries/fix-1.md" not in ids
        assert "docs/summaries/recon-mark-rescue-1.md" in ids
        round_item = next(i for i in by_phase["worker"]["reports"] if i["id"] == "workspace/rounds/round-1.md")
        assert round_item["kind"] == "round"
        assert round_item["title"] == "单轮挖掘方向"
        assert round_item["round"] == 1
        mark = next(i for i in by_phase["recon"]["reports"] if i["kind"] == "rescue" and i["subphase"] == "mark")
        assert mark["kind_label"] == "抢救"
        attack = next(i for i in by_phase["recon"]["reports"] if i["id"] == "docs/attack-surface.md")
        assert attack["subphase"] == "attack_surface"
        assert attack["subphase_label"] == "攻击面梳理"
        attack_rescue = next(
            i for i in by_phase["recon"]["reports"]
            if i["id"] == "docs/summaries/recon-attack-surface-rescue-1.md"
        )
        assert attack_rescue["subphase"] == "attack_surface"

        filtered = client.get(
            f"/api/projects/{project}/reports",
            params={"phase": "recon", "subphase": "attack_surface"},
        ).json()
        assert filtered["selected_count"] == 2
        assert all(item["subphase"] == "attack_surface" for item in filtered["phases"][0]["reports"])

        attack_detail = client.get(
            f"/api/projects/{project}/reports/file",
            params={"path": "docs/attack-surface.md"},
        )
        assert attack_detail.status_code == 200
        assert "AS-1 POST /login" in attack_detail.json()["content"]

        detail = client.get(
            f"/api/projects/{project}/reports/file",
            params={"path": "workspace/rounds/round-1.md"},
        )
        assert detail.status_code == 200
        assert "审计了 Main.java" in detail.json()["content"]

        traversal = client.get(
            f"/api/projects/{project}/reports/file",
            params={"path": "../secrets.md"},
        )
        assert traversal.status_code == 400
        unknown = client.get(
            f"/api/projects/{project}/reports/file",
            params={"path": "docs/summaries/ignored.txt"},
        )
        assert unknown.status_code == 400
        absent = client.get(
            f"/api/projects/{project}/reports/file",
            params={"path": "workspace/rounds/round-99.md"},
        )
        assert absent.status_code == 404


def test_project_phase_reports_are_paged(tmp_env, project):
    import os

    from app.main import app
    from app.services.paths import workspace_dir

    rounds = workspace_dir(project) / "rounds"
    rounds.mkdir(parents=True, exist_ok=True)
    base_ts = 1_700_000_000
    for n in range(1, 14):
        path = rounds / f"round-{n}.md"
        path.write_text(f"## 第{n}轮审计报告\n\n审计了第 {n} 个目标。\n", encoding="utf-8")
        os.utime(path, (base_ts + n, base_ts + n))
    (rounds / "fast-round-1.md").write_text("快速扫描报告。\n", encoding="utf-8")

    with TestClient(app) as client:
        body = client.get(
            f"/api/projects/{project}/reports",
            params={"phase": "worker", "subphase": "mine"},
        ).json()
        worker = next(p for p in body["phases"] if p["phase"] == "worker")
        assert body["count"] == 14
        assert body["selected_count"] == 13
        assert worker["count"] == 14
        assert worker["subphase_counts"] == {"mine": 13, "fast": 1}
        assert [item["round"] for item in worker["reports"]] == list(range(13, 3, -1))
        assert all(not p["reports"] for p in body["phases"] if p["phase"] != "worker")

        older = client.get(
            f"/api/projects/{project}/reports",
            params={"phase": "worker", "subphase": "mine", "offset": 10, "limit": 10},
        ).json()
        older_worker = next(p for p in older["phases"] if p["phase"] == "worker")
        assert older["selected_count"] == 13
        assert older_worker["subphase_counts"] == worker["subphase_counts"]
        assert [item["round"] for item in older_worker["reports"]] == [3, 2, 1]

        bad = client.get(f"/api/projects/{project}/reports", params={"phase": "unknown"})
        assert bad.status_code == 400
