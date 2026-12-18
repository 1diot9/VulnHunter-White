from __future__ import annotations

import json

import httpx
import pytest
from fastapi.testclient import TestClient


def _patch_http(monkeypatch, handler):
    import app.services.llm_probe as llm_probe

    def fake_client(timeout=30.0, **_kwargs):
        return httpx.Client(transport=httpx.MockTransport(handler), timeout=timeout)

    monkeypatch.setattr(llm_probe, "chat_http_client", fake_client)


def test_list_models_success(tmp_env, monkeypatch):
    seen: dict[str, str] = {}

    def handler(request: httpx.Request) -> httpx.Response:
        seen["url"] = str(request.url)
        seen["auth"] = request.headers.get("authorization", "")
        return httpx.Response(
            200,
            json={"data": [{"id": "gpt-4o"}, {"id": "gpt-4o-mini"}, {"id": "gpt-4o"}]},
        )

    _patch_http(monkeypatch, handler)
    from app.main import app

    with TestClient(app) as client:
        r = client.post(
            "/api/settings/llm/models",
            json={"base_url": "https://api.example.com/v1", "api_key": "sk-live"},
        )
    assert r.status_code == 200
    body = r.json()
    assert body["ok"] is True
    assert body["models"] == ["gpt-4o", "gpt-4o-mini"]
    assert body["count"] == 2
    assert seen["url"].endswith("/v1/models")
    assert seen["auth"] == "Bearer sk-live"


def test_list_models_normalizes_bigmodel_legacy_v1(tmp_env, monkeypatch):
    seen: dict[str, str] = {}

    def handler(request: httpx.Request) -> httpx.Response:
        seen["url"] = str(request.url)
        return httpx.Response(200, json={"data": [{"id": "glm-5.3"}]})

    _patch_http(monkeypatch, handler)
    from app.main import app

    with TestClient(app) as client:
        r = client.post(
            "/api/settings/llm/models",
            json={"base_url": "https://open.bigmodel.cn/api/v1", "api_key": "sk-live"},
        )
    assert r.status_code == 200
    assert r.json()["ok"] is True
    assert seen["url"] == "https://open.bigmodel.cn/api/paas/v4/models"


def test_list_models_uses_saved_key(tmp_env, monkeypatch):
    def handler(request: httpx.Request) -> httpx.Response:
        assert request.headers.get("authorization") == "Bearer sk-saved"
        return httpx.Response(200, json={"models": ["local-a", "local-b"]})

    _patch_http(monkeypatch, handler)
    from app.main import app

    with TestClient(app) as client:
        saved = client.put(
            "/api/settings",
            json={"default_base_url": "https://saved.example/v1", "default_api_key": "sk-saved"},
        )
        assert saved.status_code == 200
        r = client.post("/api/settings/llm/models", json={})
    assert r.status_code == 200
    assert r.json()["ok"] is True
    assert r.json()["models"] == ["local-a", "local-b"]


def _save_two_pool_endpoints(client: TestClient) -> None:
    saved = client.put(
        "/api/settings",
        json={
            "default_model": "fallback-model",
            "llm_endpoints": [
                {
                    "id": "ep-1",
                    "base_url": "https://pool-a.example/v1",
                    "api_key": "sk-a",
                    "model": "model-a",
                },
                {
                    "id": "ep-2",
                    "base_url": "https://pool-b.example/v1",
                    "api_key": "sk-b",
                    "model": "model-b",
                },
            ],
        },
    )
    assert saved.status_code == 200


def test_resolve_probe_target_uses_matching_pool_endpoint(tmp_env):
    from app.main import app
    from app.services.llm_settings import resolve_probe_target

    with TestClient(app) as client:
        _save_two_pool_endpoints(client)

    url, key, model, _wire = resolve_probe_target(
        endpoint_id="ep-2",
        base_url="https://pool-b.example/v1",
        model="model-b",
    )
    assert url == "https://pool-b.example/v1"
    assert key == "sk-b"
    assert model == "model-b"

    url, key, model, _wire = resolve_probe_target(base_url="https://pool-b.example/v1")
    assert url == "https://pool-b.example/v1"
    assert key == "sk-b"
    assert model == "model-b"

    url, key, _model, _wire = resolve_probe_target(
        endpoint_id="ep-2",
        base_url="https://pool-b.example/v1",
        api_key="sk-form",
    )
    assert url == "https://pool-b.example/v1"
    assert key == "sk-form"


def test_connectivity_uses_saved_pool_endpoint_key(tmp_env, monkeypatch):
    seen: dict[str, str] = {}

    def handler(request: httpx.Request) -> httpx.Response:
        seen["url"] = str(request.url)
        seen["auth"] = request.headers.get("authorization", "")
        return httpx.Response(200, json={"choices": [{"message": {"content": "pong"}}]})

    _patch_http(monkeypatch, handler)
    from app.main import app

    with TestClient(app) as client:
        _save_two_pool_endpoints(client)
        r = client.post(
            "/api/settings/llm/test",
            json={
                "endpoint_id": "ep-2",
                "base_url": "https://pool-b.example/v1",
                "model": "model-b",
            },
        )
    assert r.status_code == 200
    body = r.json()
    assert body["ok"] is True
    assert seen["auth"] == "Bearer sk-b"
    assert seen["url"].startswith("https://pool-b.example/v1/")


def test_list_models_401(tmp_env, monkeypatch):
    def handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(401, text="invalid api key")

    _patch_http(monkeypatch, handler)
    from app.main import app

    with TestClient(app) as client:
        r = client.post(
            "/api/settings/llm/models",
            json={"base_url": "https://api.example.com/v1", "api_key": "bad"},
        )
    assert r.status_code == 200
    body = r.json()
    assert body["ok"] is False
    assert "401" in body["error"]


def test_connectivity_success(tmp_env, monkeypatch):
    def handler(request: httpx.Request) -> httpx.Response:
        payload = json.loads(request.content)
        assert payload["model"] == "gpt-test"
        assert request.url.path.endswith("/chat/completions")
        return httpx.Response(
            200,
            json={"choices": [{"message": {"content": "pong"}}]},
        )

    _patch_http(monkeypatch, handler)
    from app.main import app

    with TestClient(app) as client:
        r = client.post(
            "/api/settings/llm/test",
            json={
                "base_url": "https://api.example.com/v1",
                "api_key": "sk-live",
                "model": "gpt-test",
            },
        )
    assert r.status_code == 200
    body = r.json()
    assert body["ok"] is True
    assert body["model"] == "gpt-test"
    assert body["reply"] == "pong"
    assert body["latency_ms"] is not None


def test_connectivity_kimi_k3_uses_max_completion_tokens(tmp_env, monkeypatch):
    seen: dict[str, object] = {}

    def handler(request: httpx.Request) -> httpx.Response:
        seen["payload"] = json.loads(request.content)
        return httpx.Response(200, json={"choices": [{"message": {"content": "pong"}}]})

    _patch_http(monkeypatch, handler)
    from app.main import app

    with TestClient(app) as client:
        r = client.post(
            "/api/settings/llm/test",
            json={
                "base_url": "https://api.moonshot.cn/v1",
                "api_key": "sk-live",
                "model": "kimi-k3",
            },
        )
    assert r.status_code == 200
    assert r.json()["ok"] is True
    payload = seen["payload"]
    assert isinstance(payload, dict)
    assert "temperature" not in payload
    assert "max_tokens" not in payload
    assert payload["max_completion_tokens"] == 16


def test_connectivity_requires_model_and_key(tmp_env, monkeypatch):
    monkeypatch.delenv("OPENAI_API_KEY", raising=False)

    def handler(request: httpx.Request) -> httpx.Response:
        raise AssertionError("should not call provider")

    _patch_http(monkeypatch, handler)
    from app.main import app

    with TestClient(app) as client:
        missing_model = client.post(
            "/api/settings/llm/test",
            json={"base_url": "https://api.example.com/v1", "api_key": "sk-live"},
        )
        missing_key = client.post(
            "/api/settings/llm/test",
            json={"base_url": "https://api.example.com/v1", "model": "gpt-test"},
        )
    assert missing_model.json()["ok"] is False
    assert "模型" in missing_model.json()["error"]
    assert missing_key.json()["ok"] is False
    assert "API Key" in missing_key.json()["error"]


def test_connectivity_anthropic_messages(tmp_env, monkeypatch):
    seen: dict[str, object] = {}

    def handler(request: httpx.Request) -> httpx.Response:
        seen["url"] = str(request.url)
        seen["x_api_key"] = request.headers.get("x-api-key", "")
        seen["version"] = request.headers.get("anthropic-version", "")
        seen["payload"] = json.loads(request.content)
        return httpx.Response(
            200,
            json={
                "type": "message",
                "role": "assistant",
                "content": [{"type": "text", "text": "pong"}],
                "stop_reason": "end_turn",
            },
        )

    _patch_http(monkeypatch, handler)
    from app.main import app

    with TestClient(app) as client:
        r = client.post(
            "/api/settings/llm/test",
            json={
                "base_url": "https://api.anthropic.com/v1",
                "api_key": "sk-ant",
                "model": "claude-test",
                "wire_api": "anthropic",
            },
        )
    assert r.status_code == 200
    body = r.json()
    assert body["ok"] is True
    assert body["reply"] == "pong"
    assert str(seen["url"]).endswith("/messages")
    assert seen["x_api_key"] == "sk-ant"
    assert seen["version"] == "2023-06-01"
    payload = seen["payload"]
    assert isinstance(payload, dict)
    assert payload["max_tokens"] == 16
    assert payload["messages"][0]["role"] == "user"
    assert "stream" not in payload


def test_connectivity_responses(tmp_env, monkeypatch):
    seen: dict[str, object] = {}

    def handler(request: httpx.Request) -> httpx.Response:
        seen["url"] = str(request.url)
        seen["auth"] = request.headers.get("authorization", "")
        seen["payload"] = json.loads(request.content)
        return httpx.Response(
            200,
            json={
                "id": "resp_1",
                "object": "response",
                "status": "completed",
                "output": [
                    {
                        "type": "message",
                        "role": "assistant",
                        "content": [{"type": "output_text", "text": "pong"}],
                    }
                ],
            },
        )

    _patch_http(monkeypatch, handler)
    from app.main import app

    with TestClient(app) as client:
        r = client.post(
            "/api/settings/llm/test",
            json={
                "base_url": "https://api.openai.com/v1",
                "api_key": "sk-live",
                "model": "gpt-test",
                "wire_api": "responses",
            },
        )
    assert r.status_code == 200
    body = r.json()
    assert body["ok"] is True
    assert body["reply"] == "pong"
    assert str(seen["url"]).endswith("/responses")
    assert seen["auth"] == "Bearer sk-live"
    payload = seen["payload"]
    assert isinstance(payload, dict)
    assert payload["max_output_tokens"] == 16
    assert payload["input"][0]["role"] == "user"
    assert "stream" not in payload
    assert "messages" not in payload


def test_list_models_anthropic_headers(tmp_env, monkeypatch):
    seen: dict[str, str] = {}

    def handler(request: httpx.Request) -> httpx.Response:
        seen["auth"] = request.headers.get("authorization", "")
        seen["x_api_key"] = request.headers.get("x-api-key", "")
        seen["version"] = request.headers.get("anthropic-version", "")
        return httpx.Response(200, json={"data": [{"id": "claude-sonnet-4-20250514"}]})

    _patch_http(monkeypatch, handler)
    from app.main import app

    with TestClient(app) as client:
        r = client.post(
            "/api/settings/llm/models",
            json={
                "base_url": "https://api.anthropic.com/v1",
                "api_key": "sk-ant",
                "wire_api": "anthropic",
            },
        )
    assert r.status_code == 200
    assert r.json()["models"] == ["claude-sonnet-4-20250514"]
    assert seen["x_api_key"] == "sk-ant"
    assert seen["auth"] == "Bearer sk-ant"
    assert seen["version"] == "2023-06-01"


def test_merge_providers_accepts_anthropic(tmp_env):
    from app.schemas import LlmProviderIn
    from app.services.llm_settings import merge_providers_update

    merged = merge_providers_update(
        [],
        [
            LlmProviderIn(
                id="default",
                name="Claude",
                base_url="https://api.anthropic.com/v1",
                wire_api="messages",
                env_key="",
                api_key="sk-ant",
            )
        ],
    )
    assert merged[0]["wire_api"] == "anthropic"
    assert merged[0]["env_key"] == "ANTHROPIC_API_KEY"


def test_merge_providers_accepts_responses(tmp_env):
    from app.schemas import LlmProviderIn
    from app.services.llm_settings import merge_providers_update

    merged = merge_providers_update(
        [],
        [
            LlmProviderIn(
                id="default",
                name="OpenAI",
                base_url="https://api.openai.com/v1",
                wire_api="response",
                env_key="",
                api_key="sk-live",
            )
        ],
    )
    assert merged[0]["wire_api"] == "responses"
    assert merged[0]["env_key"] == "OPENAI_API_KEY"


def test_merge_providers_rejects_unknown_wire():
    from app.schemas import LlmProviderIn
    from app.services.llm_settings import merge_providers_update

    with pytest.raises(ValueError, match="wire_api"):
        merge_providers_update(
            [],
            [LlmProviderIn(id="x", name="x", base_url="https://x", wire_api="grpc")],
        )


def test_merge_endpoints_accepts_per_endpoint_wire():
    from app.schemas import LlmPoolEndpointIn
    from app.services.llm_settings import merge_endpoints_update

    merged = merge_endpoints_update(
        [],
        [
            LlmPoolEndpointIn(
                id="ep-1",
                base_url="https://chat.example/v1",
                api_key="sk-a",
                wire_api="",
            ),
            LlmPoolEndpointIn(
                id="ep-2",
                base_url="https://ant.example/v1",
                api_key="sk-b",
                wire_api="messages",
            ),
        ],
    )
    assert merged[0]["wire_api"] == ""
    assert merged[1]["wire_api"] == "anthropic"


def test_merge_endpoints_keeps_wire_when_omitted():
    from app.schemas import LlmPoolEndpointIn
    from app.services.llm_settings import merge_endpoints_update

    merged = merge_endpoints_update(
        [
            {
                "id": "ep-1",
                "base_url": "https://ant.example/v1",
                "api_key": "sk-old",
                "wire_api": "anthropic",
            }
        ],
        [
            LlmPoolEndpointIn(
                id="ep-1",
                base_url="https://ant.example/v1",
                api_key=None,
            )
        ],
    )
    assert merged[0]["wire_api"] == "anthropic"
    assert merged[0]["api_key"] == "sk-old"


def test_merge_endpoints_normalizes_weight():
    from app.schemas import LlmPoolEndpointIn
    from app.services.llm_settings import clamp_endpoint_weight, merge_endpoints_update

    assert clamp_endpoint_weight(None) == 1.0
    assert clamp_endpoint_weight(2) == 2.0
    assert clamp_endpoint_weight(100) == 100.0
    assert clamp_endpoint_weight(0.001) == 0.001
    assert clamp_endpoint_weight(0) == 1.0
    assert clamp_endpoint_weight(-1) == 1.0
    assert clamp_endpoint_weight(float("nan")) == 1.0
    assert clamp_endpoint_weight(float("inf")) == 1.0
    assert clamp_endpoint_weight("3.5") == 3.5
    assert clamp_endpoint_weight(0.5) == 0.5
    merged = merge_endpoints_update(
        [],
        [
            LlmPoolEndpointIn(id="ep-1", base_url="https://a.example/v1", api_key="sk", weight=0.25),
            LlmPoolEndpointIn(id="ep-2", base_url="https://b.example/v1", api_key="sk", weight=2.5),
        ],
    )
    assert merged[0]["weight"] == 0.25
    assert merged[1]["weight"] == 2.5


def test_merge_endpoints_rejects_unknown_wire():
    from app.schemas import LlmPoolEndpointIn
    from app.services.llm_settings import merge_endpoints_update

    with pytest.raises(ValueError, match="wire_api"):
        merge_endpoints_update(
            [],
            [
                LlmPoolEndpointIn(
                    id="ep-1",
                    base_url="https://x.example/v1",
                    api_key="sk",
                    wire_api="grpc",
                )
            ],
        )


def test_resolve_llm_anthropic_provider(tmp_env):
    from app.models import AppSettings, SessionLocal
    from app.services.llm_settings import resolve_llm

    with SessionLocal() as db:
        row = db.query(AppSettings).first()
        row.llm_providers = json.dumps(
            [
                {
                    "id": "claude",
                    "name": "Claude",
                    "base_url": "https://api.anthropic.com/v1",
                    "wire_api": "anthropic",
                    "env_key": "ANTHROPIC_API_KEY",
                    "api_key": "sk-ant",
                }
            ]
        )
        row.llm_roles = json.dumps(
            {"worker": {"provider_id": "claude", "model": "claude-test", "reasoning_effort": ""}}
        )
        db.commit()

    llm = resolve_llm("worker")
    assert llm.wire_api == "anthropic"
    assert llm.base_url == "https://api.anthropic.com/v1"
    assert llm.model == "claude-test"
    assert llm.api_key == "sk-ant"


def test_llm_role_for_recon_sub_sessions():
    from app.services.llm_settings import llm_role_for_agent

    assert llm_role_for_agent("recon") == "recon"
    assert llm_role_for_agent("recon-attack-surface") == "recon"
    assert llm_role_for_agent("recon_attack_surface") == "recon"
    assert llm_role_for_agent("recon-old-vuln") == "recon"
    assert llm_role_for_agent("recon_old_vuln") == "recon"
    assert llm_role_for_agent("recon-old-vuln-ghsa") == "recon"
    assert llm_role_for_agent("recon_old_vuln_ghsa") == "recon"
    assert llm_role_for_agent("recon_source_ext") == "recon"
    assert llm_role_for_agent("recon-source-ext") == "recon"
    assert llm_role_for_agent("recon_mark") == "recon"
    assert llm_role_for_agent("recon-mark") == "recon"
    assert llm_role_for_agent("fix") == "worker"
    assert llm_role_for_agent("reviewer") == "reviewer"
    assert llm_role_for_agent("reviewer_lab") == "reviewer"
    assert llm_role_for_agent("reviewer-lab") == "reviewer"
    assert llm_role_for_agent("verifier") == "verifier"
    assert llm_role_for_agent("fast_worker") == "worker"
    assert llm_role_for_agent("sink_triage") == "worker"
    assert llm_role_for_agent("bypass_worker") == "worker"


def test_resolve_llm_uses_project_model(tmp_env, project):
    from app.models import AppSettings, Project, SessionLocal
    from app.services.llm_settings import resolve_llm

    with SessionLocal() as db:
        row = db.query(AppSettings).first()
        row.default_model = "global-model"
        row.default_base_url = "https://api.example.com/v1"
        row.default_api_key = "sk-test"
        row.llm_roles = (
            '{"worker": {"provider_id": "", "model": "role-model", "reasoning_effort": ""}}'
        )
        proj = db.get(Project, project)
        proj.llm_model = "project-model"
        db.commit()

    global_llm = resolve_llm("worker")
    assert global_llm.model == "role-model"
    project_llm = resolve_llm("worker", project_id=project)
    assert project_llm.model == "project-model"
    assert project_llm.source.endswith("+project")

    with SessionLocal() as db:
        proj = db.get(Project, project)
        proj.llm_model = None
        db.commit()
    fallback = resolve_llm("worker", project_id=project)
    assert fallback.model == "role-model"
    assert "+project" not in fallback.source


def test_normalize_llm_base_url_strips_fragment():
    from app.services.llm_settings import normalize_llm_base_url

    assert (
        normalize_llm_base_url("https://api.example.com/v1#/models")
        == "https://api.example.com/v1"
    )
    assert (
        normalize_llm_base_url("http://127.0.0.1:11434/v1#") == "http://127.0.0.1:11434/v1"
    )


def test_assert_safe_llm_base_url_allows_local_llm():
    from app.services.llm_settings import assert_safe_llm_base_url

    assert assert_safe_llm_base_url("http://127.0.0.1:11434/v1") == "http://127.0.0.1:11434/v1"
    assert assert_safe_llm_base_url("http://localhost:11434/v1") == "http://localhost:11434/v1"
    assert (
        assert_safe_llm_base_url("http://192.168.1.10:8000/v1") == "http://192.168.1.10:8000/v1"
    )
    assert assert_safe_llm_base_url("http://10.0.0.8:11434/v1") == "http://10.0.0.8:11434/v1"
    assert assert_safe_llm_base_url("http://172.17.0.2:11434/v1") == "http://172.17.0.2:11434/v1"
    assert assert_safe_llm_base_url("") == ""


def test_assert_safe_llm_base_url_rejects_metadata_and_schemes():
    from app.services.llm_settings import assert_safe_llm_base_url

    with pytest.raises(ValueError, match="http 或 https"):
        assert_safe_llm_base_url("file:///etc/passwd")
    with pytest.raises(ValueError, match="用户名或密码"):
        assert_safe_llm_base_url("http://user:pass@api.example.com/v1")
    with pytest.raises(ValueError, match="云元数据"):
        assert_safe_llm_base_url("http://169.254.169.254/latest/meta-data")
    with pytest.raises(ValueError, match="云元数据"):
        assert_safe_llm_base_url("http://metadata.google.internal/computeMetadata/v1/")
    with pytest.raises(ValueError, match="云元数据"):
        assert_safe_llm_base_url("http://100.100.100.200/latest/meta-data")
    with pytest.raises(ValueError, match="云元数据"):
        assert_safe_llm_base_url("http://2852039166/latest/meta-data")
    with pytest.raises(ValueError, match="云元数据"):
        assert_safe_llm_base_url("http://[::ffff:169.254.169.254]/latest/meta-data")


def test_list_models_strips_fragment_before_append(tmp_env, monkeypatch):
    seen: dict[str, str] = {}

    def handler(request: httpx.Request) -> httpx.Response:
        seen["url"] = str(request.url)
        return httpx.Response(200, json={"data": [{"id": "local-model"}]})

    _patch_http(monkeypatch, handler)
    from app.main import app

    with TestClient(app) as client:
        r = client.post(
            "/api/settings/llm/models",
            json={"base_url": "http://127.0.0.1:11434/v1#/secret", "api_key": "sk-live"},
        )
    assert r.status_code == 200
    assert r.json()["ok"] is True
    assert seen["url"] == "http://127.0.0.1:11434/v1/models"


def test_list_models_rejects_metadata_base_url(tmp_env, monkeypatch):
    def handler(request: httpx.Request) -> httpx.Response:
        raise AssertionError("must not request metadata")

    _patch_http(monkeypatch, handler)
    from app.main import app

    with TestClient(app) as client:
        r = client.post(
            "/api/settings/llm/models",
            json={"base_url": "http://169.254.169.254/latest/meta-data", "api_key": "sk-live"},
        )
    assert r.status_code == 200
    body = r.json()
    assert body["ok"] is False
    assert "云元数据" in body["error"]


def test_put_settings_rejects_metadata_base_url(tmp_env):
    from app.main import app

    with TestClient(app) as client:
        r = client.put(
            "/api/settings",
            json={"default_base_url": "http://169.254.169.254/latest/meta-data"},
        )
    assert r.status_code == 400
    assert "云元数据" in r.json()["detail"]


def test_merge_providers_rejects_metadata_base_url():
    from app.schemas import LlmProviderIn
    from app.services.llm_settings import merge_providers_update

    with pytest.raises(ValueError, match="云元数据"):
        merge_providers_update(
            [],
            [
                LlmProviderIn(
                    id="bad",
                    name="bad",
                    base_url="http://metadata.google.internal/",
                    wire_api="chat",
                )
            ],
        )
