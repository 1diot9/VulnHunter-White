"""Agent catalog, tool catalog, and base-prompt overrides."""

from __future__ import annotations

import pytest
from fastapi.testclient import TestClient

from app.catalog_meta import AGENT_BY_KEY
from app.prompts import PROMPTS_DIR, load_prompt, write_override
from app.tools import ROLE_ACL, SHELL_TOOLS, registry, register_all_tools
from app.tools.phase_subagent import SUBAGENT_SYSTEM_PROMPT, subagent_system_prompt


def test_agent_keys_match_role_acl():
    assert set(AGENT_BY_KEY) == set(ROLE_ACL)


def test_catalog_lists_agents_and_tools(tmp_env):
    register_all_tools()
    from app.main import app

    with TestClient(app) as client:
        agents = client.get("/api/agents")
        tools = client.get("/api/tools")
        missing = client.get("/api/agents/not-a-role")
    assert agents.status_code == 200
    assert missing.status_code == 404
    assert tools.status_code == 200
    body = agents.json()
    assert {item["key"] for item in body} == set(ROLE_ACL)
    worker = next(item for item in body if item["key"] == "worker")
    fix = next(item for item in body if item["key"] == "fix")
    assert worker["shared_with"] == ["fix"]
    assert fix["shared_with"] == ["worker"]
    assert worker["prompt_file"] == "worker.md"
    shells = [name for name in worker["tools"] if name in SHELL_TOOLS]
    assert len(shells) == 1
    assert "prompt" not in worker

    listed = tools.json()
    assert {item["name"] for item in listed} == {spec.name for spec in registry.specs()}
    roles = set(ROLE_ACL)
    for item in listed:
        assert set(item["roles"]) <= roles
        assert "handler" not in item
        assert item["group"]
    assert next(item for item in listed if item["name"] == "Read")["group"] == "通用"
    assert next(item for item in listed if item["name"] == "FinishVerifier")["group"] == "验证"
    message_agent = next(item for item in listed if item["name"] == "MessageAgent")
    assert message_agent["roles"] == ["unconstrained_worker"]


def test_prompt_override_roundtrip(tmp_env):
    register_all_tools()
    from app.main import app

    original = load_prompt("worker.md")
    custom = original + "\n\nCATALOG_OVERRIDE_MARKER\n"
    with TestClient(app) as client:
        empty = client.put("/api/agents/worker/prompt", json={"text": "   "})
        assert empty.status_code == 400
        saved = client.put("/api/agents/worker/prompt", json={"text": custom})
        assert saved.status_code == 200
        assert saved.json()["customized"] is True
        assert saved.json()["prompt"] == custom
        fix = client.get("/api/agents/fix")
        assert fix.status_code == 200
        assert fix.json()["prompt"] == custom
        assert load_prompt("worker.md") == custom
        from app.prompts import override_path

        path = override_path("worker.md")
        assert path is not None and path.is_file()
        assert "prompt-overrides" in path.parts
        assert PROMPTS_DIR.resolve() not in path.resolve().parents
        assert not str(path.resolve()).startswith(str(PROMPTS_DIR.resolve()))

        reset = client.post("/api/agents/worker/prompt/reset")
        assert reset.status_code == 200
        assert reset.json()["customized"] is False
        assert reset.json()["prompt"] == original
        assert client.get("/api/agents/fix").json()["customized"] is False
        assert load_prompt("worker.md") == original


def test_subagent_prompt_override_and_rejected_paths(tmp_env):
    from app.main import app

    with pytest.raises(ValueError, match="不能覆盖"):
        write_override("../evil.md", "nope")
    with pytest.raises(ValueError, match="不能覆盖"):
        write_override("modes/bounty.md", "nope")

    custom = "子 Agent 覆盖正文\n"
    with TestClient(app) as client:
        saved = client.put("/api/agents/unconstrained_subagent/prompt", json={"text": custom})
        assert saved.status_code == 200
        assert subagent_system_prompt() == custom
        reset = client.post("/api/agents/unconstrained_subagent/prompt/reset")
        assert reset.status_code == 200
        assert subagent_system_prompt() == SUBAGENT_SYSTEM_PROMPT
        assert client.get("/api/agents/%2E%2E%2Fevil").status_code == 404
