"""Regression tests for Shell-based Java bytecode inspection."""

from __future__ import annotations

from app.services.paths import (
    agent_runtime_dir,
    cleanup_stale_agent_runtime,
    clear_project_runtime,
    project_root,
)
from app.tools import ROLE_ACL, ToolContext, registry
from app.tools.sandbox import block_dangerous_shell


def _ctx(project_id: int, role: str = "recon", **kwargs) -> ToolContext:
    return ToolContext(project_id=project_id, role=role, phase=role, **kwargs)


def test_bytecode_tools_removed(tmp_env):
    for role in ("recon", "recon_attack_surface", "worker", "reviewer", "fix", "unconstrained_worker", "unconstrained_subagent"):
        assert "ListBytecode" not in ROLE_ACL[role]
        assert "MarkBusinessJar" not in ROLE_ACL[role]
        assert "DecompileJava" not in ROLE_ACL[role]
    names = {t["function"]["name"] for t in registry.openai_tools_for_role("recon")}
    assert "ListBytecode" not in names
    assert "MarkBusinessJar" not in names
    assert "DecompileJava" not in names


def test_shell_allows_javap_and_bundled_cfr(tmp_env, project):
    block_dangerous_shell("javap -classpath src/lib/app.jar -c -p -v -s com.demo.Hello", project)
    block_dangerous_shell(
        "java -jar tools/cfr/cfr-0.152.jar src/lib/app.jar --outputdir workspace/runtime/worker/temp/test/cfr --silent true",
        project,
    )


def test_stale_cleanup_preserves_workdir(tmp_env, project):
    temp = agent_runtime_dir(project, "worker", kind="temp") / "stale"
    work = agent_runtime_dir(project, "worker", kind="workdir") / "keep.txt"
    temp.mkdir(parents=True)
    (temp / "x.txt").write_text("x", encoding="utf-8")
    work.write_text("keep", encoding="utf-8")
    cleanup_stale_agent_runtime(project)
    assert not temp.exists()
    assert work.read_text(encoding="utf-8") == "keep"


def test_clear_project_runtime_removes_legacy_decompiled(tmp_env, project):
    legacy = project_root(project) / "workspace" / "decompiled"
    legacy.mkdir(parents=True)
    (legacy / "old.java").write_text("old", encoding="utf-8")
    work = agent_runtime_dir(project, "worker", kind="workdir") / "old.txt"
    work.write_text("old", encoding="utf-8")
    clear_project_runtime(project)
    assert not legacy.exists()
    assert not work.exists()
    assert agent_runtime_dir(project, "worker", kind="workdir").is_dir()


def test_write_blocked_under_legacy_decompiled(tmp_env, project):
    out = registry.dispatch(
        _ctx(project),
        "Write",
        {"path": "workspace/decompiled/index.jsonl", "content": "{}\n"},
    )
    assert out["ok"] is False
    assert "旧反编译" in (out.get("error") or "")


def test_settings_no_longer_expose_removed_tools(tmp_env):
    from fastapi.testclient import TestClient

    from app.main import app

    with TestClient(app) as client:
        response = client.post("/api/settings/jar-analyzer/test", json={})
        assert response.status_code in (404, 405)
        settings = client.get("/api/settings").json()
    assert "jadx_path" not in settings
    assert "jar_analyzer_path" not in settings
    assert not (tmp_env["db_path"].parent / "decompile.db").exists()
