from __future__ import annotations

from pathlib import Path

from app.agent.loop import AgentLoop, LoopResult
from app.services.llm_settings import ResolvedLlm
from app.services.paths import agent_runtime_dir


def _llm() -> ResolvedLlm:
    return ResolvedLlm(
        base_url="http://example.invalid/v1",
        wire_api="chat",
        model="test",
        api_key="test",
        source="test",
    )


class _DummyLoop(AgentLoop):
    def __init__(self, *, project_id: int, role: str = "worker", acquire: bool = True):
        super().__init__(
            project_id=project_id,
            role=role,
            phase=role,
            system_prompt="sys",
            user_prompt="task",
            llm=_llm(),
        )
        self.acquire = acquire
        self.seen_temp: Path | None = None
        self.seen_temp_exists = False

    def _acquire_llm_slot(self) -> bool:
        return self.acquire

    def _run_loop(self) -> LoopResult:
        if self.runtime_round_id:
            self.seen_temp = agent_runtime_dir(self.project_id, self.runtime_role, kind="temp") / self.runtime_round_id
            self.seen_temp_exists = self.seen_temp.is_dir()
        return LoopResult(ok=True, state=self.state)


def test_agent_loop_cleans_current_round_temp(tmp_env, project):
    loop = _DummyLoop(project_id=project)
    result = loop.run()
    assert result.ok is True
    assert loop.seen_temp is not None
    assert loop.seen_temp_exists is True
    assert not loop.seen_temp.exists()
    assert agent_runtime_dir(project, "heuristic", kind="workdir").is_dir()


def test_agent_loop_cleans_temp_when_slot_acquire_fails(tmp_env, project):
    loop = _DummyLoop(project_id=project, acquire=False)
    result = loop.run()
    assert result.cancelled is True
    temp = agent_runtime_dir(project, "heuristic", kind="temp")
    assert list(temp.iterdir()) == []


def test_agent_loop_skips_project_runtime_for_cli_indexer(tmp_env):
    loop = _DummyLoop(project_id=0, role="cli_indexer")
    result = loop.run()
    assert result.ok is True
    assert loop.runtime_round_id == ""
    assert not (tmp_env["projects"] / "0").exists()


def test_runtime_prompt_block_is_refreshed_on_resume(tmp_env, project):
    loop = _DummyLoop(project_id=project)
    loop.runtime_round_id = "round-old-run-1-a"
    messages = [{"role": "system", "content": "sys\n\n【运行时目录】\nold temp"}]
    loop._inject_runtime_prompt(messages)
    first = messages[0]["content"]
    assert "round-old-run-1-a" in first
    assert "角色持久工作目录" in first
    assert "jar tf" in first
    assert "不要全量扫描 src" in first
    assert "javap -classpath" in first
    assert "tools/cfr/cfr-0.152.jar" in first
    assert "ListBytecode" not in first
    assert "old temp" not in first

    loop.runtime_round_id = "round-old-run-1-b"
    loop._inject_runtime_prompt(messages)
    second = messages[0]["content"]
    assert "round-old-run-1-b" in second
    assert second.count("【运行时目录】") == 1


def test_subagent_runtime_prompt_does_not_advertise_shell(tmp_env, project):
    loop = _DummyLoop(project_id=project, role="unconstrained_subagent")
    loop.runtime_round_id = "child-1"
    block = loop._runtime_prompt_block()
    assert "本轮临时目录" in block
    assert "javap -classpath" not in block
    assert "tools/cfr/cfr-0.152.jar" not in block


def test_codegraph_prompt_block_tracks_project_availability(tmp_env, project):
    from app.code_intelligence.service import index_ready, status_payload, write_metadata
    from app.services.paths import src_dir

    loop = _DummyLoop(project_id=project)
    messages = [{"role": "system", "content": "sys"}]
    loop._inject_runtime_prompt(messages)
    assert "禁止调用 FindSymbol / FindCallers / FindCallees / TraceCalls" in messages[0]["content"]
    assert "Read / Grep" in messages[0]["content"]

    models = tmp_env["models"]
    Session = tmp_env["Session"]
    with Session() as db:
        proj = db.get(models.Project, project)
        proj.code_intel_enabled = True
        proj.code_intel_status = "ready"
        proj.code_intel_done = True
        db.commit()
    write_metadata(project, {"requested_backends": ["codegraph"], "backends": {"codegraph": {"status": "ready"}}})
    db_path = src_dir(project) / ".codegraph" / "codegraph.db"
    db_path.parent.mkdir(parents=True, exist_ok=True)
    db_path.write_bytes(b"stub")
    assert status_payload(project)["enabled"] is True
    assert index_ready(project) is True

    loop._inject_runtime_prompt(messages)
    assert "【代码库】" not in messages[0]["content"]
