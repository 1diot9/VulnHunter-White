"""Recovery, claim release, state completion, and local tool-error logging."""

from __future__ import annotations

import sqlite3
import threading
from datetime import timedelta

import pytest
from sqlalchemy.exc import OperationalError

from app.agent.compression import (
    inject_summary_block,
    inject_worker_prior_block,
    latest_summary,
    max_round_report_no,
    strip_followup_section,
    write_summary,
)
from app.config import settings
from app.services.ingest import build_file_index
from app.services.paths import docs_dir, old_vulns_dir, tool_exec_errors_path, workspace_dir
from app.services import pipeline
from app.tools import ToolContext, registry
from app.tools.phase_recon import apply_recon_done, recon_gates_met
from app.tools.phase_worker import mining_complete, project_complete_gates
from app.models import utcnow


def _ctx(project_id: int, role: str, **kwargs) -> ToolContext:
    return ToolContext(project_id=project_id, role=role, phase=role, **kwargs)


def _enable_dynamic_verify(project_id: int, enabled: bool = True) -> None:
    from app.models import Project, SessionLocal

    with SessionLocal() as db:
        proj = db.get(Project, project_id)
        assert proj is not None
        proj.dynamic_verify_enabled = enabled
        proj.dynamic_verify_mode = "lab" if enabled else "off"
        db.commit()


def _mark_all_weighted(project: int) -> None:
    docs = docs_dir(project)
    (docs / "code-map.md").write_text("# map\n", encoding="utf-8")
    (docs / "auth.md").write_text("# auth\n", encoding="utf-8")
    headings = (
        "审计对象与基线",
        "部署组件概览",
        "端口与监听概览",
        "服务与协议概览",
        "HTTP/Web 攻击面概览",
        "非 HTTP 远程调用概览",
        "管理面与运行时控制面概览",
        "内部通信、回调与集群面概览",
        "动态注册与条件入口概览",
        "攻击面统计总表",
        "待确认项",
        "后续审计方向建议",
    )
    (docs / "attack-surface.md").write_text(
        "# 攻击面梳理\n\n" + "\n\n".join(f"## {heading}\n" for heading in headings),
        encoding="utf-8",
    )
    (workspace_dir(project) / "attack-surface.complete").write_text("complete\n", encoding="utf-8")
    old = old_vulns_dir(project)
    old.mkdir(parents=True, exist_ok=True)
    (old / "index.md").write_text(
        "---\ntitle: 历史漏洞索引\nsummary: test\ncomplete: true\n---\n\n# index\n",
        encoding="utf-8",
    )
    (docs / "source-exts.md").write_text(
        "---\ntitle: 额外源码扩展名\nsummary: test\ncomplete: true\nexts: []\nadded_count: 0\n---\n\n# 额外源码扩展名\n",
        encoding="utf-8",
    )


def test_release_claim_allows_repick(tmp_env, project):
    build_file_index(project)
    models = tmp_env["models"]
    Session = tmp_env["Session"]
    with Session() as db:
        for fw in db.query(models.FileWeight).filter(models.FileWeight.project_id == project).all():
            fw.weight = 80
        db.commit()

    fw = pipeline._pick_next_file(project, "worker-a")
    assert fw is not None
    path = fw.path
    pipeline._release_claim_if_unfinished(project, path, "worker-a", failed=True)
    with Session() as db:
        row = (
            db.query(models.FileWeight)
            .filter(models.FileWeight.project_id == project, models.FileWeight.path == path)
            .first()
        )
        assert row.claimed_by is None
        assert row.audit_attempts == 1

    fw2 = pipeline._pick_next_file(project, "worker-b")
    assert fw2 is not None
    assert fw2.path == path


def test_role_pools_are_fixed():
    assert pipeline.RECON_POOL == 1
    assert pipeline.WORKER_MINE_POOL == 1
    assert pipeline.WORKER_FIX_POOL == 1
    assert pipeline.REVIEWER_POOL == 1
    assert pipeline._worker_concurrency(1) == 1
    assert pipeline._fix_concurrency() == 1


def test_prepare_resume_clears_claims_and_fixing(tmp_env, project):
    build_file_index(project)
    models = tmp_env["models"]
    Session = tmp_env["Session"]
    with Session() as db:
        fw = db.query(models.FileWeight).filter(models.FileWeight.project_id == project).first()
        fw.weight = 50
        fw.claimed_by = "dead-worker"
        fw.claimed_at = utcnow()
        v = models.Vuln(
            project_id=project,
            title="t",
            vuln_type="sqli",
            status="fixing",
            return_reason="x",
        )
        db.add(v)
        db.commit()

    pipeline._prepare_project_resume(project)
    with Session() as db:
        fw = db.query(models.FileWeight).filter(models.FileWeight.project_id == project).first()
        assert fw.claimed_by is None
        v = db.query(models.Vuln).filter(models.Vuln.project_id == project).first()
        assert v.status == "returned"


def test_release_stale_claims(tmp_env, project, monkeypatch):
    build_file_index(project)
    monkeypatch.setattr(settings, "claim_stale_sec", 60)
    models = tmp_env["models"]
    Session = tmp_env["Session"]
    with Session() as db:
        fw = db.query(models.FileWeight).filter(models.FileWeight.project_id == project).first()
        fw.weight = 40
        fw.claimed_by = "stale"
        fw.claimed_at = utcnow() - timedelta(seconds=120)
        db.commit()
        path = fw.path
    n = pipeline._release_stale_claims(project)
    assert n == 1
    with Session() as db:
        fw = (
            db.query(models.FileWeight)
            .filter(models.FileWeight.project_id == project, models.FileWeight.path == path)
            .first()
        )
        assert fw.claimed_by is None


def test_release_stale_claims_lookup_uses_own_session(tmp_env, project, monkeypatch):
    """resumable_file_paths opens SessionLocal; must not nest inside the write session."""
    build_file_index(project)
    monkeypatch.setattr(settings, "claim_stale_sec", 60)
    models = tmp_env["models"]
    Session = tmp_env["Session"]
    with Session() as db:
        fw = db.query(models.FileWeight).filter(models.FileWeight.project_id == project).first()
        fw.weight = 40
        fw.claimed_by = "stale"
        fw.claimed_at = utcnow() - timedelta(seconds=120)
        db.commit()

    def lookup(pid):
        with Session() as db:
            assert db.query(models.FileWeight).filter(models.FileWeight.project_id == pid).count() >= 1
        return set()

    monkeypatch.setattr(pipeline, "resumable_file_paths", lookup)
    assert pipeline._release_stale_claims(project) == 1


def test_cancel_event_nested_lock_does_not_deadlock(tmp_env, project):
    """_ensure_recon_marking used to call _cancel_event while holding _lock (non-reentrant)."""
    done = threading.Event()

    def nested():
        with pipeline._lock:
            pipeline._cancel_event(project)
        done.set()

    t = threading.Thread(target=nested, name="vh-nested-lock")
    t.start()
    t.join(timeout=2)
    assert done.is_set()
    assert not t.is_alive()


def test_recon_gates_no_default_weight(tmp_env, project):
    build_file_index(project)
    _mark_all_weighted(project)
    assert recon_gates_met(project) is False
    models = tmp_env["models"]
    Session = tmp_env["Session"]
    with Session() as db:
        unmarked = (
            db.query(models.FileWeight)
            .filter(
                models.FileWeight.project_id == project,
                models.FileWeight.weight.is_(None),
                models.FileWeight.skipped.is_(False),
            )
            .count()
        )
        assert unmarked > 0


def test_mining_and_project_complete_gates(tmp_env, project):
    build_file_index(project)
    _mark_all_weighted(project)
    models = tmp_env["models"]
    Session = tmp_env["Session"]
    with Session() as db:
        for fw in db.query(models.FileWeight).filter(models.FileWeight.project_id == project).all():
            fw.weight = 50
            fw.audited = True
        proj = db.get(models.Project, project)
        proj.recon_done = True
        db.commit()

    assert mining_complete(project) is True
    assert project_complete_gates(project) is True

    out = registry.dispatch(
        _ctx(project, "worker"),
        "SubmitVuln",
        {
            "title": "迟到提交",
            "vuln_type": "sqli",
            "cwe": "CWE-89",
            "file_path": "app/Main.java",
            "line_no": 1,
            "source_sink": "a->b",
            "auth_premise": "x",
            "http_request": "GET /\n",
            "poc_code": "print(1)\n",
            "expected_evidence": "e",
            "config_premise": "default",
        },
    )
    assert out["ok"] is False
    assert "挖掘阶段已完成" in out["error"]

    # pending_review blocks project complete but not mining complete
    with Session() as db:
        for fw in db.query(models.FileWeight).filter(models.FileWeight.project_id == project).all():
            fw.audited = False
        db.commit()
    # re-open mining by marking one unaudited then submit while mining open
    with Session() as db:
        fw = db.query(models.FileWeight).filter(models.FileWeight.project_id == project).first()
        fw.audited = False
        # leave one unaudited so mining not complete - actually we need mining open to submit
        db.commit()

    # Mark all audited again after submitting via direct DB
    with Session() as db:
        for fw in db.query(models.FileWeight).filter(models.FileWeight.project_id == project).all():
            fw.audited = True
        v = models.Vuln(
            project_id=project,
            title="pending",
            vuln_type="sqli",
            status="pending_review",
        )
        db.add(v)
        db.commit()

    assert mining_complete(project) is True
    assert project_complete_gates(project) is False

    with Session() as db:
        v = db.query(models.Vuln).filter(models.Vuln.project_id == project).first()
        v.status = "returned"
        db.commit()
    assert mining_complete(project) is False
    assert project_complete_gates(project) is False


def test_maybe_complete_project(tmp_env, project):
    build_file_index(project)
    models = tmp_env["models"]
    Session = tmp_env["Session"]
    with Session() as db:
        proj = db.get(models.Project, project)
        proj.recon_done = True
        proj.status = "auditing"
        for fw in db.query(models.FileWeight).filter(models.FileWeight.project_id == project).all():
            fw.weight = 10
            fw.audited = True
        db.commit()

    assert pipeline._maybe_complete_project(project, reviewer_busy=False, fix_busy=False) is True
    with Session() as db:
        proj = db.get(models.Project, project)
        assert proj.status == "completed"
        assert proj.phase == "done"


def test_maybe_complete_project_stops_lab(tmp_env, project, monkeypatch):
    build_file_index(project)
    models = tmp_env["models"]
    Session = tmp_env["Session"]
    from app.services.lab import save_env

    save_env(
        project,
        {
            "container_name": f"demo-{project}",
            "container_id": "abc123",
            "status": "running",
            "accepted": True,
        },
    )
    with Session() as db:
        proj = db.get(models.Project, project)
        proj.recon_done = True
        proj.status = "auditing"
        for fw in db.query(models.FileWeight).filter(models.FileWeight.project_id == project).all():
            fw.weight = 10
            fw.audited = True
        db.commit()

    calls: list[tuple[int, str]] = []

    def fake_stop(pid: int, *, via: str = "user-stop") -> dict:
        calls.append((pid, via))
        return {"ok": True}

    monkeypatch.setattr(pipeline, "stop_lab", fake_stop)
    monkeypatch.setattr(pipeline, "docker_available", lambda: True)

    class _SyncThread:
        def __init__(self, target=None, args=(), name=None, daemon=None) -> None:
            self._target = target
            self._args = args

        def start(self) -> None:
            if self._target:
                self._target(*self._args)

    monkeypatch.setattr(pipeline.threading, "Thread", _SyncThread)

    assert pipeline._maybe_complete_project(project, reviewer_busy=False, fix_busy=False) is True
    assert calls == [(project, "project-complete")]


def test_stop_lab_on_project_complete_skips_without_env(tmp_env, project, monkeypatch):
    calls: list[int] = []
    monkeypatch.setattr(pipeline, "stop_lab", lambda pid, **kw: calls.append(pid) or {"ok": True})
    monkeypatch.setattr(pipeline, "docker_available", lambda: True)
    pipeline._stop_lab_on_project_complete(project)
    assert calls == []


def test_refresh_project_after_reviewer_reverts_when_queue_empty(tmp_env, project):
    build_file_index(project)
    models = tmp_env["models"]
    Session = tmp_env["Session"]
    with Session() as db:
        proj = db.get(models.Project, project)
        proj.recon_done = True
        proj.status = "reviewing"
        proj.phase = "reviewer"
        rows = db.query(models.FileWeight).filter(models.FileWeight.project_id == project).all()
        assert rows
        for i, fw in enumerate(rows):
            fw.weight = 10
            fw.skipped = False
            fw.audited = i > 0
        db.commit()

    pipeline._refresh_project_after_reviewer(project)
    with Session() as db:
        proj = db.get(models.Project, project)
        assert proj.status == "auditing"
        assert proj.phase == "worker"


def test_refresh_project_after_reviewer_completes_when_idle(tmp_env, project):
    build_file_index(project)
    models = tmp_env["models"]
    Session = tmp_env["Session"]
    with Session() as db:
        proj = db.get(models.Project, project)
        proj.recon_done = True
        proj.status = "reviewing"
        proj.phase = "reviewer"
        for fw in db.query(models.FileWeight).filter(models.FileWeight.project_id == project).all():
            fw.weight = 10
            fw.audited = True
        db.commit()

    pipeline._refresh_project_after_reviewer(project)
    with Session() as db:
        proj = db.get(models.Project, project)
        assert proj.status == "completed"
        assert proj.phase == "done"


def test_reviewer_force_new_is_not_open_work(tmp_env, project):
    pipeline._force_new_run.add((project, "reviewer"))
    assert pipeline._should_skip_checkpoint(project, "reviewer") is True
    assert pipeline._reviewer_has_review_work(project, pending=0) is False


def test_prepare_resume_abandons_zombie_phase_runs(tmp_env, project):
    from app.agent.checkpoint import checkpoint_exists, clear_checkpoint

    run_id = pipeline._new_phase_run(project, "worker", "worker", file_path="src/a.java")
    clear_checkpoint(project, run_id)
    assert checkpoint_exists(project, run_id) is False
    pipeline._prepare_project_resume(project)
    models = tmp_env["models"]
    Session = tmp_env["Session"]
    with Session() as db:
        pr = db.get(models.PhaseRun, run_id)
        assert pr is not None
        assert pr.status == "failed"
        assert "无检查点" in (pr.error or "")


def test_reviewer_loop_retries_sqlite_locked_project_check(tmp_env, project, monkeypatch):
    errors: list[str] = []

    class FakeCancel:
        def __init__(self) -> None:
            self.stopped = False

        def is_set(self) -> bool:
            return self.stopped

        def wait(self, timeout: float | None = None) -> bool:
            self.stopped = True
            return True

    class LockedSession:
        def __enter__(self):
            return self

        def __exit__(self, exc_type, exc, tb) -> bool:
            return False

        def get(self, model, project_id):
            raise OperationalError(
                "SELECT projects.id FROM projects WHERE projects.id = ?",
                (project_id,),
                sqlite3.OperationalError("database is locked"),
            )

    cancel = FakeCancel()
    monkeypatch.setattr(pipeline, "_cancel_event", lambda pid: cancel)
    monkeypatch.setattr(pipeline, "_loop_cancel", lambda pid, phase: cancel)
    monkeypatch.setattr(pipeline, "SessionLocal", lambda: LockedSession())
    monkeypatch.setattr(pipeline.live_log, "error", lambda pid, text, **kwargs: errors.append(text))

    pipeline._run_reviewer_loop(project)

    assert errors == []


def test_worker_loop_retries_sqlite_locked_project_check(tmp_env, project, monkeypatch):
    errors: list[str] = []
    notes: list[str] = []

    class FakeCancel:
        def __init__(self) -> None:
            self.n = 0

        def is_set(self) -> bool:
            return self.n >= 2

        def wait(self, timeout: float | None = None) -> bool:
            self.n += 1
            return True

    class LockedSession:
        def __enter__(self):
            return self

        def __exit__(self, exc_type, exc, tb) -> bool:
            return False

        def get(self, model, project_id):
            raise OperationalError(
                "SELECT projects.id FROM projects WHERE projects.id = ?",
                (project_id,),
                sqlite3.OperationalError("database is locked"),
            )

    cancel = FakeCancel()
    monkeypatch.setattr(pipeline, "_cancel_event", lambda pid: cancel)
    monkeypatch.setattr(pipeline, "_loop_cancel", lambda pid, phase: cancel)
    monkeypatch.setattr(pipeline, "SessionLocal", lambda: LockedSession())
    monkeypatch.setattr(pipeline.live_log, "error", lambda pid, text, **kwargs: errors.append(text))
    monkeypatch.setattr(pipeline.live_log, "system", lambda pid, text, **kwargs: notes.append(text))

    pipeline._run_worker_loop(project, "worker-1")

    assert errors == []
    assert any("数据库忙" in t for t in notes) or cancel.n >= 1


def test_worker_loop_reenters_after_inner_returns(tmp_env, project, monkeypatch):
    calls = {"n": 0}
    notes: list[str] = []

    def inner(pid, wid, cancel):
        calls["n"] += 1
        if calls["n"] >= 2:
            cancel.set()

    monkeypatch.setattr(pipeline, "_run_worker_loop_inner", inner)
    monkeypatch.setattr(pipeline, "_project_is_terminal", lambda pid: False)
    monkeypatch.setattr(pipeline, "_phase_is_paused", lambda pid, phase: False)
    monkeypatch.setattr(pipeline, "_DB_LOCK_RETRY_SECONDS", 0)
    monkeypatch.setattr(pipeline.live_log, "system", lambda pid, text, **kwargs: notes.append(text))

    pipeline._run_worker_loop(project, "w1")
    assert calls["n"] >= 2
    assert any("重新进入" in t for t in notes)


def test_finish_worker_round_db_locked_keeps_checkpoint(tmp_env, project):
    from app.agent.checkpoint import LoopCheckpoint, checkpoint_exists, save_checkpoint
    from app.agent.loop import LoopResult

    run_id = pipeline._new_phase_run(project, "worker", "worker", file_path="src/a.java")
    save_checkpoint(
        LoopCheckpoint(
            project_id=project,
            phase_run_id=run_id,
            role="worker",
            phase="worker",
            system_prompt="s",
            user_prompt="u",
            messages=[{"role": "user", "content": "hi"}],
            file_path="src/a.java",
        )
    )
    result = LoopResult(ok=False, state={})
    result.cancelled = True
    result.stop_reason = "db_locked"
    action = pipeline._finish_worker_round(project, "w1", "src/a.java", run_id, result)
    assert action == "restart"
    assert checkpoint_exists(project, run_id) is True


def test_finish_round_then_summary_injection(tmp_env, project):
    write_summary(project, "worker-round", "已分析 Main.java 的登录流")
    block = inject_summary_block(latest_summary(project, "worker"), for_file=True)
    assert "已分析 Main.java" in block
    assert "上一轮摘要" in block


def _write_recon_docs(project: int) -> None:
    docs = docs_dir(project)
    (docs / "code-map.md").write_text("# 地图\n入口在 Main.java。\n", encoding="utf-8")
    (docs / "auth.md").write_text("# 鉴权\nJWT 过滤器。\n", encoding="utf-8")
    (docs / "attack-surface.md").write_text(
        "# 攻击面梳理\n\n## 攻击面统计总表\n\n| 攻击面类别 | 数量 | 代表证据 |\n|---|---|---|\n| 对外 Web 服务 | 1 | POST /login |\n",
        encoding="utf-8",
    )


def _write_security_policy(project: int, text: str = "# Security\n不接收 CSRF。\n") -> None:
    from app.services.paths import src_dir

    (src_dir(project) / "SECURITY.md").write_text(text, encoding="utf-8")


def _write_round_report(project: int, n: int, text: str) -> None:
    rounds = workspace_dir(project) / "rounds"
    rounds.mkdir(parents=True, exist_ok=True)
    (rounds / f"round-{n}.md").write_text(text, encoding="utf-8")


def test_strip_followup_section_keeps_later_h2():
    text = (
        "## 已排除\n- 旧路径 A\n\n"
        "## 建议后续方向\n- 去看 SqlUtils\n\n"
        "## 备注\n- 保留\n"
    )
    out = strip_followup_section(text)
    assert "去看 SqlUtils" not in out
    assert "旧路径 A" in out
    assert "## 备注" in out
    assert "保留" in out
    assert "建议后续方向" not in out


def test_next_worker_round_id_does_not_reuse_existing_files(tmp_env, project):
    assert pipeline._next_worker_round_id(project) == 1
    for n in range(1, 9):
        _write_round_report(project, n, f"old-{n}")
    assert max_round_report_no(project) == 8
    # Restart / 新跑 must not overwrite round-1.md just because the live-log session is 1.
    assert pipeline._next_worker_round_id(project) == 9


def test_next_worker_round_id_restarts_after_reports_cleared(tmp_env, project):
    for n in range(1, 9):
        _write_round_report(project, n, f"old-{n}")
    for path in (workspace_dir(project) / "rounds").glob("round-*.md"):
        path.unlink()
    # reset-progress deletes reports; live-log session may still be 27.
    assert pipeline._next_worker_round_id(project) == 1


def test_bind_worker_round_id_resume_keeps_unwritten_round(tmp_env, project):
    loop = pipeline.AgentLoop(
        project_id=project,
        role="worker",
        phase="worker",
        system_prompt="s",
        user_prompt="u",
    )
    loop.state["round_id"] = 3
    n = pipeline._bind_worker_round_id(loop, project, new_round=False)
    assert n == 3
    assert loop.state["round_id"] == 3


def test_unconstrained_next_action_reviews_proposals_before_open_intents(tmp_env, project):
    from app.fact_intent.store import (
        add_fact,
        add_intent,
        add_proposed_intent,
        close_round,
        open_round,
    )

    open_round(project, 1, request_kind="plan")
    add_fact(project, "G0", "存在公开入口。", "静")
    add_intent(project, ["F001"], "公开入口是否存在匿名 RCE？")
    close_round(project)
    open_round(project, 2, request_kind="audit", intent_id="I001")
    add_proposed_intent(project, ["F001"], "是否存在第二条独立入口？")
    close_round(project)

    kind, intent = pipeline._unconstrained_next_action(project)
    assert kind == "plan"
    assert intent is None


def test_unconstrained_later_prompt_uses_graph_not_full_recon(tmp_env, project):
    from app.fact_intent.store import add_fact, open_round

    _write_recon_docs(project)
    open_round(project, 1, request_kind="plan")
    add_fact(project, "G0", "GRAPH-ONLY-MARKER：存在公开入口。", "静")
    text = pipeline._prompt_with_summary(
        "unconstrained-worker",
        project,
        "BODY-MARKER",
        include_recon=False,
    )
    assert "GRAPH-ONLY-MARKER" in text
    assert "BODY-MARKER" in text
    assert "图驱动上下文" in text
    assert "入口在 Main.java" not in text
    assert "JWT 过滤器" not in text


def test_prepare_unconstrained_round_state_resets_finished_flags(tmp_env, project):
    cp = pipeline.LoopCheckpoint(
        project_id=project,
        phase_run_id=1,
        role="unconstrained_worker",
        phase="unconstrained-worker",
        system_prompt="s",
        user_prompt="u",
        messages=[{"role": "user", "content": "hi"}],
        state={
            "round_finished": True,
            "round_report": "old report",
            "unconstrained_needs_new_round": True,
        },
    )
    pipeline._prepare_unconstrained_round_state(
        cp,
        round_id=4,
        round_kind="plan",
        thread_id="unconstrained-planner",
    )
    assert cp.state["round_finished"] is False
    assert cp.state["unconstrained_needs_new_round"] is False
    assert cp.state["last_round_report"] == "old report"
    assert cp.state["round_report"] == ""
    assert cp.state["round_id"] == 4


def test_continue_planner_uses_stable_thread_checkpoint(tmp_env, project, monkeypatch):
    from app.agent.checkpoint import LoopCheckpoint, load_checkpoint, save_thread_checkpoint
    from app.models import PhaseRun, Project, SessionLocal

    with SessionLocal() as db:
        proj = db.get(Project, project)
        proj.status = "auditing"
        proj.phase = "worker"
        proj.recon_done = True
        proj.unconstrained_enabled = True
        proj.unconstrained_done = False
        db.commit()

    old_run = pipeline._new_phase_run(
        project,
        "unconstrained-worker",
        "unconstrained_worker",
        round_id=1,
        round_kind="plan",
        thread_id="unconstrained-planner",
    )
    cp = LoopCheckpoint(
        project_id=project,
        phase_run_id=old_run,
        role="unconstrained_worker",
        phase="unconstrained-worker",
        system_prompt="sys",
        user_prompt="plan",
        messages=[{"role": "user", "content": "old planner context"}],
        state={
            "round_id": 1,
            "unconstrained_round_kind": "plan",
            "unconstrained_thread_id": "unconstrained-planner",
            "round_finished": True,
            "round_report": "old report",
        },
    )
    save_thread_checkpoint(cp, "unconstrained-planner")
    monkeypatch.setattr(pipeline, "start_audit", lambda pid: None)
    monkeypatch.setattr(pipeline, "_should_sync_source_on_restart", lambda pid: False)

    result = pipeline.request_conversation_continue(
        project,
        "unconstrained",
        "继续规划",
        thread_id="unconstrained-planner",
    )
    assert result["ok"] is True
    with SessionLocal() as db:
        run = (
            db.query(PhaseRun)
            .filter(PhaseRun.project_id == project, PhaseRun.phase == "unconstrained-worker")
            .order_by(PhaseRun.id.desc())
            .first()
        )
        assert run is not None
        assert run.id != old_run
        assert run.thread_id == "unconstrained-planner"
        resumed = load_checkpoint(project, run.id)
    assert resumed is not None
    assert resumed.state["round_finished"] is False
    assert resumed.state["unconstrained_needs_new_round"] is True
    assert resumed.state["last_round_report"] == "old report"
    assert resumed.messages[-1]["role"] == "user"
    assert "继续规划" in resumed.messages[-1]["content"]


def test_unconstrained_scheduler_runs_plan_audit_plan_audit(tmp_env, project, monkeypatch):
    import threading

    from app.agent.loop import LoopResult
    from app.fact_intent.store import (
        activate_intent,
        add_fact,
        add_intent,
        add_proposed_intent,
        open_intents,
        proposed_intents,
        read_graph,
    )
    from app.models import Project, SessionLocal

    with SessionLocal() as db:
        proj = db.get(Project, project)
        proj.recon_done = True
        proj.status = "auditing"
        proj.phase = "worker"
        proj.heuristic_enabled = False
        proj.fast_enabled = False
        proj.bypass_enabled = False
        proj.unconstrained_enabled = True
        proj.unconstrained_done = False
        proj.code_intel_enabled = False
        db.commit()

    captured: list[tuple[str, str]] = []

    class FakeLoop:
        def __init__(self, **kwargs):  # noqa: ANN003
            self.state = dict(kwargs.get("state") or {})

        def run(self) -> LoopResult:
            kind = self.state["unconstrained_round_kind"]
            active = self.state.get("active_intent_id") or ""
            captured.append((kind, active))
            if kind == "plan" and not active:
                if not read_graph(project).intents:
                    add_fact(project, "G0", "存在公开入口。", "静")
                    add_intent(project, ["F001"], "公开入口是否存在匿名 RCE？")
                else:
                    pending = proposed_intents(read_graph(project))
                    assert len(pending) == 1
                    activate_intent(project, pending[0]["id"])
            else:
                add_fact(project, active, f"意图 {active} 已审计。", "负")
                if active == "I001":
                    add_proposed_intent(project, ["F002"], "是否存在第二条独立入口？")
            self.state["round_finished"] = True
            if active == "I002":
                with SessionLocal() as db:
                    proj = db.get(Project, project)
                    proj.unconstrained_done = True
                    db.commit()
            return LoopResult(ok=True, stop_reason="round_finished", state=self.state)

    monkeypatch.setattr(pipeline, "_unconstrained_loop_cancel", lambda pid: threading.Event())
    monkeypatch.setattr(pipeline, "AgentLoop", FakeLoop)
    pipeline._run_unconstrained_worker_loop(project, "unconstrained-test")

    assert captured == [("plan", ""), ("audit", "I001"), ("plan", ""), ("audit", "I002")]
    graph = read_graph(project)
    assert open_intents(graph) == []
    assert proposed_intents(graph) == []
    assert graph.intents["I001"]["state"] == "done"
    assert graph.intents["I002"]["state"] == "done"


def test_bind_worker_round_id_resume_avoids_overwrite(tmp_env, project):
    for n in range(1, 4):
        _write_round_report(project, n, f"old-{n}")
    loop = pipeline.AgentLoop(
        project_id=project,
        role="worker",
        phase="worker",
        system_prompt="s",
        user_prompt="u",
    )
    loop.state["round_id"] = 3
    n = pipeline._bind_worker_round_id(loop, project, new_round=False)
    assert n == 4
    assert loop.state["round_id"] == 4


def test_worker_prior_block_injects_security_policy(tmp_env, project):
    _write_recon_docs(project)
    _write_security_policy(project, "# Policy\n不接收 CSRF 与缺少 HttpOnly。\n")

    block = inject_worker_prior_block(project)
    assert "src/SECURITY.md" in block
    assert "不接收 CSRF" in block
    assert "项目安全策略" in block


def test_worker_prior_block_injects_security_policy_without_recon_docs(tmp_env, project):
    _write_security_policy(project, "# Policy\n仅 SECURITY.md。\n")

    block = inject_worker_prior_block(project)
    assert "src/SECURITY.md" in block
    assert "仅 SECURITY.md" in block
    assert "docs/code-map.md" not in block


def test_worker_prior_block_injects_recon_and_recent_rounds(tmp_env, project):
    _write_recon_docs(project)
    for n in range(1, 13):
        _write_round_report(project, n, f"[round={n}] 已审 LoginController。")

    block = inject_worker_prior_block(project)
    assert "docs/code-map.md" in block
    assert "入口在 Main.java" in block
    assert "docs/auth.md" in block
    assert "JWT 过滤器" in block
    assert "docs/attack-surface.md" in block
    assert "POST /login" in block
    assert "概览与统计" in block
    assert "不是全量接口 / 参数清单" in block
    assert "由挖掘阶段展开" in block
    assert "不限制你继续探索" in block
    assert "不要重复已尝试路径" in block
    assert "### 第 3 轮 ·" in block
    assert "### 第 12 轮 ·" in block
    assert "[round=3]" in block
    assert "[round=12]" in block
    assert "[round=1]" not in block
    assert "[round=2]" not in block
    assert "### 第 1 轮 ·" not in block
    assert "### 第 2 轮 ·" not in block


def test_worker_prior_block_strips_followup_from_all_rounds(tmp_env, project):
    _write_recon_docs(project)
    _write_round_report(
        project,
        1,
        "## 已排除\n- 旧路径 A\n\n## 建议后续方向\n- 去看 SqlUtils\n",
    )
    _write_round_report(
        project,
        2,
        "## 已排除\n- SqlUtils 已排除\n\n## 建议后续方向\n- 去看 QuartzJobController\n",
    )

    block = inject_worker_prior_block(project)
    assert "旧路径 A" in block
    assert "SqlUtils 已排除" in block
    assert "去看 SqlUtils" not in block
    assert "去看 QuartzJobController" not in block
    assert "## 建议后续方向" not in block
    assert "不要按历史摘要里的建议改方向" in block


def test_worker_prior_block_falls_back_to_compression_summaries(tmp_env, project):
    _write_recon_docs(project)
    for n in range(1, 4):
        write_summary(project, "worker-round", f"压缩摘要轮 {n} 已走 /admin。")

    block = inject_worker_prior_block(project)
    assert "尚无 FinishRound 报告" in block
    assert "压缩摘要轮 1 已走 /admin" in block
    assert "压缩摘要轮 3 已走 /admin" in block


def test_prompt_with_summary_injects_prior_only_for_worker_files(tmp_env, project):
    _write_recon_docs(project)
    _write_security_policy(project, "# Policy\n不接收目录遍历。\n")
    _write_round_report(project, 1, "已否决 /debug 路径。")

    worker = pipeline._prompt_with_summary("worker", project, "本轮任务正文", for_file=True)
    assert "入口在 Main.java" in worker
    assert "JWT 过滤器" in worker
    assert "已否决 /debug 路径" in worker
    assert worker.index("侦察产物") < worker.index("本轮任务正文")

    reviewer = pipeline._prompt_with_summary("reviewer", project, "审核正文")
    assert "入口在 Main.java" not in reviewer
    assert "已否决 /debug 路径" not in reviewer
    assert "src/SECURITY.md" in reviewer
    assert "不接收目录遍历" in reviewer
    assert "审核正文" in reviewer


def test_prompt_with_summary_scopes_reviewer_rescue_by_vuln(tmp_env, project):
    write_summary(project, "reviewer-rescue", "漏洞甲失败：缺 javax.servlet", vuln_id=11)
    write_summary(project, "reviewer-rescue", "漏洞乙失败：javac record 语法", vuln_id=22)
    write_summary(project, "worker-rescue", "挖掘失败摘要不应进审核")

    a = pipeline._prompt_with_summary("reviewer", project, "审核甲", vuln_id=11)
    b = pipeline._prompt_with_summary("reviewer", project, "审核乙", vuln_id=22)
    none = pipeline._prompt_with_summary("reviewer", project, "审核无编号")

    assert "缺 javax.servlet" in a
    assert "javac record" not in a
    assert "上一轮失败摘要" in a
    assert "挖掘失败摘要不应进审核" not in a

    assert "javac record" in b
    assert "缺 javax.servlet" not in b
    assert "上一轮失败摘要" in b

    assert "缺 javax.servlet" not in none
    assert "javac record" not in none
    assert "审核无编号" in none

    write_summary(project, "verifier-rescue", "甲的互联网复测失败", vuln_id=11)
    write_summary(project, "verifier-rescue", "乙的互联网复测失败", vuln_id=22)
    va = pipeline._prompt_with_summary("verifier", project, "复测甲", vuln_id=11)
    vb = pipeline._prompt_with_summary("verifier", project, "复测乙", vuln_id=22)
    assert "甲的互联网复测失败" in va
    assert "乙的互联网复测失败" not in va
    assert "乙的互联网复测失败" in vb
    assert "甲的互联网复测失败" not in vb


def test_prompt_with_summary_injects_worker_rescue_on_restart(tmp_env, project):
    write_summary(project, "worker-rescue", "挖掘失败：卡在 Grep 超时")
    text = pipeline._prompt_with_summary("worker", project, "新一轮正文")
    assert "卡在 Grep 超时" in text
    assert "上一轮失败摘要" in text
    assert "新一轮正文" in text


def test_prompt_with_summary_injects_worker_hint(tmp_env, project):
    from app.models import Project, SessionLocal

    with SessionLocal() as db:
        p = db.get(Project, project)
        p.worker_hint = "  重点看后台导出；忽略演示账号  "
        db.commit()

    worker = pipeline._prompt_with_summary("worker", project, "本轮任务正文", for_file=True)
    assert "项目人工提示" in worker
    assert "重点看后台导出；忽略演示账号" in worker
    assert worker.index("本轮任务正文") < worker.index("项目人工提示")

    fast = pipeline._prompt_with_summary("fast-worker", project, "Sink 正文")
    assert "重点看后台导出；忽略演示账号" in fast
    bypass = pipeline._prompt_with_summary("bypass-worker", project, "绕过正文")
    assert "重点看后台导出；忽略演示账号" in bypass

    reviewer = pipeline._prompt_with_summary("reviewer", project, "审核正文")
    assert "项目人工提示" not in reviewer
    assert "重点看后台导出" not in reviewer
    fix = pipeline._prompt_with_summary("fix", project, "修复正文")
    assert "项目人工提示" not in fix
    triage = pipeline._prompt_with_summary("sink-triage", project, "筛选正文")
    assert "项目人工提示" not in triage

    with SessionLocal() as db:
        p = db.get(Project, project)
        p.worker_hint = "price = ${project_id} 不要改焦点"
        db.commit()
    dollar = pipeline._prompt_with_summary("worker", project, "本轮任务正文")
    assert "price = ${project_id} 不要改焦点" in dollar

    with SessionLocal() as db:
        p = db.get(Project, project)
        p.worker_hint = ""
        db.commit()
    empty = pipeline._prompt_with_summary("worker", project, "本轮任务正文", for_file=True)
    assert "项目人工提示" not in empty


def test_prompt_with_summary_injects_recon_hint(tmp_env, project):
    from app.models import Project, SessionLocal

    with SessionLocal() as db:
        p = db.get(Project, project)
        p.recon_hint = "  重点画 SSO 与后台路由  "
        db.commit()

    recon = pipeline._prompt_with_summary("recon", project, "侦察正文")
    assert "项目 Recon 提示" in recon
    assert "重点画 SSO 与后台路由" in recon
    assert recon.index("侦察正文") < recon.index("项目 Recon 提示")

    for phase in (
        "recon-attack-surface",
        "recon-source-ext",
        "recon-old-vuln",
        "recon-old-vuln-ghsa",
        "recon-mark",
    ):
        text = pipeline._prompt_with_summary(phase, project, f"{phase} 正文")
        assert "重点画 SSO 与后台路由" in text

    worker = pipeline._prompt_with_summary("worker", project, "挖掘正文")
    assert "项目 Recon 提示" not in worker
    assert "重点画 SSO" not in worker
    reviewer = pipeline._prompt_with_summary("reviewer", project, "审核正文")
    assert "项目 Recon 提示" not in reviewer

    with SessionLocal() as db:
        p = db.get(Project, project)
        p.recon_hint = "price = ${project_id} 不要改门闩"
        db.commit()
    dollar = pipeline._prompt_with_summary("recon", project, "侦察正文")
    assert "price = ${project_id} 不要改门闩" in dollar

    with SessionLocal() as db:
        p = db.get(Project, project)
        p.recon_hint = ""
        db.commit()
    empty = pipeline._prompt_with_summary("recon", project, "侦察正文")
    assert "项目 Recon 提示" not in empty


def test_worker_prior_block_truncates_oversized_docs(tmp_env, project, monkeypatch):
    from app.agent.compression import inject_worker_prior_block
    from app.config import settings

    monkeypatch.setattr(settings, "recon_doc_inject_max_chars", 20)
    monkeypatch.setattr(settings, "round_report_inject_max_chars", 10)
    docs = docs_dir(project)
    (docs / "code-map.md").write_text("M" * 80, encoding="utf-8")
    (docs / "auth.md").write_text("A" * 80, encoding="utf-8")
    _write_round_report(project, 1, "R" * 80)

    block = inject_worker_prior_block(project)
    assert "truncated" in block
    assert "M" * 80 not in block


def test_summary_does_not_cross_recon_subphases(tmp_env, project):
    write_summary(project, "recon", "地图会话摘要")
    write_summary(project, "recon-old-vuln", "历史漏洞会话摘要")
    write_summary(project, "recon-mark", "盖章会话摘要")
    assert latest_summary(project, "recon") == "地图会话摘要"
    assert latest_summary(project, "recon-old-vuln") == "历史漏洞会话摘要"
    assert latest_summary(project, "recon-mark") == "盖章会话摘要"


def test_run_recon_subphases_are_serial(tmp_env, project, monkeypatch):
    order: list[str] = []
    monkeypatch.setattr(pipeline, "_maybe_mark_recon_done", lambda pid: False)
    monkeypatch.setattr(pipeline, "recon_map_ready", lambda pid: False)
    monkeypatch.setattr(pipeline, "recon_attack_surface_ready", lambda pid: False)
    monkeypatch.setattr(pipeline, "recon_source_ext_ready", lambda pid: False)
    monkeypatch.setattr(pipeline, "recon_old_vulns_ready", lambda pid: False)
    monkeypatch.setattr(pipeline, "_run_recon_map", lambda pid, cancel: order.append("map") or True)
    monkeypatch.setattr(
        pipeline, "_run_recon_attack_surface", lambda pid, cancel: order.append("attack") or True
    )
    monkeypatch.setattr(
        pipeline, "_run_recon_source_ext", lambda pid, cancel: order.append("ext") or True
    )
    monkeypatch.setattr(
        pipeline, "_run_recon_old_vulns", lambda pid, cancel: order.append("old") or True
    )
    monkeypatch.setattr(pipeline, "_run_recon_marking", lambda pid, cancel: order.append("mark"))
    pipeline._run_recon(project)
    assert order == ["map", "attack", "ext", "old", "mark"]


def test_run_recon_skips_disabled_subphases(tmp_env, project, monkeypatch):
    from app.models import Project, SessionLocal

    with SessionLocal() as db:
        proj = db.get(Project, project)
        assert proj is not None
        proj.recon_source_ext_enabled = False
        proj.recon_old_vuln_enabled = False
        proj.recon_mark_enabled = False
        db.commit()
    order: list[str] = []
    monkeypatch.setattr(pipeline, "_maybe_mark_recon_done", lambda pid: False)
    monkeypatch.setattr(pipeline, "recon_map_ready", lambda pid: False)
    monkeypatch.setattr(pipeline, "recon_attack_surface_ready", lambda pid: False)
    monkeypatch.setattr(pipeline, "_run_recon_map", lambda pid, cancel: order.append("map") or True)
    monkeypatch.setattr(
        pipeline, "_run_recon_attack_surface", lambda pid, cancel: order.append("attack") or True
    )
    monkeypatch.setattr(
        pipeline, "_run_recon_source_ext", lambda pid, cancel: order.append("ext") or True
    )
    monkeypatch.setattr(
        pipeline, "_run_recon_old_vulns", lambda pid, cancel: order.append("old") or True
    )
    monkeypatch.setattr(pipeline, "_run_recon_marking", lambda pid, cancel: order.append("mark"))
    pipeline._run_recon(project)
    assert order == ["map", "attack"]


def test_run_recon_stops_when_recon_options_change(tmp_env, project, monkeypatch):
    from app.models import Project, SessionLocal

    with SessionLocal() as db:
        proj = db.get(Project, project)
        proj.recon_source_ext_enabled = False
        proj.recon_old_vuln_enabled = False
        proj.recon_mark_enabled = False
        db.commit()

    order: list[str] = []
    monkeypatch.setattr(pipeline, "_maybe_mark_recon_done", lambda pid: False)
    monkeypatch.setattr(pipeline, "recon_map_ready", lambda pid: False)
    monkeypatch.setattr(pipeline, "recon_attack_surface_ready", lambda pid: False)

    def fake_map(pid, cancel):
        order.append("map")
        pipeline._bump_phase_generation(pid, "recon")
        return True

    monkeypatch.setattr(pipeline, "_run_recon_map", fake_map)
    monkeypatch.setattr(
        pipeline,
        "_run_recon_attack_surface",
        lambda pid, cancel: order.append("attack") or True,
    )

    pipeline._run_recon(project)
    assert order == ["map"]


def test_run_recon_does_not_skip_ahead_when_map_fails(tmp_env, project, monkeypatch):
    order: list[str] = []
    monkeypatch.setattr(pipeline, "_maybe_mark_recon_done", lambda pid: False)
    monkeypatch.setattr(pipeline, "recon_map_ready", lambda pid: False)
    monkeypatch.setattr(pipeline, "_run_recon_map", lambda pid, cancel: order.append("map") or False)
    monkeypatch.setattr(
        pipeline, "_run_recon_source_ext", lambda pid, cancel: order.append("ext") or True
    )
    monkeypatch.setattr(
        pipeline, "_run_recon_old_vulns", lambda pid, cancel: order.append("old") or True
    )
    monkeypatch.setattr(pipeline, "_run_recon_marking", lambda pid, cancel: order.append("mark"))
    pipeline._run_recon(project)
    assert order == ["map"]


def test_explicit_resume_reopens_legacy_project_for_attack_surface(tmp_env, project):
    from app.models import Project, SessionLocal

    with SessionLocal() as db:
        proj = db.get(Project, project)
        assert proj is not None
        proj.recon_done = True
        proj.status = "paused"
        proj.phase = "worker"
        db.commit()

    pipeline._set_project_running(project)
    with SessionLocal() as db:
        proj = db.get(Project, project)
        assert proj.recon_done is False
        assert proj.status == "recon"
        assert proj.phase == "recon"

    _mark_all_weighted(project)
    with SessionLocal() as db:
        proj = db.get(Project, project)
        proj.recon_done = True
        db.commit()
    pipeline._set_project_running(project)
    with SessionLocal() as db:
        proj = db.get(Project, project)
        assert proj.recon_done is True
        assert proj.status == "auditing"
        assert proj.phase == "worker"


def test_recon_control_includes_old_vuln_phase():
    assert pipeline.CONTROL_DB_PHASES["recon"] == (
        "recon",
        "recon-attack-surface",
        "recon-source-ext",
        "recon-old-vuln",
        "recon-old-vuln-ghsa",
        "recon-mark",
    )
    assert pipeline.control_phase("recon-attack-surface") == "recon"
    assert pipeline.control_phase("recon-old-vuln") == "recon"
    assert pipeline.control_phase("recon-old-vuln-ghsa") == "recon"
    assert pipeline.control_phase("recon-source-ext") == "recon"
    assert pipeline.control_phase("recon-map") == "recon"
    assert pipeline.control_phase("fast-worker") == "worker"
    assert pipeline.control_phase("sink-triage") == "worker"
    assert pipeline.control_phase("fast") == "worker"
    assert pipeline.control_phase("bypass-worker") == "worker"
    assert pipeline.control_phase("bypass") == "worker"
    assert pipeline.control_phase("code_intel") == "code_intel"
    assert pipeline.control_phase("code-intel") == "code_intel"


def test_ensure_workers_waits_for_recon_and_code_intel(tmp_env, project, monkeypatch):
    build_file_index(project)
    models = tmp_env["models"]
    Session = tmp_env["Session"]
    with Session() as db:
        for fw in db.query(models.FileWeight).filter(models.FileWeight.project_id == project).all():
            if fw.skipped:
                continue
            fw.weight = 80
            fw.skipped = False
            fw.audited = False
        db.commit()

    started: list[str] = []

    class FakeThread:
        def __init__(self, *args, **kwargs):  # noqa: ANN002, ARG002
            self._alive = False
            self.name = kwargs.get("name") or ""

        def is_alive(self) -> bool:
            return self._alive

        def start(self) -> None:
            self._alive = True
            started.append(self.name)

    monkeypatch.setattr(pipeline.threading, "Thread", FakeThread)
    pipeline.reset_runtime_state()
    assert pipeline.recon_old_vulns_ready(project) is False
    out = pipeline._ensure_workers(project, [])
    assert out == []
    assert started == []

    _mark_all_weighted(project)
    assert pipeline.recon_old_vulns_ready(project) is True
    out = pipeline._ensure_workers(project, [])
    assert started == []

    with Session() as db:
        proj = db.get(models.Project, project)
        proj.recon_done = True
        proj.code_intel_enabled = True
        proj.code_intel_done = False
        db.commit()
    out = pipeline._ensure_workers(project, [])
    assert started == []

    with Session() as db:
        proj = db.get(models.Project, project)
        proj.code_intel_done = True
        proj.code_intel_status = "ready"
        db.commit()
    out = pipeline._ensure_workers(project, [])
    assert started
    assert all(name.startswith("vh-worker-") for name in started)
    assert len(out) == len(started)


def test_ensure_recon_marking_starts_when_old_vuln_recon_disabled(tmp_env, project, monkeypatch):
    from app.models import Project, SessionLocal

    with SessionLocal() as db:
        proj = db.get(Project, project)
        proj.status = "auditing"
        proj.phase = "worker"
        proj.recon_done = False
        proj.recon_mark_enabled = True
        proj.recon_old_vuln_enabled = False
        db.commit()

    started: list[str] = []

    class FakeThread:
        def __init__(self, *args, **kwargs):  # noqa: ANN002, ARG002
            self._alive = False
            self.name = kwargs.get("name") or ""

        def is_alive(self) -> bool:
            return self._alive

        def start(self) -> None:
            self._alive = True
            started.append(self.name)

    monkeypatch.setattr(pipeline.threading, "Thread", FakeThread)
    monkeypatch.setattr(pipeline, "has_unmarked_files", lambda pid: True)
    pipeline._ensure_recon_marking(project)
    assert any(name.startswith("vh-recon-mark-") for name in started)


def test_unconstrained_worker_starts_first_round_when_old_vuln_recon_disabled(
    tmp_env, project, monkeypatch
):
    from app.agent.loop import LoopResult
    from app.models import PhaseRun, Project, SessionLocal

    with SessionLocal() as db:
        proj = db.get(Project, project)
        proj.recon_done = True
        proj.status = "auditing"
        proj.phase = "worker"
        proj.heuristic_enabled = False
        proj.fast_enabled = False
        proj.bypass_enabled = False
        proj.unconstrained_enabled = True
        proj.unconstrained_done = False
        proj.recon_source_ext_enabled = False
        proj.recon_old_vuln_enabled = False
        proj.recon_mark_enabled = False
        proj.code_intel_enabled = False
        db.commit()

    assert pipeline.recon_old_vulns_ready(project) is False

    class OneShotCancel:
        def __init__(self) -> None:
            self.stopped = False

        def is_set(self) -> bool:
            return self.stopped

        def wait(self, timeout: float | None = None) -> bool:
            self.stopped = True
            return True

    captured: dict[str, object] = {}

    class FakeLoop:
        def __init__(self, **kwargs):  # noqa: ANN003
            captured.update(kwargs)
            self.state: dict[str, object] = {}
            captured["loop"] = self

        def run(self) -> LoopResult:
            with SessionLocal() as db:
                proj = db.get(Project, project)
                proj.unconstrained_done = True
                db.commit()
            return LoopResult(ok=True, stop_reason="stop_when", state={"round_finished": True})

    monkeypatch.setattr(pipeline, "_unconstrained_loop_cancel", lambda pid: OneShotCancel())
    monkeypatch.setattr(pipeline, "AgentLoop", FakeLoop)
    pipeline._run_unconstrained_worker_loop(project, "unconstrained-test")

    assert captured["role"] == "unconstrained_worker"
    assert captured["phase"] == "unconstrained-worker"
    assert captured["worker_id"] == "unconstrained-test"
    assert captured["loop"].state["round_id"] == 1
    assert captured["loop"].state["unconstrained_round_kind"] == "plan"
    assert "本轮类型：规划轮" in captured["system_prompt"]
    assert "第 1–5 轮优先审计匿名前台 RCE 意图" not in captured["system_prompt"]
    assert "目标须默认配置可达且有实际危害" in captured["system_prompt"]
    assert "优先声明可能达成匿名前台 RCE 的问题" in captured["system_prompt"]
    assert "RCE 只是优先级，不是意图提出的限制" in captured["system_prompt"]
    assert "轮次类型=规划轮" in captured["user_prompt"]
    with SessionLocal() as db:
        runs = (
            db.query(PhaseRun)
            .filter(
                PhaseRun.project_id == project,
                PhaseRun.phase == "unconstrained-worker",
            )
            .all()
        )
        assert len(runs) == 1
        assert runs[0].status == "completed"


def test_heuristic_worker_starts_round_when_old_vuln_recon_disabled(tmp_env, project, monkeypatch):
    from app.agent.loop import LoopResult
    from app.models import FileWeight, PhaseRun, Project, SessionLocal

    build_file_index(project)
    with SessionLocal() as db:
        for fw in db.query(FileWeight).filter(FileWeight.project_id == project).all():
            if not fw.skipped:
                fw.weight = 80
                fw.audited = False
        proj = db.get(Project, project)
        proj.recon_done = True
        proj.status = "auditing"
        proj.phase = "worker"
        proj.heuristic_enabled = True
        proj.fast_enabled = False
        proj.bypass_enabled = False
        proj.unconstrained_enabled = False
        proj.recon_mark_enabled = True
        proj.recon_old_vuln_enabled = False
        proj.code_intel_enabled = False
        db.commit()

    assert pipeline.recon_old_vulns_ready(project) is False

    class OneShotCancel:
        def __init__(self) -> None:
            self.stopped = False

        def is_set(self) -> bool:
            return self.stopped

        def wait(self, timeout: float | None = None) -> bool:
            self.stopped = True
            return True

    captured: dict[str, object] = {}

    class FakeLoop:
        def __init__(self, **kwargs):  # noqa: ANN003
            captured.update(kwargs)
            self.state: dict[str, object] = {}
            captured["loop"] = self

        def run(self) -> LoopResult:
            return LoopResult(ok=True, stop_reason="stop_when", state={"round_finished": True})

    monkeypatch.setattr(pipeline, "AgentLoop", FakeLoop)
    monkeypatch.setattr(pipeline, "_finish_worker_round", lambda *args, **kwargs: "interrupt")
    pipeline._run_worker_loop_inner(project, "worker-test", OneShotCancel())

    assert captured["role"] == "worker"
    assert captured["phase"] == "worker"
    assert captured["worker_id"] == "worker-test"
    assert captured["loop"].state["round_id"] == 1
    with SessionLocal() as db:
        runs = (
            db.query(PhaseRun)
            .filter(PhaseRun.project_id == project, PhaseRun.phase == "worker")
            .all()
        )
        assert len(runs) == 1
        run_id = runs[0].id
    pipeline._finish_phase_run(run_id, "completed")


def test_ensure_bypass_prepare_waits_for_old_vulns(tmp_env, project):
    models = tmp_env["models"]
    Session = tmp_env["Session"]
    with Session() as db:
        proj = db.get(models.Project, project)
        proj.heuristic_enabled = False
        proj.fast_enabled = False
        proj.bypass_enabled = True
        db.commit()
    assert pipeline.recon_old_vulns_ready(project) is False
    pipeline._ensure_bypass_prepare(project)
    with Session() as db:
        proj = db.get(models.Project, project)
        assert bool(proj.bypass_queue_frozen) is False

    _mark_all_weighted(project)
    pipeline._ensure_bypass_prepare(project)
    with Session() as db:
        proj = db.get(models.Project, project)
        assert bool(proj.bypass_queue_frozen) is True
        assert pipeline.recon_old_vulns_ready(project) is True


def test_ensure_bypass_prepare_appends_new_old_vulns(tmp_env, project):
    from app.models import BypassTarget
    from app.services.bypass_queue import freeze_bypass_queue
    from app.tools.phase_attack_chain import is_attack_chain_done, mark_attack_chain_done

    Session = tmp_env["Session"]
    models = tmp_env["models"]
    old = old_vulns_dir(project)
    old.mkdir(parents=True, exist_ok=True)
    (old / "cve-old.md").write_text(
        "---\ntitle: 已扫\nsummary: a\ncve: CVE-2024-1\n---\n\n正文\n",
        encoding="utf-8",
    )
    _mark_all_weighted(project)
    with Session() as db:
        proj = db.get(models.Project, project)
        proj.recon_done = True
        proj.heuristic_enabled = False
        proj.fast_enabled = False
        proj.bypass_enabled = True
        proj.attack_chain_enabled = True
        db.commit()
    assert freeze_bypass_queue(project) == 1
    with Session() as db:
        for row in db.query(BypassTarget).filter(BypassTarget.project_id == project).all():
            row.status = "done"
            row.verdict = "still_patched"
        db.commit()
    mark_attack_chain_done(project, reason="测试收工")
    assert mining_complete(project) is True
    assert is_attack_chain_done(project) is True

    (old / "cve-new.md").write_text(
        "---\ntitle: 新收集\nsummary: b\ncve: CVE-2025-2\n---\n\n正文\n",
        encoding="utf-8",
    )
    pipeline._ensure_bypass_prepare(project)
    with Session() as db:
        rows = db.query(BypassTarget).filter(BypassTarget.project_id == project).all()
        paths = {row.file_path: row.status for row in rows}
    assert paths.get("docs/old-vulns/cve-old.md") == "done"
    assert paths.get("docs/old-vulns/cve-new.md") == "queued"
    assert mining_complete(project) is False
    assert is_attack_chain_done(project) is False


def test_old_vuln_rerun_restarts_audit_when_completed(tmp_env, project, monkeypatch):
    from app.tools.phase_recon import mark_old_vuln_search_complete

    Session = tmp_env["Session"]
    models = tmp_env["models"]
    old = old_vulns_dir(project)
    old.mkdir(parents=True, exist_ok=True)
    (old / "cve-1.md").write_text(
        "---\ntitle: CVE-1\nsummary: s\nfix_status: patched\n---\n\nbody\n",
        encoding="utf-8",
    )
    mark_old_vuln_search_complete(project, note="done")
    with Session() as db:
        proj = db.get(models.Project, project)
        proj.status = "completed"
        proj.phase = "done"
        proj.recon_done = True
        db.commit()

    started: list[int] = []
    monkeypatch.setattr(pipeline, "start_audit", lambda pid: started.append(pid))
    monkeypatch.setattr(pipeline, "_run_recon_old_vulns", lambda pid, cancel: True)
    out = pipeline.request_recon_subphase_rerun(project, "old_vulns")
    assert out["ok"] is True
    t = pipeline._recon_rerun_threads.get(project)
    assert t is not None
    t.join(timeout=5)
    assert started == [project]


def test_local_shell_error_writes_jsonl(tmp_env, project):
    out = registry.dispatch(
        _ctx(project, "worker"),
        "PowerShell" if __import__("os").name == "nt" else "Bash",
        {"command": "exit 7"},
    )
    assert out["ok"] is False
    assert out.get("error_class") == "local"
    path = tool_exec_errors_path(project)
    assert path.exists()
    text = path.read_text(encoding="utf-8")
    assert "exit" in text.lower() or "error" in text.lower()

    # call error should not append
    before = path.read_text(encoding="utf-8")
    denied = registry.dispatch(_ctx(project, "worker"), "FinishRecon", {})
    assert denied["ok"] is False
    after = path.read_text(encoding="utf-8")
    assert after == before


def test_sandbox_write_local_fail(tmp_env, project):
    out = registry.dispatch(
        _ctx(project, "worker"),
        "Write",
        {"path": "../outside.txt", "content": "x"},
    )
    assert out["ok"] is False
    assert out.get("error_class") == "local"
    assert tool_exec_errors_path(project).exists()


def test_missing_field_is_call_not_local(tmp_env, project):
    out = registry.dispatch(_ctx(project, "worker"), "SubmitVuln", {"title": "x"})
    assert out["ok"] is False
    # SubmitVuln doesn't set error_class call explicitly — ensure not local jsonl
    path = tool_exec_errors_path(project)
    if path.exists():
        assert "SubmitVuln" not in path.read_text(encoding="utf-8")


def test_no_finish_tools_registered():
    assert registry.get("FinishRecon") is None
    assert registry.get("FinishAudit") is None


def test_apply_recon_done_sets_flag(tmp_env, project):
    build_file_index(project)
    _mark_all_weighted(project)
    models = tmp_env["models"]
    Session = tmp_env["Session"]
    with Session() as db:
        for fw in db.query(models.FileWeight).filter(models.FileWeight.project_id == project).all():
            if fw.weight is None:
                fw.weight = 20
        db.commit()
    assert apply_recon_done(project) is True
    with Session() as db:
        assert db.get(models.Project, project).recon_done is True


def test_maybe_mark_recon_done_logs_only_on_transition(tmp_env, project, monkeypatch):
    build_file_index(project)
    _mark_all_weighted(project)
    models = tmp_env["models"]
    Session = tmp_env["Session"]
    with Session() as db:
        for fw in db.query(models.FileWeight).filter(models.FileWeight.project_id == project).all():
            if fw.weight is None:
                fw.weight = 20
        db.commit()

    logs: list[str] = []
    monkeypatch.setattr(
        pipeline.live_log,
        "system",
        lambda pid, text, **kwargs: logs.append(text),
    )
    monkeypatch.setattr(pipeline, "_ensure_project_fingerprints_once", lambda _pid: None)
    assert pipeline._maybe_mark_recon_done(project) is True
    assert logs == ["侦察门闩已满足，系统标记 recon_done"]
    assert pipeline._maybe_mark_recon_done(project) is True
    assert logs == ["侦察门闩已满足，系统标记 recon_done"]
    assert apply_recon_done(project) is True


def test_ensure_reviewer_skips_lab_when_dynamic_off(tmp_env, project, monkeypatch):
    started: list[int] = []

    class FakeThread:
        def __init__(self, *args, **kwargs):  # noqa: ANN002, ARG002
            self._alive = False
            self.name = kwargs.get("name") or ""

        def is_alive(self) -> bool:
            return self._alive

        def start(self) -> None:
            self._alive = True
            started.append(project)

    monkeypatch.setattr(pipeline.threading, "Thread", FakeThread)
    pipeline.reset_runtime_state()
    pipeline._ensure_reviewer(project, pipeline._cancel_event(project))
    assert started == []


def test_ensure_reviewer_starts_lab_round_without_pending_vulns(tmp_env, project, monkeypatch):
    _enable_dynamic_verify(project)
    started: list[int] = []

    class FakeThread:
        def __init__(self, *args, **kwargs):  # noqa: ANN002, ARG002
            self._alive = False
            self.name = kwargs.get("name") or ""

        def is_alive(self) -> bool:
            return self._alive

        def start(self) -> None:
            self._alive = True
            started.append(project)

    monkeypatch.setattr(pipeline.threading, "Thread", FakeThread)
    pipeline.reset_runtime_state()
    pipeline._ensure_reviewer(project, pipeline._cancel_event(project))
    assert started == [project]


def test_budget_review_only_reviewer_requires_existing_queue(tmp_env, project, monkeypatch):
    _enable_dynamic_verify(project)
    models = tmp_env["models"]
    Session = tmp_env["Session"]
    started: list[int] = []

    class FakeThread:
        def __init__(self, *args, **kwargs):  # noqa: ANN002, ARG002
            self._alive = False
            self.name = kwargs.get("name") or ""

        def is_alive(self) -> bool:
            return self._alive

        def start(self) -> None:
            self._alive = True
            started.append(project)

    monkeypatch.setattr(pipeline.threading, "Thread", FakeThread)
    pipeline.reset_runtime_state()
    pipeline._budget_pause_event(project).set()
    with Session() as db:
        proj = db.get(models.Project, project)
        proj.status = "reviewing"
        proj.phase = "reviewer"
        db.commit()

    pipeline._ensure_reviewer(project, pipeline._cancel_event(project))
    assert started == []

    with Session() as db:
        db.add(
            models.Vuln(
                project_id=project,
                title="budget-review",
                vuln_type="sqli",
                status="pending_review",
            )
        )
        db.commit()
    pipeline._ensure_reviewer(project, pipeline._cancel_event(project))
    assert started == [project]


def test_ensure_reviewer_skips_when_lab_done_and_no_queue(tmp_env, project, monkeypatch):
    from app.services.lab import mark_lab_setup_finished

    mark_lab_setup_finished(project, skipped=True, notes="skip", via="test")
    started: list[int] = []

    class FakeThread:
        def __init__(self, *args, **kwargs):  # noqa: ANN002, ARG002
            self.name = kwargs.get("name") or ""

        def is_alive(self) -> bool:
            return False

        def start(self) -> None:
            started.append(project)

    monkeypatch.setattr(pipeline.threading, "Thread", FakeThread)
    pipeline.reset_runtime_state()
    pipeline._ensure_reviewer(project, pipeline._cancel_event(project))
    assert started == []


def test_reviewer_once_does_not_ask_to_build_lab(tmp_env, project, monkeypatch):
    from app.agent.loop import LoopResult
    from app.services.lab import mark_lab_setup_finished

    mark_lab_setup_finished(project, skipped=True, notes="无 docker", via="test")
    models = tmp_env["models"]
    Session = tmp_env["Session"]
    with Session() as db:
        db.add(
            models.Vuln(
                project_id=project,
                title="t",
                vuln_type="sqli",
                status="pending_review",
            )
        )
        db.commit()

    captured: dict[str, object] = {}

    class FakeLoop:
        def __init__(self, **kwargs):  # noqa: ANN003
            captured["user_prompt"] = kwargs.get("user_prompt") or ""
            captured["timeout_sec"] = kwargs.get("timeout_sec")

        def run(self) -> LoopResult:
            return LoopResult(ok=True, stop_reason="stop_when", state={"review_done": True})

    monkeypatch.setattr(pipeline, "AgentLoop", FakeLoop)
    pipeline._run_reviewer_once(project)
    prompt = str(captured["user_prompt"])
    assert "搭建可复用的 Web 靶场" not in prompt
    assert "不要再搭建 Docker 靶场" in prompt
    assert "本项目仅静态验证" in prompt
    assert '"preferred": "static_only"' in prompt
    assert captured["timeout_sec"] == settings.timeout_reviewer_static


def test_reviewer_once_injects_manual_lab_prompt(tmp_env, project, monkeypatch):
    from app.agent.loop import LoopResult

    _enable_dynamic_verify(project)
    models = tmp_env["models"]
    Session = tmp_env["Session"]
    with Session() as db:
        proj = db.get(models.Project, project)
        proj.manual_lab_prompt = "http://127.0.0.1:18080 账号 admin/admin"
        db.add(
            models.Vuln(
                project_id=project,
                title="t",
                vuln_type="sqli",
                status="pending_review",
            )
        )
        db.commit()

    captured: dict[str, object] = {}

    class FakeLoop:
        def __init__(self, **kwargs):  # noqa: ANN003
            captured["user_prompt"] = kwargs.get("user_prompt") or ""

        def run(self) -> LoopResult:
            return LoopResult(ok=True, stop_reason="stop_when", state={"review_done": True})

    monkeypatch.setattr(pipeline, "AgentLoop", FakeLoop)
    pipeline._run_reviewer_once(project)
    prompt = str(captured["user_prompt"])
    assert "优先使用用户提供的人工靶场" in prompt
    assert "http://127.0.0.1:18080 账号 admin/admin" in prompt
    assert "不要搭建或复用 Docker 靶场" not in prompt


def test_reviewer_timeout_streak_forces_static_then_resets(tmp_env, project, monkeypatch):
    from app.agent.loop import LoopResult

    _enable_dynamic_verify(project)
    models = tmp_env["models"]
    Session = tmp_env["Session"]
    with Session() as db:
        proj = db.get(models.Project, project)
        proj.manual_lab_prompt = "http://127.0.0.1:18080 账号 admin/admin"
        v = models.Vuln(
            project_id=project,
            title="t",
            vuln_type="sqli",
            status="pending_review",
        )
        db.add(v)
        db.commit()
        vid = v.id

    class TimeoutLoop:
        def __init__(self, **kwargs):  # noqa: ANN003
            pass

        def run(self) -> LoopResult:
            return LoopResult(ok=False, stop_reason="timeout", timed_out=True, state={})

    monkeypatch.setattr(pipeline, "AgentLoop", TimeoutLoop)
    pipeline._run_reviewer_once(project)
    with Session() as db:
        assert db.get(models.Vuln, vid).review_timeout_streak == 1
        assert db.get(models.Vuln, vid).status == "pending_review"

    captured: dict[str, object] = {}

    class DoneLoop:
        def __init__(self, **kwargs):  # noqa: ANN003
            captured["user_prompt"] = kwargs.get("user_prompt") or ""
            captured["system_prompt"] = kwargs.get("system_prompt") or ""

        def run(self) -> LoopResult:
            return LoopResult(ok=True, stop_reason="stop_when", state={"review_done": True})

    monkeypatch.setattr(pipeline, "AgentLoop", DoneLoop)
    pipeline._run_reviewer_once(project)
    prompt = str(captured["user_prompt"])
    system = str(captured["system_prompt"])
    assert "已连续超时 1 轮" in prompt
    assert "仅此一轮重试" in prompt
    assert "本项目仅静态验证" in prompt
    assert "consecutive_review_timeouts" in prompt
    assert "优先使用用户提供的人工靶场" not in prompt
    assert "仅静态" in system
    with Session() as db:
        assert db.get(models.Vuln, vid).review_timeout_streak == 0


def test_reviewer_timeout_retry_then_false_positive(tmp_env, project, monkeypatch):
    from app.agent.loop import LoopResult

    _enable_dynamic_verify(project)
    models = tmp_env["models"]
    Session = tmp_env["Session"]
    with Session() as db:
        v = models.Vuln(
            project_id=project,
            title="t",
            vuln_type="sqli",
            status="pending_review",
        )
        db.add(v)
        db.commit()
        vid = v.id

    class TimeoutLoop:
        def __init__(self, **kwargs):  # noqa: ANN003
            pass

        def run(self) -> LoopResult:
            return LoopResult(ok=False, stop_reason="timeout", timed_out=True, state={})

    monkeypatch.setattr(pipeline, "AgentLoop", TimeoutLoop)
    pipeline._run_reviewer_once(project)
    pipeline._run_reviewer_once(project)
    with Session() as db:
        row = db.get(models.Vuln, vid)
        assert row.status == "false_positive"
        assert row.fp_kind == "timeout"
        assert row.review_timeout_streak == 2
        assert "已重试一轮" in (row.return_reason or "")

    called = {"n": 0}

    class MustNotRun:
        def __init__(self, **kwargs):  # noqa: ANN003
            called["n"] += 1

        def run(self) -> LoopResult:
            raise AssertionError("exhausted review must not start another round")

    monkeypatch.setattr(pipeline, "AgentLoop", MustNotRun)
    pipeline._run_reviewer_once(project)
    assert called["n"] == 0


def test_reviewer_gives_up_already_exhausted_timeout_streak(tmp_env, project, monkeypatch):
    from app.agent.loop import LoopResult

    models = tmp_env["models"]
    Session = tmp_env["Session"]
    with Session() as db:
        v = models.Vuln(
            project_id=project,
            title="t",
            vuln_type="sqli",
            status="pending_review",
            review_timeout_streak=6,
        )
        db.add(v)
        db.commit()
        vid = v.id

    called = {"n": 0}

    class MustNotRun:
        def __init__(self, **kwargs):  # noqa: ANN003
            called["n"] += 1

        def run(self) -> LoopResult:
            raise AssertionError("exhausted review must not start another round")

    monkeypatch.setattr(pipeline, "AgentLoop", MustNotRun)
    pipeline._run_reviewer_once(project)
    assert called["n"] == 0
    with Session() as db:
        row = db.get(models.Vuln, vid)
        assert row.status == "false_positive"
        assert row.fp_kind == "timeout"
        assert "已重试一轮" in (row.return_reason or "")


def test_backfill_fp_kind_timeout_from_return_reason(tmp_env, project):
    from app.models import _backfill_fp_kind_timeout

    models = tmp_env["models"]
    Session = tmp_env["Session"]
    with Session() as db:
        timeout = models.Vuln(
            project_id=project,
            title="timeout",
            vuln_type="sqli",
            status="false_positive",
            return_reason="审核连续超时 2 轮（失败后已重试一轮仍未收口）",
        )
        judged = models.Vuln(
            project_id=project,
            title="judged",
            vuln_type="sqli",
            status="false_positive",
            return_reason="不是漏洞",
        )
        db.add_all([timeout, judged])
        db.commit()
        timeout_id, judged_id = timeout.id, judged.id
    _backfill_fp_kind_timeout()
    with Session() as db:
        assert db.get(models.Vuln, timeout_id).fp_kind == "timeout"
        assert db.get(models.Vuln, judged_id).fp_kind is None


def test_reviewer_non_timeout_failure_does_not_increment_streak(tmp_env, project, monkeypatch):
    from app.agent.loop import LoopResult

    models = tmp_env["models"]
    Session = tmp_env["Session"]
    with Session() as db:
        v = models.Vuln(
            project_id=project,
            title="t",
            vuln_type="sqli",
            status="pending_review",
            review_timeout_streak=1,
        )
        db.add(v)
        db.commit()
        vid = v.id

    class CancelledLoop:
        def __init__(self, **kwargs):  # noqa: ANN003
            pass

        def run(self) -> LoopResult:
            return LoopResult(ok=False, stop_reason="cancelled", cancelled=True, state={})

    monkeypatch.setattr(pipeline, "AgentLoop", CancelledLoop)
    pipeline._run_reviewer_once(project)
    with Session() as db:
        assert db.get(models.Vuln, vid).review_timeout_streak == 1


def test_reviewer_lab_note_prefers_manual_then_docker(tmp_env, project, monkeypatch):
    from app.services.lab import save_env

    models = tmp_env["models"]
    Session = tmp_env["Session"]
    save_env(
        project,
        {
            "accepted": True,
            "target_url": "http://127.0.0.1:18080",
            "status": "running",
        },
    )
    monkeypatch.setattr(pipeline, "recreate_lab", lambda pid, mode="full": {"ok": True, "via": "reuse", "target_url": "http://127.0.0.1:18080"})
    monkeypatch.setattr(pipeline, "debug_ports_for_runtime", lambda env: {"mcp": None})
    _enable_dynamic_verify(project)
    with Session() as db:
        proj = db.get(models.Project, project)
        proj.manual_lab_prompt = "http://10.0.0.8:9000"
        db.commit()
    note = pipeline._reviewer_lab_note(project)
    assert note.index("http://10.0.0.8:9000") < note.index("回退到已有 Docker 靶场")
    assert "http://127.0.0.1:18080" in note

    with Session() as db:
        proj = db.get(models.Project, project)
        proj.manual_lab_prompt = ""
        db.commit()
    fallback = pipeline._reviewer_lab_note(project)
    assert "优先使用用户提供的人工靶场" not in fallback
    assert "http://127.0.0.1:18080" in fallback


def test_next_reviewer_step_reviews_when_dynamic_off(tmp_env, project):
    from app.services.lab import lab_setup_finished

    assert lab_setup_finished(project) is False
    assert pipeline._next_reviewer_step(project, pending=1) == "review"
    assert pipeline._next_reviewer_step(project, pending=0) == "review"


def test_next_reviewer_step_skips_auto_lab_when_manual_prompt(tmp_env, project):
    from app.services.lab import lab_setup_finished, load_env

    _enable_dynamic_verify(project)
    models = tmp_env["models"]
    Session = tmp_env["Session"]
    assert lab_setup_finished(project) is False
    assert pipeline._next_reviewer_step(project, pending=1) == "lab"
    with Session() as db:
        proj = db.get(models.Project, project)
        proj.manual_lab_prompt = "http://127.0.0.1:8080"
        db.commit()
    assert pipeline._next_reviewer_step(project, pending=1) == "review"
    assert pipeline._next_reviewer_step(project, pending=0) == "review"
    assert lab_setup_finished(project) is True
    assert load_env(project)["lab_kind"] == "manual"


def test_run_reviewer_lab_skips_auto_setup_when_manual_prompt(tmp_env, project, monkeypatch):
    from app.services.lab import lab_setup_finished, load_env

    _enable_dynamic_verify(project)
    models = tmp_env["models"]
    Session = tmp_env["Session"]
    with Session() as db:
        proj = db.get(models.Project, project)
        proj.manual_lab = True
        proj.manual_lab_prompt = "http://192.168.1.8:8080"
        db.commit()

    def unexpected_loop(**kwargs):
        pytest.fail("manual lab must skip the automatic setup agent")

    monkeypatch.setattr(pipeline, "AgentLoop", unexpected_loop)
    pipeline._run_reviewer_lab(project)
    assert lab_setup_finished(project) is True
    assert load_env(project)["status"] == "skipped"


def test_run_reviewer_lab_reuses_ready_env_without_agent(tmp_env, project, monkeypatch):
    from app.services.lab import lab_setup_finished, save_env

    _enable_dynamic_verify(project)
    save_env(
        project,
        {
            "accepted": True,
            "target_url": "http://127.0.0.1:18080",
            "status": "running",
            "container_name": f"vulnhunter-{project}",
        },
    )
    monkeypatch.setattr(pipeline, "recreate_lab", lambda pid, mode="full": {"ok": True, "via": "reuse"})
    called = {"loop": 0}

    class BoomLoop:
        def __init__(self, **kwargs):  # noqa: ANN003, ARG002
            called["loop"] += 1

        def run(self):  # noqa: ANN204
            raise AssertionError("lab round should reuse env without AgentLoop")

    monkeypatch.setattr(pipeline, "AgentLoop", BoomLoop)
    pipeline._run_reviewer_lab(project)
    assert called["loop"] == 0
    assert lab_setup_finished(project) is True


def test_run_reviewer_lab_skips_reuse_when_rebuild_requested(tmp_env, project, monkeypatch):
    from app.agent.loop import LoopResult
    from app.services.lab import lab_setup_finished, save_env

    _enable_dynamic_verify(project)
    save_env(
        project,
        {
            "accepted": True,
            "target_url": "http://127.0.0.1:18080",
            "status": "running",
            "container_name": f"vulnhunter-{project}",
            "lab_rebuild_requested": True,
            "setup_finished": False,
        },
    )
    reused = {"start": 0}

    def fake_recreate(pid, mode="full"):  # noqa: ARG001
        reused["start"] += 1
        return {"ok": True, "via": "reuse"}

    monkeypatch.setattr(pipeline, "recreate_lab", fake_recreate)
    called = {"loop": 0}

    class FakeLoop:
        def __init__(self, **kwargs):  # noqa: ANN003, ARG002
            called["loop"] += 1

        def run(self) -> LoopResult:
            return LoopResult(ok=False, cancelled=True, stop_reason="cancelled")

    monkeypatch.setattr(pipeline, "AgentLoop", FakeLoop)
    monkeypatch.setattr(pipeline, "resolve_llm", lambda role, **kwargs: object())
    pipeline._run_reviewer_lab(project)
    assert reused["start"] == 0
    assert called["loop"] == 1
    assert lab_setup_finished(project) is False


def test_next_reviewer_step_is_lab_after_rebuild_request(tmp_env, project):
    from app.services.lab import invalidate_lab_for_rebuild, save_env

    _enable_dynamic_verify(project)
    save_env(
        project,
        {
            "setup_finished": True,
            "accepted": True,
            "target_url": "http://127.0.0.1:18080",
            "status": "running",
        },
    )
    invalidate_lab_for_rebuild(project, "/portal 404")
    assert pipeline._next_reviewer_step(project, pending=1) == "lab"


def test_lab_rebuild_prompt_doc_and_hint(tmp_env, project):
    from app.services.lab import invalidate_lab_for_rebuild, save_env

    save_env(
        project,
        {
            "setup_finished": True,
            "accepted": True,
            "target_url": "http://127.0.0.1:18080",
            "status": "running",
        },
    )
    invalidate_lab_for_rebuild(project, "数据库 sidecar 已退出")
    assert pipeline._lab_initial_prompt_doc(project) == "reviewer-lab-rebuild.md"
    hint = pipeline._lab_retry_hint_block(project)
    assert "Reviewer 交回搭建" in hint
    assert "数据库 sidecar 已退出" in hint
    assert "docker start" in hint


def test_reviewer_once_appends_dynamic_followup_without_interrupt(tmp_env, project, monkeypatch):
    from app.agent.checkpoint import LoopCheckpoint, save_checkpoint
    from app.agent.loop import INTERRUPT_RESUME, LoopResult
    from app.services.lab import mark_lab_setup_finished

    _enable_dynamic_verify(project)
    mark_lab_setup_finished(project, skipped=True, notes="skip", via="test")
    models = tmp_env["models"]
    Session = tmp_env["Session"]
    with Session() as db:
        vuln = models.Vuln(
            project_id=project,
            title="static sqli",
            vuln_type="sqli",
            status="static_only",
            evidence_level="static_only",
        )
        db.add(vuln)
        db.commit()
        db.refresh(vuln)
        vid = vuln.id

    run_id = pipeline._new_phase_run(project, "reviewer", "reviewer", vuln_id=vid)
    save_checkpoint(
        LoopCheckpoint(
            project_id=project,
            phase_run_id=run_id,
            role="reviewer",
            phase="reviewer",
            system_prompt="旧静态 system",
            user_prompt="请审核漏洞",
            messages=[
                {"role": "system", "content": "旧静态 system"},
                {"role": "user", "content": "请审核漏洞"},
                {"role": "assistant", "content": "静态结论：可利用。"},
            ],
            state={"dynamic_followup": True, "dynamic_followup_prompted": False, "review_done": True},
            vuln_id=vid,
        )
    )
    captured: dict[str, object] = {}

    class FakeLoop:
        def __init__(self, cp, **kwargs):  # noqa: ANN003
            captured["resumed"] = kwargs.get("resumed")
            captured["messages"] = list(cp.messages)
            captured["system"] = cp.system_prompt
            self.state = dict(cp.state)

        def run(self) -> LoopResult:
            return LoopResult(ok=True, stop_reason="stop_when", state={"review_done": True})

    monkeypatch.setattr(pipeline, "_loop_from_checkpoint", lambda cp, **kwargs: FakeLoop(cp, **kwargs))
    pipeline._run_reviewer_once(project)
    assert captured["resumed"] is False
    messages = captured["messages"]
    assert isinstance(messages, list)
    last = messages[-1]
    assert last["role"] == "user"
    assert "追加动态验证" in last["content"]
    assert "静态结论" in last["content"] or "static_only" in last["content"]
    assert "静态结论：可利用" in "\n".join(str(m.get("content") or "") for m in messages)
    assert INTERRUPT_RESUME not in last["content"]
    assert "仅静态" not in str(captured["system"] or "")
    assert "动态验证阶梯" in str(captured["system"] or "")


def test_prepare_lab_for_review_hands_off_to_lab_when_start_fails(tmp_env, project, monkeypatch):
    from app.services.lab import handoff_lab_for_repair, lab_setup_finished, load_env, mark_lab_setup_finished, save_env

    _enable_dynamic_verify(project)
    save_env(
        project,
        {
            "accepted": True,
            "target_url": "http://127.0.0.1:18080",
            "status": "exited",
            "container_name": f"vulnhunter-{project}",
            "image": "demo:lab",
            "lab_ever_ready": True,
        },
    )
    mark_lab_setup_finished(project, via="test")
    monkeypatch.setattr(
        pipeline,
        "recreate_lab",
        lambda pid, mode="full": {
            "ok": False,
            "error": "port busy",
            "error_class": "start_failed",
            "need_agent": True,
        },
    )
    monkeypatch.setattr(pipeline, "handoff_lab_for_repair", handoff_lab_for_repair)
    monkeypatch.setattr(pipeline, "docker_available", lambda: True)
    assert pipeline._prepare_lab_for_review(project) == "static"
    assert lab_setup_finished(project) is False
    assert "port busy" in str(load_env(project).get("retry_user_message") or "")
    assert pipeline._next_reviewer_step(project, pending=1) == "lab"


def test_prepare_lab_for_review_quick_static_without_docker_lab(tmp_env, project):
    from app.services.lab import mark_lab_setup_finished

    _enable_dynamic_verify(project)
    mark_lab_setup_finished(project, skipped=True, notes="无 docker", via="test")
    assert pipeline._prepare_lab_for_review(project) == "static"
    assert pipeline._next_reviewer_step(project, pending=1) == "review"


def test_reviewer_round_verify_force_static_after_bringup_failed(tmp_env, project):
    from app.services.lab import mark_lab_bring_up_failed

    _enable_dynamic_verify(project)
    mark_lab_bring_up_failed(project, reason="compose up failed", via="test")
    lab_note, debug_plan, system, force_static = pipeline._reviewer_round_verify(project, timeout_streak=0)
    assert force_static is True
    assert debug_plan["reason"] == "lab_bring_up_failed"
    assert "强制仅静态" in lab_note
    assert "compose up failed" in lab_note
    assert "仅静态" in system


def test_reviewer_force_static_prompt_requires_static_only_close(tmp_env, project):
    _enable_dynamic_verify(project)
    lab_note, debug_plan, system, force_static = pipeline._reviewer_round_verify(
        project, timeout_streak=1
    )
    assert force_static is True
    assert debug_plan["reason"] == "consecutive_review_timeouts"
    assert "立刻 ConfirmVuln(evidence_level=static_only)" in lab_note
    assert "不要用 static_only 跳过" not in lab_note
    assert "必须 `evidence_level=static_only`" in system or "evidence_level=static_only" in system
    gate = pipeline._reviewer_verify_gate(force_static=True, mode="lab")
    assert "必须 evidence_level=static_only" in gate
    assert "不要用 static_only 跳过" not in gate
    rendered = pipeline._initial_prompt(
        "reviewer.md",
        vuln_id=1,
        payload="{}",
        lab_note=lab_note,
        debug_plan="{}",
        verify_gate=gate,
    )
    assert "必须 evidence_level=static_only" in rendered
    assert "不要用 static_only 跳过" not in rendered
    lab_gate = pipeline._reviewer_verify_gate(force_static=False, mode="lab")
    assert "不要用 static_only 跳过" in lab_gate
    assert "才用 debug MCP 动态调试" in lab_gate


def test_recover_hydrates_pause_flags(tmp_env, monkeypatch):
    from app.models import Project, SessionLocal

    monkeypatch.setattr(pipeline, "start_audit", lambda *_a, **_k: None)
    monkeypatch.setattr(pipeline, "start_ingest_and_audit", lambda *_a, **_k: None)
    with SessionLocal() as db:
        row = Project(name="paused-restart", source_type="zip", status="paused")
        db.add(row)
        db.commit()
        db.refresh(row)
        pid = row.id
    assert pipeline.is_project_paused(pid) is False
    pipeline.recover_inflight_projects()
    assert pipeline.is_project_paused(pid) is True
