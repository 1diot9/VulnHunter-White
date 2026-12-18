"""Project max_llm_spend_usd budget: create/patch, auto-pause, resume gate."""

from __future__ import annotations

import io
import json
import zipfile

import pytest
from fastapi.testclient import TestClient

from app.services.llm_pricing import usage_cost_usd
from app.services.spend_budget import (
    MAX_LLM_SPEND_CAP_USD,
    maybe_pause_for_spend_budget,
    parse_max_llm_spend_usd,
    spend_budget_block_reason,
    spend_budget_status,
)


def test_parse_max_llm_spend_usd():
    assert parse_max_llm_spend_usd(None) == 0
    assert parse_max_llm_spend_usd("") == 0
    assert parse_max_llm_spend_usd("  ") == 0
    assert parse_max_llm_spend_usd(0) == 0
    assert parse_max_llm_spend_usd("10.5") == 10.5
    assert parse_max_llm_spend_usd(50) == 50
    with pytest.raises(ValueError):
        parse_max_llm_spend_usd(-1)
    with pytest.raises(ValueError):
        parse_max_llm_spend_usd("nope")
    with pytest.raises(ValueError):
        parse_max_llm_spend_usd(True)
    with pytest.raises(ValueError):
        parse_max_llm_spend_usd(MAX_LLM_SPEND_CAP_USD + 1)


def test_usage_cost_usd_cached_split():
    prices = {
        "m": {
            "input_per_million": 2.0,
            "output_per_million": 6.0,
            "cache_per_million": 0.5,
        }
    }
    # 1000 input, 400 cached -> 600 uncached * 2 + 400 * 0.5 + 200 out * 6, per 1M
    cost = usage_cost_usd(1000, 200, 400, model="m", prices=prices)
    expected = (600 * 2.0 + 400 * 0.5 + 200 * 6.0) / 1_000_000
    assert abs(cost - expected) < 1e-12


def test_create_github_max_llm_spend(tmp_env, monkeypatch):
    from app.main import app

    monkeypatch.setattr("app.api.projects.start_ingest_and_audit", lambda *a, **k: None)
    with TestClient(app) as client:
        created = client.post(
            "/api/projects",
            json={
                "source_type": "github",
                "source_url": "https://github.com/owner/budget",
                "max_llm_spend_usd": 25.5,
                "continue_review_on_budget_exhausted": True,
            },
        )
        assert created.status_code == 200
        assert created.json()["max_llm_spend_usd"] == 25.5
        assert created.json()["continue_review_on_budget_exhausted"] is True
        pid = created.json()["id"]
        shown = client.get(f"/api/projects/{pid}").json()
        assert shown["max_llm_spend_usd"] == 25.5
        cleared = client.patch(
            f"/api/projects/{pid}",
            json={"max_llm_spend_usd": 0, "continue_review_on_budget_exhausted": False},
        )
        assert cleared.status_code == 200
        assert cleared.json()["max_llm_spend_usd"] == 0
        assert cleared.json()["continue_review_on_budget_exhausted"] is False
        raised = client.patch(f"/api/projects/{pid}", json={"max_llm_spend_usd": 100})
        assert raised.status_code == 200
        assert raised.json()["max_llm_spend_usd"] == 100
        bad = client.post(
            "/api/projects",
            json={
                "source_type": "github",
                "source_url": "https://github.com/owner/neg",
                "max_llm_spend_usd": -1,
            },
        )
        assert bad.status_code == 422


def test_create_zip_max_llm_spend(tmp_env, monkeypatch):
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
                "max_llm_spend_usd": "20",
                "continue_review_on_budget_exhausted": "true",
            },
        )
        assert created.status_code == 200
        assert created.json()["max_llm_spend_usd"] == 20
        assert created.json()["continue_review_on_budget_exhausted"] is True


def test_spend_budget_auto_pause_and_resume_gate(tmp_env, project, monkeypatch):
    from app.main import app
    from app.models import AppSettings, Project, SessionLocal, TokenUsage

    monkeypatch.setattr("app.services.pipeline.start_audit", lambda pid: None)
    prices = {
        "gpt-test": {
            "input_per_million": 1_000_000.0,
            "output_per_million": 0.0,
            "cache_per_million": 0.0,
        }
    }
    with SessionLocal() as db:
        row = db.query(AppSettings).first()
        if row is None:
            row = AppSettings()
            db.add(row)
        row.llm_model_prices = __import__("json").dumps(prices)
        p = db.get(Project, project)
        p.max_llm_spend_usd = 1.0
        p.status = "auditing"
        db.add(
            TokenUsage(
                project_id=project,
                phase="worker",
                role="worker",
                model="gpt-test",
                tokens_input=1,
                tokens_output=0,
                tokens_cached=0,
                tokens_total=1,
            )
        )
        db.commit()

    over, used, limit = spend_budget_status(project)
    assert over is True
    assert used >= 1.0
    assert limit == 1.0
    assert maybe_pause_for_spend_budget(project) is True
    with SessionLocal() as db:
        p = db.get(Project, project)
        assert p.status == "paused"
    from app.services import pipeline

    assert pipeline.get_phase_states(project)["project_paused"] is True
    reason = spend_budget_block_reason(project)
    assert reason is not None
    assert "费用上限" in reason

    with TestClient(app) as client:
        blocked = client.post(f"/api/projects/{project}/resume")
        assert blocked.status_code == 400
        assert "费用上限" in blocked.json()["detail"]
        raised = client.patch(f"/api/projects/{project}", json={"max_llm_spend_usd": 5})
        assert raised.status_code == 200
        assert raised.json()["max_llm_spend_usd"] == 5
        resumed = client.post(f"/api/projects/{project}/resume")
        assert resumed.status_code == 200
        assert resumed.json()["ok"] is True

    with SessionLocal() as db:
        p = db.get(Project, project)
        assert p.status != "paused"


def test_spend_budget_unlimited_does_not_pause(tmp_env, project):
    from app.models import SessionLocal, TokenUsage

    with SessionLocal() as db:
        db.add(
            TokenUsage(
                project_id=project,
                phase="recon",
                role="recon",
                model="m",
                tokens_input=9_000,
                tokens_output=1_000,
                tokens_cached=0,
                tokens_total=10_000,
            )
        )
        db.commit()
    over, used, limit = spend_budget_status(project)
    assert over is False
    assert limit == 0
    assert maybe_pause_for_spend_budget(project) is False
    assert spend_budget_block_reason(project) is None


def test_lowering_cap_pauses_running_project(tmp_env, project, monkeypatch):
    from app.main import app
    from app.models import AppSettings, Project, SessionLocal, TokenUsage

    monkeypatch.setattr("app.services.pipeline.start_audit", lambda pid: None)
    prices = {
        "gpt-test": {
            "input_per_million": 600_000.0,
            "output_per_million": 0.0,
            "cache_per_million": 0.0,
        }
    }
    with SessionLocal() as db:
        row = db.query(AppSettings).first()
        if row is None:
            row = AppSettings()
            db.add(row)
        row.llm_model_prices = __import__("json").dumps(prices)
        p = db.get(Project, project)
        p.status = "auditing"
        db.add(
            TokenUsage(
                project_id=project,
                phase="worker",
                role="worker",
                model="gpt-test",
                tokens_input=1,
                tokens_output=0,
                tokens_cached=0,
                tokens_total=1,
            )
        )
        db.commit()
    with TestClient(app) as client:
        out = client.patch(f"/api/projects/{project}", json={"max_llm_spend_usd": 0.6})
        assert out.status_code == 200
        assert out.json()["status"] == "paused"
        assert out.json()["max_llm_spend_usd"] == 0.6


def _configure_spend_budget(
    project: int,
    *,
    continue_review: bool,
    vuln_statuses: tuple[str, ...] = (),
    status: str = "auditing",
) -> None:
    from app.models import AppSettings, Project, SessionLocal, TokenUsage, Vuln

    prices = {
        "gpt-test": {
            "input_per_million": 1_000_000.0,
            "output_per_million": 0.0,
            "cache_per_million": 0.0,
        }
    }
    with SessionLocal() as db:
        row = db.query(AppSettings).first()
        if row is None:
            row = AppSettings()
            db.add(row)
        row.llm_model_prices = json.dumps(prices)
        proj = db.get(Project, project)
        proj.max_llm_spend_usd = 1.0
        proj.continue_review_on_budget_exhausted = continue_review
        proj.status = status
        proj.phase = "reviewer" if status == "reviewing" else "worker"
        db.add(
            TokenUsage(
                project_id=project,
                phase="worker",
                role="worker",
                model="gpt-test",
                tokens_input=1,
                tokens_output=0,
                tokens_cached=0,
                tokens_total=1,
            )
        )
        for vuln_status in vuln_statuses:
            db.add(
                Vuln(
                    project_id=project,
                    title=f"budget-{vuln_status}",
                    vuln_type="sqli",
                    status=vuln_status,
                )
            )
        db.commit()


def test_spend_budget_review_only_allows_reviewer_and_fix(tmp_env, project):
    from app.services import pipeline

    _configure_spend_budget(
        project,
        continue_review=True,
        vuln_statuses=("pending_review",),
    )
    worker_pause = pipeline._combined_pause(project, "worker")
    fix_pause = pipeline._combined_pause(project, "fix")
    assert worker_pause.is_set() is False
    assert maybe_pause_for_spend_budget(project, role="worker") is True
    assert worker_pause.is_set() is True
    assert fix_pause.is_set() is False
    states = pipeline.get_phase_states(project)
    assert states["project_paused"] is False
    assert states["phases"]["reviewer"]["paused"] is False
    for phase in ("recon", "code_intel", "worker", "verifier", "attack_chain", "vuln_dedup"):
        assert states["phases"][phase]["paused"] is True
    assert pipeline._phase_is_paused(project, "fix") is False
    assert pipeline._combined_pause(project, "fix").is_set() is False
    assert pipeline._combined_pause(project, "worker").is_set() is True
    assert maybe_pause_for_spend_budget(project, role="reviewer") is False
    assert maybe_pause_for_spend_budget(project, role="fix") is False


def test_spend_budget_review_only_drains_returned_and_fixing(tmp_env, project):
    from app.models import SessionLocal, Vuln
    from app.services import pipeline

    _configure_spend_budget(
        project,
        continue_review=True,
        vuln_statuses=("returned", "fixing"),
    )
    assert maybe_pause_for_spend_budget(project, role="worker") is True
    assert pipeline.review_queue_count(project) == 2
    pipeline._refresh_project_after_reviewer(project)
    assert pipeline.get_phase_states(project)["project_paused"] is False

    with SessionLocal() as db:
        for vuln in db.query(Vuln).filter(Vuln.project_id == project).all():
            vuln.status = "confirmed"
        db.commit()
    pipeline._refresh_project_after_reviewer(project)
    assert pipeline.get_phase_states(project)["project_paused"] is True
    with SessionLocal() as db:
        from app.models import Project

        assert db.get(Project, project).status == "paused"


def test_spend_budget_review_only_empty_queue_pauses_immediately(tmp_env, project):
    from app.services import pipeline

    _configure_spend_budget(project, continue_review=True)
    assert maybe_pause_for_spend_budget(project, role="reviewer") is True
    assert pipeline.get_phase_states(project)["project_paused"] is True


def test_spend_budget_review_only_user_pause_wins(tmp_env, project):
    from app.services import pipeline

    _configure_spend_budget(
        project,
        continue_review=True,
        vuln_statuses=("pending_review",),
    )
    assert maybe_pause_for_spend_budget(project, role="worker") is True
    pipeline.request_pause(project, reason="用户暂停")
    states = pipeline.get_phase_states(project)
    assert states["project_paused"] is True
    assert states["phases"]["reviewer"]["paused"] is True


def test_spend_budget_review_only_cap_raise_restores_other_phases(tmp_env, project, monkeypatch):
    from app.main import app
    from app.services import pipeline

    monkeypatch.setattr("app.services.pipeline.start_audit", lambda pid: None)
    _configure_spend_budget(
        project,
        continue_review=True,
        vuln_statuses=("pending_review",),
    )
    assert maybe_pause_for_spend_budget(project, role="worker") is True
    with TestClient(app) as client:
        out = client.patch(f"/api/projects/{project}", json={"max_llm_spend_usd": 5})
        assert out.status_code == 200
    states = pipeline.get_phase_states(project)
    assert states["project_paused"] is False
    assert states["phases"]["worker"]["paused"] is False
    assert states["phases"]["reviewer"]["paused"] is False


def test_spend_budget_review_only_resume_api(tmp_env, project, monkeypatch):
    from app.main import app
    from app.services import pipeline

    monkeypatch.setattr("app.services.pipeline.start_audit", lambda pid: None)
    _configure_spend_budget(
        project,
        continue_review=True,
        vuln_statuses=("pending_review",),
        status="paused",
    )
    pipeline.request_pause(project, reason="预算暂停")
    with TestClient(app) as client:
        resumed = client.post(f"/api/projects/{project}/resume")
        assert resumed.status_code == 200
    from app.models import Project, SessionLocal

    with SessionLocal() as db:
        assert db.get(Project, project).status == "reviewing"
    states = pipeline.get_phase_states(project)
    assert states["project_paused"] is False
    assert states["phases"]["worker"]["paused"] is True
    assert states["phases"]["reviewer"]["paused"] is False


def test_spend_budget_review_only_resume_without_queue_stays_blocked(tmp_env, project, monkeypatch):
    from app.main import app
    from app.services import pipeline

    monkeypatch.setattr("app.services.pipeline.start_audit", lambda pid: None)
    _configure_spend_budget(project, continue_review=True, status="paused")
    pipeline.request_pause(project, reason="预算暂停")
    with TestClient(app) as client:
        resumed = client.post(f"/api/projects/{project}/resume")
        assert resumed.status_code == 400
        assert "费用上限" in resumed.json()["detail"]