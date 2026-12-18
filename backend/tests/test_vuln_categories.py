from __future__ import annotations

import io
import json
import zipfile

import pytest
from fastapi.testclient import TestClient

from app.tools import ToolContext, registry
from app.vuln_categories import (
    CATEGORY_BACKEND,
    CATEGORY_FRONTEND,
    load_vuln_categories,
    parse_create_vuln_categories,
    parse_vuln_categories,
    prompt_section,
    round_note,
    self_registerable_decides_category,
    unconstrained_goal_category,
    vuln_categories_label,
    vuln_category_block_reason,
    vuln_category_of,
)

_SUBMIT = {
    "title": "越权读取配置",
    "vuln_type": "sqli",
    "cwe": "CWE-89",
    "file_path": "app/Main.java",
    "line_no": 1,
    "source_sink": "login -> query",
    "auth_premise": "需普通账号",
    "http_request": "GET /login?id=1 HTTP/1.1\nHost: x\n",
    "poc_code": "print('poc')\n",
    "expected_evidence": "error based",
    "config_premise": "default",
}
_FRONTEND_CVSS = {
    "cvss_vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N",
    "cvss4_vector": "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:N/VA:N/SC:N/SI:N/SA:N",
}
_USER_CVSS = {
    "cvss_vector": "CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:N/A:N",
    "cvss4_vector": "CVSS:4.0/AV:N/AC:L/AT:N/PR:L/UI:N/VC:H/VI:N/VA:N/SC:N/SI:N/SA:N",
}
_ADMIN_CVSS = {
    "cvss_vector": "CVSS:3.1/AV:N/AC:L/PR:H/UI:N/S:U/C:H/I:N/A:N",
    "cvss4_vector": "CVSS:4.0/AV:N/AC:L/AT:N/PR:H/UI:N/VC:H/VI:N/VA:N/SC:N/SI:N/SA:N",
}
_TIER = {"submission_tier": "cve_candidate", "submission_reason": "可读敏感数据，有 CVE 价值"}


def _ctx(project_id: int, role: str) -> ToolContext:
    return ToolContext(project_id=project_id, role=role, phase=role)


def _set_categories(project: int, categories, **overrides) -> None:
    from app.models import Project, SessionLocal

    with SessionLocal() as db:
        proj = db.get(Project, project)
        proj.vuln_categories = json.dumps(categories)
        for key, value in overrides.items():
            setattr(proj, key, value)
        db.commit()


def _submit(project: int, role: str = "worker") -> int:
    submitted = registry.dispatch(_ctx(project, role), "SubmitVuln", _SUBMIT)
    assert submitted["ok"] is True, submitted
    return submitted["vuln_id"]


def _confirm(project: int, vuln_id: int, **extra):
    return registry.dispatch(
        _ctx(project, "reviewer"), "ConfirmVuln", {"vuln_id": vuln_id, **extra}
    )


def test_parse_vuln_categories_accepts_aliases_and_rejects_invalid():
    assert parse_vuln_categories(None) == [CATEGORY_FRONTEND, CATEGORY_BACKEND]
    assert parse_vuln_categories("") == [CATEGORY_FRONTEND, CATEGORY_BACKEND]
    assert parse_vuln_categories(["后台漏洞", "frontend"]) == [CATEGORY_FRONTEND, CATEGORY_BACKEND]
    assert parse_vuln_categories('["backend"]') == [CATEGORY_BACKEND]
    assert parse_vuln_categories("前台") == [CATEGORY_FRONTEND]
    assert parse_create_vuln_categories(None) == [CATEGORY_FRONTEND]
    assert parse_create_vuln_categories("") == [CATEGORY_FRONTEND]
    assert parse_create_vuln_categories([CATEGORY_FRONTEND, CATEGORY_BACKEND]) == [
        CATEGORY_FRONTEND,
        CATEGORY_BACKEND,
    ]
    with pytest.raises(ValueError, match="必须选择前台"):
        parse_create_vuln_categories([CATEGORY_BACKEND])
    with pytest.raises(ValueError, match="至少选择"):
        parse_vuln_categories([])
    with pytest.raises(ValueError, match="漏洞类别无效"):
        parse_vuln_categories(["root"])
    with pytest.raises(ValueError, match="漏洞类别无效"):
        parse_vuln_categories({"frontend": True})
    # Legacy / unreadable stored values mean "both".
    assert load_vuln_categories(None) == [CATEGORY_FRONTEND, CATEGORY_BACKEND]
    assert load_vuln_categories("not json") == [CATEGORY_FRONTEND, CATEGORY_BACKEND]
    assert vuln_categories_label([CATEGORY_BACKEND]) == "后台漏洞"


def test_vuln_category_mapping_and_block_reason():
    assert vuln_category_of("frontend") == CATEGORY_FRONTEND
    assert vuln_category_of("backend", "admin", True) == CATEGORY_BACKEND
    assert vuln_category_of("backend", "user", False) == CATEGORY_BACKEND
    assert vuln_category_of("backend", "user") == CATEGORY_BACKEND
    # Open self-registration: anyone can get the account, so it counts as frontend.
    assert vuln_category_of("backend", "user", True) == CATEGORY_FRONTEND
    assert vuln_category_of(None) is None

    both = [CATEGORY_FRONTEND, CATEGORY_BACKEND]
    assert vuln_category_block_reason(both, "backend", "user") is None
    assert vuln_category_block_reason([CATEGORY_FRONTEND], "frontend") is None
    blocked = vuln_category_block_reason([CATEGORY_FRONTEND], "backend", "user", self_registerable=False)
    assert blocked and "不收录后台漏洞" in blocked and "MarkFalsePositive" in blocked
    assert (
        vuln_category_block_reason([CATEGORY_FRONTEND], "backend", "user", self_registerable=True)
        is None
    )
    assert "不收录前台漏洞" in vuln_category_block_reason([CATEGORY_BACKEND], "frontend")

    assert self_registerable_decides_category([CATEGORY_FRONTEND], "backend", "user") is True
    assert self_registerable_decides_category(both, "backend", "user") is False
    assert self_registerable_decides_category([CATEGORY_FRONTEND], "backend", "admin") is False
    assert self_registerable_decides_category([CATEGORY_FRONTEND], "frontend") is False


def test_prompt_sections_only_when_a_category_is_excluded():
    assert prompt_section(None) == ""
    assert prompt_section([CATEGORY_FRONTEND, CATEGORY_BACKEND], role="reviewer") == ""
    assert round_note(None) == ""

    worker = prompt_section([CATEGORY_FRONTEND])
    assert "当前选择的漏洞类别" in worker
    assert "本项目只挖前台漏洞" in worker
    assert "视同**前台漏洞**" in worker
    assert "认证绕过 + 后台漏洞利用的完整链也算前台漏洞" in worker

    backend = prompt_section([CATEGORY_BACKEND], role="worker")
    assert "本项目只挖后台漏洞" in backend

    unconstrained = prompt_section([CATEGORY_BACKEND], role="unconstrained")
    assert "目标须默认配置可达且有实际危害" in unconstrained
    assert "优先考虑后台 RCE" in unconstrained
    assert "其他需要有效账号才可利用" in unconstrained
    assert "默认配置可达且能造成实际危害的高危后台漏洞" in unconstrained
    assert "RCE 不是意图提出或事实产出的限制" in unconstrained
    assert "rce_effect=true 且 attack_surface=backend" in unconstrained
    frontend_unconstrained = prompt_section([CATEGORY_FRONTEND], role="unconstrained")
    assert "目标须默认配置可达且有实际危害" in frontend_unconstrained
    assert "优先考虑前台 RCE" in frontend_unconstrained
    assert "其他无需认证即可匿名利用" in frontend_unconstrained
    assert "RCE 不是意图提出或事实产出的限制" in frontend_unconstrained

    reviewer = prompt_section([CATEGORY_BACKEND], role="reviewer")
    assert "self_registerable=true|false" in reviewer
    assert "认证绕过 + 后台漏洞利用的完整链按前台处理" in reviewer
    assert "MarkFalsePositive" in reviewer

    assert "本项目选择的漏洞类别" in round_note([CATEGORY_FRONTEND])
    assert "认证绕过 + 后台利用的完整链也算前台" in round_note([CATEGORY_FRONTEND])
    assert "只收录前台漏洞" in round_note([CATEGORY_FRONTEND], role="reviewer")
    assert "只收录后台漏洞" in round_note([CATEGORY_BACKEND])


def test_category_api_create_update_and_list(tmp_env, monkeypatch):
    from app.main import app

    monkeypatch.setattr("app.api.projects.start_ingest_and_audit", lambda *a, **k: None)
    with TestClient(app) as client:
        created = client.post(
            "/api/projects",
            json={
                "source_url": "https://github.com/example/project",
                "vuln_categories": [CATEGORY_FRONTEND, CATEGORY_BACKEND],
            },
        )
        assert created.status_code == 200, created.text
        body = created.json()
        assert body["vuln_categories"] == [CATEGORY_FRONTEND, CATEGORY_BACKEND]
        project_id = body["id"]

        defaulted = client.post("/api/projects", json={"source_url": "https://github.com/example/default"})
        assert defaulted.status_code == 200, defaulted.text
        assert defaulted.json()["vuln_categories"] == [CATEGORY_FRONTEND]

        assert client.post(
            "/api/projects", json={"source_url": "https://github.com/example/backend-only", "vuln_categories": [CATEGORY_BACKEND]}
        ).status_code == 400
        assert client.post(
            "/api/projects", json={"source_url": "https://github.com/example/bad", "vuln_categories": ["root"]}
        ).status_code == 400
        assert client.post(
            "/api/projects", json={"source_url": "https://github.com/example/empty", "vuln_categories": []}
        ).status_code == 400

        listed = client.get("/api/projects").json()
        by_id = {item["id"]: item for item in listed["items"]}
        assert by_id[project_id]["vuln_categories"] == [CATEGORY_FRONTEND, CATEGORY_BACKEND]
        assert by_id[defaulted.json()["id"]]["vuln_categories"] == [CATEGORY_FRONTEND]

        ok = client.patch(f"/api/projects/{project_id}", json={"vuln_categories": ["前台"]})
        assert ok.status_code == 200, ok.text
        assert ok.json()["vuln_categories"] == [CATEGORY_FRONTEND]
        assert ok.json()["status"] == "pending"
        assert client.patch(f"/api/projects/{project_id}", json={"vuln_categories": []}).status_code == 400
        assert client.patch(
            f"/api/projects/{project_id}", json={"vuln_categories": [CATEGORY_BACKEND]}
        ).status_code == 400


def test_category_zip_upload_and_prompts(tmp_env, project, monkeypatch):
    from app.main import app
    from app.services import pipeline
    from app.vuln_categories import selected_vuln_categories

    monkeypatch.setattr("app.api.projects.start_ingest_and_audit", lambda *a, **k: None)
    # Legacy row: NULL means both, so no category section is injected anywhere.
    assert "漏洞类别" not in pipeline._phase_system_prompt(project, "worker.md")
    assert "漏洞类别" not in pipeline._prompt_with_summary("worker", project, "任务")

    data = io.BytesIO()
    with zipfile.ZipFile(data, "w") as archive:
        archive.writestr("a.txt", "x")
    with TestClient(app) as client:
        response = client.post(
            "/api/projects/upload",
            files={"file": ("src.zip", data.getvalue(), "application/zip")},
            data={"vuln_categories": json.dumps([CATEGORY_FRONTEND])},
        )
        assert response.status_code == 200, response.text
        uploaded = response.json()
        defaulted = client.post(
            "/api/projects/upload",
            files={"file": ("default.zip", data.getvalue(), "application/zip")},
        )
        assert defaulted.status_code == 200, defaulted.text
        assert defaulted.json()["vuln_categories"] == [CATEGORY_FRONTEND]
        rejected = client.post(
            "/api/projects/upload",
            files={"file": ("backend.zip", data.getvalue(), "application/zip")},
            data={"vuln_categories": json.dumps([CATEGORY_BACKEND])},
        )
        assert rejected.status_code == 400, rejected.text
    assert uploaded["vuln_categories"] == [CATEGORY_FRONTEND]
    with_test = uploaded["id"]

    assert "当前选择的漏洞类别" in pipeline._phase_system_prompt(with_test, "worker.md")
    assert "当前选择的漏洞类别" in pipeline._phase_system_prompt(with_test, "fast_worker.md")
    assert "当前选择的漏洞类别" in pipeline._phase_system_prompt(with_test, "reviewer.md")
    assert "self_registerable" in pipeline._phase_system_prompt(with_test, "reviewer.md")
    # Verifier / attack chain / dedup do not decide scope.
    assert "当前选择的漏洞类别" not in pipeline._phase_system_prompt(with_test, "verifier.md")
    assert "当前选择的漏洞类别" not in pipeline._phase_system_prompt(with_test, "attack_chain.md")
    for phase in ("worker", "fast-worker", "bypass-worker", "unconstrained-worker", "reviewer"):
        assert "本项目选择的漏洞类别" in pipeline._prompt_with_summary(phase, with_test, "任务")
    assert "本项目选择的漏洞类别" not in pipeline._prompt_with_summary("reviewer", project, "审核")

    _set_categories(project, [CATEGORY_BACKEND], unconstrained_enabled=True)
    backend_system = pipeline._phase_system_prompt(project, "worker-unconstrained.md")
    assert "优先考虑后台 RCE" in backend_system
    assert "目标须默认配置可达且有实际危害" in backend_system
    from app.models import Project, SessionLocal

    with SessionLocal() as db:
        assert selected_vuln_categories(db.get(Project, project)) == [CATEGORY_BACKEND]
    assert unconstrained_goal_category(["backend"]) == CATEGORY_BACKEND
    assert unconstrained_goal_category(["frontend", "backend"]) == CATEGORY_FRONTEND


def test_confirm_blocked_outside_selected_categories(tmp_env, project):
    from app.models import SessionLocal, Vuln

    _set_categories(project, [CATEGORY_FRONTEND])
    vuln_id = _submit(project)

    missing = _confirm(
        project, vuln_id, evidence_level="static_only", attack_surface="backend",
        required_account="user", **_USER_CVSS, **_TIER,
    )
    assert missing["ok"] is False
    assert "self_registerable" in missing["error"]

    backend = _confirm(
        project, vuln_id, evidence_level="static_only", attack_surface="backend",
        required_account="user", self_registerable=False, **_USER_CVSS, **_TIER,
    )
    assert backend["ok"] is False
    assert "不收录后台漏洞" in backend["error"]

    admin = _confirm(
        project, vuln_id, evidence_level="static_only", attack_surface="backend",
        required_account="admin", **_ADMIN_CVSS, **_TIER,
    )
    assert admin["ok"] is False
    assert "不收录后台漏洞" in admin["error"]

    # Login required but registration is open: counts as frontend and is accepted.
    open_reg = _confirm(
        project, vuln_id, evidence_level="static_only", attack_surface="backend",
        required_account="user", self_registerable=True, **_USER_CVSS, **_TIER,
    )
    assert open_reg["ok"] is True, open_reg
    assert open_reg["attack_surface"] == "backend"
    assert open_reg["vuln_category"] == CATEGORY_FRONTEND
    assert open_reg["vuln_category_label"] == "前台漏洞"
    with SessionLocal() as db:
        row = db.get(Vuln, vuln_id)
        assert row.status == "static_only"
        assert row.account_self_registerable is True

    # A follow-up confirm reuses the stored registration verdict.
    again = _confirm(
        project, vuln_id, evidence_level="static_only", attack_surface="backend",
        required_account="user", **_USER_CVSS, **_TIER,
    )
    assert again["ok"] is True, again

    _set_categories(project, [CATEGORY_BACKEND])
    frontend = _confirm(
        project, vuln_id, evidence_level="static_only", attack_surface="frontend",
        **_FRONTEND_CVSS, **_TIER,
    )
    assert frontend["ok"] is False
    assert "不收录前台漏洞" in frontend["error"]
    # Self-registration makes it a frontend bug, which this project dropped.
    dropped = _confirm(
        project, vuln_id, evidence_level="static_only", attack_surface="backend",
        required_account="user", self_registerable=True, **_USER_CVSS, **_TIER,
    )
    assert dropped["ok"] is False
    assert "不收录前台漏洞" in dropped["error"]
    kept = _confirm(
        project, vuln_id, evidence_level="static_only", attack_surface="backend",
        required_account="user", self_registerable=False, **_USER_CVSS, **_TIER,
    )
    assert kept["ok"] is True, kept
    assert kept["vuln_category"] == CATEGORY_BACKEND


def test_auth_bypass_backend_chain_confirms_as_frontend(tmp_env, project):
    from app.models import SessionLocal, Vuln

    _set_categories(project, [CATEGORY_FRONTEND])
    vuln_id = _submit(project)
    confirmed = _confirm(
        project,
        vuln_id,
        evidence_level="static_only",
        attack_surface="frontend",
        **_FRONTEND_CVSS,
        **_TIER,
    )
    assert confirmed["ok"] is True, confirmed
    assert confirmed["attack_surface"] == "frontend"
    assert confirmed["vuln_category"] == CATEGORY_FRONTEND
    with SessionLocal() as db:
        row = db.get(Vuln, vuln_id)
        assert row.status == "static_only"
        assert row.attack_surface == "frontend"
        assert row.required_account is None


def test_both_selected_needs_no_registration_flag(tmp_env, project):
    vuln_id = _submit(project)
    ok = _confirm(
        project, vuln_id, evidence_level="static_only", attack_surface="backend",
        required_account="user", **_USER_CVSS, **_TIER,
    )
    assert ok["ok"] is True, ok
    assert ok["vuln_category"] == CATEGORY_BACKEND


def test_unconstrained_backend_only_ends_on_backend_rce(tmp_env, project):
    from app.models import Project, SessionLocal, Vuln
    from app.tools.phase_worker import mining_complete

    _set_categories(project, [CATEGORY_BACKEND], unconstrained_enabled=True)
    vuln_id = _submit(project, role="unconstrained_worker")

    frontend = _confirm(
        project, vuln_id, evidence_level="static_only", attack_surface="frontend",
        rce_effect=True, **_FRONTEND_CVSS, **_TIER,
    )
    assert frontend["ok"] is False
    assert "不收录前台漏洞" in frontend["error"]

    ended = _confirm(
        project, vuln_id, evidence_level="static_only", attack_surface="backend",
        required_account="user", self_registerable=False, rce_effect=True,
        **_USER_CVSS, **_TIER,
    )
    assert ended["ok"] is True, ended
    assert ended["unconstrained_path_done"] is True
    with SessionLocal() as db:
        assert db.get(Project, project).unconstrained_done is True
        row = db.get(Vuln, vuln_id)
        assert row.rce_effect is True
        assert row.account_self_registerable is False
    assert mining_complete(project) is False  # recon is not done yet

    _set_categories(project, [CATEGORY_FRONTEND], unconstrained_enabled=True, unconstrained_done=False)
    # Same vuln, now in scope as an open-registration login bug, but only a frontend RCE ends the path.
    wrong_goal = _confirm(
        project, vuln_id, evidence_level="static_only", attack_surface="backend",
        required_account="user", self_registerable=True, rce_effect=True, **_USER_CVSS, **_TIER,
    )
    assert wrong_goal["ok"] is False
    assert "结束条件只计前台" in wrong_goal["error"]
