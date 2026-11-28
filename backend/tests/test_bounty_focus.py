import io
import json
import zipfile

from fastapi.testclient import TestClient


def test_focus_api_and_worker_prompts(tmp_env, monkeypatch):
    from app.main import app
    from app.services.pipeline import _prompt_with_summary

    monkeypatch.setattr("app.api.projects.start_ingest_and_audit", lambda *a, **k: None)
    with TestClient(app) as client:
        response = client.post("/api/projects", json={
            "source_url": "https://github.com/example/project", "bounty_focus": ["sqli", "ssrf"]
        })
        assert response.status_code == 200
        project_id = response.json()["id"]
        assert response.json()["bounty_focus"] == ["sqli", "ssrf"]
        for phase in ("worker", "fast-worker", "bypass-worker", "unconstrained-worker"):
            prompt = _prompt_with_summary(phase, project_id, "任务")
            assert "SQL 注入" in prompt and "内网 SSRF" in prompt
            assert "存储型 XSS" not in prompt
        assert "挖掘重点" not in _prompt_with_summary("reviewer", project_id, "审核")
        response = client.patch(f"/api/projects/{project_id}", json={"bounty_focus": ["stored_xss"]})
        assert response.status_code == 200
        assert "存储型 XSS" in _prompt_with_summary("worker", project_id, "任务")
        assert client.patch(f"/api/projects/{project_id}", json={"bounty_focus": []}).status_code == 400
        assert client.patch(f"/api/projects/{project_id}", json={"bounty_focus": ["invalid"]}).status_code == 400


def test_zip_focus_and_legacy_default(tmp_env, project, monkeypatch):
    from app.main import app
    from app.services.pipeline import _prompt_with_summary

    monkeypatch.setattr("app.api.projects.start_ingest_and_audit", lambda *a, **k: None)
    assert "挖掘重点" not in _prompt_with_summary("worker", project, "任务")
    data = io.BytesIO()
    with zipfile.ZipFile(data, "w") as archive:
        archive.writestr("a.txt", "x")
    with TestClient(app) as client:
        response = client.post("/api/projects/upload", files={"file": ("src.zip", data.getvalue(), "application/zip")},
                               data={"bounty_focus": json.dumps(["rce"])})
        assert response.status_code == 200
        assert response.json()["bounty_focus"] == ["rce"]
