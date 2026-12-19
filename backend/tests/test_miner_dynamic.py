"""Miner dynamic evidence via existing Shell/RunCode, with Reviewer-only reuse decisions."""

from __future__ import annotations

import json

import pytest

from app.dynamic_verify import VERIFY_MODE_HARNESS, VERIFY_MODE_LAB, VERIFY_MODE_OFF
from app.models import Project, Vuln
from app.services.lab import save_env
from app.services.miner_dynamic import load_miner_dynamic_evidence, miner_evidence_path
from app.services.paths import vuln_dir
from app.tools import ROLE_ACL, native_shell_tool, registry

SEVERITY_FACTORS = {
    "cvss_vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N",
    "cvss4_vector": "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:N/VA:N/SC:N/SI:N/SA:N",
    "submission_tier": "cve_candidate",
    "submission_reason": "未认证可达且可造成敏感数据影响，有 CVE 价值",
}

LAB_POC = """
import argparse
p = argparse.ArgumentParser()
p.add_argument("-u", "--url", required=True)
p.add_argument("--proxy", default="")
args = p.parse_args()
print("hit", args.url)
raise SystemExit(0)
"""

OTHER_LAB_POC = LAB_POC.replace('print("hit", args.url)', 'print("other", args.url)')

GOOD_HARNESS = """
def sink(name):
    return [{"id": 1, "name": name, "role": "admin"}]

rows = sink("' OR 1=1 --")
print(rows)
print(f"row_count={len(rows)} leaked_role={rows[0]['role']}")
"""


def _ctx(project_id: int, role: str = "worker", **kwargs):
    from app.tools import ToolContext

    return ToolContext(project_id=project_id, role=role, phase=role, **kwargs)


def _set_mode(project_id: int, mode: str) -> None:
    from app.models import SessionLocal

    with SessionLocal() as db:
        proj = db.get(Project, project_id)
        assert proj is not None
        proj.dynamic_verify_mode = mode
        proj.dynamic_verify_enabled = mode != VERIFY_MODE_OFF
        db.commit()


def _submit_payload(**overrides):
    payload = {
        "title": "SQL 注入",
        "vuln_type": "sqli",
        "cwe": "CWE-89",
        "file_path": "app/Main.java",
        "line_no": 1,
        "source_sink": "login -> query",
        "auth_premise": "未授权",
        "http_request": "GET /login HTTP/1.1\nHost: x\n",
        "poc_code": LAB_POC,
        "expected_evidence": "error based",
        "config_premise": "default",
    }
    payload.update(overrides)
    return payload


def _submit(project_id: int, **overrides) -> int:
    out = registry.dispatch(_ctx(project_id), "SubmitVuln", _submit_payload(**overrides))
    assert out["ok"] is True, out
    return int(out["vuln_id"])


def _lab_evidence(**overrides):
    evidence = {
        "mode": "lab",
        "outcome": "reproduced",
        "summary": "SQL 注入payload读出管理员行",
        "environment": "默认配置，未认证，当前Docker靶场",
        "negative_control": "无payload时只返回当前用户",
        "limitations": "仅验证当前入口",
        "ok": True,
        "exit_code": 0,
        "target_url": "http://127.0.0.1:18080",
        "stdout": "hit http://127.0.0.1:18080\nrole=admin",
        "stderr": "",
    }
    evidence.update(overrides)
    return evidence


def _harness_evidence(**overrides):
    evidence = {
        "mode": "harness",
        "outcome": "reproduced",
        "summary": "harness读出管理员行",
        "environment": "默认配置，未认证，sink级mock",
        "negative_control": "无payload时行数为1",
        "limitations": "未覆盖其它入口",
        "ok": True,
        "exit_code": 0,
        "stdout": "row_count=2 leaked_role=admin",
        "stderr": "",
        "harness_depth": "sink",
        "language": "python",
    }
    evidence.update(overrides)
    return evidence


def _write_harness_code_section(project_id: int, vuln_id: int) -> None:
    path = vuln_dir(project_id, vuln_id) / "report.md"
    body = path.read_text(encoding="utf-8")
    section = (
        "\n### 漏洞代码\n\n- 完整路径：`app/Main.java`\n\n"
        "```java\nString q = \"SELECT * FROM users WHERE id=\" + id;\n```\n"
    )
    if "### 漏洞代码" not in body:
        if "## 漏洞技术细节" in body:
            body = body.replace("## 漏洞技术细节", "## 漏洞技术细节\n" + section, 1)
        else:
            body = body.rstrip() + "\n\n## 漏洞技术细节\n" + section
        path.write_text(body, encoding="utf-8")


def test_worker_runcode_visible_only_in_harness_mode(tmp_env, project):
    _set_mode(project, VERIFY_MODE_OFF)
    assert "RunCode" not in {
        t["function"]["name"] for t in registry.openai_tools_for_role("worker", project_id=project)
    }
    _set_mode(project, VERIFY_MODE_LAB)
    assert "RunCode" not in {
        t["function"]["name"] for t in registry.openai_tools_for_role("worker", project_id=project)
    }
    _set_mode(project, VERIFY_MODE_HARNESS)
    assert "RunCode" in {
        t["function"]["name"] for t in registry.openai_tools_for_role("worker", project_id=project)
    }
    assert "RunCode" not in {
        t["function"]["name"]
        for t in registry.openai_tools_for_role(
            "unconstrained_worker", project_id=project, round_kind="plan"
        )
    }
    assert native_shell_tool() in ROLE_ACL["fast_worker"]
    assert native_shell_tool() in ROLE_ACL["bypass_worker"]
    assert "Write" in ROLE_ACL["fast_worker"]
    assert "Write" in ROLE_ACL["bypass_worker"]


def test_worker_can_run_harness_but_cannot_confirm(tmp_env, project, monkeypatch):
    _set_mode(project, VERIFY_MODE_HARNESS)
    monkeypatch.setattr(
        "app.tools.run_code.execute_harness",
        lambda code, language, timeout, description: {
            "ok": True,
            "exit_code": 0,
            "stdout": "row_count=2 leaked_role=admin",
            "stderr": "",
        },
    )
    out = registry.dispatch(
        _ctx(project),
        "RunCode",
        {"code": GOOD_HARNESS, "language": "python", "description": "miner probe"},
    )
    assert out["ok"] is True
    assert "harness_path" not in out
    assert registry.dispatch(_ctx(project), "ConfirmVuln", {})["ok"] is False
    assert registry.dispatch(_ctx(project), "MarkFalsePositive", {})["ok"] is False


def test_submit_lab_evidence_and_reviewer_reuses_without_rerun(tmp_env, project, monkeypatch):
    _set_mode(project, VERIFY_MODE_LAB)
    save_env(project, {"accepted": True, "status": "running", "target_url": "http://127.0.0.1:18080"})
    vuln_id = _submit(project, dynamic_evidence=_lab_evidence())
    evidence = load_miner_dynamic_evidence(project, vuln_id)
    assert evidence is not None
    assert evidence["outcome"] == "reproduced"
    assert evidence["execution"]["stdout"].startswith("hit ")
    assert miner_evidence_path(project, vuln_id).is_file()

    def _unexpected_rerun(*args, **kwargs):
        raise AssertionError("ConfirmVuln must not rerun reused Miner evidence")

    monkeypatch.setattr("app.tools.phase_reviewer.verify_landed_poc", _unexpected_rerun)
    conf = registry.dispatch(
        _ctx(project, "reviewer"),
        "ConfirmVuln",
        {
            "vuln_id": vuln_id,
            "evidence_level": "dynamic",
            "attack_surface": "frontend",
            "reuse_miner_dynamic_evidence": True,
            **SEVERITY_FACTORS,
        },
    )
    assert conf["ok"] is True, conf
    assert conf["status"] == "confirmed"
    assert conf["miner_dynamic_evidence_reused"] is True
    assert "poc_run" not in conf


def test_reviewer_still_reruns_when_not_reusing_miner_evidence(tmp_env, project, monkeypatch):
    _set_mode(project, VERIFY_MODE_LAB)
    save_env(project, {"accepted": True, "status": "running", "target_url": "http://127.0.0.1:18080"})
    vuln_id = _submit(project, dynamic_evidence=_lab_evidence())
    calls = []

    def _rerun(*args, **kwargs):
        calls.append((args, kwargs))
        return {"ok": True, "exit_code": 0, "target_url": "http://127.0.0.1:18080", "stdout": "hit", "stderr": ""}

    monkeypatch.setattr("app.tools.phase_reviewer.verify_landed_poc", _rerun)
    conf = registry.dispatch(
        _ctx(project, "reviewer"),
        "ConfirmVuln",
        {
            "vuln_id": vuln_id,
            "evidence_level": "dynamic",
            "attack_surface": "frontend",
            **SEVERITY_FACTORS,
        },
    )
    assert conf["ok"] is True, conf
    assert len(calls) == 1
    assert conf["poc_run"]["exit_code"] == 0
    assert "miner_dynamic_evidence_reused" not in conf


def test_reviewer_reuse_rejects_changed_script(tmp_env, project, monkeypatch):
    _set_mode(project, VERIFY_MODE_LAB)
    save_env(project, {"accepted": True, "status": "running", "target_url": "http://127.0.0.1:18080"})
    vuln_id = _submit(project, dynamic_evidence=_lab_evidence())

    def _unexpected_rerun(*args, **kwargs):
        raise AssertionError("stale evidence must be rejected before execution")

    monkeypatch.setattr("app.tools.phase_reviewer.verify_landed_poc", _unexpected_rerun)
    conf = registry.dispatch(
        _ctx(project, "reviewer"),
        "ConfirmVuln",
        {
            "vuln_id": vuln_id,
            "evidence_level": "dynamic",
            "attack_surface": "frontend",
            "poc_code": OTHER_LAB_POC,
            "reuse_miner_dynamic_evidence": True,
            **SEVERITY_FACTORS,
        },
    )
    assert conf["ok"] is False
    assert "脚本不一致" in conf["error"]
    from app.models import SessionLocal

    with SessionLocal() as db:
        assert db.get(Vuln, vuln_id).status == "pending_review"


def test_reviewer_reuse_rejects_changed_environment(tmp_env, project):
    _set_mode(project, VERIFY_MODE_LAB)
    save_env(project, {"accepted": True, "status": "running", "target_url": "http://127.0.0.1:18080"})
    vuln_id = _submit(project, dynamic_evidence=_lab_evidence())
    save_env(project, {"accepted": True, "status": "running", "target_url": "http://127.0.0.1:18081"})
    conf = registry.dispatch(
        _ctx(project, "reviewer"),
        "ConfirmVuln",
        {
            "vuln_id": vuln_id,
            "evidence_level": "dynamic",
            "attack_surface": "frontend",
            "reuse_miner_dynamic_evidence": True,
            **SEVERITY_FACTORS,
        },
    )
    assert conf["ok"] is False
    assert "环境已变化" in conf["error"]


def test_submit_harness_evidence_and_reviewer_reuses(tmp_env, project):
    _set_mode(project, VERIFY_MODE_HARNESS)
    vuln_id = _submit(
        project,
        poc_code="print('poc')\n",
        harness_code=GOOD_HARNESS,
        dynamic_evidence=_harness_evidence(),
    )
    evidence = load_miner_dynamic_evidence(project, vuln_id)
    assert evidence is not None
    assert evidence["mode"] == "harness"
    assert evidence["harness_depth"] == "sink"
    assert (vuln_dir(project, vuln_id) / "harness.py").is_file()
    _write_harness_code_section(project, vuln_id)
    conf = registry.dispatch(
        _ctx(project, "reviewer"),
        "ConfirmVuln",
        {
            "vuln_id": vuln_id,
            "evidence_level": "harness",
            "attack_surface": "frontend",
            "reuse_miner_dynamic_evidence": True,
            **SEVERITY_FACTORS,
        },
    )
    assert conf["ok"] is True, conf
    assert conf["evidence_level"] == "harness"
    assert conf["miner_dynamic_evidence_reused"] is True


def test_integration_depth_cannot_reuse_miner_sink_evidence(tmp_env, project):
    _set_mode(project, VERIFY_MODE_HARNESS)
    vuln_id = _submit(
        project,
        poc_code="print('poc')\n",
        harness_code=GOOD_HARNESS,
        dynamic_evidence=_harness_evidence(),
    )
    _write_harness_code_section(project, vuln_id)
    conf = registry.dispatch(
        _ctx(project, "reviewer"),
        "ConfirmVuln",
        {
            "vuln_id": vuln_id,
            "evidence_level": "harness",
            "attack_surface": "frontend",
            "harness_depth": "integration",
            "reuse_miner_dynamic_evidence": True,
            **SEVERITY_FACTORS,
        },
    )
    assert conf["ok"] is False
    assert "integration" in conf["error"]


def test_submit_rejects_dynamic_evidence_when_mode_off(tmp_env, project):
    _set_mode(project, VERIFY_MODE_OFF)
    out = registry.dispatch(
        _ctx(project),
        "SubmitVuln",
        _submit_payload(dynamic_evidence=_lab_evidence()),
    )
    assert out["ok"] is False
    assert "未开启" in out["error"]
    from app.models import SessionLocal

    with SessionLocal() as db:
        assert db.query(Vuln).count() == 0


def test_nonzero_exit_cannot_be_reused_as_reproduced(tmp_env, project):
    _set_mode(project, VERIFY_MODE_LAB)
    save_env(project, {"accepted": True, "status": "running", "target_url": "http://127.0.0.1:18080"})
    vuln_id = _submit(
        project,
        dynamic_evidence=_lab_evidence(outcome="reproduced", ok=False, exit_code=2),
    )
    evidence = load_miner_dynamic_evidence(project, vuln_id)
    assert evidence is not None
    assert evidence["outcome"] == "inconclusive"
    conf = registry.dispatch(
        _ctx(project, "reviewer"),
        "ConfirmVuln",
        {
            "vuln_id": vuln_id,
            "evidence_level": "dynamic",
            "attack_surface": "frontend",
            "reuse_miner_dynamic_evidence": True,
            **SEVERITY_FACTORS,
        },
    )
    assert conf["ok"] is False
    assert "不是成功复现候选" in conf["error"]


def test_miner_prompt_overlay_and_reviewer_evidence_note(tmp_env, project):
    from app.services.pipeline import _miner_dynamic_evidence_note, _phase_system_prompt

    _set_mode(project, VERIFY_MODE_LAB)
    worker_prompt = _phase_system_prompt(project, "worker.md")
    assert "Miner 靶场动态取证" in worker_prompt
    assert "dynamic_evidence" in worker_prompt
    reviewer_prompt = _phase_system_prompt(project, "reviewer.md")
    assert "reuse_miner_dynamic_evidence" in reviewer_prompt
    assert "换一个攻击参数" in reviewer_prompt

    save_env(project, {"accepted": True, "status": "running", "target_url": "http://127.0.0.1:18080"})
    vuln_id = _submit(project, dynamic_evidence=_lab_evidence())
    note = _miner_dynamic_evidence_note(project, vuln_id)
    assert f"vulns/{vuln_id}/miner-dynamic-evidence.json" in note
    assert "不要原样重跑" in note
    assert json.loads(miner_evidence_path(project, vuln_id).read_text(encoding="utf-8"))["vuln_id"] == vuln_id
