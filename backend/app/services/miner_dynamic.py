"""Miner dynamic evidence persistence and Reviewer reuse checks."""

from __future__ import annotations

import hashlib
import json
from datetime import datetime, timezone
from typing import Any

from ..dynamic_verify import VERIFY_MODE_HARNESS, VERIFY_MODE_LAB, project_verify_mode
from ..harness_depth import HARNESS_DEPTH_INTEGRATION, parse_harness_depth
from ..models import Project, SessionLocal
from .lab import load_env
from .paths import vuln_dir
from .poc_script import write_harness_code
from .sandbox_exec import normalize_harness_newlines, sandbox_image

EVIDENCE_FILENAME = "miner-dynamic-evidence.json"
OUTCOME_REPRODUCED = "reproduced"
OUTCOME_NOT_REPRODUCED = "not_reproduced"
OUTCOME_INCONCLUSIVE = "inconclusive"
OUTCOME_UNAVAILABLE = "unavailable"
ALLOWED_OUTCOMES = frozenset(
    {OUTCOME_REPRODUCED, OUTCOME_NOT_REPRODUCED, OUTCOME_INCONCLUSIVE, OUTCOME_UNAVAILABLE}
)


def miner_evidence_path(project_id: int, vuln_id: int):
    return vuln_dir(project_id, vuln_id) / EVIDENCE_FILENAME


def _sha256_text(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


def _source_fingerprint(project_id: int) -> str:
    from ..code_intelligence.service import source_fingerprint

    return source_fingerprint(project_id)


def _environment_fingerprint(project_id: int, mode: str) -> str:
    if mode == VERIFY_MODE_LAB:
        payload: dict[str, Any] = {"mode": mode, "env": load_env(project_id) or {}}
    else:
        payload = {"mode": mode, "image": sandbox_image()}
    raw = json.dumps(payload, ensure_ascii=False, sort_keys=True, default=str)
    return _sha256_text(raw)


def load_miner_dynamic_evidence(project_id: int, vuln_id: int) -> dict[str, Any] | None:
    path = miner_evidence_path(project_id, vuln_id)
    if not path.is_file():
        return None
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return None
    return data if isinstance(data, dict) else None


def persist_miner_dynamic_evidence(
    project_id: int,
    vuln_id: int,
    *,
    mining_path: str | None,
    evidence: dict[str, Any],
    poc_code: str,
    harness_code: str = "",
    harness_language: str = "python",
) -> dict[str, Any]:
    """Persist the Miner's Shell/RunCode observations alongside the submitted candidate."""
    with SessionLocal() as db:
        proj = db.get(Project, project_id)
        project_mode = project_verify_mode(proj)
    if project_mode not in (VERIFY_MODE_LAB, VERIFY_MODE_HARNESS):
        return {"ok": False, "error": "项目未开启靶场动态或局部验证，不能提交 Miner 动态证据"}
    mode = str(evidence.get("mode") or project_mode).strip().lower()
    if mode != project_mode:
        return {"ok": False, "error": f"dynamic_evidence.mode 必须与项目验证方式一致（{project_mode}）"}
    outcome = str(evidence.get("outcome") or "").strip().lower()
    if outcome not in ALLOWED_OUTCOMES:
        return {"ok": False, "error": "dynamic_evidence.outcome 须为 reproduced|not_reproduced|inconclusive|unavailable"}
    summary = str(evidence.get("summary") or "").strip()
    environment = str(evidence.get("environment") or "").strip()
    if not summary:
        return {"ok": False, "error": "dynamic_evidence.summary 不能为空"}
    if not environment:
        return {"ok": False, "error": "dynamic_evidence.environment 不能为空"}

    execution: dict[str, Any] = {}
    for key in ("ok", "timed_out", "skipped", "exit_code", "target_url", "stdout", "stderr", "error", "failure_class"):
        if key in evidence:
            execution[key] = evidence[key]
    exit_code = execution.get("exit_code")
    try:
        exit_code_int = int(exit_code) if exit_code is not None else None
    except (TypeError, ValueError):
        exit_code_int = None
    execution_ok = bool(execution.get("ok")) or exit_code_int == 0
    if execution.get("timed_out") or execution.get("skipped"):
        execution_ok = False
    if outcome == OUTCOME_REPRODUCED and not execution_ok:
        outcome = OUTCOME_INCONCLUSIVE
    if outcome == OUTCOME_UNAVAILABLE and execution_ok:
        outcome = OUTCOME_INCONCLUSIVE

    harness_depth = None
    if project_mode == VERIFY_MODE_LAB:
        script_code = str(poc_code or "")
        script_path = f"vulns/{vuln_id}/poc.py"
    else:
        script_code = normalize_harness_newlines(str(harness_code or ""))
        if not script_code.strip():
            return {"ok": False, "error": "局部验证动态证据须同时提交 harness_code"}
        try:
            harness_depth = parse_harness_depth(evidence.get("harness_depth"))
        except ValueError as exc:
            return {"ok": False, "error": str(exc)}
        if harness_depth == HARNESS_DEPTH_INTEGRATION:
            return {"ok": False, "error": "Miner 只提交 sink/module 局部证据；integration 由 Reviewer 独立验证"}
        path = write_harness_code(
            project_id,
            vuln_id,
            script_code,
            language=str(evidence.get("language") or harness_language),
        )
        script_path = f"vulns/{vuln_id}/{path.name}"

    record = {
        "schema_version": 1,
        "project_id": project_id,
        "vuln_id": vuln_id,
        "mining_path": mining_path,
        "mode": project_mode,
        "harness_depth": harness_depth,
        "outcome": outcome,
        "summary": summary,
        "environment": environment,
        "negative_control": str(evidence.get("negative_control") or "").strip(),
        "limitations": str(evidence.get("limitations") or "").strip(),
        "script_path": script_path,
        "script_sha256": _sha256_text(script_code),
        "source_fingerprint": _source_fingerprint(project_id),
        "environment_fingerprint": _environment_fingerprint(project_id, project_mode),
        "execution_ok": execution_ok,
        "execution": execution,
        "created_at": datetime.now(timezone.utc).isoformat(),
    }
    path = miner_evidence_path(project_id, vuln_id)
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(record, ensure_ascii=False, indent=2, default=str), encoding="utf-8")
    return {"ok": True, "evidence_path": f"vulns/{vuln_id}/{EVIDENCE_FILENAME}", "outcome": outcome}


def validate_miner_dynamic_evidence(
    project_id: int,
    vuln_id: int,
    *,
    mode: str,
    script_code: str,
    harness_depth: str | None = None,
) -> tuple[dict[str, Any] | None, str | None]:
    """Return evidence only when it is fresh and matches the exact script being confirmed."""
    evidence = load_miner_dynamic_evidence(project_id, vuln_id)
    if not evidence:
        return None, "没有可复用的 Miner 动态证据；请独立复跑或不传 reuse_miner_dynamic_evidence"
    if evidence.get("mode") != mode:
        return None, "Miner 动态证据与当前验证方式不一致，请独立复跑"
    if evidence.get("outcome") != OUTCOME_REPRODUCED or not evidence.get("execution_ok"):
        return None, "Miner 动态证据不是成功复现候选，不能复用"
    if evidence.get("source_fingerprint") != _source_fingerprint(project_id):
        return None, "Miner 动态证据采集后源码已变化，请独立复跑"
    if evidence.get("environment_fingerprint") != _environment_fingerprint(project_id, mode):
        return None, "Miner 动态证据采集后靶场/沙箱环境已变化，请独立复跑"
    if evidence.get("script_sha256") != _sha256_text(script_code):
        return None, "最终 PoC/harness 与 Miner 动态证据脚本不一致，请独立复跑"
    if mode == VERIFY_MODE_HARNESS:
        expected_depth = parse_harness_depth(harness_depth)
        if expected_depth == HARNESS_DEPTH_INTEGRATION:
            return None, "integration 验证不能复用 Miner 的 sink/module 证据"
        if evidence.get("harness_depth") != expected_depth:
            return None, "Miner 动态证据的 harness 深度与当前确认不一致，请独立复跑"
    return evidence, None
