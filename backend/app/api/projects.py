from __future__ import annotations

import asyncio
import hashlib
import json
import re
import tempfile
from pathlib import Path

from ..bounty_focus import load_bounty_focus, parse_bounty_focus

from fastapi import APIRouter, File, Form, HTTPException, Query, Request, UploadFile
from fastapi.responses import FileResponse, HTMLResponse, Response, StreamingResponse
from sqlalchemy import case, cast, func, or_
from sqlalchemy.orm import load_only
from sqlalchemy.types import String

from ..audit_mode import (
    AUDIT_MODE_CUSTOM,
    normalize_audit_mode,
    parse_audit_mode,
)
from ..dynamic_verify import (
    VERIFY_MODE_HARNESS,
    VERIFY_MODE_LAB,
    VERIFY_MODE_OFF,
    apply_verify_mode,
    assert_verify_mode_allowed_for_runtime,
    effective_project_verify_mode,
    is_lab_mode,
    project_verify_mode,
    project_verify_mode_values,
    resolve_verify_mode,
    verify_mode_enabled,
)
from ..mining_paths import (
    HEURISTIC_LITE_WEIGHT,
    MiningPathError,
    assert_mining_recon_coupling,
    parse_heuristic_lite,
    parse_mining_paths,
    parse_recon_options,
)
from ..code_intelligence.service import create_fields as code_intel_create_fields
from ..code_intelligence.service import requested_backends
from ..target_kind import (
    create_verify_defaults,
    is_component_target,
    normalize_target_kind,
    parse_target_kind,
    target_kind_label,
)
from ..vuln_categories import (
    load_vuln_categories,
    parse_create_vuln_categories,
    parse_vuln_categories,
    vuln_categories_label,
)
from ..models import (
    AppSettings,
    BypassTarget,
    FileWeight,
    PhaseRun,
    Project,
    SessionLocal,
    Sink,
    TokenUsage,
    ToolLog,
    Vuln,
)
from ..schemas import (
    EventsChunk,
    FileWeightOut,
    PhaseReportDetail,
    PhaseReportList,
    PhaseRunOut,
    ProjectCreate,
    ProjectListItemOut,
    ProjectListOut,
    ProjectNameOut,
    ProjectOut,
    ProjectRunStatusCounts,
    ProjectUpdate,
    normalize_manual_lab_prompt,
    normalize_recon_hint,
    normalize_worker_hint,
    normalize_lab_retry_message,
    LabSetupRetryBody,
    ConversationBody,
    ConversationStateOut,
    ProjectLabOut,
    ProjectLabPatch,
    VulnDedupBody,
    normalize_conversation_message,
)
from ..services.ingest import indexed_weight_exts
from ..services.lab import (
    finish_manual_lab,
    get_lab_status,
    lab_setup_state,
    patch_lab_ports,
    start_lab,
    stop_lab,
    sync_manual_lab_notes,
)
from ..services.live_log import live_log
from ..services.llm_settings import normalize_project_llm_model
from ..services.llm_pricing import load_llm_model_prices_raw, project_fallback_model, sum_usages_spend_usd
from ..services.spend_budget import maybe_pause_for_spend_budget, parse_max_llm_spend_usd
from ..services import custom_audit_modes as cam
from ..services.paths import ensure_project_dirs, force_rmtree, project_dir, project_root
_ZIP_WRITE_CHUNK = 1024 * 1024


async def _save_upload_to_path(upload: UploadFile, dest: Path) -> None:
    with dest.open("wb") as out:
        while True:
            chunk = await upload.read(_ZIP_WRITE_CHUNK)
            if not chunk:
                break
            out.write(chunk)


def _rollback_zip_project(project_id: int) -> None:
    with SessionLocal() as db:
        p = db.get(Project, project_id)
        if p:
            db.query(TokenUsage).filter(TokenUsage.project_id == project_id).delete()
            db.query(ToolLog).filter(ToolLog.project_id == project_id).delete()
            db.delete(p)
            db.commit()
    force_rmtree(project_dir(project_id))
from ..services.phase_reports import read_phase_report, reports_by_phase
from ..services.conversation import get_conversation_state, request_conversation
from ..services.pipeline import (
    get_phase_states,
    is_project_paused,
    note_audit_mode_changed,
    note_dynamic_verify_changed,
    note_mining_paths_changed,
    note_recon_options_changed,
    note_verifier_enabled,
    note_attack_chain_enabled,
    note_code_intel_enabled,
    note_code_intel_disabled,
    request_cancel,
    request_pause,
    request_recon_subphase_rerun,
    request_lab_setup_retry,
    request_resume,
    request_vuln_dedup,
    reclaim_premature_project_complete,
    request_worker_progress_reset,
    start_audit,
    start_ingest_and_audit,
    unconstrained_worker_running,
)
from ..services.verifier import enqueue_confirmed_frontend
from ..services.shutdown import is_shutting_down, wait_or_shutdown
from ..tools.phase_recon import align_recon_done, recon_subphases_for_list
from ..tools.phase_worker import project_complete_gates

router = APIRouter(prefix="/api/projects", tags=["projects"])

_PROJECT_LIST_LOAD = (
    Project.id,
    Project.name,
    Project.source_type,
    Project.source_url,
    Project.identity,
    Project.status,
    Project.phase,
    Project.recon_done,
    Project.code_intel_enabled,
    Project.code_intel_status,
    Project.code_intel_done,
    Project.audit_mode,
    Project.target_kind,
    Project.custom_audit_mode_id,
    Project.custom_audit_mode_name,
    Project.manual_lab,
    Project.verifier_enabled,
    Project.attack_chain_enabled,
    Project.attack_chain_done,
    Project.attack_chain_stopped,
    Project.dynamic_verify_enabled,
    Project.dynamic_verify_mode,
    Project.heuristic_enabled,
    Project.heuristic_lite,
    Project.fast_enabled,
    Project.fast_queue_frozen,
    Project.bypass_enabled,
    Project.bypass_queue_frozen,
    Project.unconstrained_enabled,
    Project.unconstrained_done,
    Project.heuristic_stopped,
    Project.fast_stopped,
    Project.bypass_stopped,
    Project.recon_source_ext_enabled,
    Project.recon_old_vuln_enabled,
    Project.recon_mark_enabled,
    Project.llm_model,
    Project.max_llm_spend_usd,
    Project.error,
    Project.worker_concurrency,
    Project.created_at,
    Project.updated_at,
)


def _empty_project_summary() -> dict[str, int]:
    return {
        "vuln_confirmed": 0,
        "vuln_false_positive": 0,
        "vuln_pending": 0,
        "files_total": 0,
        "files_weighted": 0,
        "files_skipped": 0,
        "files_audited": 0,
        "files_weight100": 0,
        "files_weight100_audited": 0,
        "sinks_queued": 0,
        "sinks_done": 0,
        "bypass_queued": 0,
        "bypass_done": 0,
        "files_unmarked": 0,
        "worker_rounds": 0,
        "unconstrained_rounds": 0,
        "tokens_input": 0,
        "tokens_output": 0,
        "tokens_cached": 0,
        "tokens_total": 0,
        "llm_spend_usd": 0.0,
        "verifier_pending": 0,
    }


_GRAPH_ROUND_RE = re.compile(r"^ROUND\s+@\S+\s+(\d+)(?:\s+(.*))?$")
_GRAPH_ROUND_KIND_RE = re.compile(r"\bkind=(plan|audit)\b")


def _graph_audit_round_ids(project_id: int) -> set[int] | None:
    """Read audit round ids without creating or validating the fact-intent store."""
    path = project_dir(project_id) / "workspace" / "fact-intent" / "graph.log"
    audit_ids: set[int] = set()
    seen_kind = False
    try:
        with path.open("r", encoding="utf-8") as handle:
            for raw in handle:
                matched = _GRAPH_ROUND_RE.match(raw.strip())
                if not matched:
                    continue
                kind = _GRAPH_ROUND_KIND_RE.search(matched.group(2) or "")
                if not kind:
                    continue
                seen_kind = True
                if kind.group(1) == "audit":
                    audit_ids.add(int(matched.group(1)))
    except (OSError, UnicodeError):
        return None
    return audit_ids if seen_kind else None


def _unconstrained_round_count(project_id: int, rows: list[tuple[int | None, str | None]]) -> int:
    audit_ids: set[int] = set()
    plan_ids: set[int] = set()
    unknown_ids: set[int] = set()
    legacy_rows = 0
    for round_id, raw_kind in rows:
        kind = str(raw_kind or "").strip().lower()
        if round_id is None:
            if kind != "plan":
                legacy_rows += 1
        elif kind == "audit":
            audit_ids.add(int(round_id))
        elif kind == "plan":
            plan_ids.add(int(round_id))
        else:
            unknown_ids.add(int(round_id))

    if not legacy_rows and not unknown_ids:
        return len(audit_ids)
    graph_ids = _graph_audit_round_ids(project_id)
    if graph_ids is not None:
        return len((audit_ids | graph_ids) - plan_ids)
    # Old databases without a usable graph keep the previous row-based best effort.
    return len(audit_ids | unknown_ids) + legacy_rows


def _project_summaries(db, project_ids: list[int]) -> dict[int, dict[str, int]]:
    ids = list(dict.fromkeys(project_ids))
    summaries = {pid: _empty_project_summary() for pid in ids}
    if not ids:
        return summaries

    for row in (
        db.query(
            Vuln.project_id,
            func.sum(case((Vuln.status.in_(("confirmed", "static_only")), 1), else_=0)),
            func.sum(case((Vuln.status == "false_positive", 1), else_=0)),
            func.sum(case((Vuln.status.in_(("pending_review", "returned", "fixing")), 1), else_=0)),
            func.sum(
                case(
                    (
                        (Vuln.verifier_status == "pending")
                        & Vuln.status.in_(("confirmed", "static_only"))
                        & (Vuln.attack_surface == "frontend"),
                        1,
                    ),
                    else_=0,
                )
            ),
        )
        .filter(Vuln.project_id.in_(ids))
        .group_by(Vuln.project_id)
    ):
        s = summaries[int(row[0])]
        s["vuln_confirmed"] = int(row[1] or 0)
        s["vuln_false_positive"] = int(row[2] or 0)
        s["vuln_pending"] = int(row[3] or 0)
        s["verifier_pending"] = int(row[4] or 0)

    for row in (
        db.query(
            FileWeight.project_id,
            func.count(FileWeight.id),
            func.sum(case((FileWeight.weight.isnot(None) & FileWeight.skipped.is_(False), 1), else_=0)),
            func.sum(case((FileWeight.skipped.is_(True), 1), else_=0)),
            func.sum(case((FileWeight.audited.is_(True) & FileWeight.skipped.is_(False), 1), else_=0)),
            func.sum(case((FileWeight.skipped.is_(False) & FileWeight.weight.is_(None), 1), else_=0)),
            func.sum(
                case(
                    ((FileWeight.weight == HEURISTIC_LITE_WEIGHT) & FileWeight.skipped.is_(False), 1),
                    else_=0,
                )
            ),
            func.sum(
                case(
                    (
                        (FileWeight.weight == HEURISTIC_LITE_WEIGHT)
                        & FileWeight.skipped.is_(False)
                        & FileWeight.audited.is_(True),
                        1,
                    ),
                    else_=0,
                )
            ),
        )
        .filter(FileWeight.project_id.in_(ids))
        .group_by(FileWeight.project_id)
    ):
        s = summaries[int(row[0])]
        s["files_total"] = int(row[1] or 0)
        s["files_weighted"] = int(row[2] or 0)
        s["files_skipped"] = int(row[3] or 0)
        s["files_audited"] = int(row[4] or 0)
        s["files_unmarked"] = int(row[5] or 0)
        s["files_weight100"] = int(row[6] or 0)
        s["files_weight100_audited"] = int(row[7] or 0)

    for row in (
        db.query(
            Sink.project_id,
            func.sum(case((Sink.status.in_(("queued", "claimed", "done")), 1), else_=0)),
            func.sum(case((Sink.status == "done", 1), else_=0)),
        )
        .filter(Sink.project_id.in_(ids))
        .group_by(Sink.project_id)
    ):
        s = summaries[int(row[0])]
        s["sinks_queued"] = int(row[1] or 0)
        s["sinks_done"] = int(row[2] or 0)

    for row in (
        db.query(
            BypassTarget.project_id,
            func.sum(case((BypassTarget.status.in_(("queued", "claimed", "done")), 1), else_=0)),
            func.sum(case((BypassTarget.status == "done", 1), else_=0)),
        )
        .filter(BypassTarget.project_id.in_(ids))
        .group_by(BypassTarget.project_id)
    ):
        s = summaries[int(row[0])]
        s["bypass_queued"] = int(row[1] or 0)
        s["bypass_done"] = int(row[2] or 0)

    for row in (
        db.query(PhaseRun.project_id, func.count(PhaseRun.id))
        .filter(PhaseRun.project_id.in_(ids), PhaseRun.phase == "worker")
        .group_by(PhaseRun.project_id)
    ):
        summaries[int(row[0])]["worker_rounds"] = int(row[1] or 0)

    unconstrained_rows: dict[int, list[tuple[int | None, str | None]]] = {}
    for project_id, round_id, round_kind in (
        db.query(PhaseRun.project_id, PhaseRun.round_id, PhaseRun.round_kind)
        .filter(
            PhaseRun.project_id.in_(ids),
            PhaseRun.phase == "unconstrained-worker",
        )
        .order_by(PhaseRun.id)
    ):
        unconstrained_rows.setdefault(int(project_id), []).append((round_id, round_kind))
    for pid, rows in unconstrained_rows.items():
        summaries[pid]["unconstrained_rounds"] = _unconstrained_round_count(pid, rows)

    for row in (
        db.query(
            TokenUsage.project_id,
            func.coalesce(func.sum(TokenUsage.tokens_input), 0),
            func.coalesce(func.sum(TokenUsage.tokens_output), 0),
            func.coalesce(func.sum(TokenUsage.tokens_cached), 0),
            func.coalesce(func.sum(TokenUsage.tokens_total), 0),
        )
        .filter(TokenUsage.project_id.in_(ids))
        .group_by(TokenUsage.project_id)
    ):
        s = summaries[int(row[0])]
        s["tokens_input"] = int(row[1] or 0)
        s["tokens_output"] = int(row[2] or 0)
        s["tokens_cached"] = int(row[3] or 0)
        s["tokens_total"] = int(row[4] or 0)

    settings_row = db.query(AppSettings).first()
    prices = load_llm_model_prices_raw(settings_row)
    fallbacks = {pid: project_fallback_model(db, pid) for pid in ids}
    usage_rows = db.query(TokenUsage).filter(TokenUsage.project_id.in_(ids)).all()
    by_project: dict[int, list] = {}
    for usage in usage_rows:
        by_project.setdefault(int(usage.project_id), []).append(usage)
    for pid in ids:
        summaries[pid]["llm_spend_usd"] = sum_usages_spend_usd(
            by_project.get(pid, []),
            prices=prices,
            fallback_model=fallbacks.get(pid, ""),
        )

    return summaries


def _project_out(
    db,
    p: Project,
    summary: dict[str, int] | None = None,
    weight_exts: list | None = None,
    *,
    include_phase_states: bool = True,
) -> ProjectOut:
    summary = summary or _project_summaries(db, [p.id]).get(p.id, _empty_project_summary())
    if weight_exts is None:
        weight_exts = indexed_weight_exts(db, [p.id]).get(p.id, [])
    verify_mode = effective_project_verify_mode(p)
    lab_done, lab_failed = lab_setup_state(p.id)
    if include_phase_states:
        phase_fields = _phase_state_fields(p.id)
    else:
        phase_fields = {"phase_states": {}, "project_paused": is_project_paused(p.id)}
    from ..code_intelligence.service import requested_backends as _ci_backends

    return ProjectOut(
        id=p.id,
        name=p.name,
        source_type=p.source_type,
        source_url=p.source_url,
        identity=p.identity,
        status=p.status,
        phase=p.phase,
        recon_done=p.recon_done,
        code_intel_enabled=bool(getattr(p, "code_intel_enabled", False)),
        code_intel_status=(getattr(p, "code_intel_status", None) or "pending").strip() or "pending",
        code_intel_done=bool(getattr(p, "code_intel_done", False)),
        code_intel_error=(getattr(p, "code_intel_error", None) or "").strip(),
        code_intel_stale=(getattr(p, "code_intel_status", None) or "") == "stale",
        code_intel_backends=_ci_backends(p.id) if bool(getattr(p, "code_intel_enabled", False)) else [],
        audit_mode=normalize_audit_mode(p.audit_mode),
        target_kind=normalize_target_kind(getattr(p, "target_kind", None)),
        vuln_categories=load_vuln_categories(getattr(p, "vuln_categories", None)),
        custom_audit_mode_id=getattr(p, "custom_audit_mode_id", None),
        custom_audit_mode_name=(getattr(p, "custom_audit_mode_name", None) or "").strip(),
        custom_audit_prompt=(getattr(p, "custom_audit_prompt", None) or "").strip(),
        manual_lab=bool(p.manual_lab),
        manual_lab_prompt=(p.manual_lab_prompt or "").strip(),
        verifier_enabled=bool(p.verifier_enabled),
        attack_chain_enabled=bool(getattr(p, "attack_chain_enabled", False)),
        attack_chain_done=bool(getattr(p, "attack_chain_done", False)),
        attack_chain_stopped=bool(getattr(p, "attack_chain_stopped", False)),
        dynamic_verify_enabled=verify_mode_enabled(verify_mode),
        dynamic_verify_mode=verify_mode,
        heuristic_enabled=bool(getattr(p, "heuristic_enabled", True)),
        heuristic_lite=bool(getattr(p, "heuristic_lite", False)),
        fast_enabled=bool(getattr(p, "fast_enabled", False)),
        fast_queue_frozen=bool(getattr(p, "fast_queue_frozen", False)),
        bypass_enabled=bool(getattr(p, "bypass_enabled", False)),
        bypass_queue_frozen=bool(getattr(p, "bypass_queue_frozen", False)),
        unconstrained_enabled=bool(getattr(p, "unconstrained_enabled", False)),
        unconstrained_done=bool(getattr(p, "unconstrained_done", False)),
        unconstrained_running=unconstrained_worker_running(p.id),
        heuristic_stopped=bool(getattr(p, "heuristic_stopped", False)),
        fast_stopped=bool(getattr(p, "fast_stopped", False)),
        bypass_stopped=bool(getattr(p, "bypass_stopped", False)),
        recon_source_ext_enabled=bool(getattr(p, "recon_source_ext_enabled", True)),
        recon_old_vuln_enabled=bool(getattr(p, "recon_old_vuln_enabled", True)),
        recon_mark_enabled=bool(getattr(p, "recon_mark_enabled", True)),
        llm_model=normalize_project_llm_model(getattr(p, "llm_model", None)) or "",
        worker_hint=(getattr(p, "worker_hint", None) or "").strip(),
        bounty_focus=load_bounty_focus(getattr(p, "bounty_focus", None)),
        recon_hint=(getattr(p, "recon_hint", None) or "").strip(),
        max_llm_spend_usd=float(getattr(p, "max_llm_spend_usd", 0) or 0),
        continue_review_on_budget_exhausted=bool(
            getattr(p, "continue_review_on_budget_exhausted", False)
        ),
        llm_spend_usd=float(summary.get("llm_spend_usd") or 0),
        source_sync_error=(getattr(p, "source_sync_error", None) or "").strip() or None,
        source_sync_notice=(getattr(p, "source_sync_notice", None) or "").strip() or None,
        error=p.error,
        worker_concurrency=p.worker_concurrency,
        created_at=p.created_at,
        updated_at=p.updated_at,
        vuln_confirmed=summary["vuln_confirmed"],
        vuln_false_positive=summary["vuln_false_positive"],
        vuln_pending=summary["vuln_pending"],
        files_total=summary["files_total"],
        files_weighted=summary["files_weighted"],
        files_skipped=summary["files_skipped"],
        files_audited=summary["files_audited"],
        files_weight100=int(summary.get("files_weight100") or 0),
        files_weight100_audited=int(summary.get("files_weight100_audited") or 0),
        sinks_queued=int(summary.get("sinks_queued") or 0),
        sinks_done=int(summary.get("sinks_done") or 0),
        bypass_queued=int(summary.get("bypass_queued") or 0),
        bypass_done=int(summary.get("bypass_done") or 0),
        weight_exts=weight_exts,
        worker_rounds=summary["worker_rounds"],
        unconstrained_rounds=summary["unconstrained_rounds"],
        tokens_input=summary["tokens_input"],
        tokens_output=summary["tokens_output"],
        tokens_cached=summary["tokens_cached"],
        tokens_total=summary["tokens_total"],
        recon_subphases=recon_subphases_for_list(
            p.id,
            summary["files_unmarked"],
            source_ext=bool(getattr(p, "recon_source_ext_enabled", True)),
            old_vulns=bool(getattr(p, "recon_old_vuln_enabled", True)),
            mark=bool(getattr(p, "recon_mark_enabled", True)),
        ),
        lab_setup_done=lab_done,
        lab_setup_retryable=is_lab_mode(verify_mode) and lab_failed,
        verifier_pending=int(summary.get("verifier_pending") or 0),
        **phase_fields,
    )


def _project_list_out(
    p: Project,
    summary: dict[str, int] | None,
    weight_exts: list,
) -> ProjectListItemOut:
    summary = summary or _empty_project_summary()
    verify_mode = project_verify_mode(p)
    lab_done, lab_failed = lab_setup_state(p.id)
    return ProjectListItemOut(
        id=p.id,
        name=p.name,
        source_type=p.source_type,
        source_url=p.source_url,
        identity=p.identity,
        status=p.status,
        phase=p.phase,
        recon_done=p.recon_done,
        code_intel_enabled=bool(getattr(p, "code_intel_enabled", False)),
        code_intel_status=(getattr(p, "code_intel_status", None) or "pending").strip() or "pending",
        code_intel_done=bool(getattr(p, "code_intel_done", False)),
        audit_mode=normalize_audit_mode(p.audit_mode),
        target_kind=normalize_target_kind(getattr(p, "target_kind", None)),
        vuln_categories=load_vuln_categories(getattr(p, "vuln_categories", None)),
        custom_audit_mode_id=getattr(p, "custom_audit_mode_id", None),
        custom_audit_mode_name=(getattr(p, "custom_audit_mode_name", None) or "").strip(),
        manual_lab=bool(p.manual_lab),
        verifier_enabled=bool(p.verifier_enabled),
        attack_chain_enabled=bool(getattr(p, "attack_chain_enabled", False)),
        attack_chain_done=bool(getattr(p, "attack_chain_done", False)),
        attack_chain_stopped=bool(getattr(p, "attack_chain_stopped", False)),
        dynamic_verify_enabled=verify_mode_enabled(verify_mode),
        dynamic_verify_mode=verify_mode,
        heuristic_enabled=bool(getattr(p, "heuristic_enabled", True)),
        heuristic_lite=bool(getattr(p, "heuristic_lite", False)),
        fast_enabled=bool(getattr(p, "fast_enabled", False)),
        fast_queue_frozen=bool(getattr(p, "fast_queue_frozen", False)),
        bypass_enabled=bool(getattr(p, "bypass_enabled", False)),
        bypass_queue_frozen=bool(getattr(p, "bypass_queue_frozen", False)),
        unconstrained_enabled=bool(getattr(p, "unconstrained_enabled", False)),
        unconstrained_done=bool(getattr(p, "unconstrained_done", False)),
        unconstrained_running=unconstrained_worker_running(p.id),
        heuristic_stopped=bool(getattr(p, "heuristic_stopped", False)),
        fast_stopped=bool(getattr(p, "fast_stopped", False)),
        bypass_stopped=bool(getattr(p, "bypass_stopped", False)),
        recon_source_ext_enabled=bool(getattr(p, "recon_source_ext_enabled", True)),
        recon_old_vuln_enabled=bool(getattr(p, "recon_old_vuln_enabled", True)),
        recon_mark_enabled=bool(getattr(p, "recon_mark_enabled", True)),
        llm_model=normalize_project_llm_model(getattr(p, "llm_model", None)) or "",
        max_llm_spend_usd=float(getattr(p, "max_llm_spend_usd", 0) or 0),
        continue_review_on_budget_exhausted=bool(
            getattr(p, "continue_review_on_budget_exhausted", False)
        ),
        llm_spend_usd=float(summary.get("llm_spend_usd") or 0),
        source_sync_error=(getattr(p, "source_sync_error", None) or "").strip() or None,
        source_sync_notice=(getattr(p, "source_sync_notice", None) or "").strip() or None,
        error=p.error,
        worker_concurrency=p.worker_concurrency,
        created_at=p.created_at,
        updated_at=p.updated_at,
        vuln_confirmed=summary["vuln_confirmed"],
        vuln_false_positive=summary["vuln_false_positive"],
        vuln_pending=summary["vuln_pending"],
        files_total=summary["files_total"],
        files_weighted=summary["files_weighted"],
        files_skipped=summary["files_skipped"],
        files_audited=summary["files_audited"],
        files_weight100=int(summary.get("files_weight100") or 0),
        files_weight100_audited=int(summary.get("files_weight100_audited") or 0),
        sinks_queued=int(summary.get("sinks_queued") or 0),
        sinks_done=int(summary.get("sinks_done") or 0),
        bypass_queued=int(summary.get("bypass_queued") or 0),
        bypass_done=int(summary.get("bypass_done") or 0),
        weight_exts=weight_exts,
        worker_rounds=summary["worker_rounds"],
        unconstrained_rounds=summary["unconstrained_rounds"],
        tokens_input=summary["tokens_input"],
        tokens_output=summary["tokens_output"],
        tokens_cached=summary["tokens_cached"],
        tokens_total=summary["tokens_total"],
        project_paused=is_project_paused(p.id),
        recon_subphases=recon_subphases_for_list(
            p.id,
            summary["files_unmarked"],
            source_ext=bool(getattr(p, "recon_source_ext_enabled", True)),
            old_vulns=bool(getattr(p, "recon_old_vuln_enabled", True)),
            mark=bool(getattr(p, "recon_mark_enabled", True)),
        ),
        lab_setup_done=lab_done,
        lab_setup_retryable=is_lab_mode(verify_mode) and lab_failed,
        verifier_pending=int(summary.get("verifier_pending") or 0),
    )


def _iso_stamp(value) -> str:
    if value is None:
        return ""
    if hasattr(value, "isoformat"):
        return value.isoformat()
    return str(value)


def _project_list_etag(
    db,
    *,
    q: str,
    run_status: str,
    limit: int,
    offset: int,
    page_ids: list[int],
    status_counts: ProjectRunStatusCounts,
) -> str:
    chunks = [
        q or "",
        run_status,
        str(limit),
        str(offset),
        str(status_counts.all),
        str(status_counts.running),
        str(status_counts.paused),
        str(status_counts.completed),
        ",".join(str(i) for i in page_ids),
        ",".join("1" if is_project_paused(pid) else "0" for pid in page_ids),
    ]
    if page_ids:
        chunks.append(
            _iso_stamp(db.query(func.max(Project.updated_at)).filter(Project.id.in_(page_ids)).scalar())
        )
        # Avoid MAX(updated_at) on file_weights: large projects + SQLite write
        # locks make list/detail polls miss the 30s frontend timeout.
        # Worker progress still invalidates via TokenUsage / PhaseRun ids.
        chunks.append(
            _iso_stamp(db.query(func.max(Vuln.updated_at)).filter(Vuln.project_id.in_(page_ids)).scalar())
        )
        chunks.append(
            _iso_stamp(db.query(func.max(Sink.updated_at)).filter(Sink.project_id.in_(page_ids)).scalar())
        )
        chunks.append(
            _iso_stamp(
                db.query(func.max(BypassTarget.updated_at))
                .filter(BypassTarget.project_id.in_(page_ids))
                .scalar()
            )
        )
        chunks.append(
            str(db.query(func.max(TokenUsage.id)).filter(TokenUsage.project_id.in_(page_ids)).scalar() or 0)
        )
        chunks.append(
            str(
                db.query(func.max(PhaseRun.id))
                .filter(PhaseRun.project_id.in_(page_ids), PhaseRun.phase == "worker")
                .scalar()
                or 0
            )
        )
    digest = hashlib.sha256("|".join(chunks).encode("utf-8")).hexdigest()
    return digest


def _project_detail_etag(db, p: Project) -> str:
    base = _project_list_etag(
        db,
        q="",
        run_status="detail",
        limit=1,
        offset=0,
        page_ids=[p.id],
        status_counts=ProjectRunStatusCounts(all=1),
    )
    try:
        extra = json.dumps(get_phase_states(p.id), sort_keys=True, default=str)
    except Exception:  # noqa: BLE001
        extra = ""
    return hashlib.sha256(f"{base}|{extra}".encode("utf-8")).hexdigest()


def _apply_project_search(query, q: str):
    tokens = [t for t in (q or "").strip().lower().split() if t]
    if not tokens:
        return query
    for token in tokens:
        pattern = f"%{token}%"
        query = query.filter(
            or_(
                Project.name.ilike(pattern),
                Project.identity.ilike(pattern),
                Project.source_url.ilike(pattern),
                Project.source_type.ilike(pattern),
                Project.llm_model.ilike(pattern),
                Project.custom_audit_mode_name.ilike(pattern),
                Project.audit_mode.ilike(pattern),
                Project.status.ilike(pattern),
                cast(Project.id, String).ilike(pattern),
            )
        )
    return query


def _project_run_bucket(status: str, project_paused: bool) -> str:
    if status == "completed":
        return "completed"
    if status == "paused" or project_paused:
        return "paused"
    if status in {"cancelled", "error"}:
        return "stopped"
    return "running"


def _filter_project_ids(
    rows: list[tuple[int, str]],
    run_status: str,
) -> tuple[list[int], ProjectRunStatusCounts]:
    counts = ProjectRunStatusCounts()
    filtered: list[int] = []
    for pid, status in rows:
        paused = is_project_paused(pid)
        bucket = _project_run_bucket(status, paused)
        counts.all += 1
        if bucket == "running":
            counts.running += 1
        elif bucket == "paused":
            counts.paused += 1
        elif bucket == "completed":
            counts.completed += 1
        if run_status == "all" or run_status == bucket:
            filtered.append(pid)
    return filtered, counts


def _upload_zip_stem(filename: str | None) -> str:
    """Project name from the upload filename: basename only, never a path."""
    name = Path(str(filename or "").replace("\\", "/")).name
    if not name or name in {".", ".."}:
        return "upload"
    stem = name.rsplit(".", 1)[0].strip()
    return stem or "upload"


@router.get("", response_model=ProjectListOut)
def list_projects(
    limit: int = Query(5, ge=1, le=100),
    offset: int = Query(0, ge=0),
    q: str = Query(""),
    run_status: str = Query("all", pattern="^(all|running|paused|completed)$"),
    since: str = Query(""),
) -> ProjectListOut:
    with SessionLocal() as db:
        query = _apply_project_search(db.query(Project.id, Project.status), q)
        id_status_rows = query.order_by(Project.id.desc()).all()
        filtered_ids, status_counts = _filter_project_ids(id_status_rows, run_status)
        total = len(filtered_ids)
        page_ids = filtered_ids[offset : offset + limit]
        etag = _project_list_etag(
            db,
            q=q,
            run_status=run_status,
            limit=limit,
            offset=offset,
            page_ids=page_ids,
            status_counts=status_counts,
        )
        if since.strip().strip('"') == etag:
            return ProjectListOut(
                items=[],
                total=total,
                limit=limit,
                offset=offset,
                status_counts=status_counts,
                etag=etag,
                unchanged=True,
            )
        if not page_ids:
            return ProjectListOut(
                items=[],
                total=total,
                limit=limit,
                offset=offset,
                status_counts=status_counts,
                etag=etag,
            )
        loaded = (
            db.query(Project)
            .options(load_only(*_PROJECT_LIST_LOAD))
            .filter(Project.id.in_(page_ids))
            .all()
        )
        by_id = {p.id: p for p in loaded}
        page_rows = [by_id[pid] for pid in page_ids if pid in by_id]
        summaries = _project_summaries(db, page_ids)
        exts = indexed_weight_exts(db, page_ids)
        items = [
            _project_list_out(p, summaries.get(p.id), exts.get(p.id, []))
            for p in page_rows
        ]
        return ProjectListOut(
            items=items,
            total=total,
            limit=limit,
            offset=offset,
            status_counts=status_counts,
            etag=etag,
        )


@router.get("/names", response_model=list[ProjectNameOut])
def list_project_names() -> list[ProjectNameOut]:
    with SessionLocal() as db:
        rows = (
            db.query(
                Project.id,
                Project.name,
                Project.target_kind,
                Project.dynamic_verify_mode,
                Project.dynamic_verify_enabled,
            )
            .order_by(Project.id.desc())
            .all()
        )
        items: list[ProjectNameOut] = []
        for pid, name, kind, mode, enabled in rows:
            verify_mode = project_verify_mode_values(mode, enabled)
            items.append(
                ProjectNameOut(
                    id=int(pid),
                    name=name or "",
                    target_kind=normalize_target_kind(kind),
                    dynamic_verify_mode=verify_mode,
                    dynamic_verify_enabled=verify_mode_enabled(verify_mode),
                )
            )
        return items


@router.get("/{project_id}", response_model=ProjectOut)
def get_project(
    project_id: int,
    since: str = Query(""),
) -> ProjectOut:
    with SessionLocal() as db:
        p = db.get(Project, project_id)
        if not p:
            raise HTTPException(404, "项目不存在")
    if p.status == "completed":
        reclaim_premature_project_complete(project_id)
        with SessionLocal() as db:
            p = db.get(Project, project_id)
            if not p:
                raise HTTPException(404, "项目不存在")
    with SessionLocal() as db:
        etag = _project_detail_etag(db, p)
        if since.strip().strip('"') == etag:
            return ProjectOut(
                id=p.id,
                name=p.name,
                source_type=p.source_type,
                status=p.status,
                phase=p.phase,
                recon_done=p.recon_done,
                code_intel_enabled=bool(getattr(p, "code_intel_enabled", False)),
                code_intel_status=(getattr(p, "code_intel_status", None) or "pending").strip() or "pending",
                code_intel_done=bool(getattr(p, "code_intel_done", False)),
                created_at=p.created_at,
                updated_at=p.updated_at,
                etag=etag,
                unchanged=True,
            )
        out = _project_out(db, p)
        out.etag = etag
        return out


@router.post("", response_model=ProjectOut)
def create_project_github(body: ProjectCreate) -> ProjectOut:
    if body.source_type != "github":
        raise HTTPException(400, "请使用 /api/projects/upload 上传 zip")
    if not (body.source_url or "").strip():
        raise HTTPException(400, "缺少 source_url")
    name = (body.name or "").strip() or body.source_url.strip().rstrip("/").split("/")[-1]
    try:
        audit_mode = parse_audit_mode(body.audit_mode)
        target_kind = parse_target_kind(body.target_kind)
        vuln_categories = parse_create_vuln_categories(body.vuln_categories)
        manual_lab_prompt = normalize_manual_lab_prompt(body.manual_lab_prompt)
        worker_hint = normalize_worker_hint(body.worker_hint)
        focus = parse_bounty_focus(body.bounty_focus)
        recon_hint = normalize_recon_hint(body.recon_hint)
        max_llm_spend_usd = parse_max_llm_spend_usd(body.max_llm_spend_usd)
        heuristic_enabled, fast_enabled, bypass_enabled, unconstrained_enabled = parse_mining_paths(
            heuristic_enabled=body.heuristic_enabled,
            fast_enabled=body.fast_enabled,
            bypass_enabled=body.bypass_enabled,
            unconstrained_enabled=body.unconstrained_enabled,
        )
        source_ext_on, old_vuln_on, mark_on = parse_recon_options(
            recon_source_ext_enabled=body.recon_source_ext_enabled,
            recon_old_vuln_enabled=body.recon_old_vuln_enabled,
            recon_mark_enabled=body.recon_mark_enabled,
        )
        assert_mining_recon_coupling(
            heuristic_enabled=heuristic_enabled,
            bypass_enabled=bypass_enabled,
            recon_mark_enabled=mark_on,
            recon_old_vuln_enabled=old_vuln_on,
        )
        heuristic_lite = parse_heuristic_lite(body.heuristic_lite)
        verify_mode_arg = body.dynamic_verify_mode
        if verify_mode_arg is None and is_component_target(target_kind):
            verify_mode_arg = create_verify_defaults(target_kind)["dynamic_verify_mode"]
        verify_mode = resolve_verify_mode(
            mode=verify_mode_arg,
            enabled=body.dynamic_verify_enabled,
            manual_lab=body.manual_lab,
            manual_lab_prompt=manual_lab_prompt,
        )
        assert_verify_mode_allowed_for_runtime(
            verify_mode,
            manual_lab=body.manual_lab,
            manual_lab_prompt=manual_lab_prompt,
        )
    except ValueError as exc:
        raise HTTPException(400, str(exc)) from exc
    with SessionLocal() as db:
        try:
            custom_preset = None
            if audit_mode == AUDIT_MODE_CUSTOM:
                custom_preset = cam.resolve_custom_for_project(
                    db, custom_audit_mode_id=body.custom_audit_mode_id
                )
        except ValueError as exc:
            raise HTTPException(400, str(exc)) from exc
        p = Project(
            name=name,
            source_type="github",
            source_url=body.source_url.strip(),
            status="pending",
            phase="pending",
            audit_mode=audit_mode,
            bounty_focus=json.dumps(focus) if focus is not None else None,
            target_kind=target_kind,
            vuln_categories=json.dumps(vuln_categories),
            manual_lab=bool(body.manual_lab) if verify_mode == VERIFY_MODE_LAB else False,
            manual_lab_prompt=manual_lab_prompt or None if verify_mode == VERIFY_MODE_LAB else None,
            verifier_enabled=bool(body.verifier_enabled),
            attack_chain_enabled=bool(body.attack_chain_enabled),
            heuristic_enabled=heuristic_enabled,
            heuristic_lite=heuristic_lite,
            fast_enabled=fast_enabled,
            bypass_enabled=bypass_enabled,
            unconstrained_enabled=unconstrained_enabled,
            recon_source_ext_enabled=source_ext_on,
            recon_old_vuln_enabled=old_vuln_on,
            recon_mark_enabled=mark_on,
            llm_model=normalize_project_llm_model(body.llm_model),
            worker_hint=worker_hint or None,
            recon_hint=recon_hint or None,
            max_llm_spend_usd=max_llm_spend_usd,
            continue_review_on_budget_exhausted=bool(body.continue_review_on_budget_exhausted),
            **code_intel_create_fields(enabled=bool(body.code_intel_enabled)),
        )
        if custom_preset is not None:
            cam.apply_project_custom_snapshot(p, custom_preset)
        else:
            cam.clear_project_custom_snapshot(p)
        apply_verify_mode(p, verify_mode)
        db.add(p)
        db.commit()
        db.refresh(p)
        pid = p.id
        settings_row = db.query(AppSettings).first()
        pat = (settings_row.github_pat if settings_row else None) or None
        out = _project_out(db, p)
    ensure_project_dirs(pid)
    if verify_mode == VERIFY_MODE_LAB and manual_lab_prompt:
        finish_manual_lab(pid, manual_lab_prompt)
    try:
        from ..services.github_discover import mark_candidate_imported

        mark_candidate_imported(source_url=body.source_url.strip(), project_id=pid)
    except Exception:  # noqa: BLE001
        pass
    start_ingest_and_audit(pid, source_type="github", source_url=body.source_url.strip(), github_pat=pat)
    return out


@router.post("/upload", response_model=ProjectOut)
async def create_project_zip(
    file: UploadFile = File(...),
    name: str = Form(""),
    audit_mode: str = Form("bounty"),
    bounty_focus: str = Form(""),
    target_kind: str = Form("web"),
    vuln_categories: str = Form(""),
    custom_audit_mode_id: str = Form(""),
    manual_lab: bool = Form(False),
    manual_lab_prompt: str = Form(""),
    verifier_enabled: bool = Form(False),
    attack_chain_enabled: bool = Form(False),
    code_intel_enabled: bool = Form(False),
    dynamic_verify_enabled: bool = Form(False),
    dynamic_verify_mode: str = Form(""),
    heuristic_enabled: str = Form("false"),
    heuristic_lite: str = Form("false"),
    fast_enabled: str = Form("false"),
    bypass_enabled: str = Form("false"),
    unconstrained_enabled: str = Form("true"),
    recon_source_ext_enabled: str = Form("false"),
    recon_old_vuln_enabled: str = Form("false"),
    recon_mark_enabled: str = Form("false"),
    llm_model: str = Form(""),
    worker_hint: str = Form(""),
    recon_hint: str = Form(""),
    max_llm_spend_usd: str = Form("0"),
    continue_review_on_budget_exhausted: bool = Form(False),
) -> ProjectOut:
    raw_name = name.strip() or _upload_zip_stem(file.filename)
    try:
        mode = parse_audit_mode(audit_mode)
        focus = parse_bounty_focus(json.loads(bounty_focus) if bounty_focus else None)
        kind = parse_target_kind(target_kind)
        categories = parse_create_vuln_categories(vuln_categories)
        prompt = normalize_manual_lab_prompt(manual_lab_prompt)
        hint = normalize_worker_hint(worker_hint)
        recon = normalize_recon_hint(recon_hint)
        spend_cap = parse_max_llm_spend_usd(max_llm_spend_usd)
        heuristic_on, fast_on, bypass_on, unconstrained_on = parse_mining_paths(
            heuristic_enabled=heuristic_enabled,
            fast_enabled=fast_enabled,
            bypass_enabled=bypass_enabled,
            unconstrained_enabled=unconstrained_enabled,
        )
        source_ext_on, old_vuln_on, mark_on = parse_recon_options(
            recon_source_ext_enabled=recon_source_ext_enabled,
            recon_old_vuln_enabled=recon_old_vuln_enabled,
            recon_mark_enabled=recon_mark_enabled,
        )
        assert_mining_recon_coupling(
            heuristic_enabled=heuristic_on,
            bypass_enabled=bypass_on,
            recon_mark_enabled=mark_on,
            recon_old_vuln_enabled=old_vuln_on,
        )
        lite_on = parse_heuristic_lite(heuristic_lite)
        verify_mode_arg = dynamic_verify_mode or None
        if verify_mode_arg is None and is_component_target(kind):
            verify_mode_arg = create_verify_defaults(kind)["dynamic_verify_mode"]
        verify_mode = resolve_verify_mode(
            mode=verify_mode_arg,
            enabled=dynamic_verify_enabled,
            manual_lab=manual_lab,
            manual_lab_prompt=prompt,
        )
        assert_verify_mode_allowed_for_runtime(
            verify_mode,
            manual_lab=manual_lab,
            manual_lab_prompt=prompt,
        )
    except ValueError as exc:
        raise HTTPException(400, str(exc)) from exc
    custom_id = None
    raw_custom = (custom_audit_mode_id or "").strip()
    if raw_custom:
        try:
            custom_id = int(raw_custom)
        except ValueError as exc:
            raise HTTPException(400, "custom_audit_mode_id 必须是整数") from exc
    with SessionLocal() as db:
        try:
            custom_preset = None
            if mode == AUDIT_MODE_CUSTOM:
                custom_preset = cam.resolve_custom_for_project(db, custom_audit_mode_id=custom_id)
        except ValueError as exc:
            raise HTTPException(400, str(exc)) from exc
        p = Project(
            name=raw_name,
            source_type="zip",
            status="pending",
            phase="pending",
            audit_mode=mode,
            bounty_focus=json.dumps(focus) if focus is not None else None,
            target_kind=kind,
            vuln_categories=json.dumps(categories),
            manual_lab=bool(manual_lab) if verify_mode == VERIFY_MODE_LAB else False,
            manual_lab_prompt=prompt or None if verify_mode == VERIFY_MODE_LAB else None,
            verifier_enabled=bool(verifier_enabled),
            attack_chain_enabled=bool(attack_chain_enabled),
            heuristic_enabled=heuristic_on,
            heuristic_lite=lite_on,
            fast_enabled=fast_on,
            bypass_enabled=bypass_on,
            unconstrained_enabled=unconstrained_on,
            recon_source_ext_enabled=source_ext_on,
            recon_old_vuln_enabled=old_vuln_on,
            recon_mark_enabled=mark_on,
            llm_model=normalize_project_llm_model(llm_model),
            worker_hint=hint or None,
            recon_hint=recon or None,
            max_llm_spend_usd=spend_cap,
            continue_review_on_budget_exhausted=bool(continue_review_on_budget_exhausted),
            **code_intel_create_fields(enabled=bool(code_intel_enabled)),
        )
        if custom_preset is not None:
            cam.apply_project_custom_snapshot(p, custom_preset)
        else:
            cam.clear_project_custom_snapshot(p)
        apply_verify_mode(p, verify_mode)
        db.add(p)
        db.commit()
        db.refresh(p)
        pid = p.id
        out = _project_out(db, p)
    ensure_project_dirs(pid)
    if verify_mode == VERIFY_MODE_LAB and prompt:
        finish_manual_lab(pid, prompt)
    tmp = Path(tempfile.mkdtemp(prefix="vh-zip-"))
    zip_path = tmp / "src.zip"
    try:
        await _save_upload_to_path(file, zip_path)
    except Exception as exc:
        force_rmtree(tmp)
        _rollback_zip_project(pid)
        raise HTTPException(500, f"zip 保存失败: {exc}") from exc
    start_ingest_and_audit(pid, source_type="zip", zip_path=zip_path)
    return out


@router.patch("/{project_id}", response_model=ProjectOut)
def update_project(project_id: int, body: ProjectUpdate) -> ProjectOut:
    if (
        body.audit_mode is None
        and body.target_kind is None
        and body.vuln_categories is None
        and body.custom_audit_mode_id is None
        and body.manual_lab is None
        and body.manual_lab_prompt is None
        and body.verifier_enabled is None
        and body.attack_chain_enabled is None
        and body.code_intel_enabled is None
        and body.dynamic_verify_enabled is None
        and body.dynamic_verify_mode is None
        and body.heuristic_enabled is None
        and body.heuristic_lite is None
        and body.fast_enabled is None
        and body.bypass_enabled is None
        and body.unconstrained_enabled is None
        and body.recon_source_ext_enabled is None
        and body.recon_old_vuln_enabled is None
        and body.recon_mark_enabled is None
        and body.llm_model is None
        and body.worker_hint is None
        and body.bounty_focus is None
        and body.recon_hint is None
        and body.max_llm_spend_usd is None
        and body.continue_review_on_budget_exhausted is None
    ):
        raise HTTPException(400, "没有需要更新的字段")
    mode = None
    kind = None
    categories = None
    prompt = None
    hint = None
    recon = None
    spend_cap = None
    try:
        if body.audit_mode is not None:
            mode = parse_audit_mode(body.audit_mode)
        if body.target_kind is not None:
            kind = parse_target_kind(body.target_kind)
        if body.vuln_categories is not None:
            categories = parse_vuln_categories(body.vuln_categories, require_frontend=True)
        if body.manual_lab_prompt is not None:
            prompt = normalize_manual_lab_prompt(body.manual_lab_prompt)
        if body.worker_hint is not None:
            hint = normalize_worker_hint(body.worker_hint)
        if body.bounty_focus is not None:
            parse_bounty_focus(body.bounty_focus)
        if body.recon_hint is not None:
            recon = normalize_recon_hint(body.recon_hint)
        if body.max_llm_spend_usd is not None:
            spend_cap = parse_max_llm_spend_usd(body.max_llm_spend_usd)
    except ValueError as exc:
        raise HTTPException(400, str(exc)) from exc
    paths_changed = False
    recon_opts_changed = False
    audit_mode_changed = False
    new_mode_for_note = "bounty"
    custom_name_for_note = None
    with SessionLocal() as db:
        p = db.get(Project, project_id)
        if not p:
            raise HTTPException(404, "项目不存在")
        old_mode = normalize_audit_mode(p.audit_mode)
        old_kind = normalize_target_kind(getattr(p, "target_kind", None))
        old_categories = load_vuln_categories(getattr(p, "vuln_categories", None))
        old_custom_id = getattr(p, "custom_audit_mode_id", None)
        old_verifier = bool(p.verifier_enabled)
        old_attack_chain = bool(getattr(p, "attack_chain_enabled", False))
        old_code_intel = bool(getattr(p, "code_intel_enabled", False))
        old_verify_mode = project_verify_mode(p)
        old_dynamic = old_verify_mode != VERIFY_MODE_OFF
        old_heuristic = bool(getattr(p, "heuristic_enabled", True))
        old_lite = bool(getattr(p, "heuristic_lite", False))
        old_fast = bool(getattr(p, "fast_enabled", False))
        old_bypass = bool(getattr(p, "bypass_enabled", False))
        old_unconstrained = bool(getattr(p, "unconstrained_enabled", False))
        old_source_ext = bool(getattr(p, "recon_source_ext_enabled", True))
        old_old_vuln = bool(getattr(p, "recon_old_vuln_enabled", True))
        old_mark = bool(getattr(p, "recon_mark_enabled", True))
        old_llm_model = normalize_project_llm_model(getattr(p, "llm_model", None))
        old_worker_hint = (getattr(p, "worker_hint", None) or "").strip()
        old_recon_hint = (getattr(p, "recon_hint", None) or "").strip()
        old_max_llm_spend_usd = float(getattr(p, "max_llm_spend_usd", 0) or 0)
        old_continue_review = bool(
            getattr(p, "continue_review_on_budget_exhausted", False)
        )
        if kind is not None:
            p.target_kind = kind
        if categories is not None:
            p.vuln_categories = json.dumps(categories)
        mining_or_recon = (
            body.heuristic_enabled is not None
            or body.fast_enabled is not None
            or body.bypass_enabled is not None
            or body.unconstrained_enabled is not None
            or body.heuristic_lite is not None
            or body.recon_source_ext_enabled is not None
            or body.recon_old_vuln_enabled is not None
            or body.recon_mark_enabled is not None
        )
        if mining_or_recon:
            try:
                heuristic_on, fast_on, bypass_on, unconstrained_on = parse_mining_paths(
                    heuristic_enabled=old_heuristic if body.heuristic_enabled is None else body.heuristic_enabled,
                    fast_enabled=old_fast if body.fast_enabled is None else body.fast_enabled,
                    bypass_enabled=old_bypass if body.bypass_enabled is None else body.bypass_enabled,
                    unconstrained_enabled=(
                        old_unconstrained
                        if body.unconstrained_enabled is None
                        else body.unconstrained_enabled
                    ),
                    default_heuristic=old_heuristic,
                    default_fast=old_fast,
                    default_bypass=old_bypass,
                    default_unconstrained=old_unconstrained,
                )
                source_ext_on, old_vuln_on, mark_on = parse_recon_options(
                    recon_source_ext_enabled=(
                        old_source_ext
                        if body.recon_source_ext_enabled is None
                        else body.recon_source_ext_enabled
                    ),
                    recon_old_vuln_enabled=(
                        old_old_vuln if body.recon_old_vuln_enabled is None else body.recon_old_vuln_enabled
                    ),
                    recon_mark_enabled=old_mark if body.recon_mark_enabled is None else body.recon_mark_enabled,
                    default_source_ext=old_source_ext,
                    default_old_vuln=old_old_vuln,
                    default_mark=old_mark,
                )
                assert_mining_recon_coupling(
                    heuristic_enabled=heuristic_on,
                    bypass_enabled=bypass_on,
                    recon_mark_enabled=mark_on,
                    recon_old_vuln_enabled=old_vuln_on,
                )
            except MiningPathError as exc:
                raise HTTPException(400, str(exc)) from exc
            lite_on = parse_heuristic_lite(
                old_lite if body.heuristic_lite is None else body.heuristic_lite,
                default=old_lite,
            )
            p.heuristic_enabled = heuristic_on
            p.heuristic_lite = lite_on
            p.fast_enabled = fast_on
            p.bypass_enabled = bypass_on
            p.unconstrained_enabled = unconstrained_on
            p.recon_source_ext_enabled = source_ext_on
            p.recon_old_vuln_enabled = old_vuln_on
            p.recon_mark_enabled = mark_on
            if unconstrained_on and not old_unconstrained:
                p.unconstrained_done = False
            paths_changed = (
                heuristic_on != old_heuristic
                or fast_on != old_fast
                or bypass_on != old_bypass
                or unconstrained_on != old_unconstrained
                or lite_on != old_lite
            )
            recon_opts_changed = (
                source_ext_on != old_source_ext
                or old_vuln_on != old_old_vuln
                or mark_on != old_mark
            )
            if recon_opts_changed:
                align_recon_done(
                    p,
                    flags={
                        "source_ext": source_ext_on,
                        "old_vulns": old_vuln_on,
                        "mark": mark_on,
                    },
                )
                turned = []
                if source_ext_on != old_source_ext:
                    turned.append("扩展名" + ("开" if source_ext_on else "关"))
                if old_vuln_on != old_old_vuln:
                    turned.append("历史漏洞" + ("开" if old_vuln_on else "关"))
                if mark_on != old_mark:
                    turned.append("文件定权" + ("开" if mark_on else "关"))
                live_log.system(project_id, "侦察选项已改：" + "、".join(turned))
        next_mode = mode if mode is not None else old_mode
        if next_mode == AUDIT_MODE_CUSTOM and (mode is not None or body.custom_audit_mode_id is not None):
            preset_id = (
                body.custom_audit_mode_id
                if body.custom_audit_mode_id is not None
                else old_custom_id
            )
            try:
                preset = cam.resolve_custom_for_project(db, custom_audit_mode_id=preset_id)
            except ValueError as exc:
                raise HTTPException(400, str(exc)) from exc
            cam.apply_project_custom_snapshot(p, preset)
        elif mode is not None and next_mode != AUDIT_MODE_CUSTOM:
            p.audit_mode = next_mode
            cam.clear_project_custom_snapshot(p)
        if prompt is not None:
            p.manual_lab_prompt = prompt or None
            if body.manual_lab is None:
                p.manual_lab = bool(prompt)
        if body.manual_lab is not None:
            p.manual_lab = bool(body.manual_lab)
        if body.verifier_enabled is not None:
            p.verifier_enabled = bool(body.verifier_enabled)
        if body.attack_chain_enabled is not None:
            p.attack_chain_enabled = bool(body.attack_chain_enabled)
        if body.code_intel_enabled is not None:
            next_ci = bool(body.code_intel_enabled)
            p.code_intel_enabled = next_ci
            if next_ci and not old_code_intel:
                p.code_intel_status = "pending"
                p.code_intel_done = False
                p.code_intel_error = None
                # 地图门闩含 MarkCodeIntel。尚未点名时清掉 recon_done，下一轮侦察再点名；不打断当前轮。
                if not requested_backends(project_id):
                    p.recon_done = False
                    if (p.phase or "") not in ("pending", "ingesting", "recon"):
                        p.phase = "recon"
            elif not next_ci and old_code_intel:
                p.code_intel_status = "skipped"
                p.code_intel_done = False
                p.code_intel_error = None
        if body.dynamic_verify_mode is not None or body.dynamic_verify_enabled is not None:
            try:
                next_verify = resolve_verify_mode(
                    mode=body.dynamic_verify_mode,
                    enabled=body.dynamic_verify_enabled,
                    current_mode=old_verify_mode,
                    current_enabled=old_dynamic,
                )
            except ValueError as exc:
                raise HTTPException(400, str(exc)) from exc
            manual_for_gate = body.manual_lab if body.manual_lab is not None else p.manual_lab
            prompt_for_gate = (
                prompt if prompt is not None else (p.manual_lab_prompt or "")
            )
            try:
                assert_verify_mode_allowed_for_runtime(
                    next_verify,
                    manual_lab=manual_for_gate,
                    manual_lab_prompt=prompt_for_gate,
                )
            except ValueError as exc:
                raise HTTPException(400, str(exc)) from exc
            apply_verify_mode(p, next_verify)
            if next_verify != VERIFY_MODE_LAB:
                if body.manual_lab is None and prompt is None:
                    p.manual_lab = False
        if body.llm_model is not None:
            p.llm_model = normalize_project_llm_model(body.llm_model)
        if hint is not None:
            p.worker_hint = hint or None
        if body.bounty_focus is not None:
            p.bounty_focus = json.dumps(parse_bounty_focus(body.bounty_focus))
        if recon is not None:
            p.recon_hint = recon or None
        if spend_cap is not None:
            p.max_llm_spend_usd = spend_cap
        if body.continue_review_on_budget_exhausted is not None:
            p.continue_review_on_budget_exhausted = bool(
                body.continue_review_on_budget_exhausted
            )
        try:
            assert_verify_mode_allowed_for_runtime(
                project_verify_mode(p),
                manual_lab=p.manual_lab,
                manual_lab_prompt=p.manual_lab_prompt,
            )
        except ValueError as exc:
            raise HTTPException(400, str(exc)) from exc
        db.commit()
        db.refresh(p)
        out = _project_out(db, p)
        new_mode_for_note = normalize_audit_mode(out.audit_mode)
        custom_name_for_note = out.custom_audit_mode_name or None
        audit_mode_changed = new_mode_for_note != old_mode or (
            new_mode_for_note == AUDIT_MODE_CUSTOM and out.custom_audit_mode_id != old_custom_id
        )
        sync_notes = prompt is not None
        notes_text = out.manual_lab_prompt
        restarted = False
        if body.verifier_enabled is True and not old_verifier:
            queued = enqueue_confirmed_frontend(project_id)
            live_log.system(project_id, f"已开启 Verifier，排队 {queued} 条前台漏洞")
            note_verifier_enabled(project_id)
            if p.status == "completed" and queued > 0:
                p.status = "auditing"
                p.phase = "verifier"
                db.commit()
                db.refresh(p)
                out = _project_out(db, p)
                restarted = True
            elif p.status not in ("completed", "cancelled", "error", "pending", "ingesting"):
                restarted = True
        elif body.verifier_enabled is False and old_verifier:
            live_log.system(project_id, "已关闭 Verifier，不再对新的前台漏洞做互联网复测")
        if body.attack_chain_enabled is True and not old_attack_chain:
            live_log.system(project_id, "已开启攻击链串联，挖掘与审核结束后将尝试多漏洞串联")
            note_attack_chain_enabled(project_id)
            if p.status == "completed":
                p.status = "auditing"
                p.phase = "attack_chain"
                db.commit()
                db.refresh(p)
                out = _project_out(db, p)
                restarted = True
            elif p.status not in ("completed", "cancelled", "error", "pending", "ingesting"):
                restarted = True
        elif body.attack_chain_enabled is False and old_attack_chain:
            live_log.system(project_id, "已关闭攻击链串联")
        if body.code_intel_enabled is True and not old_code_intel:
            note_code_intel_enabled(project_id)
        elif body.code_intel_enabled is False and old_code_intel:
            note_code_intel_disabled(project_id)
        new_verify_mode = out.dynamic_verify_mode
        if new_verify_mode != old_verify_mode:
            if new_verify_mode == VERIFY_MODE_LAB:
                live_log.system(project_id, "已开启靶场动态验证，后续审核将搭建靶场并做动态复现")
            elif new_verify_mode == VERIFY_MODE_HARNESS:
                live_log.system(project_id, "已开启局部验证，后续审核用沙箱 harness 复现，不搭建 Docker 靶场")
            else:
                live_log.system(project_id, "已关闭动态验证，后续审核仅静态复核")
            note_dynamic_verify_changed(project_id, enabled=new_verify_mode != VERIFY_MODE_OFF)
            if new_verify_mode != VERIFY_MODE_OFF and p.status not in (
                "completed",
                "cancelled",
                "error",
                "pending",
                "ingesting",
            ):
                restarted = True
        if body.llm_model is not None:
            new_llm_model = normalize_project_llm_model(out.llm_model)
            if new_llm_model != old_llm_model:
                if new_llm_model:
                    live_log.system(
                        project_id,
                        f"项目模型已改为 {new_llm_model}，下一轮 Agent 生效",
                    )
                else:
                    live_log.system(project_id, "项目模型已改回全局默认，下一轮 Agent 生效")
        if kind is not None and normalize_target_kind(out.target_kind) != old_kind:
            live_log.system(
                project_id,
                f"审计对象已改为{target_kind_label(out.target_kind)}，下一轮 Agent 生效",
            )
        if categories is not None and categories != old_categories:
            live_log.system(
                project_id,
                f"漏洞类别已改为{vuln_categories_label(categories)}，下一轮 Agent 生效",
            )
        if hint is not None and (hint or "") != old_worker_hint:
            if hint:
                live_log.system(project_id, "挖掘 Worker 提示已更新，下一轮挖掘生效")
            else:
                live_log.system(project_id, "挖掘 Worker 提示已清空，下一轮挖掘不再注入")
        if recon is not None and (recon or "") != old_recon_hint:
            if recon:
                live_log.system(project_id, "Recon 提示已更新，下一轮侦察生效")
            else:
                live_log.system(project_id, "Recon 提示已清空，下一轮侦察不再注入")
        if spend_cap is not None and spend_cap != old_max_llm_spend_usd:
            from ..services.llm_pricing import format_usd

            if spend_cap:
                live_log.system(
                    project_id,
                    f"LLM 费用上限已改为 {format_usd(spend_cap)}，到达后将自动暂停",
                )
            else:
                live_log.system(project_id, "已取消 LLM 费用上限")
        continue_review = bool(
            getattr(p, "continue_review_on_budget_exhausted", False)
        )
        if continue_review != old_continue_review:
            live_log.system(
                project_id,
                "已开启“预算耗尽后继续审核”：仅处理已有待审/返修漏洞，队列清空后暂停"
                if continue_review
                else "已关闭“预算耗尽后继续审核”：预算耗尽后暂停全部阶段",
            )
        if (
            (spend_cap is not None and spend_cap != old_max_llm_spend_usd)
            or continue_review != old_continue_review
        ):
            maybe_pause_for_spend_budget(project_id)
            db.refresh(p)
            out = _project_out(db, p)
    if recon_opts_changed:
        note_recon_options_changed(project_id)
    if audit_mode_changed:
        note_audit_mode_changed(project_id, new_mode_for_note, custom_name=custom_name_for_note)
    if paths_changed:
        note_mining_paths_changed(
            project_id,
            heuristic_enabled=bool(out.heuristic_enabled),
            fast_enabled=bool(out.fast_enabled),
            bypass_enabled=bool(out.bypass_enabled),
            unconstrained_enabled=bool(out.unconstrained_enabled),
            heuristic_lite=bool(out.heuristic_lite),
        )
        if out.status == "completed" and not project_complete_gates(project_id):
            with SessionLocal() as db:
                p = db.get(Project, project_id)
                if p and p.status == "completed":
                    p.status = "paused"
                    p.phase = "worker"
                    db.commit()
                    db.refresh(p)
                    out = _project_out(db, p)
            live_log.system(
                project_id,
                "挖掘范围已扩大，项目改回暂停，续跑后按新范围继续",
                phase="worker",
            )
    if sync_notes:
        sync_manual_lab_notes(project_id, notes_text)
        if out.dynamic_verify_mode == VERIFY_MODE_LAB and notes_text:
            finish_manual_lab(project_id, notes_text)
    if restarted:
        start_audit(project_id)
    return out


def _phase_state_fields(project_id: int) -> dict:
    try:
        states = get_phase_states(project_id)
    except Exception:  # noqa: BLE001
        return {"phase_states": {}, "project_paused": False}
    return {"phase_states": states.get("phases") or {}, "project_paused": bool(states.get("project_paused"))}


def _ensure_can_pause(project_id: int) -> None:
    with SessionLocal() as db:
        p = db.get(Project, project_id)
        if not p:
            raise HTTPException(404, "项目不存在")
        if p.status == "completed":
            raise HTTPException(400, "已完成项目不可暂停")


@router.post("/{project_id}/pause")
def pause_project(project_id: int) -> dict:
    _ensure_can_pause(project_id)
    request_pause(project_id)
    return {"ok": True, **get_phase_states(project_id)}


@router.post("/{project_id}/resume")
def resume_project(project_id: int) -> dict:
    try:
        request_resume(project_id)
    except ValueError as e:
        raise HTTPException(400, str(e)) from e
    return {"ok": True, **get_phase_states(project_id)}


@router.post("/{project_id}/code-intelligence/rebuild")
def rebuild_code_intelligence(project_id: int) -> dict:
    from ..code_intelligence.service import request_rebuild

    with SessionLocal() as db:
        if not db.get(Project, project_id):
            raise HTTPException(404, "项目不存在")
    try:
        return request_rebuild(project_id)
    except ValueError as e:
        raise HTTPException(400, str(e)) from e


@router.post("/{project_id}/code-intelligence/ui")
def open_code_intelligence_ui(project_id: int) -> dict:
    from ..code_intelligence.service import request_ui

    with SessionLocal() as db:
        if not db.get(Project, project_id):
            raise HTTPException(404, "项目不存在")
    result = request_ui(project_id)
    if not result.get("ok"):
        raise HTTPException(400, result.get("error") or "无法打开图浏览器")
    return result


@router.get("/{project_id}/code-intelligence/symbols")
def code_intelligence_symbols(project_id: int, q: str = Query(..., min_length=1)) -> dict:
    from ..code_intelligence.query import find_symbol

    with SessionLocal() as db:
        if not db.get(Project, project_id):
            raise HTTPException(404, "项目不存在")
    return find_symbol(project_id, q)


@router.get("/{project_id}/code-intelligence/callers")
def code_intelligence_callers(project_id: int, symbol: str = Query(..., min_length=1)) -> dict:
    from ..code_intelligence.query import callers

    with SessionLocal() as db:
        if not db.get(Project, project_id):
            raise HTTPException(404, "项目不存在")
    return callers(project_id, symbol)


@router.get("/{project_id}/code-intelligence/callees")
def code_intelligence_callees(project_id: int, symbol: str = Query(..., min_length=1)) -> dict:
    from ..code_intelligence.query import callees

    with SessionLocal() as db:
        if not db.get(Project, project_id):
            raise HTTPException(404, "项目不存在")
    return callees(project_id, symbol)


@router.get("/{project_id}/phases/state")
def project_phase_state(project_id: int) -> dict:
    with SessionLocal() as db:
        if not db.get(Project, project_id):
            raise HTTPException(404, "项目不存在")
    return get_phase_states(project_id)


@router.get("/{project_id}/conversation", response_model=ConversationStateOut)
def get_project_conversation(
    project_id: int,
    log_phase: str = Query(..., min_length=1),
    thread_id: str | None = Query(default=None, max_length=128),
    round_id: int | None = None,
    activity: str | None = Query(default=None, max_length=32),
) -> ConversationStateOut:
    with SessionLocal() as db:
        if not db.get(Project, project_id):
            raise HTTPException(404, "项目不存在")
    metadata = {"thread_id": thread_id, "round_id": round_id}
    if activity is not None:
        metadata["activity"] = activity
    return ConversationStateOut(**get_conversation_state(project_id, log_phase, **metadata))


@router.post("/{project_id}/conversation")
def post_project_conversation(project_id: int, body: ConversationBody) -> dict:
    with SessionLocal() as db:
        if not db.get(Project, project_id):
            raise HTTPException(404, "项目不存在")
    try:
        return request_conversation(
            project_id,
            body.log_phase,
            body.action,
            body.message,
            thread_id=body.thread_id,
            round_id=body.round_id,
            activity=body.activity,
        )
    except ValueError as e:
        raise HTTPException(400, str(e)) from e


@router.post("/{project_id}/recon-subphases/{subphase}/rerun")
def rerun_recon_subphase(project_id: int, subphase: str) -> dict:
    with SessionLocal() as db:
        if not db.get(Project, project_id):
            raise HTTPException(404, "项目不存在")
    try:
        return request_recon_subphase_rerun(project_id, subphase)
    except ValueError as e:
        raise HTTPException(400, str(e)) from e


@router.post("/{project_id}/lab-setup/retry")
def retry_lab_setup(project_id: int, body: LabSetupRetryBody | None = None) -> dict:
    with SessionLocal() as db:
        if not db.get(Project, project_id):
            raise HTTPException(404, "项目不存在")
    try:
        msg = normalize_lab_retry_message((body.user_message if body else "") or "")
        return request_lab_setup_retry(project_id, msg)
    except ValueError as e:
        raise HTTPException(400, str(e)) from e


@router.post("/{project_id}/vuln-dedup")
def post_project_vuln_dedup(project_id: int, body: VulnDedupBody | None = None) -> dict:
    with SessionLocal() as db:
        if not db.get(Project, project_id):
            raise HTTPException(404, "项目不存在")
    try:
        ids = list((body.vuln_ids if body else None) or [])
        return request_vuln_dedup(project_id, ids)
    except ValueError as e:
        raise HTTPException(400, str(e)) from e


def _require_lab_project(project_id: int) -> Project:
    with SessionLocal() as db:
        p = db.get(Project, project_id)
        if not p:
            raise HTTPException(404, "项目不存在")
        mode = project_verify_mode(p)
        if not is_lab_mode(mode):
            raise HTTPException(400, "当前项目未开启靶场动态验证")
        return p


@router.get("/{project_id}/lab", response_model=ProjectLabOut)
def project_lab_status(project_id: int) -> ProjectLabOut:
    _require_lab_project(project_id)
    return ProjectLabOut.model_validate(get_lab_status(project_id))


@router.patch("/{project_id}/lab", response_model=ProjectLabOut)
def project_lab_patch(project_id: int, body: ProjectLabPatch) -> ProjectLabOut:
    _require_lab_project(project_id)
    result = patch_lab_ports(
        project_id,
        host_port=body.host_port,
        jdwp_host_port=body.jdwp_host_port,
        inspect_host_port=body.inspect_host_port,
        debugpy_host_port=body.debugpy_host_port,
    )
    if result.get("error") and not result.get("has_env"):
        raise HTTPException(400, str(result["error"]))
    return ProjectLabOut.model_validate(result)


@router.post("/{project_id}/lab/start", response_model=ProjectLabOut)
def project_lab_start(project_id: int) -> ProjectLabOut:
    _require_lab_project(project_id)
    result = start_lab(project_id)
    if not result.get("ok"):
        raise HTTPException(400, str(result.get("error") or "启动失败"))
    return ProjectLabOut.model_validate(result)


@router.post("/{project_id}/lab/stop", response_model=ProjectLabOut)
def project_lab_stop(project_id: int) -> ProjectLabOut:
    _require_lab_project(project_id)
    result = stop_lab(project_id)
    if not result.get("ok"):
        raise HTTPException(400, str(result.get("error") or "停止失败"))
    return ProjectLabOut.model_validate(result)


@router.post("/{project_id}/reset-progress", response_model=ProjectOut)
def reset_project_progress(project_id: int) -> ProjectOut:
    with SessionLocal() as db:
        if not db.get(Project, project_id):
            raise HTTPException(404, "项目不存在")
    try:
        request_worker_progress_reset(project_id)
    except ValueError as e:
        raise HTTPException(400, str(e)) from e
    with SessionLocal() as db:
        p = db.get(Project, project_id)
        if not p:
            raise HTTPException(404, "项目不存在")
        return _project_out(db, p)


@router.post("/{project_id}/cancel")
def cancel_project(project_id: int) -> dict:
    request_cancel(project_id)
    return {"ok": True}


@router.get("/{project_id}/events", response_model=EventsChunk)
def project_events(
    project_id: int,
    offset: int = 0,
    limit: int = 100,
    tail: bool = False,
    before: int | None = None,
    phase: str | None = None,
    session: int | None = None,
    all_sessions: bool = False,
    round_id: int | None = None,
    round_kind: str | None = None,
    activity: str | None = None,
    thread_id: str | None = None,
) -> EventsChunk:
    page = live_log.read_events(
        project_id,
        offset=offset,
        limit=limit,
        tail=tail,
        before=before,
        phase=phase,
        session=session,
        all_sessions=all_sessions,
        round_id=round_id,
        round_kind=round_kind,
        activity=activity,
        thread_id=thread_id,
    )
    return EventsChunk(
        events=page.events,
        offset=page.offset,
        done=page.done,
        oldest=page.oldest,
        has_older=page.has_older,
        total=page.total,
        file_end=page.file_end,
        session=page.session,
        session_count=page.session_count,
    )


@router.get("/{project_id}/stream")
async def project_stream(
    project_id: int,
    from_offset: int = 0,
    phase: str | None = None,
    session: int | None = None,
    all_sessions: bool = False,
    round_id: int | None = None,
    round_kind: str | None = None,
    activity: str | None = None,
    thread_id: str | None = None,
):
    import json

    async def gen():
        offset = max(0, int(from_offset or 0))
        last_status: tuple[str, str] | None = None
        try:
            # Browser EventSource reconnects this quickly after reload.
            yield "retry: 800\n\n"
            while not is_shutting_down():
                page = live_log.read_events(
                    project_id,
                    offset=offset,
                    limit=200,
                    phase=phase,
                    session=session,
                    all_sessions=all_sessions,
                    round_id=round_id,
                    round_kind=round_kind,
                    activity=activity,
                    thread_id=thread_id,
                )
                if page.events:
                    offset = page.offset
                else:
                    offset = max(offset, page.file_end)
                for ev in page.events:
                    payload = {"type": "event", **ev}
                    yield f"data: {json.dumps(payload, ensure_ascii=False)}\n\n"
                with SessionLocal() as db:
                    p = db.get(Project, project_id)
                    if p:
                        key = (p.status or "", p.phase or "")
                        if key != last_status:
                            last_status = key
                            yield (
                                "data: "
                                + json.dumps(
                                    {"type": "status", "status": p.status, "phase": p.phase},
                                    ensure_ascii=False,
                                )
                                + "\n\n"
                            )
                if await wait_or_shutdown(0.5):
                    return
        except (asyncio.CancelledError, ConnectionError, BrokenPipeError, OSError):
            return

    return StreamingResponse(
        gen(),
        media_type="text/event-stream",
        headers={
            "Cache-Control": "no-cache",
            "Connection": "keep-alive",
            "X-Accel-Buffering": "no",
        },
    )


@router.get("/{project_id}/files", response_model=list[FileWeightOut])
def list_files(project_id: int) -> list[FileWeightOut]:
    with SessionLocal() as db:
        rows = (
            db.query(FileWeight)
            .filter(FileWeight.project_id == project_id)
            .order_by(FileWeight.path)
            .limit(2000)
            .all()
        )
        # sort weights in python for sqlite compatibility
        rows.sort(key=lambda r: (-(r.weight if r.weight is not None else -1), r.path))
        return [FileWeightOut.model_validate(r) for r in rows]


@router.get("/{project_id}/phases", response_model=list[PhaseRunOut])
def list_phases(project_id: int) -> list[PhaseRunOut]:
    with SessionLocal() as db:
        rows = (
            db.query(PhaseRun)
            .filter(PhaseRun.project_id == project_id)
            .order_by(PhaseRun.id.desc())
            .limit(200)
            .all()
        )
        return [PhaseRunOut.model_validate(r) for r in rows]


@router.get("/{project_id}/reports", response_model=PhaseReportList)
def list_project_reports(
    project_id: int,
    phase: str | None = None,
    subphase: str | None = None,
    limit: int = Query(10, ge=1, le=100),
    offset: int = Query(0, ge=0),
) -> PhaseReportList:
    with SessionLocal() as db:
        if not db.get(Project, project_id):
            raise HTTPException(404, "项目不存在")
    try:
        return PhaseReportList.model_validate(
            reports_by_phase(project_id, phase=phase, subphase=subphase, limit=limit, offset=offset)
        )
    except ValueError as e:
        raise HTTPException(400, str(e)) from e


@router.get("/{project_id}/reports/file", response_model=PhaseReportDetail)
def get_project_report(project_id: int, path: str) -> PhaseReportDetail:
    with SessionLocal() as db:
        if not db.get(Project, project_id):
            raise HTTPException(404, "项目不存在")
    try:
        return PhaseReportDetail.model_validate(read_phase_report(project_id, path))
    except ValueError as e:
        raise HTTPException(400, str(e)) from e
    except FileNotFoundError as e:
        raise HTTPException(404, "报告不存在") from e


@router.post("/{project_id}/fact-intent/session", status_code=204)
def open_fact_intent_session(project_id: int, request: Request) -> Response:
    from ..fact_intent.access import COOKIE_NAME, MAX_AGE, issue_cookie
    from ..services.access_token import configured_token_hash, extract_token_from_scope, token_matches

    token_hash = configured_token_hash()
    if token_hash and not token_matches(extract_token_from_scope(request.scope, allow_query=False), token_hash):
        raise HTTPException(401, "需要访问令牌")
    with SessionLocal() as db:
        if not db.get(Project, project_id):
            raise HTTPException(404, "项目不存在")
    response = Response(status_code=204, headers={"Cache-Control": "no-store"})
    if token_hash:
        path = f"/api/projects/{project_id}/fact-intent"
        response.set_cookie(
            COOKIE_NAME, issue_cookie(path, token_hash), max_age=MAX_AGE, path=path,
            httponly=True, secure=request.url.scheme == "https", samesite="strict",
        )
    return response


@router.get("/{project_id}/fact-intent/graph", response_class=HTMLResponse)
def fact_intent_graph(project_id: int) -> HTMLResponse:
    with SessionLocal() as db:
        if not db.get(Project, project_id):
            raise HTTPException(404, "项目不存在")
    from ..fact_intent.store import graph_html

    return HTMLResponse(graph_html(project_id), headers={"Cache-Control": "no-store"})


@router.get("/{project_id}/fact-intent/evidence/{rel_path:path}")
def fact_intent_evidence(project_id: int, rel_path: str) -> FileResponse:
    with SessionLocal() as db:
        if not db.get(Project, project_id):
            raise HTTPException(404, "项目不存在")
    from ..fact_intent.store import FigError, resolve_evidence

    try:
        path = resolve_evidence(project_id, rel_path)
    except FigError as exc:
        raise HTTPException(400, exc.message) from exc
    except FileNotFoundError as exc:
        raise HTTPException(404, "证据不存在") from exc
    return FileResponse(path, headers={
        "Cache-Control": "no-store",
        "Content-Security-Policy": "script-src 'none'; object-src 'none'; form-action 'none'",
    })


@router.delete("/{project_id}")
def delete_project(project_id: int) -> dict:
    with SessionLocal() as db:
        p = db.get(Project, project_id)
        if not p:
            raise HTTPException(404, "项目不存在")
    request_cancel(project_id)
    with SessionLocal() as db:
        p = db.get(Project, project_id)
        if p:
            db.query(TokenUsage).filter(TokenUsage.project_id == project_id).delete()
            db.query(ToolLog).filter(ToolLog.project_id == project_id).delete()
            db.delete(p)
            db.commit()
    force_rmtree(project_dir(project_id))
    return {"ok": True}
