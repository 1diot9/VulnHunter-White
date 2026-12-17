"""Per-project LLM spend budget (USD); pause when estimated cost hits the cap."""

from __future__ import annotations

from typing import Any

from ..models import AppSettings, Project, SessionLocal, TokenUsage
from .llm_pricing import (
    format_usd,
    load_llm_model_prices_raw,
    project_fallback_model,
    sum_usages_spend_usd,
)

# 0 = unlimited spend cap (USD).
MAX_LLM_SPEND_CAP_USD = 1_000_000_000.0


def parse_max_llm_spend_usd(raw: Any, *, default: float = 0.0) -> float:
    """Non-negative USD amount; 0 means unlimited."""
    if raw is None:
        return default
    if isinstance(raw, bool):
        raise ValueError("max_llm_spend_usd 必须是非负数，0 表示不限制")
    if isinstance(raw, str):
        text = raw.strip().replace(",", "")
        if not text:
            return default
        try:
            n = float(text)
        except ValueError as exc:
            raise ValueError("max_llm_spend_usd 必须是非负数，0 表示不限制") from exc
    elif isinstance(raw, (int, float)):
        n = float(raw)
    else:
        raise ValueError("max_llm_spend_usd 必须是非负数，0 表示不限制")
    if n < 0:
        raise ValueError("max_llm_spend_usd 不能为负数")
    if n > MAX_LLM_SPEND_CAP_USD:
        raise ValueError(f"max_llm_spend_usd 过大，最多 {MAX_LLM_SPEND_CAP_USD:g}")
    return n


def project_llm_spend_usd(db, project_id: int) -> float:
    row = db.query(AppSettings).first()
    prices = load_llm_model_prices_raw(row)
    fallback = project_fallback_model(db, project_id)
    usages = db.query(TokenUsage).filter(TokenUsage.project_id == project_id).all()
    return sum_usages_spend_usd(usages, prices=prices, fallback_model=fallback)


def spend_budget_status(project_id: int) -> tuple[bool, float, float]:
    """Return (over_budget, used_usd, limit_usd). limit_usd=0 means unlimited."""
    with SessionLocal() as db:
        proj = db.get(Project, project_id)
        limit = float(getattr(proj, "max_llm_spend_usd", 0) or 0) if proj else 0.0
        used = project_llm_spend_usd(db, project_id)
    over = bool(limit > 0 and used >= limit - 1e-9)
    return over, used, limit


def spend_budget_block_reason(project_id: int) -> str | None:
    over, used, limit = spend_budget_status(project_id)
    if not over:
        return None
    return (
        f"已达到 LLM 费用上限（已用约 {format_usd(used)} / 上限 {format_usd(limit)}），"
        "请在项目配置中提高上限后再续跑"
    )


def maybe_pause_for_spend_budget(project_id: int) -> bool:
    over, used, limit = spend_budget_status(project_id)
    if not over:
        return False
    from .pipeline import get_phase_states, request_pause

    if get_phase_states(project_id).get("project_paused"):
        return True
    request_pause(
        project_id,
        reason=(
            f"已达到 LLM 费用上限（已用约 {format_usd(used)} / 上限 {format_usd(limit)}），已自动暂停"
        ),
    )
    return bool(get_phase_states(project_id).get("project_paused"))


# Backward-compatible aliases for imports/tests being migrated
def maybe_pause_for_token_budget(project_id: int) -> bool:
    return maybe_pause_for_spend_budget(project_id)


def token_budget_block_reason(project_id: int) -> str | None:
    return spend_budget_block_reason(project_id)


def token_budget_status(project_id: int) -> tuple[bool, float, float]:
    return spend_budget_status(project_id)