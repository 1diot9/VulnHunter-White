"""Compatibility shim — project LLM caps are USD spend budgets (see spend_budget.py)."""

from __future__ import annotations

from .spend_budget import (
    MAX_LLM_SPEND_CAP_USD,
    maybe_pause_for_spend_budget,
    parse_max_llm_spend_usd,
    spend_budget_block_reason,
    spend_budget_status,
    token_budget_block_reason,
    token_budget_status,
)

# Legacy name retained for callers still importing parse_max_token_usage.
MAX_TOKEN_USAGE_CAP = int(MAX_LLM_SPEND_CAP_USD)


def parse_max_token_usage(raw, *, default: int = 0) -> int:
    """Deprecated: maps to USD spend parser (integer part only). Prefer parse_max_llm_spend_usd."""
    usd = parse_max_llm_spend_usd(raw, default=float(default))
    return int(usd) if usd == int(usd) else int(usd)


def maybe_pause_for_token_budget(project_id: int, *, role: str | None = None) -> bool:
    return maybe_pause_for_spend_budget(project_id, role=role)


__all__ = [
    "MAX_TOKEN_USAGE_CAP",
    "maybe_pause_for_token_budget",
    "maybe_pause_for_spend_budget",
    "parse_max_llm_spend_usd",
    "parse_max_token_usage",
    "spend_budget_block_reason",
    "spend_budget_status",
    "token_budget_block_reason",
    "token_budget_status",
]