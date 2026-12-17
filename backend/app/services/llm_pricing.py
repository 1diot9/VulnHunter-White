"""Per-model LLM token pricing (USD per 1M tokens) and usage cost estimation."""

from __future__ import annotations

import json
from typing import Any

from ..models import AppSettings, SessionLocal

PriceMap = dict[str, dict[str, float]]


def _parse_json(raw: str | None, default: Any) -> Any:
    if not raw:
        return default
    try:
        return json.loads(raw)
    except (json.JSONDecodeError, TypeError):
        return default


def normalize_price_row(raw: dict[str, Any] | None) -> dict[str, float]:
    if not isinstance(raw, dict):
        return {"input_per_million": 0.0, "output_per_million": 0.0, "cache_per_million": 0.0}
    return {
        "input_per_million": max(0.0, float(raw.get("input_per_million") or 0)),
        "output_per_million": max(0.0, float(raw.get("output_per_million") or 0)),
        "cache_per_million": max(0.0, float(raw.get("cache_per_million") or 0)),
    }


def _prices_file():
    from ..config import DATA_DIR

    return DATA_DIR / "model_prices.json"


def read_price_file() -> PriceMap | None:
    """User-edited price file. None when the file is absent or unreadable."""
    path = _prices_file()
    if not path.is_file():
        return None
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError):
        return None
    if not isinstance(data, dict):
        return None
    rows = data.get("models", data)
    if not isinstance(rows, dict):
        return None
    out: PriceMap = {}
    for key, val in rows.items():
        name = str(key).strip()
        if not name or not isinstance(val, dict):
            continue
        out[name] = normalize_price_row(val)
    return out


def write_price_file(prices: PriceMap) -> None:
    path = _prices_file()
    path.parent.mkdir(parents=True, exist_ok=True)
    payload = {
        "unit": "per_million_tokens",
        "currency": "USD",
        "models": prices,
    }
    tmp = path.with_suffix(".json.tmp")
    tmp.write_text(json.dumps(payload, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    tmp.replace(path)


def load_llm_model_prices_raw(row: AppSettings | None) -> PriceMap:
    filed = read_price_file()
    if filed is not None:
        return filed
    data = _parse_json(getattr(row, "llm_model_prices", None) if row else None, {})
    if not isinstance(data, dict):
        return {}
    out: PriceMap = {}
    for key, val in data.items():
        name = str(key).strip()
        if not name:
            continue
        out[name] = normalize_price_row(val if isinstance(val, dict) else None)
    return out


def load_llm_model_prices() -> PriceMap:
    with SessionLocal() as db:
        row = db.query(AppSettings).first()
        return load_llm_model_prices_raw(row)


def prices_for_api(raw: PriceMap) -> list[dict[str, Any]]:
    return [
        {
            "model": model,
            "input_per_million": row["input_per_million"],
            "output_per_million": row["output_per_million"],
            "cache_per_million": row["cache_per_million"],
        }
        for model, row in sorted(raw.items(), key=lambda x: x[0].lower())
    ]


def merge_prices_update(existing: PriceMap, incoming: list[dict[str, Any]] | None) -> PriceMap:
    if incoming is None:
        return existing
    merged = dict(existing)
    for item in incoming:
        if not isinstance(item, dict):
            continue
        model = str(item.get("model") or "").strip()
        if not model:
            continue
        merged[model] = {
            "input_per_million": max(0.0, float(item.get("input_per_million") or 0)),
            "output_per_million": max(0.0, float(item.get("output_per_million") or 0)),
            "cache_per_million": max(0.0, float(item.get("cache_per_million") or 0)),
        }
    return merged


def resolve_price_for_model(model: str, prices: PriceMap, fallback_model: str = "") -> dict[str, float]:
    for candidate in (model or "").strip(), (fallback_model or "").strip():
        if candidate and candidate in prices:
            return prices[candidate]
    return {"input_per_million": 0.0, "output_per_million": 0.0, "cache_per_million": 0.0}


def usage_cost_usd(
    tokens_input: int,
    tokens_output: int,
    tokens_cached: int,
    *,
    model: str,
    prices: PriceMap,
    fallback_model: str = "",
) -> float:
    """Cost in USD. Prices are per 1M tokens; cached counts toward input, billed at cache price."""
    inp_n = max(0, int(tokens_input or 0))
    out_n = max(0, int(tokens_output or 0))
    cached_n = max(0, min(int(tokens_cached or 0), inp_n))
    uncached_in = inp_n - cached_n
    row = resolve_price_for_model(model, prices, fallback_model)
    inp_p = row["input_per_million"]
    out_p = row["output_per_million"]
    cache_p = row["cache_per_million"]
    if cache_p <= 0 and inp_p > 0:
        cache_p = inp_p
    return (uncached_in * inp_p + cached_n * cache_p + out_n * out_p) / 1_000_000.0


def format_usd(amount: float) -> str:
    if amount >= 100:
        return f"${amount:.2f}"
    if amount >= 1:
        return f"${amount:.2f}"
    if amount >= 0.01:
        return f"${amount:.2f}"
    return f"${amount:.4f}"


def project_fallback_model(db, project_id: int) -> str:
    from ..models import Project
    from .llm_settings import normalize_project_llm_model

    proj = db.get(Project, project_id)
    project_model = normalize_project_llm_model(getattr(proj, "llm_model", None) if proj else None) or ""
    if project_model:
        return project_model
    row = db.query(AppSettings).first()
    return (row.default_model or "").strip() if row else ""


def sum_usages_spend_usd(
    usages: list[Any],
    *,
    prices: PriceMap,
    fallback_model: str,
) -> float:
    total = 0.0
    for u in usages:
        model = (getattr(u, "model", None) or "").strip() or fallback_model
        total += usage_cost_usd(
            getattr(u, "tokens_input", 0) or 0,
            getattr(u, "tokens_output", 0) or 0,
            getattr(u, "tokens_cached", 0) or 0,
            model=model,
            prices=prices,
            fallback_model=fallback_model,
        )
    return total