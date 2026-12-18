"""Route structured call-graph queries to the CodeGraph backend."""

from __future__ import annotations

from typing import Any

from . import query_codegraph as cg
from .service import requested_backends, status_payload

OUTPUT_MAX_CHARS = 12000


def _trim(obj: Any, limit: int = OUTPUT_MAX_CHARS) -> Any:
    import json

    text = json.dumps(obj, ensure_ascii=False)
    if len(text) <= limit:
        return obj
    if isinstance(obj, dict):
        clipped = dict(obj)
        clipped["truncated"] = True
        for key in ("items", "paths", "callers", "callees", "results", "nodes"):
            val = clipped.get(key)
            if isinstance(val, list):
                clipped[key] = val[: max(1, len(val) // 2)]
                text = json.dumps(clipped, ensure_ascii=False)
                if len(text) <= limit:
                    return clipped
        clipped["preview"] = text[: limit - 80] + "…"
        clipped.pop("items", None)
        clipped.pop("paths", None)
        return clipped
    if isinstance(obj, list):
        return {"ok": True, "truncated": True, "items": obj[:8], "note": "结果过长已截断"}
    return {"ok": True, "truncated": True, "preview": text[: limit - 20] + "…"}


def _unavailable(project_id: int, extra: str = "") -> dict[str, Any]:
    payload = status_payload(project_id)
    status = payload.get("status") or "pending"
    if status == "building":
        msg = "代码库正在构建，请改用 Read / Grep"
    elif status == "degraded":
        err = payload.get("error") or "构建失败"
        msg = f"代码库不可用（已降级）: {err}。请用 Read / Grep"
    elif status == "skipped":
        msg = "本项目未开启代码库，请用 Read / Grep"
    elif status == "pending":
        msg = "代码库尚未由侦察点名构建，请用 Read / Grep"
    else:
        msg = "代码库索引不存在，请用 Read / Grep"
    if extra:
        msg = f"{msg}；{extra}"
    return {"ok": False, "unavailable": True, "error": msg, "status": status}


def _codegraph_ready(project_id: int) -> bool:
    req = requested_backends(project_id)
    return ("codegraph" in req or not req) and cg.index_ready(project_id)


def _tag_backend(result: dict[str, Any], backend: str) -> dict[str, Any]:
    if not isinstance(result, dict):
        return result
    out = dict(result)
    out.setdefault("backend", backend)
    for key in ("items", "callers", "callees"):
        val = out.get(key)
        if isinstance(val, list):
            tagged = []
            for item in val:
                if isinstance(item, dict):
                    row = dict(item)
                    row.setdefault("backend", backend)
                    tagged.append(row)
                else:
                    tagged.append(item)
            out[key] = tagged
    paths = out.get("paths")
    if isinstance(paths, list):
        tagged_paths = []
        for path in paths:
            if isinstance(path, list):
                tagged_paths.append(
                    [
                        {**n, "backend": n.get("backend") or backend} if isinstance(n, dict) else n
                        for n in path
                    ]
                )
            else:
                tagged_paths.append(path)
        out["paths"] = tagged_paths
    return out


def find_symbol(project_id: int, query: str, *, limit: int = 20) -> dict[str, Any]:
    from .query_codegraph import SYMBOL_LIMIT

    cap = max(1, min(int(limit or SYMBOL_LIMIT), SYMBOL_LIMIT))
    if not _codegraph_ready(project_id):
        return _unavailable(project_id)
    return _trim(_tag_backend(cg.find_symbol(project_id, query, limit=cap), "codegraph"))


def _edges(project_id: int, kind: str, symbol: str, *, limit: int) -> dict[str, Any]:
    from .query_codegraph import EDGE_LIMIT

    cap = max(1, min(int(limit or EDGE_LIMIT), EDGE_LIMIT))
    if not _codegraph_ready(project_id):
        return _unavailable(project_id)
    fn = cg.callers if kind == "callers" else cg.callees
    return _trim(_tag_backend(fn(project_id, symbol, limit=cap), "codegraph"))


def callers(project_id: int, symbol: str, *, limit: int = 40) -> dict[str, Any]:
    return _edges(project_id, "callers", symbol, limit=limit)


def callees(project_id: int, symbol: str, *, limit: int = 40) -> dict[str, Any]:
    return _edges(project_id, "callees", symbol, limit=limit)


def trace(project_id: int, source: str, sink: str, *, max_hops: int = 8) -> dict[str, Any]:
    from .query_codegraph import TRACE_LIMIT

    hops = max(1, min(int(max_hops or TRACE_LIMIT), TRACE_LIMIT))
    if not _codegraph_ready(project_id):
        return _unavailable(project_id)
    return _trim(_tag_backend(cg.trace(project_id, source, sink, max_hops=hops), "codegraph"))
