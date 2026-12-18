"""Short-lived browser access to a project's graph and evidence."""

import hashlib
import hmac
import re
import secrets
import time

from starlette.requests import Request

COOKIE_NAME = "vulnhunter_fact_intent"
MAX_AGE = 1800
_SIGNING_KEY = secrets.token_bytes(32)
_PATH = re.compile(r"(/api/projects/[^/]+/fact-intent)/(graph|session|evidence/.*)/?", re.DOTALL)


def _signature(path: str, token_hash: str, expires: str) -> str:
    message = f"{path}:{token_hash}:{expires}".encode("ascii")
    return hmac.new(_SIGNING_KEY, message, hashlib.sha256).hexdigest()


def issue_cookie(path: str, token_hash: str) -> str:
    expires = str(int(time.time()) + MAX_AGE)
    return f"{expires}.{_signature(path, token_hash, expires)}"


def match_route(path: str) -> re.Match[str] | None:
    return _PATH.fullmatch(path)


def has_graph_access(request: Request, path: str, token_hash: str) -> bool:
    value = request.cookies.get(COOKIE_NAME, "")
    expires, _, signature = value.partition(".")
    if not re.fullmatch(r"[0-9]{1,12}", expires) or not re.fullmatch(r"[0-9a-f]{64}", signature):
        return False
    return int(expires) > time.time() and hmac.compare_digest(
        signature, _signature(path, token_hash, expires)
    )
