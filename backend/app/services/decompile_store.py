"""Process-local write lock shared by checkpoint and pipeline DB writes.

The decompile sidecar database was removed together with persistent decompiled
artifacts.  The lock remains here under the historical module name so existing
imports keep working without creating ``data/decompile.db``.
"""

from __future__ import annotations

import threading
from contextlib import contextmanager
from typing import Iterator

_write_busy_lock = threading.Lock()
_write_busy = 0


def reset_engine() -> None:
    """Test helper retained for compatibility; there is no engine to reset."""
    global _write_busy
    with _write_busy_lock:
        _write_busy = 0


def acquire_app_db_write() -> None:
    global _write_busy
    with _write_busy_lock:
        _write_busy += 1


def release_app_db_write() -> None:
    global _write_busy
    with _write_busy_lock:
        _write_busy = max(0, _write_busy - 1)


def is_app_db_write_busy() -> bool:
    with _write_busy_lock:
        return _write_busy > 0


@contextmanager
def app_db_write() -> Iterator[None]:
    acquire_app_db_write()
    try:
        yield
    finally:
        release_app_db_write()
