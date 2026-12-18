"""Load and render prompt markdown documents."""

from __future__ import annotations

import re
from pathlib import Path
from string import Template

PROMPTS_DIR = Path(__file__).resolve().parent
MAX_PROMPT_CHARS = 200_000
_PROMPT_FILE_RE = re.compile(r"^[a-z0-9][a-z0-9_.-]*\.md$")


def prompt_filename(name: str) -> str:
    """Bare prompt file name. Paths and '..' are rejected (empty result)."""
    raw = (name or "").strip()
    if not raw or any(part in raw for part in ("/", "\\", "..")):
        return ""
    if not raw.endswith(".md"):
        raw = f"{raw}.md"
    return raw


def _override_allowlist() -> frozenset[str]:
    from ..catalog_meta import OVERRIDE_PROMPT_FILES

    return OVERRIDE_PROMPT_FILES


def override_path(name: str) -> Path | None:
    """Resolved override file, or None when the name is not a catalog prompt."""
    filename = prompt_filename(name)
    if not _PROMPT_FILE_RE.fullmatch(filename) or filename not in _override_allowlist():
        return None
    from ..config import DATA_DIR

    root = (DATA_DIR / "prompt-overrides").resolve()
    path = (root / filename).resolve()
    if path.parent != root:
        return None
    return path


def read_override(name: str) -> str | None:
    path = override_path(name)
    if path is None or not path.is_file():
        return None
    return path.read_text(encoding="utf-8")


def write_override(name: str, text: str) -> Path:
    if not isinstance(text, str) or not text.strip():
        raise ValueError("提示词不能为空")
    if len(text) > MAX_PROMPT_CHARS:
        raise ValueError("提示词过长")
    path = override_path(name)
    if path is None:
        raise ValueError("不能覆盖该提示词")
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text, encoding="utf-8")
    return path


def clear_override(name: str) -> None:
    path = override_path(name)
    if path is not None and path.is_file():
        path.unlink()


def load_prompt(name: str) -> str:
    overridden = read_override(name)
    if overridden is not None:
        return overridden
    path = PROMPTS_DIR / name
    if not path.exists():
        path = PROMPTS_DIR / f"{name}.md"
    if not path.exists():
        raise FileNotFoundError(f"prompt not found: {name}")
    return path.read_text(encoding="utf-8")


def render_prompt(name: str, **kwargs: object) -> str:
    """Load a prompt document and substitute ${placeholders}."""
    mapping = {key: "" if value is None else str(value) for key, value in kwargs.items()}
    return Template(load_prompt(name)).safe_substitute(mapping).strip()


def cvss_scoring_prompt() -> str:
    """CVSS 3.1 metric selection rules shared by Reviewer prompts and ConfirmVuln."""
    return load_prompt("cvss.md").strip()
