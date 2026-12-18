from __future__ import annotations

import os
import re
import shutil
import stat
import time
from pathlib import Path

from ..config import PROJECTS_DIR


AGENT_RUNTIME_ROLES = (
    "recon",
    "heuristic",
    "fast",
    "bypass",
    "unconstrained",
    "reviewer",
    "reviewer_lab",
    "fix",
    "verifier",
    "sink_triage",
    "attack_chain",
    "vuln_dedup",
    "subagent",
)

_AGENT_ROLE_ALIASES = {
    "recon": "recon",
    "recon_attack_surface": "recon",
    "recon-attack-surface": "recon",
    "recon_mark": "recon",
    "recon-mark": "recon",
    "recon_source_ext": "recon",
    "recon-source-ext": "recon",
    "recon_old_vuln": "recon",
    "recon-old-vuln": "recon",
    "recon_old_vuln_ghsa": "recon",
    "recon-old-vuln-ghsa": "recon",
    "worker": "heuristic",
    "heuristic": "heuristic",
    "heuristic_worker": "heuristic",
    "fast": "fast",
    "fast_worker": "fast",
    "fast-worker": "fast",
    "bypass": "bypass",
    "bypass_worker": "bypass",
    "bypass-worker": "bypass",
    "unconstrained": "unconstrained",
    "unconstrained_worker": "unconstrained",
    "unconstrained-worker": "unconstrained",
    "reviewer": "reviewer",
    "reviewer_lab": "reviewer_lab",
    "reviewer-lab": "reviewer_lab",
    "fix": "fix",
    "verifier": "verifier",
    "sink_triage": "sink_triage",
    "sink-triage": "sink_triage",
    "attack_chain": "attack_chain",
    "attack-chain": "attack_chain",
    "vuln_dedup": "vuln_dedup",
    "vuln-dedup": "vuln_dedup",
    "subagent": "subagent",
    "unconstrained_subagent": "subagent",
    "unconstrained-subagent": "subagent",
}


def agent_runtime_role(role: str) -> str:
    """Map internal Agent role/phase names to stable runtime directory names."""
    text = str(role or "").strip().lower().replace("-", "_")
    if text in _AGENT_ROLE_ALIASES:
        return _AGENT_ROLE_ALIASES[text]
    safe = re.sub(r"[^a-z0-9_]+", "_", text).strip("_")
    return safe or "misc"


def _safe_runtime_part(value: str) -> str:
    text = str(value or "").strip()
    text = re.sub(r"[^A-Za-z0-9_.-]+", "_", text).strip("._-")
    return text[:160] or "unknown"


def windows_long_path(path: Path | str) -> Path:
    """Return a Path that bypasses Windows MAX_PATH via the ``\\\\?\\`` prefix.

    No-op on POSIX. Already-prefixed paths are returned unchanged. UNC paths
    become ``\\\\?\\UNC\\server\\share\\...``. Git for Windows can checkout
    trees longer than 260 characters when ``core.longpaths`` is on; Python I/O
    still needs this prefix unless the OS long-path policy is enabled.
    """
    if os.name != "nt":
        return Path(path)
    raw = os.path.normpath(os.path.abspath(os.fspath(path)))
    if raw.startswith("\\\\?\\"):
        return Path(raw)
    if raw.startswith("\\\\"):
        return Path("\\\\?\\UNC\\" + raw[2:])
    return Path("\\\\?\\" + raw)


def strip_windows_long_path(path: Path | str) -> Path:
    """Remove a ``\\\\?\\`` / ``\\\\?\\UNC\\`` prefix so relative_to() still works."""
    raw = os.fspath(path)
    if raw.startswith("\\\\?\\UNC\\"):
        return Path("\\\\" + raw[8:])
    if raw.startswith("\\\\?\\"):
        return Path(raw[4:])
    return Path(path)


def force_rmtree(path: Path, attempts: int = 8) -> None:
    """Remove a directory tree, including Windows read-only .git files.

    On Windows, every filesystem operation is performed with the ``\\\\?\\``
    prefix so that deeply-nested trees (e.g. decompiled Java bytecode) that
    exceed MAX_PATH (260) are still reachable.  ``shutil.rmtree`` alone
    does not reliably handle this; we walk and delete files/dirs ourselves.
    """

    def _delete_tree(target: Path) -> None:
        """Recursively delete everything under target using long-path-aware I/O."""

        def on_error(func, p: str) -> None:
            try:
                os.chmod(p, stat.S_IWRITE)
                func(p)
            except OSError:
                pass

        if os.name == "nt":
            # Walk bottom-up: delete files first, then empty dirs.
            for dirpath, dirnames, filenames in os.walk(target, topdown=False):
                lp_dir = windows_long_path(dirpath)
                for name in filenames:
                    lp_file = windows_long_path(Path(dirpath) / name)
                    try:
                        os.chmod(lp_file, stat.S_IWRITE)
                        os.remove(lp_file)
                    except OSError:
                        on_error(os.remove, lp_file)
                try:
                    os.rmdir(lp_dir)
                except OSError:
                    on_error(os.rmdir, lp_dir)
        else:
            shutil.rmtree(target, onexc=lambda f, p, e: on_error(f, p))

    target = windows_long_path(path)
    if not target.exists():
        return

    _delete_tree(target)
    # Retry on Windows if anything survived (e.g. held by another process).
    if target.exists():
        for i in range(attempts - 1):
            time.sleep(0.3 * (i + 1))
            _delete_tree(target)
            if not target.exists():
                return
        # Last resort: ignore_errors
        shutil.rmtree(target, ignore_errors=True)
        if target.exists():
            raise RuntimeError(f"无法删除目录: {strip_windows_long_path(target)}")


def project_dir(project_id: int) -> Path:
    """Project workspace path without creating it."""
    return PROJECTS_DIR / str(project_id)


def project_root(project_id: int) -> Path:
    path = project_dir(project_id)
    path.mkdir(parents=True, exist_ok=True)
    return path


def ensure_project_dirs(project_id: int) -> Path:
    root = project_root(project_id)
    for sub in (
        "src",
        "workspace",
        "workspace/checkpoints",
        "workspace/last-conversation",
        "workspace/steer",
        "workspace/rounds",
        "workspace/runtime",
        "workspace/code_intelligence",
        "docs",
        "docs/old-vulns",
        "docs/summaries",
        "docs/verifier",
        "docs/attack-chains",
        "vulns",
        "env",
        "logs",
    ):
        (root / sub).mkdir(parents=True, exist_ok=True)
    for role in AGENT_RUNTIME_ROLES:
        for kind in ("temp", "workdir"):
            (root / "workspace" / "runtime" / role / kind).mkdir(parents=True, exist_ok=True)
    return root


def src_dir(project_id: int) -> Path:
    return ensure_project_dirs(project_id) / "src"


# GitHub 官方安全策略常见路径（SECURITY.md）
_SECURITY_POLICY_REL_CANDIDATES = (
    "SECURITY.md",
    ".github/SECURITY.md",
    "docs/SECURITY.md",
    "security.md",
    ".github/security.md",
    "docs/security.md",
)


def find_security_policy_path(project_id: int) -> Path | None:
    """Return src/.../SECURITY.md when the imported tree ships a security policy."""
    root = src_dir(project_id)
    if not root.is_dir():
        return None
    for rel in _SECURITY_POLICY_REL_CANDIDATES:
        path = root / rel
        if path.is_file():
            return path
    for path in root.iterdir():
        if path.is_file() and path.name.lower() == "security.md":
            return path
    return None


def security_policy_rel_path(project_id: int) -> str | None:
    """Workspace-relative path like src/SECURITY.md for prompts and inject blocks."""
    path = find_security_policy_path(project_id)
    if not path:
        return None
    root = src_dir(project_id)
    return "src/" + path.relative_to(root).as_posix()


def data_tmp_dir(*parts: str) -> Path:
    """Repo-local temp under ``data/tmp``, not the user TEMP directory."""
    path = PROJECTS_DIR.parent / "tmp"
    for part in parts:
        path = path / part
    path.mkdir(parents=True, exist_ok=True)
    return path


def workspace_dir(project_id: int) -> Path:
    return ensure_project_dirs(project_id) / "workspace"


def agent_runtime_dir(project_id: int, role: str, *, kind: str = "workdir") -> Path:
    """Role-private runtime directory. ``temp`` is per-round; ``workdir`` persists."""
    role_name = agent_runtime_role(role)
    if kind not in {"temp", "workdir"}:
        raise ValueError("kind 只能是 temp 或 workdir")
    path = workspace_dir(project_id) / "runtime" / role_name / kind
    path.mkdir(parents=True, exist_ok=True)
    return path


def agent_runtime_temp_dir(project_id: int, role: str, round_id: str | int) -> Path:
    """Create one isolated temp directory for a single Agent round."""
    path = agent_runtime_dir(project_id, role, kind="temp") / _safe_runtime_part(str(round_id))
    path.mkdir(parents=True, exist_ok=True)
    return path


def cleanup_agent_runtime_round(project_id: int, role: str, round_id: str | int) -> None:
    """Remove only the current round's temp directory, never sibling roles/rounds."""
    path = agent_runtime_dir(project_id, role, kind="temp") / _safe_runtime_part(str(round_id))
    if path.exists():
        force_rmtree(path)


def cleanup_stale_agent_runtime(project_id: int) -> None:
    """Drop all temp rounds after a process restart; keep persistent workdirs."""
    runtime = workspace_dir(project_id) / "runtime"
    if not runtime.is_dir():
        return
    for role_dir in runtime.iterdir():
        if not role_dir.is_dir():
            continue
        temp = role_dir / "temp"
        if not temp.is_dir():
            continue
        for child in list(temp.iterdir()):
            if child.is_dir():
                force_rmtree(child)
            else:
                try:
                    child.unlink(missing_ok=True)
                except OSError:
                    pass


def clear_project_runtime(project_id: int) -> None:
    """Clear role runtime state and legacy decompiled artifacts on re-import."""
    workspace = workspace_dir(project_id)
    for name in ("runtime", "decompiled"):
        path = workspace / name
        if path.exists():
            force_rmtree(path)
    ensure_project_dirs(project_id)


def code_intel_dir(project_id: int) -> Path:
    path = workspace_dir(project_id) / "code_intelligence"
    path.mkdir(parents=True, exist_ok=True)
    return path


def codegraph_install_dir() -> Path:
    """Bundled CodeGraph CLI lives under data/tools/codegraph, not on the user PATH."""
    path = PROJECTS_DIR.parent / "tools" / "codegraph"
    path.mkdir(parents=True, exist_ok=True)
    return path


def project_runtime_dir(project_id: int) -> Path:
    """One-shot host scripts for ConfirmVuln / attack-chain lab runs.

    Kept under the project workspace so Windows AV heuristics on
    ``%TEMP%\\vulnhunter-poc-*\\poc.py`` do not quarantine the copy.
    Dot-directory so Agent Glob / listing skip it.
    """
    path = workspace_dir(project_id) / ".run"
    path.mkdir(parents=True, exist_ok=True)
    return path


def checkpoints_dir(project_id: int) -> Path:
    path = workspace_dir(project_id) / "checkpoints"
    path.mkdir(parents=True, exist_ok=True)
    return path


def last_conversation_dir(project_id: int) -> Path:
    path = workspace_dir(project_id) / "last-conversation"
    path.mkdir(parents=True, exist_ok=True)
    return path


def steer_dir(project_id: int) -> Path:
    path = workspace_dir(project_id) / "steer"
    path.mkdir(parents=True, exist_ok=True)
    return path


def docs_dir(project_id: int) -> Path:
    return ensure_project_dirs(project_id) / "docs"


def fofa_cache_path(project_id: int) -> Path:
    """Project-wide FOFA search cache shared by every Verifier vuln."""
    return docs_dir(project_id) / "fofa-targets.json"


def app_fingerprints_path(project_id: int) -> Path:
    """Project-wide application FOFA/X fingerprint, collected once and reused."""
    return docs_dir(project_id) / "app-fingerprints.json"


def old_vulns_dir(project_id: int) -> Path:
    return docs_dir(project_id) / "old-vulns"


def attack_chains_dir(project_id: int) -> Path:
    path = docs_dir(project_id) / "attack-chains"
    path.mkdir(parents=True, exist_ok=True)
    return path


def old_vuln_crawl_spec_path(project_id: int) -> Path:
    """LLM pass product slug / extra packages for the GHSA crawler."""
    return workspace_dir(project_id) / "old-vuln-crawl.json"


def ghsa_new_path(project_id: int) -> Path:
    """Crawler output for the historical-vuln GHSA + GitHub Issues supplement pass."""
    return workspace_dir(project_id) / "ghsa_new.json"


def summaries_dir(project_id: int) -> Path:
    return docs_dir(project_id) / "summaries"


def vulns_dir(project_id: int) -> Path:
    return ensure_project_dirs(project_id) / "vulns"


def vuln_dir(project_id: int, vuln_id: int) -> Path:
    path = vulns_dir(project_id) / str(vuln_id)
    path.mkdir(parents=True, exist_ok=True)
    return path


def env_dir(project_id: int) -> Path:
    return ensure_project_dirs(project_id) / "env"


def logs_dir(project_id: int) -> Path:
    return ensure_project_dirs(project_id) / "logs"


def iter_project_ids() -> list[int]:
    """Numeric workspace folders under PROJECTS_DIR. Does not create anything."""
    root = PROJECTS_DIR
    if not root.exists():
        return []
    return sorted(int(p.name) for p in root.iterdir() if p.is_dir() and p.name.isdigit())


def tool_exec_errors_path(project_id: int) -> Path:
    return logs_dir(project_id) / "tool-exec-errors.jsonl"


def live_events_path(project_id: int) -> Path:
    return logs_dir(project_id) / "live.events.jsonl"


def phase_log_path(project_id: int, phase: str, run_id: int) -> Path:
    return logs_dir(project_id) / f"{phase}-{run_id}.jsonl"
