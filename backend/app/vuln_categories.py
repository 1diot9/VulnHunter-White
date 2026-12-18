"""Project-level vuln categories: 前台漏洞 (anonymous) vs 后台漏洞 (login, not self-registered).

Orthogonal to audit_mode, target_kind and mining paths. NULL on legacy projects means
both categories are in scope, so old projects keep their behaviour.
"""

from __future__ import annotations

import json
from typing import Any

CATEGORY_FRONTEND = "frontend"
CATEGORY_BACKEND = "backend"
DEFAULT_VULN_CATEGORIES = (CATEGORY_FRONTEND, CATEGORY_BACKEND)
CREATE_DEFAULT_VULN_CATEGORIES = (CATEGORY_FRONTEND,)
ALLOWED_VULN_CATEGORIES = frozenset(DEFAULT_VULN_CATEGORIES)

VULN_CATEGORY_LABELS: dict[str, str] = {
    CATEGORY_FRONTEND: "前台漏洞",
    CATEGORY_BACKEND: "后台漏洞",
}

_CATEGORY_ALIASES: dict[str, str] = {
    "frontend": CATEGORY_FRONTEND,
    "front": CATEGORY_FRONTEND,
    "前台": CATEGORY_FRONTEND,
    "未授权": CATEGORY_FRONTEND,
    "匿名": CATEGORY_FRONTEND,
    "backend": CATEGORY_BACKEND,
    "back": CATEGORY_BACKEND,
    "后台": CATEGORY_BACKEND,
    "需登录": CATEGORY_BACKEND,
}


def _alias_key(raw: Any) -> str:
    s = str(raw or "").strip()
    if s.endswith("漏洞") and len(s) > 2:
        s = s[: -len("漏洞")].strip()
    return s.lower() if s.isascii() else s


def parse_vuln_categories(raw: Any, *, require_frontend: bool = False) -> list[str]:
    """Return the chosen categories in canonical order; raise on invalid or empty input."""
    if raw is None:
        return list(DEFAULT_VULN_CATEGORIES)
    items: Any = raw
    if isinstance(raw, str):
        text = raw.strip()
        if not text:
            return list(DEFAULT_VULN_CATEGORIES)
        try:
            items = json.loads(text)
        except ValueError:
            items = [part.strip() for part in text.split(",") if part.strip()]
    if isinstance(items, str):
        items = [items]
    if isinstance(items, dict) or not hasattr(items, "__iter__"):
        raise ValueError(_invalid_message())
    found: list[str] = []
    for item in items:
        category = _CATEGORY_ALIASES.get(_alias_key(item))
        if category is None:
            raise ValueError(_invalid_message())
        if category not in found:
            found.append(category)
    if not found:
        raise ValueError("请至少选择一种漏洞类别")
    if require_frontend and CATEGORY_FRONTEND not in found:
        raise ValueError("必须选择前台漏洞")
    return [c for c in DEFAULT_VULN_CATEGORIES if c in found]


def parse_create_vuln_categories(raw: Any) -> list[str]:
    """New projects default to frontend only and must keep frontend in scope."""
    if raw is None or (isinstance(raw, str) and not raw.strip()):
        raw = list(CREATE_DEFAULT_VULN_CATEGORIES)
    return parse_vuln_categories(raw, require_frontend=True)


def _invalid_message() -> str:
    allowed = "、".join(VULN_CATEGORY_LABELS[c] for c in DEFAULT_VULN_CATEGORIES)
    return f"漏洞类别无效，可选：{allowed}（至少选一种）"


def load_vuln_categories(raw: Any) -> list[str]:
    """Stored JSON or None → categories. Unreadable legacy values fall back to both."""
    if raw is None or (isinstance(raw, str) and not raw.strip()):
        return list(DEFAULT_VULN_CATEGORIES)
    try:
        return parse_vuln_categories(raw)
    except ValueError:
        return list(DEFAULT_VULN_CATEGORIES)


def selected_vuln_categories(project: Any) -> list[str]:
    return load_vuln_categories(getattr(project, "vuln_categories", None) if project else None)


def all_categories_selected(selected: Any) -> bool:
    return set(load_vuln_categories(selected)) == set(DEFAULT_VULN_CATEGORIES)


def is_category_selected(selected: Any, category: str) -> bool:
    return category in load_vuln_categories(selected)


def vuln_categories_label(selected: Any) -> str:
    """Canonical-order label, e.g. 「前台漏洞、后台漏洞」."""
    return "、".join(VULN_CATEGORY_LABELS[c] for c in load_vuln_categories(selected))


def unconstrained_goal_category(selected: Any) -> str:
    """Category whose RCE ends the unconstrained path: frontend while it is in scope."""
    categories = load_vuln_categories(selected)
    return CATEGORY_FRONTEND if CATEGORY_FRONTEND in categories else CATEGORY_BACKEND


def vuln_category_of(
    attack_surface: Any,
    required_account: Any = None,
    self_registerable: Any = None,
) -> str | None:
    """Category of a Reviewer-classified vuln, or None before it has an attack surface.

    backend + user with open self-registration counts as frontend: anyone can obtain
    the account, so the bug is anonymously reachable in practice.
    """
    surface = str(attack_surface or "").strip()
    if surface == CATEGORY_FRONTEND:
        return CATEGORY_FRONTEND
    if surface != CATEGORY_BACKEND:
        return None
    if str(required_account or "").strip() == "user" and self_registerable is True:
        return CATEGORY_FRONTEND
    return CATEGORY_BACKEND


def self_registerable_decides_category(
    selected: Any,
    attack_surface: Any,
    required_account: Any = None,
) -> bool:
    """True when a missing self_registerable flag could change the scope verdict."""
    if all_categories_selected(selected):
        return False
    return str(attack_surface or "").strip() == CATEGORY_BACKEND and (
        str(required_account or "").strip() == "user"
    )


def vuln_category_block_reason(
    selected: Any,
    attack_surface: Any,
    required_account: Any = None,
    *,
    self_registerable: Any = None,
) -> str | None:
    """Reason to refuse confirming a vuln outside the chosen categories, else None."""
    category = vuln_category_of(attack_surface, required_account, self_registerable)
    if category is None or is_category_selected(selected, category):
        return None
    return (
        f"本项目选择的漏洞类别为「{vuln_categories_label(selected)}」，不收录"
        f"{VULN_CATEGORY_LABELS[category]}。不要 ConfirmVuln；"
        "漏洞本身成立时用 MarkFalsePositive，reason 写明「不在所选漏洞类别内」及实际类别。"
    )


def self_registerable_missing_reason() -> str:
    return (
        "本项目未同时选择前台漏洞与后台漏洞：后台普通权限洞须传 self_registerable=true|false"
        "（所需普通账号能否由任何人自助注册；对照 docs/auth.md 与注册接口源码），系统据此判定漏洞类别。"
    )


_CATEGORY_DEFINITIONS = (
    "- **前台漏洞**：无需认证即可匿名利用。攻击者无本应用账号、不带登录 Cookie / Session / Authorization / 业务 token，"
    "就能把输入送到 sink。**认证绕过 + 后台漏洞利用的完整链也算前台漏洞**：攻击者从无账号 / 未认证状态出发，"
    "先证明认证绕过成立，再利用后台功能或后台 sink；Reviewer 核验完整链后标 `attack_surface=frontend`、CVSS `PR:N`，"
    "并在 `auth_premise` 和报告「触发条件」写清绕过点、绕过后的权限与后台利用过程。",
    "- **后台漏洞**：需要有效账号登录才可利用，且账号无法自行注册（邀请制 / 仅管理员创建 / 内部发放）；"
    "认证绕过未证明、仍须攻击者先持有有效账号或管理员会话的不算前台。",
    "- 需要登录、但账号开放自助注册（任何人都能自己注册）的洞视同**前台漏洞**。"
    "须管理员先把攻击者控制的设备 / 邮箱 / Webhook / SNMP / unix-agent 源加进系统的，仍是后台管理员洞。",
)


def prompt_section(selected: Any, *, role: str = "worker") -> str:
    """System-prompt section for mining Workers / Reviewer; empty when nothing is excluded."""
    if all_categories_selected(selected):
        return ""
    chosen = load_vuln_categories(selected)
    label = vuln_categories_label(chosen)
    lines = [
        "## 当前选择的漏洞类别（覆盖上文冲突条款）",
        "",
        f"用户为本项目选择的漏洞类别：**{label}**。它与挖掘模式、挖掘路径正交；未选择的类别不挖、不提交、不确认。",
        "",
        *_CATEGORY_DEFINITIONS,
        "",
    ]
    frontend = CATEGORY_FRONTEND in chosen
    if role == "unconstrained":
        if frontend:
            lines.append(
                "本路径目标须默认配置可达且有实际危害：优先考虑前台 RCE，其次其他无需认证即可匿名利用、"
                "默认配置可达且能造成实际危害的高危前台漏洞；RCE 不是意图提出或事实产出的限制。"
                "本项目未选后台漏洞，后台洞不要 SubmitVuln，写入本轮「已排除」。"
                "Reviewer 标 rce_effect=true 且 attack_surface=frontend 后结束本路径。"
            )
        else:
            lines.append(
                "**本项目只挖后台漏洞，目标须默认配置可达且有实际危害：优先考虑后台 RCE，"
                "其次其他需要有效账号才可利用、默认配置可达且能造成实际危害的高危后台漏洞。** "
                "RCE 不是意图提出或事实产出的限制；Reviewer 标 rce_effect=true 且 attack_surface=backend 后结束本路径。"
                "上文「前台可达」的核对步骤按「后台可达」执行：核对所需账号、角色与菜单权限能否到达 sink，"
                "并在 auth_premise 写清所需账号及其获取方式。无需登录即可利用的洞不在本项目范围内，不要提交。"
            )
    elif role == "reviewer":
        lines.append(
            "类别不在上述范围内的漏洞即使成立也不要 ConfirmVuln：用 MarkFalsePositive，"
            "reason 写明「不在所选漏洞类别内」及实际类别。"
            "认证绕过 + 后台漏洞利用的完整链按前台处理：核验无账号起点、绕过点和后台 sink 均成立后，"
            "ConfirmVuln 标 attack_surface=frontend、CVSS PR:N，不要因为最终利用发生在后台就标 backend。"
            "ConfirmVuln 标 attack_surface=backend + required_account=user 时必须同时传 "
            "self_registerable=true|false（所需普通账号能否由任何人自助注册；对照 docs/auth.md 与注册接口源码），"
            "系统据此判定类别。"
        )
        if not frontend:
            lines.append(
                "本项目未选前台漏洞：无需登录即可利用的洞不在范围内，按上述方式误报，不要为了保留它硬标 backend。"
            )
    else:
        if frontend:
            lines.append(
                "**本项目只挖前台漏洞。** 不要在须登录、须后台菜单或管理员权限才能利用的问题上花时间；"
                "但认证绕过 + 后台漏洞利用的完整链属于前台，须证明从无账号 / 未认证状态绕过并打通后台 sink，"
                "在 auth_premise 和报告中写清完整链。其余后台洞写入本轮「已排除」，不要 SubmitVuln。"
            )
        else:
            lines.append(
                "**本项目只挖后台漏洞。** 重点挖须登录（普通权限或管理员）才能利用的问题；"
                "无需登录即可利用的洞写入本轮「已排除」，不要 SubmitVuln。"
                "auth_premise 写清所需账号、权限及其获取方式（是否开放自助注册）。"
            )
    lines.append("")
    return "\n".join(lines)


def round_note(selected: Any, *, role: str = "worker") -> str:
    """Short per-round reminder for the user message; empty when nothing is excluded."""
    if all_categories_selected(selected):
        return ""
    chosen = load_vuln_categories(selected)
    label = vuln_categories_label(chosen)
    if role == "reviewer":
        scope = (
            "类别不在范围内的漏洞即使成立也用 MarkFalsePositive，不要 ConfirmVuln；"
            "认证绕过 + 后台利用的完整链核验后按前台确认；后台普通权限洞必须传 self_registerable=true|false。"
        )
    elif CATEGORY_FRONTEND in chosen:
        scope = (
            "只提交、只确认前台漏洞；认证绕过 + 后台利用的完整链也算前台，须写清绕过与后台利用过程；"
            "其余后台洞写入「已排除」，不要提交。"
        )
    else:
        scope = "只提交、只确认后台漏洞；无需登录即可利用的洞写入「已排除」，不要提交。"
    return f"## 本项目选择的漏洞类别\n本项目只收录{label}。{scope}\n\n"
