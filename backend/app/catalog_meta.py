"""Display metadata for the agent and tool catalog.

Prompt overrides live under data/prompt-overrides and are applied by load_prompt.
This module only describes which file each role edits, and which appendix files
the pipeline still appends per project.
"""

from __future__ import annotations

from dataclasses import dataclass

from .services.llm_settings import llm_role_for_agent
from .tools import ROLE_ACL, registry, tools_allowed_for_role

_MODE = "modes/{bounty|full|custom}.md"
_KIND = "target_kinds/{web|library|mixed}.md"
_CATEGORIES = "vuln_categories（按项目勾选生成）"
_POC = "poc.md"
_REPORT = "report-formats.md"
_MINING = (_MODE, _KIND, _CATEGORIES, _POC, _REPORT)


@dataclass(frozen=True)
class AgentMeta:
    key: str
    name: str
    group: str
    summary: str
    prompt_file: str
    appendices: tuple[str, ...] = ()
    inline: bool = False


AGENTS: tuple[AgentMeta, ...] = (
    AgentMeta(
        "recon",
        "代码地图 / 鉴权",
        "侦察",
        "绘制代码地图与鉴权，标出用户可控入口。",
        "recon.md",
        (_KIND,),
    ),
    AgentMeta(
        "recon_attack_surface",
        "攻击面梳理",
        "侦察",
        "统计端口、服务、协议、接口、管理面、回调与动态入口，形成攻击面概览；接口级细节由挖掘阶段展开。",
        "recon-attack-surface.md",
        (_KIND,),
    ),
    AgentMeta(
        "recon_source_ext",
        "扩展名",
        "侦察",
        "确认还要纳入审计的源码扩展名。",
        "recon-source-ext.md",
        (_KIND,),
    ),
    AgentMeta(
        "recon_old_vuln",
        "历史漏洞落盘",
        "侦察",
        "把爬虫收集到的本仓库历史漏洞写成文档。",
        "recon-old-vuln.md",
        (_KIND,),
    ),
    AgentMeta(
        "recon_old_vuln_ghsa",
        "历史漏洞补漏",
        "侦察",
        "用检索补上爬虫没覆盖的本仓库历史漏洞。",
        "recon-old-vuln-ghsa.md",
        (_KIND,),
    ),
    AgentMeta(
        "recon_mark",
        "文件定权",
        "侦察",
        "按入口、服务和执行面给源码文件定权。",
        "recon-mark.md",
        (_KIND,),
    ),
    AgentMeta(
        "worker",
        "启发式挖掘",
        "挖掘",
        "从定权入口顺着 source 到 sink 挖漏洞。",
        "worker.md",
        _MINING,
    ),
    AgentMeta(
        "fast_worker",
        "快速扫描",
        "挖掘",
        "按冻结的 Sink 回推，每轮处理一个 Sink。",
        "fast_worker.md",
        _MINING,
    ),
    AgentMeta(
        "bypass_worker",
        "历史漏洞绕过",
        "挖掘",
        "对照历史漏洞尝试绕过补丁，或确认未修复洞仍可利用。",
        "bypass_worker.md",
        _MINING,
    ),
    AgentMeta(
        "unconstrained_worker",
        "无约束扫描",
        "挖掘",
        "参考地图、鉴权与攻击面文档，沿事实-意图图挖到前台 RCE。",
        "worker-unconstrained.md",
        ("modes/bounty.md", _KIND, _CATEGORIES, _POC, _REPORT),
    ),
    AgentMeta(
        "unconstrained_subagent",
        "无约束子 Agent",
        "挖掘",
        "由无约束主 Agent 派出，只做一次只读调查并返回结论。",
        "unconstrained_subagent.md",
        (),
        True,
    ),
    AgentMeta(
        "sink_triage",
        "Sink 筛选",
        "挖掘",
        "在快速扫描前筛掉明显噪声 Sink，不读业务代码。",
        "sink_triage.md",
        (_MODE, _KIND),
    ),
    AgentMeta(
        "reviewer",
        "审核",
        "审核",
        "复核 Worker 提交的漏洞，确认、合并或标误报。",
        "reviewer.md",
        (*_MINING, "cvss.md", "verify/{static|harness|lab}.md"),
    ),
    AgentMeta(
        "reviewer_lab",
        "靶场环境",
        "审核",
        "为靶场动态验证搭建或复用 Docker 环境。",
        "reviewer-lab.md",
        ("docker.md",),
    ),
    AgentMeta(
        "fix",
        "打回修复",
        "挖掘",
        "按审核打回的分析债务改入口、sink 或根因后再送审。",
        "worker.md",
        _MINING,
    ),
    AgentMeta(
        "verifier",
        "互联网验证",
        "验证",
        "用 FOFA 找同款目标，复测已确认的前台漏洞。",
        "verifier.md",
        (_MODE, _KIND, _POC),
    ),
    AgentMeta(
        "attack_chain",
        "攻击链",
        "攻击链",
        "把已确认漏洞串成多步利用链。",
        "attack_chain.md",
        (_MODE, _KIND),
    ),
    AgentMeta(
        "vuln_dedup",
        "产出去重",
        "其他",
        "对照历史漏洞判断产出是否已公开，并核对当前源码是否仍存在。",
        "vuln_dedup.md",
        (_KIND,),
    ),
    AgentMeta(
        "cli_indexer",
        "CLI 工具索引",
        "其他",
        "为设置页 CLI 工具目录里的每个工具写入口和说明。",
        "cli_indexer.md",
        (),
    ),
)

AGENT_BY_KEY: dict[str, AgentMeta] = {item.key: item for item in AGENTS}
OVERRIDE_PROMPT_FILES: frozenset[str] = frozenset(item.prompt_file for item in AGENTS)


def shared_prompt_keys(meta: AgentMeta) -> list[str]:
    return [item.key for item in AGENTS if item.prompt_file == meta.prompt_file and item.key != meta.key]


def prompt_text(meta: AgentMeta) -> str:
    from .prompts import load_prompt, read_override
    from .tools.phase_subagent import SUBAGENT_SYSTEM_PROMPT

    if meta.inline:
        overridden = read_override(meta.prompt_file)
        if overridden is not None:
            return overridden
        return SUBAGENT_SYSTEM_PROMPT
    return load_prompt(meta.prompt_file)


def prompt_customized(meta: AgentMeta) -> bool:
    from .prompts import read_override

    return read_override(meta.prompt_file) is not None


def prompt_excerpt(text: str, limit: int = 180) -> tuple[str, str]:
    """First markdown heading and the following paragraph."""
    title = ""
    start = 0
    lines = text.splitlines()
    for index, line in enumerate(lines):
        stripped = line.strip()
        if stripped.startswith("#"):
            title = stripped.lstrip("#").strip()
            start = index + 1
            break
    parts: list[str] = []
    for line in lines[start:]:
        stripped = line.strip()
        if not stripped:
            if parts:
                break
            continue
        if stripped.startswith("#"):
            break
        parts.append(stripped)
    excerpt = " ".join(parts)
    if len(excerpt) > limit:
        excerpt = excerpt[:limit].rstrip() + "…"
    return title, excerpt


def agent_record(meta: AgentMeta, *, include_prompt: bool) -> dict:
    full = prompt_text(meta)
    title, excerpt = prompt_excerpt(full)
    record = {
        "key": meta.key,
        "name": meta.name,
        "group": meta.group,
        "summary": meta.summary,
        "prompt_file": meta.prompt_file,
        "customized": prompt_customized(meta),
        "shared_with": shared_prompt_keys(meta),
        "title": title,
        "excerpt": excerpt,
        "llm_role": llm_role_for_agent(meta.key),
        "tools": sorted(tools_allowed_for_role(meta.key)),
    }
    if include_prompt:
        record["prompt"] = full
        record["appendices"] = list(meta.appendices)
    return record


def list_agent_records() -> list[dict]:
    return [agent_record(meta, include_prompt=False) for meta in AGENTS]


def agent_detail_record(key: str) -> dict:
    meta = AGENT_BY_KEY.get(key)
    if meta is None:
        raise KeyError(key)
    return agent_record(meta, include_prompt=True)


def save_agent_prompt(key: str, text: str) -> dict:
    from .prompts import write_override

    meta = AGENT_BY_KEY.get(key)
    if meta is None:
        raise KeyError(key)
    write_override(meta.prompt_file, text)
    return agent_detail_record(key)


def reset_agent_prompt(key: str) -> dict:
    from .prompts import clear_override

    meta = AGENT_BY_KEY.get(key)
    if meta is None:
        raise KeyError(key)
    clear_override(meta.prompt_file)
    return agent_detail_record(key)


def _roles_for_tool() -> dict[str, list[str]]:
    found: dict[str, list[str]] = {}
    for role in ROLE_ACL:
        for name in sorted(ROLE_ACL[role]):
            found.setdefault(name, []).append(role)
    return found


def list_tool_records() -> list[dict]:
    roles = _roles_for_tool()
    items: list[dict] = []
    for spec in registry.specs():
        items.append(
            {
                "name": spec.name,
                "description": spec.description,
                "group": spec.group or "其他",
                "parallel_safe": bool(spec.parallel_safe),
                "roles": roles.get(spec.name, []),
                "parameters": spec.parameters,
            }
        )
    return items
