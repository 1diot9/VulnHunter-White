"""Read-only tool catalog and agent catalog with base-prompt overrides."""

from __future__ import annotations

from fastapi import APIRouter, HTTPException
from pydantic import BaseModel, Field

from ..catalog_meta import (
    agent_detail_record,
    list_agent_records,
    list_tool_records,
    reset_agent_prompt,
    save_agent_prompt,
)

router = APIRouter(prefix="/api", tags=["catalog"])


class AgentOut(BaseModel):
    key: str
    name: str
    group: str
    summary: str
    prompt_file: str
    customized: bool
    shared_with: list[str]
    title: str
    excerpt: str
    llm_role: str
    tools: list[str]


class AgentDetailOut(AgentOut):
    prompt: str
    appendices: list[str]


class PromptBody(BaseModel):
    text: str = Field(min_length=1)


class ToolOut(BaseModel):
    name: str
    description: str
    group: str
    parallel_safe: bool
    roles: list[str]
    parameters: dict


def _unknown_agent() -> HTTPException:
    return HTTPException(status_code=404, detail="未知 Agent")


@router.get("/agents", response_model=list[AgentOut])
def list_agents() -> list[dict]:
    return list_agent_records()


@router.get("/agents/{key}", response_model=AgentDetailOut)
def get_agent(key: str) -> dict:
    try:
        return agent_detail_record(key)
    except KeyError:
        raise _unknown_agent() from None


@router.put("/agents/{key}/prompt", response_model=AgentDetailOut)
def put_agent_prompt(key: str, body: PromptBody) -> dict:
    try:
        return save_agent_prompt(key, body.text)
    except KeyError:
        raise _unknown_agent() from None
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc


@router.post("/agents/{key}/prompt/reset", response_model=AgentDetailOut)
def post_agent_prompt_reset(key: str) -> dict:
    try:
        return reset_agent_prompt(key)
    except KeyError:
        raise _unknown_agent() from None


@router.get("/tools", response_model=list[ToolOut])
def list_tools() -> list[dict]:
    return list_tool_records()
