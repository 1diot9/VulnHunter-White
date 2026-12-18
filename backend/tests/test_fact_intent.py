"""Fact-intent graph invariants, unconstrained tools, and round summary headings."""

from __future__ import annotations

from fastapi.testclient import TestClient

from app.tools import ROLE_ACL, ToolContext, registry
from app.tools.phase_worker import UNCONSTRAINED_FINISH_ROUND_AFTER_COMPRESS


def _round_report() -> str:
    return (
        "## 本轮结论\n无\n\n## 静态发现\n无\n\n## 排除项\n无\n\n"
        "## 未验证项\n无\n\n## 图维护\n无\n\n## 下一步\n无\n"
    )


def test_fact_intent_append_only_and_one_intent_one_fact(tmp_env, project):
    from app.fact_intent.store import add_fact, add_intent, log_path, open_round

    open_round(project, 1)
    first = add_fact(project, "G0", "入口在 Main.login；证据=src/app/Main.java:1", "静")
    intent = add_intent(project, ["F001"], "确认 login 是否在到达查询前校验身份")
    second = add_fact(project, intent["id"], "状态=静态候选：login 直接拼接查询；证据=src/app/Main.java:1", "静")
    lines = log_path(project).read_text(encoding="utf-8").splitlines()
    assert lines[0].startswith("GOAL @")
    assert lines[1].startswith("ROUND @")
    assert lines[2].startswith("FACT @")
    assert first["id"] in lines[2]
    assert intent["id"] in lines[3]
    assert second["id"] in lines[4]
    original = lines[2]
    add_intent(project, [first["id"]], "确认是否还有第二条查询路径")
    again = log_path(project).read_text(encoding="utf-8").splitlines()
    assert again[2] == original
    assert len(again) == len(lines) + 1

    blocked = registry.dispatch(
        ToolContext(project_id=project, role="unconstrained_worker", phase="unconstrained-worker"),
        "FigFact",
        {"source": intent["id"], "text": "第二条结论", "tag": "静"},
    )
    assert blocked["ok"] is False
    assert "不是开放状态" in blocked["error"]


def test_fact_intent_caps_tags_see_and_negative_prune(tmp_env, project):
    from app.fact_intent.store import (
        FigError,
        add_fact,
        add_intent,
        close_round,
        evidence_dir,
        merge_nodes,
        open_round,
        prune_node,
    )

    open_round(project, 1)
    root = add_fact(project, "G0", "起点事实；证据=src/app/Main.java:1", "静")
    made = []
    for i in range(5):
        made.append(add_intent(project, [root["id"]], f"问题 {i}"))
    extra = registry.dispatch(
        ToolContext(project_id=project, role="unconstrained_worker", phase="unconstrained-worker"),
        "FigIntend",
        {"sources": [root["id"]], "text": "第 6 条问题"},
    )
    assert extra["ok"] is False
    assert "最多" in extra["error"]

    bad_tag = registry.dispatch(
        ToolContext(project_id=project, role="unconstrained_worker", phase="unconstrained-worker"),
        "FigFact",
        {"source": made[0]["id"], "text": "不该用动", "tag": "动"},
    )
    assert bad_tag["ok"] is False
    assert "静" in bad_tag["error"]

    missing = registry.dispatch(
        ToolContext(project_id=project, role="unconstrained_worker", phase="unconstrained-worker"),
        "FigFact",
        {"source": made[0]["id"], "text": "缺证据文件", "tag": "静", "see": "missing.txt"},
    )
    assert missing["ok"] is False
    assert "不存在" in missing["error"]

    spaced = registry.dispatch(
        ToolContext(project_id=project, role="unconstrained_worker", phase="unconstrained-worker"),
        "FigFact",
        {"source": made[0]["id"], "text": "路径有空格", "tag": "静", "see": "my note.txt"},
    )
    assert spaced["ok"] is False

    note = evidence_dir(project) / "round1-note.txt"
    note.write_text("evidence\n", encoding="utf-8")
    concluded = add_fact(
        project,
        made[0]["id"],
        "范围内已排除；证据=src/app/Main.java:1",
        "负",
        see="round1-note.txt",
    )
    try:
        prune_node(project, concluded["id"], "想丢掉负事实")
    except FigError as exc:
        assert "负事实" in exc.message
    else:
        raise AssertionError("负事实应拒绝剪除")

    child = add_fact(project, made[1]["id"], "下一条静态结论；证据=src/app/Main.java:1", "静")
    try:
        merge_nodes(project, root["id"], child["id"], "会成环")
    except FigError as exc:
        assert "环" in exc.message
    else:
        raise AssertionError("下游并入应拒绝")


def test_plan_round_when_no_open_intent_audit_round_hides_intend(tmp_env, project):
    from app.fact_intent.store import FigError, ROUND_AUDIT, ROUND_PLAN, add_fact, add_intent, close_round, open_round

    first = open_round(project, 1)
    assert first["kind"] == ROUND_PLAN
    root = add_fact(project, "G0", "起点；证据=src/app/Main.java:1", "静")
    intent = add_intent(project, [root["id"]], "确认入口是否匿名可达")
    close_round(project, "规划结束")

    second = open_round(project, 2)
    assert second["kind"] == ROUND_AUDIT
    try:
        add_fact(project, "G0", "审计轮不该从目标新增事实；证据=src/app/Main.java:1", "静")
    except FigError as exc:
        assert "审计轮" in exc.message
    else:
        raise AssertionError("审计轮应拒绝从 G0 新增事实")
    names = {
        t["function"]["name"]
        for t in registry.openai_tools_for_role("unconstrained_worker", project_id=project)
    }
    assert "FigIntend" not in names
    assert "FigFact" in names
    blocked = registry.dispatch(
        ToolContext(project_id=project, role="unconstrained_worker", phase="unconstrained-worker"),
        "FigIntend",
        {"sources": [root["id"]], "text": "审计轮不该声明新意图"},
    )
    assert blocked["ok"] is False
    assert "规划轮" in blocked["error"]

    add_fact(project, intent["id"], "范围内已排除匿名入口；证据=src/app/Main.java:1", "负")
    close_round(project, "审计结束")
    third = open_round(project, 3)
    assert third["kind"] == ROUND_PLAN
    shown = {
        t["function"]["name"]
        for t in registry.openai_tools_for_role("unconstrained_worker", project_id=project)
    }
    assert "FigIntend" in shown


def test_unconstrained_acl_and_round_summary(tmp_env, project):
    from app.services.paths import workspace_dir

    names = set(ROLE_ACL["unconstrained_worker"])
    for tool in ("FigShow", "FigIntend", "FigFact", "FigMerge", "FigPrune"):
        assert tool in names
    assert "FigFact" not in ROLE_ACL["worker"]
    assert "FigFact" not in ROLE_ACL["fast_worker"]
    assert "FigFact" not in ROLE_ACL["bypass_worker"]
    denied = registry.dispatch(
        ToolContext(project_id=project, role="worker", phase="worker"),
        "FigShow",
        {},
    )
    assert denied["ok"] is False
    assert "无权" in denied["error"]

    ctx = ToolContext(project_id=project, role="unconstrained_worker", phase="unconstrained-worker")
    ctx.state["compress_count"] = UNCONSTRAINED_FINISH_ROUND_AFTER_COMPRESS
    ctx.state["round_id"] = 3
    bad = registry.dispatch(ctx, "FinishRound", {"report": "## 本轮结论\n只有一节"})
    assert bad["ok"] is False
    assert "缺少标题" in bad["error"]
    ok = registry.dispatch(ctx, "FinishRound", {"report": _round_report()})
    assert ok["ok"] is True
    text = (workspace_dir(project) / "rounds" / "unconstrained-round-3.md").read_text(encoding="utf-8")
    assert "## 下一步" in text


def test_unconstrained_reads_summary_only_when_graph_cites_it(tmp_env, project):
    from app.agent.compression import inject_unconstrained_prior_block
    from app.fact_intent.store import add_fact, add_intent, log_path, open_round
    from app.services.paths import docs_dir, summaries_dir, workspace_dir
    from app.services import pipeline

    docs = docs_dir(project)
    docs.mkdir(parents=True, exist_ok=True)
    (docs / "attack-surface.md").write_text("# 攻击面梳理\n\nAS-REFERENCE-ONLY\n", encoding="utf-8")
    rounds = workspace_dir(project) / "rounds"
    rounds.mkdir(parents=True, exist_ok=True)
    (rounds / "unconstrained-round-1.md").write_text("ROUND-ONE-SECRET\n", encoding="utf-8")
    (rounds / "unconstrained-round-2.md").write_text("ROUND-TWO-CITED\n", encoding="utf-8")
    summaries = summaries_dir(project)
    summaries.mkdir(parents=True, exist_ok=True)
    (summaries / "unconstrained-round-1.md").write_text("COMPRESS-SECRET\n", encoding="utf-8")
    (summaries / "unconstrained-worker-1.md").write_text("WORKER-SUMMARY-CITED\n", encoding="utf-8")

    bare = inject_unconstrained_prior_block(project)
    assert "AS-REFERENCE-ONLY" in bare
    assert "也不限制你继续探索" in bare
    assert "ROUND-ONE-SECRET" not in bare
    assert "COMPRESS-SECRET" not in bare
    assert "WORKER-SUMMARY-CITED" not in bare

    open_round(project, 1)
    root = add_fact(
        project,
        "G0",
        "起点事实引用上一轮报告",
        "静",
        see="rounds/unconstrained-round-2.md",
    )
    intent = add_intent(
        project,
        [root["id"]],
        "顺着压缩总结核对登录入口",
        see="docs/summaries/unconstrained-worker-1.md",
    )
    logged = "\n".join(log_path(project).read_text(encoding="utf-8").splitlines())
    assert "见=workspace/rounds/unconstrained-round-2.md" in logged
    assert "见=docs/summaries/unconstrained-worker-1.md" in logged

    block = inject_unconstrained_prior_block(project)
    assert "ROUND-TWO-CITED" in block
    assert "WORKER-SUMMARY-CITED" in block
    assert "ROUND-ONE-SECRET" not in block
    assert "COMPRESS-SECRET" not in block
    assert root["id"] in block
    assert intent["id"] in block

    prompt = pipeline._prompt_with_summary("unconstrained-worker", project, "正文")
    assert "上一轮摘要" not in prompt
    assert "ROUND-TWO-CITED" in prompt
    assert "COMPRESS-SECRET" not in prompt
    assert "ROUND-ONE-SECRET" not in prompt


def test_graph_html_and_api(tmp_env, project):
    from app.fact_intent.store import add_fact, graph_html, html_path, open_round
    from app.main import app

    assert "还没有写下目标" in graph_html(project)
    open_round(project, 1)
    add_fact(project, "G0", "页面上应能看到这条事实；证据=src/app/Main.java:1", "静")
    page = html_path(project).read_text(encoding="utf-8")
    assert "cytoscape" in page
    assert "F001" in page
    assert "页面上应能看到这条事实" in page
    assert "洞 已收录漏洞" not in page
    assert "动 靶场动态成立" not in page
    html_path(project).write_text("<script>alert('tampered')</script>", encoding="utf-8")
    assert "alert('tampered')" not in graph_html(project)

    with TestClient(app) as client:
        empty = client.get(f"/api/projects/{project}/fact-intent/graph")
        assert empty.status_code == 200
        assert "F001" in empty.text
        missing = client.get("/api/projects/999999/fact-intent/graph")
        assert missing.status_code == 404


def test_graph_and_evidence_use_scoped_cookie(tmp_env, project, monkeypatch):
    from app.config import settings
    from app.fact_intent.access import MAX_AGE
    from app.fact_intent.store import add_fact, evidence_dir, open_round
    from app.main import app
    from app.services.access_token import clear_access_token_cache

    token = "test-graph-token"
    monkeypatch.setattr(settings, "access_token", token)
    evidence = evidence_dir(project) / "note.txt"
    evidence.parent.mkdir(parents=True, exist_ok=True)
    evidence.write_text("graph evidence", encoding="utf-8")
    open_round(project, 1)
    add_fact(project, "G0", "带证据的事实", "静", see=evidence.name)
    base = f"/api/projects/{project}/fact-intent"
    graph_url = f"{base}/graph"
    evidence_url = f"{base}/evidence/{evidence.name}"
    session_url = f"{base}/session"
    try:
        with TestClient(app, base_url="https://testserver") as client:
            for url in (graph_url, evidence_url):
                assert client.get(url).status_code == 401
                assert client.get(url, params={"access_token": token}).status_code == 401
            assert client.post(session_url, params={"access_token": token}).status_code == 401

            session = client.post(session_url, headers={"Authorization": f"Bearer {token}"})
            assert session.status_code == 204
            cookie = session.headers["set-cookie"]
            assert f"Path={base}" in cookie
            assert f"Max-Age={MAX_AGE}" in cookie
            assert all(flag in cookie for flag in ("HttpOnly", "Secure", "SameSite=strict"))
            assert token not in cookie

            graph = client.get(graph_url)
            assert graph.status_code == 200
            assert evidence_url in graph.text
            assert "access_token=" not in graph.text
            assert token not in graph.text
            assert client.get(evidence_url).text == "graph evidence"
            assert client.get(f"/api/projects/{project}").status_code == 401
            assert client.post(session_url).status_code == 401

            monkeypatch.setattr(settings, "access_token", "rotated-graph-token")
            clear_access_token_cache()
            assert client.get(graph_url).status_code == 401
            assert client.get(evidence_url).status_code == 401
    finally:
        clear_access_token_cache()
