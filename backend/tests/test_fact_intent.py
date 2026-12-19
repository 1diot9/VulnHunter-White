"""Fact-intent graph invariants, unconstrained tools, and round summary headings."""

from __future__ import annotations

from fastapi.testclient import TestClient

from app.tools import ROLE_ACL, ToolContext, registry


def _round_report() -> str:
    return (
        "## 本轮结论\n无\n\n## 静态发现\n无\n\n## 排除项\n无\n\n"
        "## 未验证项\n无\n\n## 图维护\n无\n\n## 下一步\n无\n"
    )


def _audit_with_root(project):
    from app.fact_intent.store import ROUND_AUDIT, add_fact, close_round, open_round

    open_round(project, 1)
    root = add_fact(project, "G0", "起点事实；证据=src/app/Main.java:1", "静")
    close_round(project, "规划结束")
    open_round(project, 2, request_kind=ROUND_AUDIT)
    return root


def _unconstrained_ctx(project, kind):
    return ToolContext(
        project_id=project,
        role="unconstrained_worker",
        phase="unconstrained-worker",
        state={"unconstrained_round_kind": kind},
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


def test_fact_intent_marks_static_and_dynamic_vulnerabilities(tmp_env, project):
    from app.fact_intent.store import (
        FigError,
        add_fact,
        add_intent,
        close_round,
        graph_html,
        log_path,
        open_round,
        read_graph,
        show_text,
    )

    open_round(project, 1)
    root = add_fact(project, "G0", "入口与鉴权已确认；证据=src/app/Main.java:1", "静")
    static_intent = add_intent(project, [root["id"]], "确认查询拼接是否形成静态漏洞")
    dynamic_intent = add_intent(project, [root["id"]], "动态验证命令执行是否成立")
    negative_intent = add_intent(project, [root["id"]], "确认另一条路径是否已排除")
    close_round(project, "规划结束")

    assert open_round(project, 2)["kind"] == "audit"
    static = add_fact(
        project,
        static_intent["id"],
        "状态=静态确认：参数直接进入查询；证据=src/app/Main.java:20",
        "静",
        vuln=True,
    )
    dynamic = add_fact(
        project,
        dynamic_intent["id"],
        "状态=动态确认：PoC 已执行并回显；证据=dynamic/poc.py:1",
        "动",
        vuln=True,
    )
    try:
        add_fact(project, negative_intent["id"], "范围内已排除", "负", vuln=True)
    except FigError as exc:
        assert "不能标记为漏洞" in exc.message
    else:
        raise AssertionError("负事实不应允许漏洞标记")

    logged = log_path(project).read_text(encoding="utf-8")
    assert "[静] [洞]" in logged
    assert "[动] [洞]" in logged
    graph = read_graph(project)
    assert not graph.errors
    assert graph.facts[static["id"]]["vuln"] is True
    assert graph.facts[dynamic["id"]]["tag"] == "动"
    assert graph.facts[dynamic["id"]]["vuln"] is True
    assert "[动] [洞]" in show_text(project)

    page = graph_html(project)
    assert "动 动态确认" in page
    assert "洞 已收录漏洞" in page
    assert '"vuln": true' in page
    assert "node.vuln" in page
    assert "#d9f2df" in page
    assert '"opacity": 0.2' in page

    tools = registry.openai_tools_for_role("unconstrained_worker", project_id=project)
    fig_fact = next(t["function"] for t in tools if t["function"]["name"] == "FigFact")
    assert fig_fact["parameters"]["properties"]["tag"]["enum"] == ["静", "动", "负"]
    assert fig_fact["parameters"]["properties"]["vuln"]["type"] == "boolean"


def test_fact_intent_refute_keeps_fact_active_as_negative(tmp_env, project):
    from app.fact_intent.graph import stats
    from app.fact_intent.store import (
        FigError,
        add_fact,
        add_intent,
        close_round,
        format_digest,
        graph_html,
        log_path,
        open_round,
        prune_node,
        read_graph,
        refute_fact,
        show_text,
    )

    open_round(project, 1)
    root = add_fact(project, "G0", "入口已确认；证据=src/app/Main.java:1", "静")
    intent = add_intent(project, [root["id"]], "确认查询拼接是否形成漏洞")
    close_round(project, "规划结束")
    open_round(project, 2)
    fact = add_fact(
        project,
        intent["id"],
        "状态=静态候选：参数直接进入查询；证据=src/app/Main.java:20",
        "静",
        vuln=True,
    )
    close_round(project, "审计结束")
    original = log_path(project).read_text(encoding="utf-8").splitlines()
    original_fact_line = next(line for line in original if f" {fact['id']} <- " in line)

    result = refute_fact(project, fact["id"], 42, "Reviewer 证明查询使用参数绑定")
    assert result["ok"] is True
    assert result["already_refuted"] is False
    assert result["tag"] == "负"
    assert result["state"] == "active"

    logged = log_path(project).read_text(encoding="utf-8").splitlines()
    assert logged[:-1] == original
    assert original_fact_line in logged
    assert logged[-1].startswith("REFUTE @")
    assert f"{fact['id']} vuln=42" in logged[-1]

    graph = read_graph(project)
    refuted = graph.facts[fact["id"]]
    assert not graph.errors
    assert refuted["state"] == "active"
    assert refuted["tag"] == "负"
    assert refuted["vuln"] is False
    assert refuted["refuted"] is True
    assert refuted["refuted_by_vuln_id"] == 42
    assert refuted["refute_reason"] == "Reviewer 证明查询使用参数绑定"
    assert stats(graph)["refuted"] == 1
    assert "已证伪" in show_text(project)
    assert "不要重复探索" in format_digest(graph)
    assert fact["id"] in format_digest(graph)
    assert "参数绑定" in format_digest(graph)
    assert "已证伪" in graph_html(project)

    repeated = refute_fact(project, fact["id"], 42, "重复原因应幂等")
    assert repeated["ok"] is True
    assert repeated["already_refuted"] is True
    assert log_path(project).read_text(encoding="utf-8").splitlines() == logged

    try:
        refute_fact(project, fact["id"], 43, "另一条漏洞不能覆盖")
    except FigError as exc:
        assert "已被漏洞 #42" in exc.message
    else:
        raise AssertionError("同一事实不应被另一漏洞重复置伪")

    open_round(project, 3)
    try:
        prune_node(project, fact["id"], "负事实不可剪")
    except FigError as exc:
        assert "负事实" in exc.message
    else:
        raise AssertionError("已证伪事实应作为负事实保留")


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
        {"source": made[0]["id"], "text": "不该用未知标签", "tag": "假"},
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
    plan_names = {
        t["function"]["name"]
        for t in registry.openai_tools_for_role("unconstrained_worker", project_id=project)
    }
    assert "FigIntend" in plan_names
    assert "FinishRound" in plan_names
    assert "SubmitVuln" not in plan_names
    assert "Agent" not in plan_names
    root = add_fact(project, "G0", "起点；证据=src/app/Main.java:1", "静")
    intent = add_intent(project, [root["id"]], "确认入口是否匿名可达")
    plan_ctx = ToolContext(
        project_id=project,
        role="unconstrained_worker",
        phase="unconstrained-worker",
        state={"unconstrained_round_kind": ROUND_PLAN},
    )
    denied = registry.dispatch(plan_ctx, "SubmitVuln", {})
    assert denied["ok"] is False
    assert "规划轮" in denied["error"]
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
    assert "FinishRound" in names
    assert "SubmitVuln" in names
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


def test_old_checkpoint_refreshes_plan_rules(tmp_env, project):
    from app.agent.loop import AgentLoop
    from app.fact_intent.store import open_round
    from app.services import pipeline

    open_round(project, 1)
    loop = AgentLoop(
        project_id=project,
        role="unconstrained_worker",
        phase="unconstrained-worker",
        system_prompt="旧规则：FinishRound 须压缩满 2 次。",
        user_prompt="旧任务",
        worker_id="u1",
        messages=[
            {"role": "system", "content": "旧规则：FinishRound 须压缩满 2 次。"},
            {"role": "user", "content": "旧任务"},
        ],
    )
    loop.state["round_id"] = 1
    pipeline._refresh_unconstrained_checkpoint(loop)
    assert loop.state["unconstrained_round_kind"] == "plan"
    assert "本轮类型：规划轮" in loop.system_prompt
    assert "第 1–5 轮优先审计匿名前台 RCE 意图" not in loop.system_prompt
    assert "目标须默认配置可达且有实际危害" in loop.system_prompt
    assert "优先声明可能达成匿名前台 RCE 的问题" in loop.system_prompt
    assert "其次声明其他无需认证即可匿名利用" in loop.system_prompt
    assert "RCE 只是优先级，不是意图提出的限制" in loop.system_prompt
    assert loop._initial_messages[0]["content"] == loop.system_prompt
    assert sum("无约束轮次规则已更新" in (m.get("content") or "") for m in loop._initial_messages) == 1

    pipeline._refresh_unconstrained_checkpoint(loop)
    assert sum("无约束轮次规则已更新" in (m.get("content") or "") for m in loop._initial_messages) == 1


def test_unconstrained_acl_and_round_summary(tmp_env, project):
    from app.services.paths import workspace_dir

    names = set(ROLE_ACL["unconstrained_worker"])
    for tool in ("FigShow", "FigIntend", "FigPropose", "FigActivate", "FigFact", "FigMerge", "FigPrune"):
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
    ctx.state["unconstrained_round_kind"] = "audit"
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
    assert "不限制你继续探索" in bare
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
    assert "洞 已收录漏洞" in page
    assert "动 动态确认" in page
    assert "node.vuln" in page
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


def test_legacy_intent_event_remains_open(tmp_env):
    from app.fact_intent.graph import load_text, now_ts, open_intents, stats

    ts = now_ts()
    graph = load_text(
        "\n".join(
            [
                f"GOAL @{ts} 旧图目标",
                f"ROUND @{ts} 1 kind=plan",
                f"FACT @{ts} F001 <- G0 [静] 起点事实",
                f"INTENT @{ts} I001 <- F001 旧版开放意图",
            ]
        )
    )
    assert not graph.errors
    assert graph.intents["I001"]["state"] == "open"
    assert [it["id"] for it in open_intents(graph)] == ["I001"]
    assert stats(graph)["open"] == 1
    assert stats(graph)["proposed"] == 0


def test_propose_requires_activation_before_fact(tmp_env, project):
    from app.fact_intent.graph import open_intents, proposed_intents, stats
    from app.fact_intent.store import (
        ROUND_AUDIT,
        ROUND_PLAN,
        close_round,
        log_path,
        open_round,
        read_graph,
    )

    root = _audit_with_root(project)
    audit_ctx = _unconstrained_ctx(project, ROUND_AUDIT)
    audit_names = {
        t["function"]["name"]
        for t in registry.openai_tools_for_role("unconstrained_worker", project_id=project)
    }
    assert "FigPropose" in audit_names
    assert "FigActivate" not in audit_names
    assert "FigIntend" not in audit_names

    proposed = registry.dispatch(
        audit_ctx,
        "FigPropose",
        {"sources": [root["id"]], "text": "确认登录入口是否存在新的认证绕过"},
    )
    assert proposed["ok"] is True
    assert proposed["state"] == "proposed"
    graph = read_graph(project)
    assert open_intents(graph) == []
    assert [it["id"] for it in proposed_intents(graph)] == [proposed["id"]]
    assert stats(graph)["open"] == 0
    assert stats(graph)["proposed"] == 1

    blocked_fact = registry.dispatch(
        audit_ctx,
        "FigFact",
        {"source": proposed["id"], "text": "待激活意图不能直接产事实", "tag": "静"},
    )
    assert blocked_fact["ok"] is False
    assert "不是开放状态" in blocked_fact["error"]
    blocked_activate = registry.dispatch(audit_ctx, "FigActivate", {"id": proposed["id"]})
    assert blocked_activate["ok"] is False
    assert "规划轮" in blocked_activate["error"]

    close_round(project, "审计结束")
    assert open_round(project, 3)["kind"] == ROUND_PLAN
    plan_ctx = _unconstrained_ctx(project, ROUND_PLAN)
    plan_names = {
        t["function"]["name"]
        for t in registry.openai_tools_for_role("unconstrained_worker", project_id=project)
    }
    assert {"FigActivate", "FigMerge", "FigPrune"} <= plan_names
    assert "FigPropose" not in plan_names
    blocked_propose = registry.dispatch(
        plan_ctx,
        "FigPropose",
        {"sources": [root["id"]], "text": "规划轮不能提出待激活意图"},
    )
    assert blocked_propose["ok"] is False
    assert "审计轮" in blocked_propose["error"]

    activated = registry.dispatch(
        plan_ctx,
        "FigActivate",
        {"id": proposed["id"], "note": "来源仍有效，进入审计"},
    )
    assert activated["ok"] is True
    assert activated["state"] == "open"
    fact = registry.dispatch(
        plan_ctx,
        "FigFact",
        {"source": proposed["id"], "text": "第一句结论。第二句证据仍外置且没有句号", "tag": "静"},
    )
    assert fact["ok"] is True
    graph = read_graph(project)
    assert [it["id"] for it in open_intents(graph)] == []
    assert proposed_intents(graph) == []
    logged = log_path(project).read_text(encoding="utf-8")
    assert "PROPOSE @" in logged
    assert "ACTIVATE @" in logged
    assert "来源仍有效，进入审计" in logged

    tools = registry.openai_tools_for_role("unconstrained_worker", project_id=project)
    fig_fact = next(t["function"] for t in tools if t["function"]["name"] == "FigFact")
    assert "一句话结论" in fig_fact["description"]
    assert "证据" in fig_fact["description"]
    assert "FigMerge/FigPrune" in fig_fact["description"]


def test_activation_rejects_duplicate_pruned_and_ended(tmp_env, project):
    from app.fact_intent.graph import load_text, now_ts
    from app.fact_intent.store import ROUND_PLAN, close_round, open_round

    root = _audit_with_root(project)
    audit_ctx = _unconstrained_ctx(project, "audit")
    first = registry.dispatch(
        audit_ctx,
        "FigPropose",
        {"sources": [root["id"]], "text": "第一条待激活意图"},
    )
    second = registry.dispatch(
        audit_ctx,
        "FigPropose",
        {"sources": [root["id"]], "text": "第二条待激活意图"},
    )
    assert first["ok"] and second["ok"]
    close_round(project, "审计结束")
    open_round(project, 3)
    plan_ctx = _unconstrained_ctx(project, ROUND_PLAN)

    assert registry.dispatch(plan_ctx, "FigActivate", {"id": first["id"]})["ok"] is True
    duplicate = registry.dispatch(plan_ctx, "FigActivate", {"id": first["id"]})
    assert duplicate["ok"] is False
    assert "不是待激活状态" in duplicate["error"]
    assert registry.dispatch(plan_ctx, "FigPrune", {"id": second["id"]})["ok"] is True
    pruned = registry.dispatch(plan_ctx, "FigActivate", {"id": second["id"]})
    assert pruned["ok"] is False
    assert "不是待激活状态" in pruned["error"]

    close_round(project, "规划结束")
    ended = registry.dispatch(plan_ctx, "FigActivate", {"id": first["id"]})
    assert ended["ok"] is False
    assert "已结束" in ended["error"]

    ts = now_ts()
    graph = load_text(
        "\n".join(
            [
                f"GOAL @{ts} 目标",
                f"ROUND @{ts} 1 kind=plan",
                f"FACT @{ts} F001 <- G0 [静] 起点",
                f"PROPOSE @{ts} I001 <- F001 待激活",
                f"END @{ts} 1 结束",
                f"ACTIVATE @{ts} I001 过期激活",
                f"PROPOSE @{ts} I002 <- F001 结束后的新意图",
            ]
        )
    )
    assert len(graph.errors) == 2
    assert all("已结束" in error for error in graph.errors)
    assert "I002" not in graph.intents


def test_explicit_plan_with_open_intent_and_round_note(tmp_env, project):
    from app.fact_intent.store import (
        ROUND_AUDIT,
        ROUND_PLAN,
        add_fact,
        add_intent,
        close_round,
        log_path,
        open_round,
    )

    open_round(project, 1)
    root = add_fact(project, "G0", "起点；证据=src/app/Main.java:1", "静")
    intent = add_intent(project, [root["id"]], "已有开放意图")
    close_round(project, "规划结束")
    opened = open_round(project, 2, request_kind=ROUND_PLAN, intent_id=intent["id"])
    assert opened["kind"] == ROUND_PLAN
    assert opened["intent_id"] == intent["id"]
    lines = log_path(project).read_text(encoding="utf-8").splitlines()
    round_line = next(line for line in lines if line.startswith("ROUND @") and " 2 " in line)
    assert "kind=plan" in round_line
    assert f"intent_id={intent['id']}" in round_line

    reused = open_round(project, 2, request_kind=ROUND_AUDIT)
    assert reused["reused"] is True
    assert reused["kind"] == ROUND_PLAN
    assert log_path(project).read_text(encoding="utf-8").splitlines() == lines

    close_round(project, "显式规划结束")
    assert open_round(project, 3)["kind"] == ROUND_AUDIT


def test_proposed_intent_merge_and_prune(tmp_env, project):
    from app.fact_intent.graph import proposed_intents
    from app.fact_intent.store import (
        ROUND_AUDIT,
        add_fact,
        close_round,
        open_round,
        read_graph,
    )

    open_round(project, 1)
    first_root = add_fact(project, "G0", "第一条起点；证据=src/app/Main.java:1", "静")
    second_root = add_fact(project, "G0", "第二条起点；证据=src/app/Main.java:2", "静")
    close_round(project, "规划结束")
    open_round(project, 2, request_kind=ROUND_AUDIT)
    ctx = _unconstrained_ctx(project, ROUND_AUDIT)
    first = registry.dispatch(
        ctx,
        "FigPropose",
        {"sources": [first_root["id"]], "text": "合并来源一"},
    )
    second = registry.dispatch(
        ctx,
        "FigPropose",
        {"sources": [second_root["id"]], "text": "合并来源二"},
    )
    third = registry.dispatch(
        ctx,
        "FigPropose",
        {"sources": [first_root["id"]], "text": "待剪除"},
    )
    assert first["ok"] and second["ok"] and third["ok"]
    assert registry.dispatch(ctx, "FigMerge", {"src": first["id"], "dst": second["id"]})["ok"] is True
    assert registry.dispatch(ctx, "FigPrune", {"id": third["id"]})["ok"] is True
    graph = read_graph(project)
    assert graph.intents[first["id"]]["state"] == "pruned"
    assert graph.intents[third["id"]]["state"] == "pruned"
    assert graph.intents[second["id"]]["src"] == [second_root["id"], first_root["id"]]
    assert [it["id"] for it in proposed_intents(graph)] == [second["id"]]

    close_round(project, "审计结束")
    open_round(project, 3)
    activated = registry.dispatch(_unconstrained_ctx(project, "plan"), "FigActivate", {"id": second["id"]})
    assert activated["ok"] is True


def test_proposed_sources_follow_fact_merge_and_prune(tmp_env, project):
    from app.fact_intent.store import (
        ROUND_AUDIT,
        add_fact,
        add_proposed_intent,
        close_round,
        merge_nodes,
        open_round,
        prune_node,
        read_graph,
    )

    open_round(project, 1)
    first_root = add_fact(project, "G0", "被合并起点；证据=src/app/Main.java:1", "静")
    second_root = add_fact(project, "G0", "保留起点；证据=src/app/Main.java:2", "静")
    close_round(project, "规划结束")
    open_round(project, 2, request_kind=ROUND_AUDIT)
    proposed = add_proposed_intent(project, [first_root["id"]], "来源跟随事实合并")
    merge_nodes(project, first_root["id"], second_root["id"])
    graph = read_graph(project)
    assert graph.intents[proposed["id"]]["src"] == [second_root["id"]]
    close_round(project, "审计结束")
    open_round(project, 3)
    assert registry.dispatch(
        _unconstrained_ctx(project, "plan"),
        "FigActivate",
        {"id": proposed["id"]},
    )["ok"] is True

    close_round(project, "规划结束")
    open_round(project, 4, request_kind=ROUND_AUDIT)
    stale = add_proposed_intent(project, [second_root["id"]], "来源被剪除后不得激活")
    prune_node(project, second_root["id"])
    assert read_graph(project).intents[stale["id"]]["state"] == "pruned"
    close_round(project, "审计结束")
    open_round(project, 5)
    rejected = registry.dispatch(
        _unconstrained_ctx(project, "plan"),
        "FigActivate",
        {"id": stale["id"]},
    )
    assert rejected["ok"] is False
    assert "不是待激活状态" in rejected["error"]


def test_digest_show_html_and_citations_include_proposed(tmp_env, project):
    from app.fact_intent.graph import headline, open_intents, stats
    from app.fact_intent.store import (
        add_proposed_intent,
        format_digest,
        format_show,
        graph_html,
        read_graph,
        summary_citations,
    )
    from app.services.paths import summaries_dir

    summary = summaries_dir(project) / "unconstrained-worker-1.md"
    summary.parent.mkdir(parents=True, exist_ok=True)
    summary.write_text("上一轮总结\n", encoding="utf-8")
    root = _audit_with_root(project)
    proposed = add_proposed_intent(
        project,
        [root["id"]],
        "待激活意图必须出现在摘要和页面",
        see="docs/summaries/unconstrained-worker-1.md",
    )
    graph = read_graph(project)
    assert open_intents(graph) == []
    assert stats(graph)["open"] == 0
    assert stats(graph)["proposed"] == 1
    assert "开放 0 / 待激活 1" in headline(graph)

    digest = format_digest(graph)
    assert "待激活意图：" in digest
    assert proposed["id"] in digest
    assert proposed["text"] in digest
    shown = format_show(graph)
    assert "待激活意图" in shown
    assert proposed["id"] in shown
    assert proposed["text"] in shown
    assert summary_citations(project) == [(proposed["id"], "docs/summaries/unconstrained-worker-1.md")]

    page = graph_html(project)
    assert "待激活意图（1）" in page
    assert proposed["id"] in page
    assert proposed["text"] in page
    assert '"state": "proposed"' in page
    assert 'state="proposed"' in page
