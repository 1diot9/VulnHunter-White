from __future__ import annotations

from types import SimpleNamespace

from app.services.live_log import bind_log_metadata, live_log


def test_emit_preserves_unknown_fields_and_helpers_attach_metadata(tmp_env, project):
    live_log.reset_runtime_state()
    meta = {
        "round_id": 9,
        "round_kind": "audit",
        "activity": "normal",
        "thread_id": "thread-a",
    }
    live_log.emit(
        project,
        {"kind": "custom", "phase": "worker", "future_field": {"value": 1}, **meta},
    )
    live_log.system(project, "system", phase="worker", log_meta=meta)
    live_log.agent(project, "agent", phase="worker", **meta)
    live_log.reasoning(project, "reasoning", phase="worker", **meta)
    live_log.error(project, "error", phase="worker", **meta)
    live_log.cmd(project, "echo ok", phase="worker", **meta)
    live_log.tokens(project, input_tokens=1, output_tokens=2, phase="worker", **meta)
    live_log.tool(project, "Read", {"path": "a.py"}, started=True, phase="worker", **meta)
    live_log.tool(project, "Read", {"path": "a.py"}, {"ok": True}, phase="worker", **meta)
    live_log.tool_exec_error(
        project,
        "Read",
        {"path": "a.py"},
        {"error": "failed"},
        phase="worker",
        **meta,
    )

    page = live_log.read_events(project, all_sessions=True, phase="worker")
    assert page.total == 10
    assert page.session_count == 1
    assert page.events[0]["future_field"] == {"value": 1}
    for event in page.events:
        assert {key: event[key] for key in meta} == meta


def test_read_events_all_sessions_filters_and_global_pagination(tmp_env, project):
    live_log.reset_runtime_state()
    phase = "unconstrained-worker"
    live_log.agent(project, "legacy", phase=phase)
    live_log.agent(project, "plan-1", phase=phase, round_id=1, round_kind="plan", activity="normal")
    live_log.agent(
        project,
        "audit-2",
        phase=phase,
        round_id=2,
        round_kind="audit",
        activity="normal",
        thread_id="thread-a",
    )
    live_log.begin_session(project, phase)
    live_log.agent(project, "plan-3", phase=phase, round_id=3, round_kind="plan", activity="normal")
    live_log.reasoning(
        project,
        "compress-3",
        phase=phase,
        round_id=3,
        round_kind="audit",
        activity="compression",
        thread_id="thread-a",
    )
    live_log.agent(
        project,
        "audit-3-a",
        phase=phase,
        round_id=3,
        round_kind="audit",
        activity="normal",
        thread_id="thread-a",
    )
    live_log.agent(
        project,
        "audit-3-b",
        phase=phase,
        round_id=3,
        round_kind="audit",
        activity="normal",
        thread_id="thread-b",
    )

    latest = live_log.read_events(project, phase=phase, tail=True)
    assert [event["text"] for event in latest.events] == [
        "plan-3",
        "compress-3",
        "audit-3-a",
        "audit-3-b",
    ]

    all_events = live_log.read_events(project, all_sessions=True, phase=phase)
    assert [event["text"] for event in all_events.events] == [
        "legacy",
        "plan-1",
        "audit-2",
        "plan-3",
        "compress-3",
        "audit-3-a",
        "audit-3-b",
    ]
    assert all_events.session_count == 2
    assert [event["seq"] for event in all_events.events] == sorted(event["seq"] for event in all_events.events)

    filters = {"round_kind": "audit", "activity": "normal", "thread_id": "thread-a"}
    first = live_log.read_events(project, all_sessions=True, phase=phase, limit=1, **filters)
    assert [event["text"] for event in first.events] == ["audit-2"]
    assert first.total == 2
    assert first.session_count == 2
    second = live_log.read_events(
        project,
        all_sessions=True,
        phase=phase,
        offset=first.offset,
        limit=1,
        **filters,
    )
    assert [event["text"] for event in second.events] == ["audit-3-a"]
    older = live_log.read_events(
        project,
        all_sessions=True,
        phase=phase,
        before=second.oldest,
        limit=1,
        **filters,
    )
    assert [event["text"] for event in older.events] == ["audit-2"]

    by_round = live_log.read_events(
        project,
        all_sessions=True,
        phase=phase,
        round_id=3,
        round_kind="audit",
        activity="normal",
    )
    assert [event["text"] for event in by_round.events] == ["audit-3-a", "audit-3-b"]
    assert by_round.session_count == 1
    assert live_log.read_events(project, all_sessions=True, phase=phase, thread_id="missing").events == []


def test_filtered_session_pagination_skips_non_matching_sessions(tmp_env, project):
    live_log.reset_runtime_state()
    phase = "unconstrained-worker"
    live_log.agent(project, "plan-1", phase=phase, round_id=1, round_kind="plan", activity="normal")
    live_log.begin_session(project, phase)
    live_log.agent(project, "audit-2", phase=phase, round_id=2, round_kind="audit", activity="normal")
    live_log.begin_session(project, phase)
    live_log.agent(project, "plan-3", phase=phase, round_id=3, round_kind="plan", activity="normal")
    live_log.begin_session(project, phase)
    live_log.agent(project, "audit-4", phase=phase, round_id=4, round_kind="audit", activity="normal")

    latest = live_log.read_events(project, phase=phase, round_kind="audit", tail=True)
    assert [event["text"] for event in latest.events] == ["audit-4"]
    assert (latest.session, latest.session_count) == (2, 2)

    first = live_log.read_events(project, phase=phase, round_kind="audit", session=1)
    assert [event["text"] for event in first.events] == ["audit-2"]
    assert (first.session, first.session_count) == (1, 2)

    clamped = live_log.read_events(project, phase=phase, round_kind="audit", session=99)
    assert [event["text"] for event in clamped.events] == ["audit-4"]
    assert (clamped.session, clamped.session_count) == (2, 2)

    unfiltered = live_log.read_events(project, phase=phase, tail=True)
    assert [event["text"] for event in unfiltered.events] == ["audit-4"]
    assert (unfiltered.session, unfiltered.session_count) == (4, 4)


def test_legacy_events_without_structured_fields_remain_readable(tmp_env, project, monkeypatch, tmp_path):
    path = tmp_path / "live.events.jsonl"
    path.write_text('{"kind":"agent","text":"old","phase":"worker"}\n', encoding="utf-8")
    monkeypatch.setattr("app.services.live_log.live_events_path", lambda _pid: path)
    live_log.reset_runtime_state()

    page = live_log.read_events(project, all_sessions=True)
    assert [event["text"] for event in page.events] == ["old"]
    assert page.events[0]["session"] == 1
    assert page.session_count == 1
    assert live_log.read_events(project, all_sessions=True, round_id=1).events == []
    assert live_log.read_events(project, all_sessions=True, round_kind="audit").events == []
    assert live_log.read_events(project, all_sessions=True, activity="normal").events == []
    assert live_log.read_events(project, all_sessions=True, thread_id="thread-a").events == []


def test_bind_log_metadata_supplies_defaults_and_explicit_values_win(tmp_env, project):
    live_log.reset_runtime_state()
    with bind_log_metadata(round_id=4, round_kind="audit", thread_id="thread-a", activity="normal"):
        live_log.system(project, "outer", phase="worker")
        with bind_log_metadata(round_id=5, round_kind="plan"):
            live_log.agent(project, "inner", phase="worker")
            live_log.reasoning(project, "compressed", phase="worker", activity="compression")
        live_log.agent(project, "outer-again", phase="worker")

    page = live_log.read_events(project, all_sessions=True, phase="worker")
    events = {event["text"]: event for event in page.events}
    assert (events["outer"]["round_id"], events["outer"]["round_kind"]) == (4, "audit")
    assert (events["inner"]["round_id"], events["inner"]["round_kind"]) == (5, "plan")
    assert events["inner"]["thread_id"] == "thread-a"
    assert events["compressed"]["activity"] == "compression"
    assert events["outer-again"]["round_id"] == 4


def test_tool_helpers_derive_metadata_from_context_state(tmp_env, project):
    live_log.reset_runtime_state()
    ctx = SimpleNamespace(
        state={
            "round_id": 6,
            "unconstrained_round_kind": "audit",
            "unconstrained_thread_id": "thread-6",
        }
    )
    live_log.tool(project, "FinishRound", {"report": "done"}, {"ok": True}, phase="unconstrained-worker", ctx=ctx)
    live_log.tool_exec_error(
        project,
        "Read",
        {"path": "a.py"},
        {"error": "failed"},
        phase="unconstrained-worker",
        ctx=ctx,
    )
    live_log.tool(
        project,
        "Read",
        {"path": "a.py"},
        {"ok": True},
        phase="unconstrained-worker",
        ctx=ctx,
        round_id=7,
        activity="normal",
    )

    page = live_log.read_events(project, all_sessions=True, phase="unconstrained-worker")
    finish, error, read = page.events
    assert (finish["round_id"], finish["round_kind"], finish["thread_id"]) == (6, "audit", "thread-6")
    assert finish["activity"] == "round_summary"
    assert (error["round_id"], error["round_kind"], error["thread_id"]) == (6, "audit", "thread-6")
    assert (read["round_id"], read["activity"]) == (7, "normal")
