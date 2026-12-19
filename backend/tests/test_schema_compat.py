from sqlalchemy import inspect, text


def test_bounty_focus_column_added_to_legacy_database(tmp_env, project):
    models, engine, Session = tmp_env["models"], tmp_env["engine"], tmp_env["Session"]
    with engine.begin() as conn:
        conn.execute(text("ALTER TABLE projects DROP COLUMN bounty_focus"))
    models.ensure_schema()
    assert "bounty_focus" in {c["name"] for c in inspect(engine).get_columns("projects")}
    with Session() as db:
        assert db.get(models.Project, project).bounty_focus is None
        db.add(models.Project(name="new project", source_type="zip"))
        db.commit()


def test_budget_review_option_added_to_legacy_database(tmp_env, project):
    models, engine, Session = tmp_env["models"], tmp_env["engine"], tmp_env["Session"]
    with engine.begin() as conn:
        conn.execute(text("ALTER TABLE projects DROP COLUMN continue_review_on_budget_exhausted"))
    models.ensure_schema()
    assert "continue_review_on_budget_exhausted" in {
        c["name"] for c in inspect(engine).get_columns("projects")
    }
    with Session() as db:
        assert db.get(models.Project, project).continue_review_on_budget_exhausted is False
        fresh = models.Project(name="new project", source_type="zip")
        db.add(fresh)
        db.commit()
        assert fresh.continue_review_on_budget_exhausted is False
    models.ensure_schema()
    with Session() as db:
        assert db.get(models.Project, project).continue_review_on_budget_exhausted is False


def test_vuln_category_columns_added_to_legacy_database(tmp_env, project):
    """DBs from before vuln categories keep NULL rows; both categories stay in scope."""
    from app.vuln_categories import CATEGORY_BACKEND, CATEGORY_FRONTEND, selected_vuln_categories

    models, engine, Session = tmp_env["models"], tmp_env["engine"], tmp_env["Session"]
    with engine.begin() as conn:
        conn.execute(text("ALTER TABLE projects DROP COLUMN vuln_categories"))
        conn.execute(text("ALTER TABLE vulns DROP COLUMN account_self_registerable"))
    models.ensure_schema()
    assert "vuln_categories" in {c["name"] for c in inspect(engine).get_columns("projects")}
    assert "account_self_registerable" in {c["name"] for c in inspect(engine).get_columns("vulns")}
    with Session() as db:
        legacy = db.get(models.Project, project)
        assert legacy.vuln_categories is None
        assert selected_vuln_categories(legacy) == [CATEGORY_FRONTEND, CATEGORY_BACKEND]
        vuln = models.Vuln(
            project_id=project, title="t", vuln_type="sqli", severity="pending", cwe="CWE-89",
            source_sink="a -> b", auth_premise="x", http_request="GET /", status="pending_review",
        )
        db.add(vuln)
        fresh = models.Project(name="scoped", source_type="zip", vuln_categories='["backend"]')
        db.add(fresh)
        db.commit()
        assert selected_vuln_categories(fresh) == [CATEGORY_BACKEND]


def test_vuln_fact_node_id_added_to_legacy_database(tmp_env, project):
    models, engine, Session = tmp_env["models"], tmp_env["engine"], tmp_env["Session"]
    with engine.begin() as conn:
        conn.execute(text("ALTER TABLE vulns DROP COLUMN fact_node_id"))
    models.ensure_schema()
    columns = {c["name"]: c for c in inspect(engine).get_columns("vulns")}
    assert columns["fact_node_id"]["nullable"] is True
    with Session() as db:
        vuln = models.Vuln(
            project_id=project,
            title="旧漏洞",
            vuln_type="other",
            severity="pending",
            status="pending_review",
        )
        db.add(vuln)
        db.commit()
        db.refresh(vuln)
        assert vuln.fact_node_id is None
        vuln.fact_node_id = "F003"
        db.commit()
        assert db.get(models.Vuln, vuln.id).fact_node_id == "F003"


def test_subagent_settings_columns_added_to_legacy_database(tmp_env):
    models, engine, Session = tmp_env["models"], tmp_env["engine"], tmp_env["Session"]
    with Session() as db:
        if db.query(models.AppSettings).first() is None:
            db.add(models.AppSettings())
            db.commit()
    with engine.begin() as conn:
        conn.execute(text("ALTER TABLE app_settings DROP COLUMN subagent_model"))
        conn.execute(text("ALTER TABLE app_settings DROP COLUMN subagent_max_turns"))
        conn.execute(text("ALTER TABLE app_settings DROP COLUMN subagent_endpoints"))
    models.ensure_schema()
    columns = {c["name"]: c for c in inspect(engine).get_columns("app_settings")}
    assert "subagent_model" in columns
    assert "subagent_max_turns" in columns
    assert "subagent_endpoints" in columns
    with Session() as db:
        legacy = db.query(models.AppSettings).first()
        assert legacy.subagent_model is None
        assert legacy.subagent_max_turns == 0
        assert legacy.subagent_endpoints is None
        db.add(models.AppSettings())
        db.commit()


def test_context_settings_migrate_legacy_default_once(tmp_env):
    models, engine, Session = tmp_env["models"], tmp_env["engine"], tmp_env["Session"]
    with Session() as db:
        legacy_default = models.AppSettings(context_window=128_000)
        legacy_custom = models.AppSettings(context_window=64_000)
        db.add_all([legacy_default, legacy_custom])
        db.flush()
        default_id, custom_id = legacy_default.id, legacy_custom.id
        db.commit()

    with engine.begin() as conn:
        conn.execute(text("ALTER TABLE app_settings DROP COLUMN context_compress_ratio"))
    models.ensure_schema()
    with Session() as db:
        updated = db.get(models.AppSettings, default_id)
        assert updated.context_window == 300_000
        assert updated.context_compress_ratio is None
        assert db.get(models.AppSettings, custom_id).context_window == 64_000
        updated.context_window = 128_000
        updated.context_compress_ratio = 0.8
        db.commit()

    models.ensure_schema()
    with Session() as db:
        updated = db.get(models.AppSettings, default_id)
        assert updated.context_window == 128_000
        assert updated.context_compress_ratio == 0.8


def test_legacy_source_baseline_status_is_dropped_and_insert_works(tmp_env):
    """DBs created while source_baseline_status was mapped keep a NOT NULL
    column with no SQLite DEFAULT. Current INSERT omits it unless we drop it."""
    models = tmp_env["models"]
    engine = tmp_env["engine"]
    Session = tmp_env["Session"]

    with engine.begin() as conn:
        conn.execute(text("ALTER TABLE projects ADD COLUMN source_baseline_status VARCHAR(32) NOT NULL"))
    cols = {c["name"] for c in inspect(engine).get_columns("projects")}
    assert "source_baseline_status" in cols

    models.ensure_schema()
    insp = inspect(engine)
    insp.clear_cache()
    cols = {c["name"] for c in insp.get_columns("projects")}
    assert "source_baseline_status" not in cols

    with Session() as db:
        p = models.Project(
            name="agentscope-java",
            source_type="github",
            source_url="https://github.com/agentscope-ai/agentscope-java",
        )
        db.add(p)
        db.commit()
        db.refresh(p)
        assert p.id >= 1


def test_legacy_source_baseline_status_with_rows_is_dropped(tmp_env, project):
    models = tmp_env["models"]
    engine = tmp_env["engine"]
    Session = tmp_env["Session"]

    with engine.begin() as conn:
        conn.execute(
            text(
                "ALTER TABLE projects ADD COLUMN source_baseline_status "
                "VARCHAR(32) NOT NULL DEFAULT 'pending'"
            )
        )

    models.ensure_schema()
    insp = inspect(engine)
    insp.clear_cache()
    cols = {c["name"] for c in insp.get_columns("projects")}
    assert "source_baseline_status" not in cols

    with Session() as db:
        existing = db.get(models.Project, project)
        assert existing is not None
        extra = models.Project(name="next", source_type="zip")
        db.add(extra)
        db.commit()
        db.refresh(extra)
        assert extra.id != project


def test_legacy_jar_analyzer_path_is_dropped_and_insert_works(tmp_env):
    models = tmp_env["models"]
    engine = tmp_env["engine"]
    Session = tmp_env["Session"]

    with engine.begin() as conn:
        conn.execute(text("ALTER TABLE app_settings ADD COLUMN jar_analyzer_path VARCHAR(1024)"))
    models.ensure_schema()
    insp = inspect(engine)
    insp.clear_cache()
    assert "jar_analyzer_path" not in {c["name"] for c in insp.get_columns("app_settings")}

    with Session() as db:
        db.add(models.AppSettings())
        db.commit()


def test_phase_run_structured_columns_added_to_legacy_database(tmp_env, project):
    models, engine, Session = tmp_env["models"], tmp_env["engine"], tmp_env["Session"]
    with Session() as db:
        legacy = models.PhaseRun(project_id=project, phase="unconstrained-worker", role="unconstrained_worker")
        db.add(legacy)
        db.commit()
        legacy_id = legacy.id

    with engine.begin() as conn:
        conn.execute(text("ALTER TABLE phase_runs DROP COLUMN round_id"))
        conn.execute(text("ALTER TABLE phase_runs DROP COLUMN round_kind"))
        conn.execute(text("ALTER TABLE phase_runs DROP COLUMN thread_id"))

    models.ensure_schema()
    columns = {c["name"]: c for c in inspect(engine).get_columns("phase_runs")}
    assert columns["round_id"]["type"].python_type is int
    assert columns["round_kind"]["type"].length == 16
    assert columns["thread_id"]["type"].length == 128
    assert all(columns[name]["nullable"] for name in ("round_id", "round_kind", "thread_id"))

    with Session() as db:
        old = db.get(models.PhaseRun, legacy_id)
        assert (old.round_id, old.round_kind, old.thread_id) == (None, None, None)
        fresh = models.PhaseRun(
            project_id=project,
            phase="unconstrained-worker",
            role="unconstrained_worker",
            round_id=7,
            round_kind="audit",
            thread_id="thread-7",
        )
        db.add(fresh)
        db.commit()
        assert (fresh.round_id, fresh.round_kind, fresh.thread_id) == (7, "audit", "thread-7")

    models.ensure_schema()
    with Session() as db:
        assert db.get(models.PhaseRun, legacy_id).round_id is None


def test_phase_run_structured_columns_exist_in_new_database(tmp_env, project):
    models, engine, Session = tmp_env["models"], tmp_env["engine"], tmp_env["Session"]
    columns = {c["name"]: c for c in inspect(engine).get_columns("phase_runs")}
    assert columns["round_id"]["type"].python_type is int
    assert columns["round_kind"]["type"].length == 16
    assert columns["thread_id"]["type"].length == 128
    assert all(columns[name]["nullable"] for name in ("round_id", "round_kind", "thread_id"))

    with Session() as db:
        run = models.PhaseRun(
            project_id=project,
            phase="unconstrained-worker",
            role="unconstrained_worker",
            round_id=3,
            round_kind="plan",
            thread_id="planner",
        )
        db.add(run)
        db.commit()
        db.refresh(run)
        assert (run.round_id, run.round_kind, run.thread_id) == (3, "plan", "planner")
