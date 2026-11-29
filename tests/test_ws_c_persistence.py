"""TDD tests for WS-C: Config hardening, Postgres SSL, Alembic migrations, DB-backed async jobs,
telemetry rolling window & retention pruning, and dogfood backfill query fix.
"""

from __future__ import annotations

import time
from datetime import datetime, timedelta, timezone
from pathlib import Path

from fastapi.testclient import TestClient
from sqlalchemy import event, inspect

from backend.agents.crawler_agent import _ensure_self_dogfood_agents
from backend.api.main import _query_trace_rollups, create_app
from backend.config import Settings
from backend.db.database import build_engine, init_db
from backend.db.models import AIRegistry, AgentTelemetry

REPO_ROOT = Path(__file__).resolve().parent.parent


# ---------------------------------------------------------------------------
# 1. Config & Postgres SSL enforcement
# ---------------------------------------------------------------------------


def test_wsc_config_defaults_and_effective_auto_migrate():
    """Development defaults auto_migrate=True; production defaults False unless overridden."""
    dev = Settings(truvanai_env="development")
    assert dev.effective_auto_migrate is True
    assert dev.truvanai_telemetry_window_days == 30
    assert dev.truvanai_telemetry_retention_days == 90

    prod = Settings(truvanai_env="production")
    assert prod.effective_auto_migrate is False

    prod_override = Settings(truvanai_env="production", truvanai_auto_migrate=True)
    assert prod_override.effective_auto_migrate is True

    dev_override = Settings(truvanai_env="development", truvanai_auto_migrate=False)
    assert dev_override.effective_auto_migrate is False


def test_wsc_postgres_sslmode_enforced_for_remote_hosts_only(monkeypatch):
    """Non-local Postgres URL enforces sslmode=require; local hosts do not force SSL."""
    monkeypatch.delenv("TRUVANAI_DB_SSLMODE", raising=False)

    remote_engine = build_engine("postgresql+psycopg://user:pass@rds.example.com:5432/truvanai")
    try:
        assert remote_engine.url.query.get("sslmode") == "require"
    finally:
        remote_engine.dispose()

    for local_host in ("localhost", "127.0.0.1", "::1"):
        host_part = f"[{local_host}]" if ":" in local_host else local_host
        local_engine = build_engine(f"postgresql+psycopg://user:pass@{host_part}:5432/truvanai")
        try:
            assert local_engine.url.query.get("sslmode") is None
        finally:
            local_engine.dispose()

    explicit_url_engine = build_engine(
        "postgresql+psycopg://user:pass@rds.example.com:5432/truvanai?sslmode=verify-full"
    )
    try:
        assert explicit_url_engine.url.query.get("sslmode") == "verify-full"
    finally:
        explicit_url_engine.dispose()

    override_engine = build_engine(
        "postgresql+psycopg://user:pass@localhost:5432/truvanai",
        sslmode="prefer",
    )
    try:
        assert override_engine.url.query.get("sslmode") == "prefer"
    finally:
        override_engine.dispose()


# ---------------------------------------------------------------------------
# 2. Production mode skips init_db() DDL on boot
# ---------------------------------------------------------------------------


def test_wsc_production_mode_skips_init_db_on_boot(tmp_path, monkeypatch):
    """When truvanai_env='production' (effective_auto_migrate=False), lifespan runs zero init_db DDL."""
    db_file = tmp_path / "prod_boot.db"
    db_url = f"sqlite:///{db_file}"
    # Pre-initialize schema out-of-band (as alembic upgrade head would in prod)
    pre_engine = build_engine(db_url)
    init_db(pre_engine)
    pre_engine.dispose()

    init_calls = 0

    def _counting_init_db(_engine):
        nonlocal init_calls
        init_calls += 1

    monkeypatch.setattr("backend.api.main.init_db", _counting_init_db)
    prod_settings = Settings(
        database_url=db_url,
        truvanai_env="production",
        truvanai_jwt_secret="test-prod-jwt-secret-for-boot-check",
        truvanai_eventbridge_secret="test-prod-eb-secret",
    )
    app = create_app(settings_override=prod_settings)
    with TestClient(app) as client:
        resp = client.get("/api/health")
        assert resp.status_code == 200
    assert init_calls == 0


# ---------------------------------------------------------------------------
# 3. DB-Backed Async Jobs & Startup Interruption Recovery
# ---------------------------------------------------------------------------


def test_wsc_db_backed_jobs_shared_across_app_instances(db_session_factory, test_settings, monkeypatch):
    """A job enqueued on app1 is pollable from app2 sharing the same database."""
    from backend.db.models import BackgroundJob

    monkeypatch.setattr(
        "backend.api.main.run_crawler_agent",
        lambda *_args, **_kwargs: {"discovered_workloads": 14, "source": "app1"},
    )
    app1 = create_app(session_factory_override=db_session_factory, settings_override=test_settings)
    app2 = create_app(session_factory_override=db_session_factory, settings_override=test_settings)

    with TestClient(app1) as client1, TestClient(app2) as client2:
        resp = client1.post("/api/actions/crawl?async=true")
        assert resp.status_code == 202
        job_id = resp.json()["job_id"]

        final = None
        for _ in range(40):
            poll = client2.get(f"/api/jobs/{job_id}")
            assert poll.status_code == 200
            final = poll.json()
            if final["status"] in ("completed", "failed"):
                break
            time.sleep(0.05)

        assert final is not None
        assert final["status"] == "completed"
        assert final["result"]["discovered_workloads"] == 14

    with db_session_factory() as db:
        row = db.query(BackgroundJob).filter_by(job_id=job_id).one()
        assert row.status == "completed"
        assert row.finished_at is not None


def test_wsc_startup_marks_leftover_running_jobs_interrupted(db_session_factory, test_settings):
    """Startup marks leftover 'running' and 'queued' BackgroundJob rows as 'interrupted'."""
    from backend.db.models import BackgroundJob

    now = datetime.now(timezone.utc)
    with db_session_factory() as db:
        db.add(
            BackgroundJob(
                job_id="job-leftover-running",
                job_type="crawl",
                status="running",
                created_at=now - timedelta(minutes=5),
                started_at=now - timedelta(minutes=4),
            )
        )
        db.add(
            BackgroundJob(
                job_id="job-leftover-queued",
                job_type="observe",
                status="queued",
                created_at=now - timedelta(minutes=3),
            )
        )
        db.add(
            BackgroundJob(
                job_id="job-already-done",
                job_type="crawl",
                status="completed",
                created_at=now - timedelta(minutes=10),
                finished_at=now - timedelta(minutes=9),
                result_json={"ok": True},
            )
        )
        db.commit()

    app = create_app(session_factory_override=db_session_factory, settings_override=test_settings)
    with TestClient(app) as client:
        r_run = client.get("/api/jobs/job-leftover-running")
        assert r_run.status_code == 200
        assert r_run.json()["status"] == "interrupted"
        assert "restart" in (r_run.json()["error"] or "").lower()
        assert r_run.json()["finished_at"] is not None

        r_q = client.get("/api/jobs/job-leftover-queued")
        assert r_q.status_code == 200
        assert r_q.json()["status"] == "interrupted"

        r_done = client.get("/api/jobs/job-already-done")
        assert r_done.status_code == 200
        assert r_done.json()["status"] == "completed"


# ---------------------------------------------------------------------------
# 4. Dogfood Backfill Query Fix (does NOT load non-LLM spans)
# ---------------------------------------------------------------------------


def test_wsc_dogfood_backfill_skips_non_llm_spans(db_session_factory, test_settings):
    """_ensure_self_dogfood_agents() must NOT load non-LLM spans with output_tokens==0 and tps==0.0."""
    now = datetime.now(timezone.utc)
    with db_session_factory() as db:
        reg = AIRegistry(
            system_id="sys-tool-1",
            workload_key="wk-tool",
            name="ToolAgent",
        )
        db.add(reg)
        db.flush()
        # Non-LLM tool span: valid system_id, workload_key, service_name, output_tokens=0, tps=0.0
        db.add(
            AgentTelemetry(
                span_id="sp-non-llm-001",
                trace_id="a" * 32,
                system_id="sys-tool-1",
                workload_key="wk-tool",
                service_name="tool-agent",
                operation_name="execute_tool",
                agent_name="ToolAgent",
                timestamp_start=now,
                timestamp_end=now,
                duration_ms=250.0,
                input_tokens=0,
                output_tokens=0,
                tokens_per_second=0.0,
            )
        )
        # LLM span needing TPS backfill: output_tokens=100, duration_ms=1000.0, tps=0.0
        db.add(
            AgentTelemetry(
                span_id="sp-llm-needs-tps",
                trace_id="b" * 32,
                system_id="sys-tool-1",
                workload_key="wk-tool",
                service_name="tool-agent",
                operation_name="chat",
                agent_name="ToolAgent",
                timestamp_start=now,
                timestamp_end=now,
                duration_ms=1000.0,
                input_tokens=50,
                output_tokens=100,
                tokens_per_second=0.0,
            )
        )
        db.commit()

    executed_sql: list[str] = []
    engine = db_session_factory.kw["bind"]

    def _capture(_conn, _cursor, statement, *_args):
        executed_sql.append(statement)

    event.listen(engine, "before_cursor_execute", _capture)
    try:
        with db_session_factory() as db:
            _ensure_self_dogfood_agents(db, "123456789012", "ap-southeast-2", test_settings, now)
            db.commit()
    finally:
        event.remove(engine, "before_cursor_execute", _capture)

    backfill_queries = [
        q for q in executed_sql if "FROM agent_telemetry" in q and "tokens_per_second" in q
    ]
    assert len(backfill_queries) == 1
    assert "output_tokens >" in backfill_queries[0]
    assert "duration_ms >" in backfill_queries[0]

    with db_session_factory() as db:
        llm_sp = db.query(AgentTelemetry).filter_by(span_id="sp-llm-needs-tps").one()
        assert llm_sp.tokens_per_second == 100.0
        non_llm = db.query(AgentTelemetry).filter_by(span_id="sp-non-llm-001").one()
        assert non_llm.tokens_per_second == 0.0


# ---------------------------------------------------------------------------
# 5. Telemetry Retention Pruning & Rolling Window
# ---------------------------------------------------------------------------


def test_wsc_prune_old_telemetry_and_rolling_window(db_session_factory, test_settings):
    """prune_old_telemetry deletes old spans; window_days bounds _query_trace_rollups and /metrics."""
    from backend.db.database import prune_old_telemetry

    now = datetime.now(timezone.utc)
    old_ts = now - timedelta(days=120)
    mid_ts = now - timedelta(days=45)
    recent_ts = now - timedelta(days=2)

    with db_session_factory() as db:
        for sid, tid, ts, cost in (
            ("sp-old", "1" * 32, old_ts, 1.0),
            ("sp-mid", "2" * 32, mid_ts, 2.0),
            ("sp-recent", "3" * 32, recent_ts, 3.0),
        ):
            db.add(
                AgentTelemetry(
                    span_id=sid,
                    trace_id=tid,
                    workload_key="wk-win",
                    agent_name="WinAgent",
                    operation_name="chat",
                    timestamp_start=ts,
                    timestamp_end=ts,
                    duration_ms=100.0,
                    input_tokens=100,
                    output_tokens=50,
                    estimated_cost_usd=cost,
                )
            )
        db.commit()

    # Rolling window: 30 days should see only sp-recent; 60 days sees mid+recent; 0 sees all 3
    with db_session_factory() as db:
        rows_30 = _query_trace_rollups(db, window_days=30)
        assert {r.trace_id for r in rows_30} == {"3" * 32}

        rows_60 = _query_trace_rollups(db, window_days=60)
        assert {r.trace_id for r in rows_60} == {"2" * 32, "3" * 32}

        rows_all = _query_trace_rollups(db, window_days=0)
        assert {r.trace_id for r in rows_all} == {"1" * 32, "2" * 32, "3" * 32}

    # /api/telemetry/metrics honors window_days query param
    app = create_app(session_factory_override=db_session_factory, settings_override=test_settings)
    with TestClient(app) as client:
        m30 = client.get("/api/telemetry/metrics?window_days=30").json()
        assert m30["agent_breakdown"][0]["spans"] == 1
        mall = client.get("/api/telemetry/metrics?window_days=0").json()
        assert mall["agent_breakdown"][0]["spans"] == 3

    # Retention pruning: 90 days deletes only sp-old (120 days old)
    with db_session_factory() as db:
        deleted = prune_old_telemetry(db, retention_days=90)
        assert deleted == 1
        remaining = {r.span_id for r in db.query(AgentTelemetry).all()}
        assert remaining == {"sp-mid", "sp-recent"}


# ---------------------------------------------------------------------------
# 6. Alembic Upgrade Head (Fresh DB & Pre-existing init_db DB)
# ---------------------------------------------------------------------------


def test_wsc_alembic_upgrade_head_fresh_and_existing_sqlite(tmp_path):
    """alembic upgrade head creates all 5 tables + composite index on fresh DB and is idempotent on existing DB."""
    from alembic import command
    from alembic.config import Config

    alembic_ini = REPO_ROOT / "alembic.ini"
    assert alembic_ini.exists(), "alembic.ini must exist"

    # 1) Fresh SQLite DB
    fresh_db = tmp_path / "alembic_fresh.db"
    fresh_url = f"sqlite:///{fresh_db}"
    cfg = Config(str(alembic_ini))
    cfg.set_main_option("sqlalchemy.url", fresh_url)
    command.upgrade(cfg, "head")

    eng = build_engine(fresh_url)
    try:
        insp = inspect(eng)
        tables = set(insp.get_table_names())
        expected_tables = {
            "ai_registry",
            "agent_telemetry",
            "aws_governance_events",
            "s3_ingestion_watermarks",
            "background_jobs",
            "alembic_version",
        }
        assert expected_tables.issubset(tables)
        idx_names = {idx["name"] for idx in insp.get_indexes("agent_telemetry")}
        assert "ix_agent_telemetry_wk_op_ts" in idx_names
    finally:
        eng.dispose()

    # 2) Pre-existing DB created by legacy init_db()
    legacy_db = tmp_path / "alembic_legacy.db"
    legacy_url = f"sqlite:///{legacy_db}"
    legacy_eng = build_engine(legacy_url)
    init_db(legacy_eng)
    legacy_eng.dispose()

    cfg2 = Config(str(alembic_ini))
    cfg2.set_main_option("sqlalchemy.url", legacy_url)
    command.upgrade(cfg2, "head")

    eng2 = build_engine(legacy_url)
    try:
        insp2 = inspect(eng2)
        assert "background_jobs" in set(insp2.get_table_names())
        assert "alembic_version" in set(insp2.get_table_names())
    finally:
        eng2.dispose()
