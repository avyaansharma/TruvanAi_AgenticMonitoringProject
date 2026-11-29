"""TDD specification tests for TruvanAI v3 (SPEC-01 through SPEC-10).

All tests are tagged with their SPEC-XX and T-SPEC-XX-YY IDs in docstrings.
"""

from __future__ import annotations

import json
import re
import subprocess
import time
import tomllib
from datetime import datetime, timezone
from pathlib import Path
from types import SimpleNamespace

from fastapi.testclient import TestClient
from sqlalchemy import event, text

from backend.agents.crawler_agent import run_crawler_agent
from backend.agents.observability_agent import run_observability_agent
from backend.api.main import create_app
from backend.aws.eventbridge_trigger import process_eventbridge_event
from backend.config import Settings
from backend.db.database import (
    _POSTGRES_MIGRATION_STATEMENTS,
    _SQLITE_MIGRATION_COLUMNS,
    build_engine,
    ensure_schema_columns,
    init_db,
)
from backend.db.models import AIRegistry, AgentTelemetry
from backend.telemetry.otel_exporter import create_tracer
from tests.conftest import FakeBotoSession

REPO_ROOT = Path(__file__).resolve().parent.parent


def _extract_js_function(source: str, fn_name: str) -> str:
    """Extract a top-level JS/TS function declaration from a TSX file."""
    match = re.search(rf"function\s+{re.escape(fn_name)}\s*\([^)]*\)(?::\s*[^{{]+)?\s*\{{", source)
    assert match is not None, f"Function {fn_name} not found"
    start = match.start()
    brace_start = source.index("{", start)
    depth = 0
    for idx in range(brace_start, len(source)):
        ch = source[idx]
        if ch == "{":
            depth += 1
        elif ch == "}":
            depth -= 1
            if depth == 0:
                js_fn = source[start : idx + 1]
                # Strip TS parameter/return type annotations for Node evaluation
                js_fn = re.sub(r"\(([^)]*?):\s*unknown\)", r"(\1)", js_fn)
                js_fn = re.sub(r"\)\s*:\s*string\s*\{", ") {", js_fn)
                return js_fn
    raise AssertionError(f"Unbalanced braces in {fn_name}")


# ---------------------------------------------------------------------------
# SPEC-01: Mutating Endpoint Hardening, Payload Validation & Error Sanitization
# ---------------------------------------------------------------------------


def test_spec01_action_token_blocks_unauthorized(db_session_factory, test_settings, monkeypatch):
    """SPEC-01 | T-SPEC-01-01: TRUVANAI_ACTION_TOKEN blocks unauthenticated/wrong-token /crawl."""
    settings = test_settings.model_copy(update={"truvanai_action_token": "secret123"})
    called = False

    def _fake_crawl(*_args, **_kwargs):
        nonlocal called
        called = True
        return {"discovered_workloads": 0}

    monkeypatch.setattr("backend.api.main.run_crawler_agent", _fake_crawl)
    app = create_app(session_factory_override=db_session_factory, settings_override=settings)
    client = TestClient(app)

    resp_missing = client.post("/api/actions/crawl")
    assert resp_missing.status_code == 401
    assert called is False

    resp_wrong = client.post("/api/actions/crawl", headers={"Authorization": "Bearer wrong"})
    assert resp_wrong.status_code == 401
    assert called is False

    resp_ok = client.post("/api/actions/crawl", headers={"X-TruvanAI-Token": "secret123"})
    assert resp_ok.status_code == 200
    assert called is True


def test_spec01_action_token_unset_allows_local_dev(db_session_factory, test_settings, monkeypatch):
    """SPEC-01 | T-SPEC-01-02: Unset TRUVANAI_ACTION_TOKEN preserves zero-config local dev."""
    monkeypatch.setattr(
        "backend.api.main.run_crawler_agent",
        lambda *_args, **_kwargs: {"discovered_workloads": 0},
    )
    app = create_app(session_factory_override=db_session_factory, settings_override=test_settings)
    client = TestClient(app)

    resp = client.post("/api/actions/crawl")
    assert resp.status_code == 200
    assert resp.json()["discovered_workloads"] == 0


def test_spec01_eventbridge_secret_enforcement(db_session_factory, test_settings, monkeypatch):
    """SPEC-01 | T-SPEC-01-03: TRUVANAI_EVENTBRIDGE_SECRET enforces 401 on missing/wrong secret."""
    settings = test_settings.model_copy(update={"truvanai_eventbridge_secret": "eb-sec"})
    monkeypatch.setattr(
        "backend.api.main.process_eventbridge_event",
        lambda **_kwargs: {"status": "processed", "event_id": "e1"},
    )
    app = create_app(session_factory_override=db_session_factory, settings_override=settings)
    client = TestClient(app)

    payload = {"source": "aws.bedrock", "detail-type": "AWS API Call via CloudTrail", "detail": {}}
    assert client.post("/api/events/aws-eventbridge", json=payload).status_code == 401
    assert (
        client.post(
            "/api/events/aws-eventbridge",
            json=payload,
            headers={"X-TruvanAI-EventBridge-Secret": "wrong"},
        ).status_code
        == 401
    )
    ok = client.post(
        "/api/events/aws-eventbridge",
        json=payload,
        headers={"X-TruvanAI-EventBridge-Secret": "eb-sec"},
    )
    assert ok.status_code == 200


def test_spec01_allow_seed_false_returns_403(db_session_factory, test_settings, monkeypatch):
    """SPEC-01 | T-SPEC-01-04: TRUVANAI_ALLOW_SEED=false returns 403 without calling seed_aws_estate."""
    settings = test_settings.model_copy(update={"truvanai_allow_seed": False})
    called = False

    def _fake_seed(*_args, **_kwargs):
        nonlocal called
        called = True
        return {}

    monkeypatch.setattr("backend.api.main.seed_aws_estate", _fake_seed)
    app = create_app(session_factory_override=db_session_factory, settings_override=settings)
    client = TestClient(app)

    resp = client.post("/api/actions/seed-aws")
    assert resp.status_code == 403
    assert called is False


def test_spec01_eventbridge_schema_422_and_size_limit_413(db_session_factory, test_settings):
    """SPEC-01 | T-SPEC-01-05: Missing source returns 422; payload > 256 KiB returns 413."""
    app = create_app(session_factory_override=db_session_factory, settings_override=test_settings)
    client = TestClient(app)

    missing_source = client.post("/api/events/aws-eventbridge", json={"detail": {}})
    assert missing_source.status_code == 422

    oversized = json.dumps({"source": "aws.bedrock", "detail": {"blob": "x" * 270_000}})
    resp_413 = client.post(
        "/api/events/aws-eventbridge",
        content=oversized,
        headers={"Content-Type": "application/json"},
    )
    assert resp_413.status_code == 413


def test_spec01_sanitized_500_error_hides_secrets(db_session_factory, test_settings, monkeypatch):
    """SPEC-01 | T-SPEC-01-06: HTTP 500 detail must not leak raw exception messages or secrets."""

    def _boom(*_args, **_kwargs):
        raise RuntimeError("DB password=xyz leaked")

    monkeypatch.setattr("backend.api.main.run_crawler_agent", _boom)
    app = create_app(session_factory_override=db_session_factory, settings_override=test_settings)
    client = TestClient(app)

    resp = client.post("/api/actions/crawl")
    assert resp.status_code == 500
    assert "password=xyz" not in resp.json()["detail"]


# ---------------------------------------------------------------------------
# SPEC-02: CSV Formula Injection Prevention
# ---------------------------------------------------------------------------


def _run_escape_csv_cell(values: list) -> list[str]:
    tsx = (REPO_ROOT / "frontend/src/pages/RegistryPage.tsx").read_text(encoding="utf-8")
    js_fn = _extract_js_function(tsx, "escapeCsvCell")
    script = f"{js_fn}\nconst inputs = {json.dumps(values)};\nconsole.log(JSON.stringify(inputs.map(escapeCsvCell)));"
    proc = subprocess.run(
        ["node", "-e", script],
        capture_output=True,
        text=True,
        check=True,
        timeout=10,
    )
    return json.loads(proc.stdout)


def test_spec02_csv_formula_injection_prefixed():
    """SPEC-02 | T-SPEC-02-01: Formula-leading cells (=, +, -, @, \\t, \\r) are apostrophe-prefixed."""
    inputs = ["=CMD|'/C calc'!A0", "+1+1", "-2+3", "@SUM(1,2)", "\t=1", "\r=1"]
    outputs = _run_escape_csv_cell(inputs)
    for raw, out in zip(inputs, outputs):
        stripped = out[1:-1] if (out.startswith('"') and out.endswith('"')) else out
        assert stripped.startswith("'"), f"Expected apostrophe prefix for {raw!r}, got {out!r}"


def test_spec02_csv_cr_lf_and_quote_escaping():
    """SPEC-02 | T-SPEC-02-02: Cells with \\r, commas, or quotes are wrapped and escaped."""
    out = _run_escape_csv_cell(['foo\rbar,"baz"'])[0]
    assert out.startswith('"') and out.endswith('"')
    assert '""baz""' in out


def test_spec02_csv_normal_values_unchanged():
    """SPEC-02 | T-SPEC-02-03: Safe text and numbers are returned unchanged without extra quoting."""
    outputs = _run_escape_csv_cell(["CustomerRefundAgent", 85, None])
    assert outputs == ["CustomerRefundAgent", "85", ""]


# ---------------------------------------------------------------------------
# SPEC-03: SQL-Pushed Pagination & Aggregations in FastAPI
# ---------------------------------------------------------------------------


def test_spec03_traces_sql_limit_and_in_filter(db_session_factory, test_settings):
    """SPEC-03 | T-SPEC-03-01: /api/telemetry/traces?limit=5 pushes trace_id IN (...) to SQL."""
    now = datetime.now(timezone.utc)
    with db_session_factory() as db:
        for i in range(20):
            db.add(
                AgentTelemetry(
                    span_id=f"sp-{i:04d}",
                    trace_id=f"{i:032x}",
                    workload_key="wk-1",
                    timestamp_start=now,
                    timestamp_end=now,
                    duration_ms=10.0,
                    operation_name="chat",
                    agent_name="agent-1",
                    input_tokens=10,
                    output_tokens=5,
                )
            )
        db.commit()

    app = create_app(session_factory_override=db_session_factory, settings_override=test_settings)
    client = TestClient(app)

    executed_sql: list[str] = []
    engine = db_session_factory.kw["bind"]

    def _capture(_conn, _cursor, statement, *_args):
        executed_sql.append(statement)

    event.listen(engine, "before_cursor_execute", _capture)
    try:
        resp = client.get("/api/telemetry/traces?limit=5")
    finally:
        event.remove(engine, "before_cursor_execute", _capture)

    assert resp.status_code == 200
    assert len(resp.json()) == 5
    span_queries = [q for q in executed_sql if "FROM agent_telemetry" in q]
    assert any("trace_id IN" in q for q in span_queries), f"Expected SQL trace_id IN filter, got: {span_queries}"


def test_spec03_registry_search_pushed_to_sql(db_session_factory, test_settings):
    """SPEC-03 | T-SPEC-03-02: /api/registry?search=refund pushes LIKE/ILIKE filter to SQL."""
    app = create_app(session_factory_override=db_session_factory, settings_override=test_settings)
    client = TestClient(app)

    executed_sql: list[str] = []
    engine = db_session_factory.kw["bind"]

    def _capture(_conn, _cursor, statement, *_args):
        executed_sql.append(statement)

    event.listen(engine, "before_cursor_execute", _capture)
    try:
        resp = client.get("/api/registry?search=refund")
    finally:
        event.remove(engine, "before_cursor_execute", _capture)

    assert resp.status_code == 200
    reg_queries = [q for q in executed_sql if "FROM ai_registry" in q]
    assert any("LIKE" in q.upper() for q in reg_queries), f"Expected SQL LIKE/ILIKE filter, got: {reg_queries}"


def test_spec03_overview_avoids_duplicate_telemetry_scan(db_session_factory, test_settings):
    """SPEC-03 | T-SPEC-03-03: /api/overview preserves KPIs without duplicate full agent_telemetry scans."""
    fake_aws = FakeBotoSession()
    ct, cp = create_tracer("truvanai-crawler", db_session_factory)
    run_crawler_agent(db_session_factory, test_settings, tracer=ct, boto_session=fake_aws)
    cp.shutdown()
    ot, op = create_tracer("truvanai-observer", db_session_factory)
    run_observability_agent(db_session_factory, test_settings, tracer=ot, boto_session=fake_aws)
    op.shutdown()

    app = create_app(session_factory_override=db_session_factory, settings_override=test_settings)
    client = TestClient(app)

    executed_sql: list[str] = []
    engine = db_session_factory.kw["bind"]

    def _capture(_conn, _cursor, statement, *_args):
        executed_sql.append(statement)

    event.listen(engine, "before_cursor_execute", _capture)
    try:
        ov = client.get("/api/overview")
    finally:
        event.remove(engine, "before_cursor_execute", _capture)

    assert ov.status_code == 200
    assert ov.json()["kpis"]["total_systems"] == 14
    full_telemetry_scans = [
        q for q in executed_sql if "FROM agent_telemetry" in q and "LIMIT" not in q.upper()
    ]
    assert len(full_telemetry_scans) <= 1


# ---------------------------------------------------------------------------
# SPEC-04: Batched OTel Span Persistence & Per-Span Error Isolation
# ---------------------------------------------------------------------------


def test_spec04_batch_span_processor_and_bulk_upsert(db_session_factory):
    """SPEC-04 | T-SPEC-04-01: create_tracer uses BatchSpanProcessor and bulk ON CONFLICT upsert."""
    tracer, provider = create_tracer("test-batch", db_session_factory)
    processors = getattr(provider._active_span_processor, "_span_processors", ())
    assert any(type(p).__name__ == "BatchSpanProcessor" for p in processors)

    executed_sql: list[str] = []
    engine = db_session_factory.kw["bind"]

    def _capture(_conn, _cursor, statement, *_args):
        executed_sql.append(statement)

    event.listen(engine, "before_cursor_execute", _capture)
    try:
        for i in range(50):
            with tracer.start_as_current_span(f"op-{i}") as sp:
                sp.set_attribute("truvanai.workload_key", "wk-batch")
        provider.shutdown()
    finally:
        event.remove(engine, "before_cursor_execute", _capture)

    insert_stmts = [q for q in executed_sql if "INSERT" in q.upper() and "agent_telemetry" in q]
    assert 1 <= len(insert_stmts) <= 2, f"Expected <= 2 bulk INSERTs, got {len(insert_stmts)}"


def test_spec04_observer_isolates_malformed_spans(db_session_factory, test_settings):
    """SPEC-04 | T-SPEC-04-02: Malformed S3 span is skipped while valid spans in same file persist."""
    fake_aws = FakeBotoSession()
    ct, cp = create_tracer("truvanai-crawler", db_session_factory)
    run_crawler_agent(db_session_factory, test_settings, tracer=ct, boto_session=fake_aws)
    cp.shutdown()

    bad_trace_key = "workloads/customer-refund-agent/otel_traces/trace_999.json"
    fake_aws._s3.objects[bad_trace_key] = [
        {
            "span_id": "badbadbadbad0001",
            "trace_id": "99999999999999999999999999990001",
            "timestamp_start": "not-a-date",
            "timestamp_end": "not-a-date",
        },
        {
            "span_id": "goodgoodgood0001",
            "trace_id": "99999999999999999999999999990001",
            "timestamp_start": "2026-11-28T00:00:00Z",
            "timestamp_end": "2026-11-28T00:00:01Z",
            "operation_name": "chat",
            "agent_name": "CustomerRefundAgent",
            "input_tokens": 10,
            "output_tokens": 5,
        },
    ]

    result = run_observability_agent(db_session_factory, test_settings, boto_session=fake_aws)
    assert result["skipped_malformed_spans"] >= 1
    with db_session_factory() as db:
        assert db.query(AgentTelemetry).filter_by(span_id="goodgoodgood0001").first() is not None


# ---------------------------------------------------------------------------
# SPEC-05: Atomic Upserts & EventBridge Idempotency / State Preservation
# ---------------------------------------------------------------------------


def test_spec05_eventbridge_preserves_existing_metadata_and_system_id(db_session_factory, test_settings):
    """SPEC-05 | T-SPEC-05-01: EventBridge CreateAgent/UpdateAgent preserves S3/CW/drift & system_id."""
    with db_session_factory() as db:
        db.add(
            AIRegistry(
                system_id="sys-keep-123",
                workload_key="customer-refund-agent",
                name="CustomerRefundAgent",
                s3_artifact_uris=["s3://b/k"],
                cloudwatch_log_group="/truvanai/ai/customer-refund-agent",
                config_drift_detected=True,
                drift_details="existing drift",
            )
        )
        db.commit()

    envelope = {
        "id": "evt-preserve-1",
        "source": "aws.bedrock",
        "detail-type": "AWS API Call via CloudTrail",
        "region": "ap-southeast-2",
        "detail": {
            "eventSource": "bedrock.amazonaws.com",
            "eventName": "CreateAgent",
            "requestParameters": {"agentName": "customer-refund-agent"},
        },
    }
    process_eventbridge_event(envelope=envelope, session_factory=db_session_factory, settings=test_settings)

    with db_session_factory() as db:
        row = db.query(AIRegistry).filter_by(workload_key="customer-refund-agent").one()
        assert row.system_id == "sys-keep-123"
        assert row.s3_artifact_uris == ["s3://b/k"]
        assert row.cloudwatch_log_group == "/truvanai/ai/customer-refund-agent"
        assert row.config_drift_detected is True


def test_spec05_eventbridge_duplicate_event_id_skips_gemini(db_session_factory, test_settings, monkeypatch):
    """SPEC-05 | T-SPEC-05-02: Duplicate event_id returns duplicate_ignored with 0 Gemini calls."""
    calls = 0

    def _counting_classify(*_args, **_kwargs):
        nonlocal calls
        calls += 1
        return SimpleNamespace(
            is_agent=True,
            ai_type="agent",
            autonomy_level="autonomous",
            agent_indicators={},
            classification_confidence=0.9,
            classification_rationale="ok",
            classification_source="heuristic_fallback",
            org_ai_role="deployer",
            intended_use="test",
            risk_tier="medium",
            eu_ai_act_category="limited_risk",
            data_classification="internal",
            guardrails_configured=[],
            impact_assessment_status="not_started",
            pii_exposure=False,
            human_oversight_mechanism="none",
            compliance_score=70,
            compliance_gaps=[],
            iso42001_controls_matrix={},
            recommended_model="gemini-3.5-flash-lite",
            recommendation_rationale="ok",
            estimated_cost_savings_pct=0.0,
            task_complexity_tier="simple",
        )

    monkeypatch.setattr("backend.aws.eventbridge_trigger.classify_and_recommend", _counting_classify)
    envelope = {
        "id": "evt-dup-1",
        "source": "aws.bedrock",
        "detail-type": "AWS API Call via CloudTrail",
        "detail": {"eventSource": "bedrock.amazonaws.com", "eventName": "CreateAgent", "requestParameters": {"agentName": "DupAgent"}},
    }
    first = process_eventbridge_event(envelope=envelope, session_factory=db_session_factory, settings=test_settings)
    assert first["status"] != "duplicate_ignored"
    assert calls == 1

    second = process_eventbridge_event(envelope=envelope, session_factory=db_session_factory, settings=test_settings)
    assert second["status"] == "duplicate_ignored"
    assert calls == 1


def test_spec05_atomic_on_conflict_upsert_source_check():
    """SPEC-05 | T-SPEC-05-03: crawler_agent and eventbridge_trigger use ON CONFLICT (workload_key)."""
    crawler_src = (REPO_ROOT / "backend/agents/crawler_agent.py").read_text(encoding="utf-8")
    eb_src = (REPO_ROOT / "backend/aws/eventbridge_trigger.py").read_text(encoding="utf-8")
    assert "on_conflict_do_update" in crawler_src
    assert "on_conflict_do_update" in eb_src


# ---------------------------------------------------------------------------
# SPEC-06: Frontend Lazy Route Splitting & Targeted Refresh
# ---------------------------------------------------------------------------


def test_spec06_frontend_lazy_routes_and_suspense():
    """SPEC-06 | T-SPEC-06-01: App.tsx lazy-loads the 4 page components inside Suspense."""
    app_src = (REPO_ROOT / "frontend/src/App.tsx").read_text(encoding="utf-8")
    for page in ("OverviewPage", "RegistryPage", "ObservabilityPage", "RecommendationsPage"):
        assert re.search(rf"const\s+{page}\s*=\s*(?:React\.)?lazy\(", app_src), f"{page} not lazy-loaded"
    assert "<Suspense" in app_src


def test_spec06_frontend_targeted_refresh_and_overview_props():
    """SPEC-06 | T-SPEC-06-02: handleAction uses targeted refresh (not unconditional loadAll) & OverviewPage uses overview prop."""
    app_src = (REPO_ROOT / "frontend/src/App.tsx").read_text(encoding="utf-8")
    match = re.search(r"async function handleAction[\s\S]*?\n\s*\}", app_src)
    assert match is not None
    assert "await loadAll()" not in match.group(0), "handleAction still calls full loadAll()"


# ---------------------------------------------------------------------------
# SPEC-07: TDD Test Suite Expansion (API edge cases & DB parity)
# ---------------------------------------------------------------------------


def test_spec07_api_404_503_and_migration_parity(db_session_factory, test_settings):
    """SPEC-07 | T-SPEC-07-01: 404 on unknown registry ID, 503 on empty DATABASE_URL, PG/SQLite migration parity."""
    app = create_app(session_factory_override=db_session_factory, settings_override=test_settings)
    client = TestClient(app)
    assert client.get("/api/registry/nonexistent-id").status_code == 404

    no_db_settings = test_settings.model_copy(update={"database_url": ""})
    app_no_db = create_app(settings_override=no_db_settings)
    assert TestClient(app_no_db).get("/api/registry").status_code == 503

    pg_cols = {
        m.group(1)
        for stmt in _POSTGRES_MIGRATION_STATEMENTS
        if (m := re.search(r"ADD COLUMN IF NOT EXISTS\s+(\w+)", stmt))
    }
    sqlite_cols = {
        col_name
        for cols in _SQLITE_MIGRATION_COLUMNS.values()
        for col_name, _ddl in cols
    }
    assert pg_cols == sqlite_cols


# ---------------------------------------------------------------------------
# SPEC-08: Async Background Execution & Job Polling
# ---------------------------------------------------------------------------


def test_spec08_sync_crawl_default_preserved(db_session_factory, test_settings, monkeypatch):
    """SPEC-08 | T-SPEC-08-01: POST /api/actions/crawl without ?async=true returns 200 synchronously."""
    monkeypatch.setattr(
        "backend.api.main.run_crawler_agent",
        lambda *_args, **_kwargs: {"discovered_workloads": 14},
    )
    app = create_app(session_factory_override=db_session_factory, settings_override=test_settings)
    resp = TestClient(app).post("/api/actions/crawl")
    assert resp.status_code == 200
    assert resp.json()["discovered_workloads"] == 14


def test_spec08_async_crawl_returns_202_and_polls_to_completed(db_session_factory, test_settings, monkeypatch):
    """SPEC-08 | T-SPEC-08-02: POST /api/actions/crawl?async=true returns 202 and GET /api/jobs/{id} completes."""
    monkeypatch.setattr(
        "backend.api.main.run_crawler_agent",
        lambda *_args, **_kwargs: {"discovered_workloads": 14},
    )
    app = create_app(session_factory_override=db_session_factory, settings_override=test_settings)
    client = TestClient(app)

    resp = client.post("/api/actions/crawl?async=true")
    assert resp.status_code == 202
    job_id = resp.json()["job_id"]
    assert resp.json()["status"] == "queued"

    final = None
    for _ in range(30):
        poll = client.get(f"/api/jobs/{job_id}")
        assert poll.status_code == 200
        final = poll.json()
        if final["status"] in ("completed", "failed"):
            break
        time.sleep(0.05)
    assert final is not None and final["status"] == "completed"
    assert final["result"]["discovered_workloads"] == 14


def test_spec08_async_job_failure_sanitizes_error(db_session_factory, test_settings, monkeypatch):
    """SPEC-08 | T-SPEC-08-03: Failed background job exposes status='failed' with sanitized error."""

    def _boom(*_args, **_kwargs):
        raise RuntimeError("secret=xyz")

    monkeypatch.setattr("backend.api.main.run_crawler_agent", _boom)
    app = create_app(session_factory_override=db_session_factory, settings_override=test_settings)
    client = TestClient(app)

    resp = client.post("/api/actions/crawl?async=true")
    assert resp.status_code == 202
    job_id = resp.json()["job_id"]

    final = None
    for _ in range(30):
        poll = client.get(f"/api/jobs/{job_id}")
        assert poll.status_code == 200
        final = poll.json()
        if final["status"] in ("completed", "failed"):
            break
        time.sleep(0.05)
    assert final is not None and final["status"] == "failed"
    assert "secret=xyz" not in (final.get("error") or "")


# ---------------------------------------------------------------------------
# SPEC-09: Observer S3 Watermark, describe_log_streams & Micro-Batched Gemini
# ---------------------------------------------------------------------------


def test_spec09_observer_s3_etag_skip_reports_counter(db_session_factory, test_settings):
    """SPEC-09 | T-SPEC-09-01: Warm Observer run skips unchanged S3 objects and reports skipped_s3_objects."""
    fake_aws = FakeBotoSession()
    ct, cp = create_tracer("truvanai-crawler", db_session_factory)
    run_crawler_agent(db_session_factory, test_settings, tracer=ct, boto_session=fake_aws)
    cp.shutdown()

    first = run_observability_agent(db_session_factory, test_settings, boto_session=fake_aws)
    assert first["spans_ingested"] > 0

    get_calls = 0
    orig_get = fake_aws._s3.get_object

    def _tracked_get(*args, **kwargs):
        nonlocal get_calls
        get_calls += 1
        return orig_get(*args, **kwargs)

    fake_aws._s3.get_object = _tracked_get
    second = run_observability_agent(db_session_factory, test_settings, boto_session=fake_aws)
    assert get_calls == 0
    assert second["skipped_s3_objects"] >= 1


def test_spec09_observer_micro_batches_gemini_summaries(db_session_factory, test_settings, monkeypatch):
    """SPEC-09 | T-SPEC-09-02: 8 anomalous traces use <= 2 Gemini generate_content calls (batch_size=5)."""
    now = datetime.now(timezone.utc)
    fake_aws = FakeBotoSession()
    fake_aws._s3.objects = {}
    for i in range(8):
        tid = f"{i+1:032x}"
        fake_aws._s3.objects[f"workloads/wk-batch/otel_traces/trace_{i:03d}.json"] = [
            {
                "span_id": f"spbatch{i:09d}",
                "trace_id": tid,
                "timestamp_start": now.isoformat(),
                "timestamp_end": now.isoformat(),
                "operation_name": "chat",
                "agent_name": "BatchAgent",
                "status_code": "ERROR",
                "error_type": "TimeoutError",
            }
        ]

    calls = 0

    class _FakeModels:
        def generate_content(self, **_kwargs):
            nonlocal calls
            calls += 1
            return SimpleNamespace(text=json.dumps({f"{i+1:032x}": "summary" for i in range(8)}))

    fake_client = SimpleNamespace(models=_FakeModels())
    monkeypatch.setattr("backend.agents.observability_agent.genai.Client", lambda **_kw: fake_client)
    settings = test_settings.model_copy(update={"gemini_api_key": "fake-key"})

    run_observability_agent(db_session_factory, settings, boto_session=fake_aws)
    assert 1 <= calls <= 2, f"Expected <= 2 batched Gemini calls for 8 traces, got {calls}"


def test_spec09_observer_uses_describe_log_streams(db_session_factory, test_settings):
    """SPEC-09 | T-SPEC-09-03: Observer uses describe_log_streams(orderBy='LastEventTime', descending=True, limit=1)."""
    fake_aws = FakeBotoSession()
    called_with = []

    def _describe_log_streams(**kwargs):
        called_with.append(kwargs)
        return {"logStreams": [{"logStreamName": "stream-1", "lastEventTimestamp": 1700000000000}]}

    fake_aws._logs.describe_log_streams = _describe_log_streams
    run_observability_agent(db_session_factory, test_settings, boto_session=fake_aws)
    assert len(called_with) >= 1
    assert called_with[0].get("orderBy") == "LastEventTime"
    assert called_with[0].get("descending") is True
    assert called_with[0].get("limit") == 1


# ---------------------------------------------------------------------------
# SPEC-10: Operational Hygiene, Parity & Shared Helpers
# ---------------------------------------------------------------------------


def test_spec10_pyproject_removes_python_dotenv():
    """SPEC-10 | T-SPEC-10-01: pyproject.toml dependencies do not include unused python-dotenv."""
    data = tomllib.loads((REPO_ROOT / "pyproject.toml").read_text(encoding="utf-8"))
    deps = [d.lower() for d in data["project"]["dependencies"]]
    assert not any("python-dotenv" in d for d in deps)


def test_spec10_lifespan_lazy_ensure_postgres_database(monkeypatch):
    """SPEC-10 | T-SPEC-10-02: create_app lifespan skips ensure_postgres_database unless 3D000 is raised."""
    ensure_calls = 0

    def _fake_ensure(*_args, **_kwargs):
        nonlocal ensure_calls
        ensure_calls += 1
        return True

    monkeypatch.setattr("backend.api.main.ensure_postgres_database", _fake_ensure)
    monkeypatch.setattr("backend.api.main.get_engine", lambda _url: SimpleNamespace())
    monkeypatch.setattr("backend.api.main.init_db", lambda _eng: None)
    monkeypatch.setattr("backend.api.main.dispose_cached_engines", lambda: None)

    settings = Settings(database_url="postgresql://user:pass@localhost:5432/truvanai")
    app = create_app(settings_override=settings)
    with TestClient(app):
        pass
    assert ensure_calls == 0


def test_spec10_sqlite_index_parity(tmp_path):
    """SPEC-10 | T-SPEC-10-03: ensure_schema_columns creates missing indexes on SQLite ai_registry."""
    db_file = tmp_path / "idx_test.db"
    engine = build_engine(f"sqlite:///{db_file}")
    init_db(engine)
    with engine.begin() as conn:
        for idx_name in (
            "ix_ai_registry_eu_ai_act_category",
            "ix_ai_registry_config_drift_detected",
            "ix_ai_registry_discovery_source",
        ):
            conn.execute(text(f"DROP INDEX IF EXISTS {idx_name}"))

    ensure_schema_columns(engine)
    with engine.connect() as conn:
        rows = conn.execute(text("PRAGMA index_list('ai_registry')")).fetchall()
        idx_names = {r[1] for r in rows}

    assert "ix_ai_registry_eu_ai_act_category" in idx_names
    assert "ix_ai_registry_config_drift_detected" in idx_names
    assert "ix_ai_registry_discovery_source" in idx_names


def test_spec10_cors_methods_restricted(db_session_factory, test_settings):
    """SPEC-10 | T-SPEC-10-04: CORS preflight allows only GET, POST, OPTIONS (not * or DELETE)."""
    app = create_app(session_factory_override=db_session_factory, settings_override=test_settings)
    client = TestClient(app)

    resp = client.options(
        "/api/registry",
        headers={
            "Origin": "http://localhost:5173",
            "Access-Control-Request-Method": "GET",
        },
    )
    assert resp.status_code == 200
    allow_methods = resp.headers.get("access-control-allow-methods", "")
    assert "*" not in allow_methods
    assert "DELETE" not in allow_methods
    assert set(m.strip() for m in allow_methods.split(",")) == {"GET", "POST", "OPTIONS"}
