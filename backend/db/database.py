"""Database engine, PostgreSQL auto-creation, and cached session management."""

from __future__ import annotations

import logging
import os
import re
import threading
from datetime import datetime, timedelta, timezone
from typing import Dict, Generator

import psycopg
from sqlalchemy import Engine, create_engine, inspect, text
from sqlalchemy.engine import make_url
from sqlalchemy.orm import Session, sessionmaker

from backend.config import get_settings
from backend.db.models import AgentTelemetry, Base

logger = logging.getLogger(__name__)

_ENGINE_LOCK = threading.Lock()
_ENGINE_CACHE: Dict[str, Engine] = {}
_SESSION_FACTORY_CACHE: Dict[str, sessionmaker[Session]] = {}


def normalize_database_url(database_url: str) -> str:
    """Normalize PostgreSQL URLs to use the installed `psycopg` v3 driver."""
    raw = (database_url or "").strip()
    if not raw:
        return ""
    if raw.startswith("postgres://"):
        return "postgresql+psycopg://" + raw[len("postgres://") :]
    if raw.startswith("postgresql://"):
        return "postgresql+psycopg://" + raw[len("postgresql://") :]
    if raw.startswith("postgresql+psycopg2://"):
        return "postgresql+psycopg://" + raw[len("postgresql+psycopg2://") :]
    return raw


def ensure_postgres_database(database_url: str) -> bool:
    """Create the target PostgreSQL database if it does not exist yet.

    Returns True if the database is ready, False if `database_url` is empty or non-Postgres.
    """
    normalized = normalize_database_url(database_url)
    if not normalized:
        return False

    url = make_url(normalized)
    if not url.drivername.startswith("postgresql"):
        return True

    target_db = url.database
    if not target_db:
        return False

    admin_url = url.set(drivername="postgresql", database="postgres")
    conninfo = admin_url.render_as_string(hide_password=False)

    with psycopg.connect(conninfo, autocommit=True, connect_timeout=5) as conn:
        with conn.cursor() as cur:
            cur.execute("SELECT 1 FROM pg_database WHERE datname = %s", (target_db,))
            exists = cur.fetchone() is not None
            if not exists:
                safe_name = target_db.replace('"', '""')
                cur.execute(f'CREATE DATABASE "{safe_name}"')
                logger.info("Created PostgreSQL database '%s'", target_db)
    return True


_LOCAL_DB_HOSTS = frozenset({"localhost", "127.0.0.1", "::1", ""})


def build_engine(database_url: str, sslmode: str | None = None) -> Engine:
    """Create a SQLAlchemy Engine with appropriate pooling/connect args and Postgres SSL enforcement."""
    normalized = normalize_database_url(database_url)
    if not normalized:
        raise ValueError("DATABASE_URL is empty")

    if normalized.startswith("sqlite"):
        return create_engine(
            normalized,
            pool_pre_ping=True,
            connect_args={"check_same_thread": False},
        )

    url = make_url(normalized)
    if url.drivername.startswith("postgresql") and "sslmode" not in url.query:
        configured_ssl = (
            sslmode.strip()
            if sslmode is not None
            else (
                os.environ.get("TRUVANAI_DB_SSLMODE", "").strip()
                or get_settings().truvanai_db_sslmode.strip()
            )
        )
        if configured_ssl:
            url = url.update_query_dict({"sslmode": configured_ssl})
        else:
            host = (url.host or "").strip().lower()
            if host not in _LOCAL_DB_HOSTS:
                url = url.update_query_dict({"sslmode": "require"})

    return create_engine(
        url,
        pool_pre_ping=True,
        pool_size=5,
        max_overflow=10,
        pool_recycle=1800,
    )


def get_engine(database_url: str) -> Engine:
    """Return a thread-safe cached SQLAlchemy Engine for `database_url`."""
    normalized = normalize_database_url(database_url)
    if not normalized:
        raise ValueError("DATABASE_URL is empty")
    with _ENGINE_LOCK:
        engine = _ENGINE_CACHE.get(normalized)
        if engine is None:
            engine = build_engine(normalized)
            _ENGINE_CACHE[normalized] = engine
        return engine


def build_session_factory(engine: Engine) -> sessionmaker[Session]:
    """Create a sessionmaker bound to `engine`."""
    return sessionmaker(bind=engine, autoflush=False, autocommit=False, expire_on_commit=False)


def get_session_factory(database_url: str) -> sessionmaker[Session]:
    """Return a cached sessionmaker bound to the cached Engine for `database_url`."""
    normalized = normalize_database_url(database_url)
    with _ENGINE_LOCK:
        factory = _SESSION_FACTORY_CACHE.get(normalized)
        if factory is None:
            engine = _ENGINE_CACHE.get(normalized)
            if engine is None:
                engine = build_engine(normalized)
                _ENGINE_CACHE[normalized] = engine
            factory = build_session_factory(engine)
            _SESSION_FACTORY_CACHE[normalized] = factory
        return factory


def dispose_cached_engines() -> None:
    """Dispose and clear all cached SQLAlchemy Engines (e.g., on app shutdown)."""
    with _ENGINE_LOCK:
        for engine in _ENGINE_CACHE.values():
            try:
                engine.dispose()
            except Exception:
                pass
        _ENGINE_CACHE.clear()
        _SESSION_FACTORY_CACHE.clear()


_POSTGRES_MIGRATION_STATEMENTS = (
    "ALTER TABLE ai_registry ADD COLUMN IF NOT EXISTS eu_ai_act_category VARCHAR(32) DEFAULT 'limited_risk'",
    "ALTER TABLE ai_registry ADD COLUMN IF NOT EXISTS data_classification VARCHAR(32) DEFAULT 'internal'",
    "ALTER TABLE ai_registry ADD COLUMN IF NOT EXISTS guardrails_configured JSONB DEFAULT '[]'::jsonb",
    "ALTER TABLE ai_registry ADD COLUMN IF NOT EXISTS ssm_parameter_arn VARCHAR(256) DEFAULT ''",
    "ALTER TABLE ai_registry ADD COLUMN IF NOT EXISTS cloudwatch_log_group VARCHAR(256) DEFAULT ''",
    "ALTER TABLE ai_registry ADD COLUMN IF NOT EXISTS last_cloudwatch_event_at TIMESTAMPTZ",
    "ALTER TABLE ai_registry ADD COLUMN IF NOT EXISTS config_drift_detected BOOLEAN DEFAULT FALSE",
    "ALTER TABLE ai_registry ADD COLUMN IF NOT EXISTS drift_details TEXT DEFAULT ''",
    "ALTER TABLE ai_registry ADD COLUMN IF NOT EXISTS iso42001_controls_matrix JSONB DEFAULT '{}'::jsonb",
    "ALTER TABLE ai_registry ADD COLUMN IF NOT EXISTS evidence_hash VARCHAR(64) DEFAULT ''",
    "ALTER TABLE ai_registry ADD COLUMN IF NOT EXISTS s3_etag_hash VARCHAR(64) DEFAULT ''",
    "ALTER TABLE ai_registry ADD COLUMN IF NOT EXISTS discovery_source VARCHAR(40) DEFAULT 's3_manifest'",
    "ALTER TABLE ai_registry ADD COLUMN IF NOT EXISTS last_classified_at TIMESTAMPTZ",
    "ALTER TABLE ai_registry ADD COLUMN IF NOT EXISTS missing_since TIMESTAMPTZ",
    "ALTER TABLE ai_registry ADD COLUMN IF NOT EXISTS risk_tier_suggested VARCHAR(20) DEFAULT ''",
    "ALTER TABLE ai_registry ADD COLUMN IF NOT EXISTS risk_tier_confirmed VARCHAR(20)",
    "ALTER TABLE ai_registry ADD COLUMN IF NOT EXISTS eu_ai_act_confirmed VARCHAR(32)",
    "ALTER TABLE ai_registry ADD COLUMN IF NOT EXISTS confirmed_by VARCHAR(120) DEFAULT ''",
    "ALTER TABLE ai_registry ADD COLUMN IF NOT EXISTS confirmed_at TIMESTAMPTZ",
    "ALTER TABLE ai_registry ADD COLUMN IF NOT EXISTS attestation_notes TEXT DEFAULT ''",
    "CREATE INDEX IF NOT EXISTS ix_ai_registry_eu_ai_act_category ON ai_registry (eu_ai_act_category)",
    "CREATE INDEX IF NOT EXISTS ix_ai_registry_config_drift_detected ON ai_registry (config_drift_detected)",
    "CREATE INDEX IF NOT EXISTS ix_ai_registry_discovery_source ON ai_registry (discovery_source)",
    "ALTER TABLE agent_telemetry ADD COLUMN IF NOT EXISTS service_name VARCHAR(120) DEFAULT ''",
    "ALTER TABLE agent_telemetry ADD COLUMN IF NOT EXISTS reasoning_steps_count INTEGER DEFAULT 0",
    "ALTER TABLE agent_telemetry ADD COLUMN IF NOT EXISTS ttft_ms DOUBLE PRECISION DEFAULT 0.0",
    "ALTER TABLE agent_telemetry ADD COLUMN IF NOT EXISTS tokens_per_second DOUBLE PRECISION DEFAULT 0.0",
    "ALTER TABLE agent_telemetry ADD COLUMN IF NOT EXISTS policy_violated VARCHAR(120)",
    "ALTER TABLE agent_telemetry ADD COLUMN IF NOT EXISTS anomaly_summary TEXT",
    "ALTER TABLE agent_telemetry ADD COLUMN IF NOT EXISTS cloudwatch_log_stream VARCHAR(256)",
    "CREATE INDEX IF NOT EXISTS ix_agent_telemetry_wk_op_ts ON agent_telemetry (workload_key, operation_name, timestamp_start)",
)

_SQLITE_MIGRATION_COLUMNS = {
    "ai_registry": (
        ("eu_ai_act_category", "VARCHAR(32) DEFAULT 'limited_risk'"),
        ("data_classification", "VARCHAR(32) DEFAULT 'internal'"),
        ("guardrails_configured", "JSON DEFAULT '[]'"),
        ("ssm_parameter_arn", "VARCHAR(256) DEFAULT ''"),
        ("cloudwatch_log_group", "VARCHAR(256) DEFAULT ''"),
        ("last_cloudwatch_event_at", "DATETIME"),
        ("config_drift_detected", "BOOLEAN DEFAULT 0"),
        ("drift_details", "TEXT DEFAULT ''"),
        ("iso42001_controls_matrix", "JSON DEFAULT '{}'"),
        ("evidence_hash", "VARCHAR(64) DEFAULT ''"),
        ("s3_etag_hash", "VARCHAR(64) DEFAULT ''"),
        ("discovery_source", "VARCHAR(40) DEFAULT 's3_manifest'"),
        ("last_classified_at", "DATETIME"),
        ("missing_since", "DATETIME"),
        ("risk_tier_suggested", "VARCHAR(20) DEFAULT ''"),
        ("risk_tier_confirmed", "VARCHAR(20)"),
        ("eu_ai_act_confirmed", "VARCHAR(32)"),
        ("confirmed_by", "VARCHAR(120) DEFAULT ''"),
        ("confirmed_at", "DATETIME"),
        ("attestation_notes", "TEXT DEFAULT ''"),
    ),
    "agent_telemetry": (
        ("service_name", "VARCHAR(120) DEFAULT ''"),
        ("reasoning_steps_count", "INTEGER DEFAULT 0"),
        ("ttft_ms", "FLOAT DEFAULT 0.0"),
        ("tokens_per_second", "FLOAT DEFAULT 0.0"),
        ("policy_violated", "VARCHAR(120)"),
        ("anomaly_summary", "TEXT"),
        ("cloudwatch_log_stream", "VARCHAR(256)"),
    ),
}


def ensure_schema_columns(engine: Engine) -> None:
    """Idempotently add Phase 2 columns to existing PostgreSQL or SQLite tables."""
    dialect = engine.dialect.name
    if dialect == "postgresql":
        insp = inspect(engine)
        existing_cols: Dict[str, set[str]] = {}
        existing_indexes: Dict[str, set[str]] = {}
        pending: list[str] = []

        for stmt in _POSTGRES_MIGRATION_STATEMENTS:
            col_match = re.match(
                r"^\s*ALTER\s+TABLE\s+(\w+)\s+ADD\s+COLUMN\s+IF\s+NOT\s+EXISTS\s+(\w+)\b",
                stmt,
                re.IGNORECASE,
            )
            if col_match:
                table_name, col_name = col_match.group(1), col_match.group(2)
                if table_name not in existing_cols:
                    existing_cols[table_name] = (
                        {c["name"] for c in insp.get_columns(table_name)}
                        if insp.has_table(table_name)
                        else set()
                    )
                if col_name in existing_cols[table_name]:
                    continue
                pending.append(stmt)
                continue

            idx_match = re.match(
                r"^\s*CREATE\s+INDEX\s+IF\s+NOT\s+EXISTS\s+(\w+)\s+ON\s+(\w+)\b",
                stmt,
                re.IGNORECASE,
            )
            if idx_match:
                idx_name, table_name = idx_match.group(1), idx_match.group(2)
                if table_name not in existing_indexes:
                    existing_indexes[table_name] = (
                        {idx["name"] for idx in insp.get_indexes(table_name) if idx.get("name")}
                        if insp.has_table(table_name)
                        else set()
                    )
                if idx_name in existing_indexes[table_name]:
                    continue
                pending.append(stmt)
                continue

            pending.append(stmt)

        if not pending:
            return

        with engine.begin() as conn:
            for stmt in pending:
                conn.execute(text(stmt))
        return

    if dialect == "sqlite":
        insp = inspect(engine)
        with engine.begin() as conn:
            for table_name, cols in _SQLITE_MIGRATION_COLUMNS.items():
                if not insp.has_table(table_name):
                    continue
                existing = {c["name"] for c in insp.get_columns(table_name)}
                for col_name, col_ddl in cols:
                    if col_name not in existing:
                        conn.execute(text(f"ALTER TABLE {table_name} ADD COLUMN {col_name} {col_ddl}"))
            if insp.has_table("ai_registry"):
                for idx_name, col_name in (
                    ("ix_ai_registry_eu_ai_act_category", "eu_ai_act_category"),
                    ("ix_ai_registry_config_drift_detected", "config_drift_detected"),
                    ("ix_ai_registry_discovery_source", "discovery_source"),
                ):
                    conn.execute(
                        text(f"CREATE INDEX IF NOT EXISTS {idx_name} ON ai_registry ({col_name})")
                    )
            if insp.has_table("agent_telemetry"):
                conn.execute(
                    text(
                        "CREATE INDEX IF NOT EXISTS ix_agent_telemetry_wk_op_ts "
                        "ON agent_telemetry (workload_key, operation_name, timestamp_start)"
                    )
                )


def prune_old_telemetry(db: Session, retention_days: int) -> int:
    """Delete AgentTelemetry rows older than `retention_days` and return the deleted row count."""
    if retention_days <= 0:
        return 0
    cutoff = datetime.now(timezone.utc) - timedelta(days=int(retention_days))
    deleted = (
        db.query(AgentTelemetry)
        .filter(AgentTelemetry.timestamp_start < cutoff)
        .delete(synchronize_session=False)
    )
    db.commit()
    return int(deleted or 0)


def init_db(engine: Engine) -> None:
    """Create all database tables if they do not exist and ensure new columns exist."""
    Base.metadata.create_all(bind=engine)
    ensure_schema_columns(engine)


def verify_db_connection(engine: Engine) -> bool:
    """Return True if a simple SELECT 1 succeeds against the engine."""
    try:
        with engine.connect() as conn:
            conn.execute(text("SELECT 1"))
        return True
    except Exception as exc:
        logger.debug("Database connection check failed: %s", exc)
        return False


def get_db() -> Generator[Session, None, None]:
    """FastAPI dependency yielding a database session from the cached pool."""
    settings = get_settings()
    if not settings.database_url:
        raise RuntimeError("DATABASE_URL is not configured in .env")
    factory = get_session_factory(settings.database_url)
    db = factory()
    try:
        yield db
    finally:
        db.close()
