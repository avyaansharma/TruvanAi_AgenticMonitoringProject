"""Baseline idempotent schema for TruvanAI (5 tables + indexes).

Revision ID: 0001_baseline_schema
Revises:
Create Date: 2026-11-28
"""

from __future__ import annotations

from typing import Sequence, Union

from alembic import op
import sqlalchemy as sa

from backend.db.database import _POSTGRES_MIGRATION_STATEMENTS, _SQLITE_MIGRATION_COLUMNS
from backend.db.models import Base

revision: str = "0001_baseline_schema"
down_revision: Union[str, Sequence[str], None] = None
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


def upgrade() -> None:
    bind = op.get_bind()
    # Idempotently create all 5 tables (ai_registry, agent_telemetry,
    # aws_governance_events, s3_ingestion_watermarks, background_jobs)
    # and their declared indexes when absent.
    Base.metadata.create_all(bind=bind, checkfirst=True)

    # Idempotently add any newer columns/indexes on pre-existing tables using the active connection.
    dialect = bind.dialect.name
    if dialect == "postgresql":
        for stmt in _POSTGRES_MIGRATION_STATEMENTS:
            bind.execute(sa.text(stmt))
    elif dialect == "sqlite":
        insp = sa.inspect(bind)
        for table_name, cols in _SQLITE_MIGRATION_COLUMNS.items():
            if not insp.has_table(table_name):
                continue
            existing = {c["name"] for c in insp.get_columns(table_name)}
            for col_name, col_ddl in cols:
                if col_name not in existing:
                    bind.execute(sa.text(f"ALTER TABLE {table_name} ADD COLUMN {col_name} {col_ddl}"))
        if insp.has_table("ai_registry"):
            for idx_name, col_name in (
                ("ix_ai_registry_eu_ai_act_category", "eu_ai_act_category"),
                ("ix_ai_registry_config_drift_detected", "config_drift_detected"),
                ("ix_ai_registry_discovery_source", "discovery_source"),
            ):
                bind.execute(sa.text(f"CREATE INDEX IF NOT EXISTS {idx_name} ON ai_registry ({col_name})"))
        if insp.has_table("agent_telemetry"):
            bind.execute(
                sa.text(
                    "CREATE INDEX IF NOT EXISTS ix_agent_telemetry_wk_op_ts "
                    "ON agent_telemetry (workload_key, operation_name, timestamp_start)"
                )
            )


def downgrade() -> None:
    bind = op.get_bind()
    insp = sa.inspect(bind)
    for table_name in (
        "agent_telemetry",
        "background_jobs",
        "s3_ingestion_watermarks",
        "aws_governance_events",
        "ai_registry",
    ):
        if insp.has_table(table_name):
            op.drop_table(table_name)
