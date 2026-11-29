"""Add human attestation columns to ai_registry.

Revision ID: 0002_human_attestation
Revises: 0001_baseline_schema
Create Date: 2026-11-28
"""

from __future__ import annotations

from typing import Sequence, Union

from alembic import op
import sqlalchemy as sa

revision: str = "0002_human_attestation"
down_revision: Union[str, Sequence[str], None] = "0001_baseline_schema"
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None

_PG_STATEMENTS = (
    "ALTER TABLE ai_registry ADD COLUMN IF NOT EXISTS risk_tier_suggested VARCHAR(20) DEFAULT ''",
    "ALTER TABLE ai_registry ADD COLUMN IF NOT EXISTS risk_tier_confirmed VARCHAR(20)",
    "ALTER TABLE ai_registry ADD COLUMN IF NOT EXISTS eu_ai_act_confirmed VARCHAR(32)",
    "ALTER TABLE ai_registry ADD COLUMN IF NOT EXISTS confirmed_by VARCHAR(120) DEFAULT ''",
    "ALTER TABLE ai_registry ADD COLUMN IF NOT EXISTS confirmed_at TIMESTAMPTZ",
    "ALTER TABLE ai_registry ADD COLUMN IF NOT EXISTS attestation_notes TEXT DEFAULT ''",
)

_SQLITE_COLUMNS = (
    ("risk_tier_suggested", "VARCHAR(20) DEFAULT ''"),
    ("risk_tier_confirmed", "VARCHAR(20)"),
    ("eu_ai_act_confirmed", "VARCHAR(32)"),
    ("confirmed_by", "VARCHAR(120) DEFAULT ''"),
    ("confirmed_at", "DATETIME"),
    ("attestation_notes", "TEXT DEFAULT ''"),
)


def upgrade() -> None:
    bind = op.get_bind()
    dialect = bind.dialect.name
    if dialect == "postgresql":
        for stmt in _PG_STATEMENTS:
            bind.execute(sa.text(stmt))
    elif dialect == "sqlite":
        insp = sa.inspect(bind)
        if insp.has_table("ai_registry"):
            existing = {c["name"] for c in insp.get_columns("ai_registry")}
            for col_name, col_ddl in _SQLITE_COLUMNS:
                if col_name not in existing:
                    bind.execute(sa.text(f"ALTER TABLE ai_registry ADD COLUMN {col_name} {col_ddl}"))


def downgrade() -> None:
    bind = op.get_bind()
    dialect = bind.dialect.name
    if dialect == "postgresql":
        for col_name, _ in reversed(_SQLITE_COLUMNS):
            bind.execute(sa.text(f"ALTER TABLE ai_registry DROP COLUMN IF EXISTS {col_name}"))
    elif dialect == "sqlite":
        insp = sa.inspect(bind)
        if insp.has_table("ai_registry"):
            existing = {c["name"] for c in insp.get_columns("ai_registry")}
            for col_name, _ in reversed(_SQLITE_COLUMNS):
                if col_name in existing:
                    bind.execute(sa.text(f"ALTER TABLE ai_registry DROP COLUMN {col_name}"))
