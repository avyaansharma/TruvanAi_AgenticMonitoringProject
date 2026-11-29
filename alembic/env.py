"""Alembic migration environment for TruvanAI."""

from __future__ import annotations

from logging.config import fileConfig
import os

from alembic import context
from sqlalchemy import create_engine, pool

from backend.config import get_settings
from backend.db.database import build_engine, normalize_database_url
from backend.db.models import Base

config = context.config

if config.config_file_name is not None:
    fileConfig(config.config_file_name)

target_metadata = Base.metadata


def _resolve_url() -> str:
    attr_url = str(config.attributes.get("database_url") or "").strip()
    if attr_url:
        return normalize_database_url(attr_url)
    explicit = (config.get_main_option("sqlalchemy.url") or "").strip()
    if explicit:
        return normalize_database_url(explicit)
    env_url = os.environ.get("DATABASE_URL", "").strip()
    if env_url:
        return normalize_database_url(env_url)
    return normalize_database_url(get_settings().database_url)


def run_migrations_offline() -> None:
    """Run migrations in 'offline' mode."""
    url = _resolve_url()
    context.configure(
        url=url,
        target_metadata=target_metadata,
        literal_binds=True,
        dialect_opts={"paramstyle": "named"},
    )
    with context.begin_transaction():
        context.run_migrations()


def run_migrations_online() -> None:
    """Run migrations in 'online' mode."""
    url = _resolve_url()
    if not url:
        raise RuntimeError("DATABASE_URL is not configured for Alembic migrations.")

    # Use build_engine() to apply URL normalization & non-local Postgres sslmode=require,
    # then create a NullPool engine with the resolved URL for migration execution.
    probe = build_engine(url)
    resolved_url = probe.url
    probe.dispose()

    connectable = create_engine(resolved_url, poolclass=pool.NullPool)

    with connectable.connect() as connection:
        context.configure(connection=connection, target_metadata=target_metadata)
        with context.begin_transaction():
            context.run_migrations()
    connectable.dispose()


if context.is_offline_mode():
    run_migrations_offline()
else:
    run_migrations_online()
