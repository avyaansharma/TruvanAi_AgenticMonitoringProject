"""Tests for export-aware .env parsing and Settings defaults."""

from __future__ import annotations

from backend.config import Settings, load_dotenv_export_aware


def test_load_dotenv_strips_export_and_quotes(tmp_path, monkeypatch):
    env_file = tmp_path / ".env"
    env_file.write_text(
        "\n".join(
            [
                "# comment line",
                "export AWS_ACCESS_KEY_ID='AKIAEXAMPLE123'",
                'export AWS_SECRET_ACCESS_KEY="secretValue456"',
                "export AWS_DEFAULT_REGION=ap-southeast-2",
                "GEMINI_API_KEY=gem_test_key",
            ]
        ),
        encoding="utf-8",
    )
    for k in ("AWS_ACCESS_KEY_ID", "AWS_SECRET_ACCESS_KEY", "AWS_DEFAULT_REGION", "GEMINI_API_KEY"):
        monkeypatch.delenv(k, raising=False)

    loaded = load_dotenv_export_aware(env_file, override=True)
    assert loaded["AWS_ACCESS_KEY_ID"] == "AKIAEXAMPLE123"
    assert loaded["AWS_SECRET_ACCESS_KEY"] == "secretValue456"
    assert loaded["AWS_DEFAULT_REGION"] == "ap-southeast-2"
    assert loaded["GEMINI_API_KEY"] == "gem_test_key"

    s = Settings()
    assert s.aws_access_key_id == "AKIAEXAMPLE123"
    assert s.effective_aws_region == "ap-southeast-2"
    assert s.gemini_api_key == "gem_test_key"


def test_settings_default_region_is_ap_southeast_2(monkeypatch):
    monkeypatch.delenv("AWS_REGION", raising=False)
    monkeypatch.delenv("AWS_DEFAULT_REGION", raising=False)
    monkeypatch.delenv("GEMINI_MODEL", raising=False)
    s = Settings()
    assert s.effective_aws_region == "ap-southeast-2"
    assert s.gemini_model == "gemini-3.5-flash-lite"


def test_load_dotenv_strips_inline_comments_and_tabs(tmp_path, monkeypatch):
    env_file = tmp_path / ".env"
    env_file.write_text(
        "export\tGEMINI_MODEL=gemini-3.5-flash-lite # active model\n"
        "DATABASE_URL='postgresql://user:p#ss@localhost:5432/truvanai'\n",
        encoding="utf-8",
    )
    monkeypatch.delenv("GEMINI_MODEL", raising=False)
    monkeypatch.delenv("DATABASE_URL", raising=False)
    loaded = load_dotenv_export_aware(env_file, override=True)
    assert loaded["GEMINI_MODEL"] == "gemini-3.5-flash-lite"
    # Hash inside quoted password must be preserved
    assert loaded["DATABASE_URL"] == "postgresql://user:p#ss@localhost:5432/truvanai"


def test_database_url_normalization_and_engine_caching(tmp_path):
    from backend.db.database import (
        dispose_cached_engines,
        get_engine,
        get_session_factory,
        normalize_database_url,
    )

    assert (
        normalize_database_url("postgresql://postgres:secret@localhost:5432/truvanai")
        == "postgresql+psycopg://postgres:secret@localhost:5432/truvanai"
    )
    assert (
        normalize_database_url("postgres://postgres:secret@localhost:5432/truvanai")
        == "postgresql+psycopg://postgres:secret@localhost:5432/truvanai"
    )
    assert (
        normalize_database_url("postgresql+psycopg2://postgres:secret@localhost:5432/truvanai")
        == "postgresql+psycopg://postgres:secret@localhost:5432/truvanai"
    )

    db_url = f"sqlite:///{tmp_path / 'cache_test.db'}"
    e1 = get_engine(db_url)
    e2 = get_engine(db_url)
    assert e1 is e2

    f1 = get_session_factory(db_url)
    f2 = get_session_factory(db_url)
    assert f1 is f2
    dispose_cached_engines()
