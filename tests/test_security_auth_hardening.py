"""Tests for fail-closed is_production, JWKS client timeout/caching, and startup security warnings."""

from __future__ import annotations

import logging
from unittest.mock import MagicMock, patch

import pytest

from backend.api import auth
from backend.config import Settings


@pytest.mark.parametrize("env_value", ["production", "prod", "staging", "preprod", "", "production "])
def test_is_production_fails_closed_for_non_dev_envs(env_value: str) -> None:
    """All environments outside the explicit dev allowlist must evaluate as production."""
    cfg = Settings(truvanai_env=env_value)
    assert cfg.is_production is True


@pytest.mark.parametrize("env_value", ["development", "dev", "local", "test", "DEV"])
def test_is_production_allows_explicit_dev_envs(env_value: str) -> None:
    """Explicit local/dev/test names (case-insensitive) must evaluate as non-production."""
    cfg = Settings(truvanai_env=env_value)
    assert cfg.is_production is False


def test_get_jwk_client_passes_timeout_and_cache_keys() -> None:
    """_get_jwk_client must configure timeout=5 and cache_keys=True on PyJWKClient."""
    auth._get_jwk_client.cache_clear()
    sentinel = MagicMock()
    try:
        with patch("backend.api.auth.jwt.PyJWKClient", return_value=sentinel) as mock_client:
            client = auth._get_jwk_client("https://idp.example.com/.well-known/jwks.json")
        assert client is sentinel
        mock_client.assert_called_once_with(
            "https://idp.example.com/.well-known/jwks.json",
            timeout=5,
            cache_keys=True,
        )
    finally:
        auth._get_jwk_client.cache_clear()


def test_validate_production_security_warns_on_jwks_without_issuer_or_audience(
    caplog: pytest.LogCaptureFixture,
) -> None:
    """JWKS configured without issuer/audience should log a warning without raising."""
    cfg = Settings(
        truvanai_env="production",
        truvanai_jwt_jwks_url="https://idp.example.com/.well-known/jwks.json",
        truvanai_eventbridge_secret="a" * 32,
    )
    with caplog.at_level(logging.WARNING, logger="backend.api.auth"):
        auth.validate_production_security(cfg)

    assert any(
        "TRUVANAI_JWT_ISSUER" in rec.message and "TRUVANAI_JWT_AUDIENCE" in rec.message
        for rec in caplog.records
    )


def test_validate_production_security_warns_on_short_secrets_without_raising(
    caplog: pytest.LogCaptureFixture,
) -> None:
    """Configured secrets shorter than 32 chars should emit warnings without failing startup."""
    cfg = Settings(
        truvanai_env="production",
        truvanai_jwt_secret="short-jwt",
        truvanai_action_token="short-action",
        truvanai_eventbridge_secret="short-eb",
    )
    with caplog.at_level(logging.WARNING, logger="backend.api.auth"):
        auth.validate_production_security(cfg)

    messages = [rec.message for rec in caplog.records]
    assert any("TRUVANAI_JWT_SECRET" in m for m in messages)
    assert any("TRUVANAI_ACTION_TOKEN" in m for m in messages)
    assert any("TRUVANAI_EVENTBRIDGE_SECRET" in m for m in messages)


def test_validate_production_security_no_warnings_when_hardened(
    caplog: pytest.LogCaptureFixture,
) -> None:
    """Properly configured JWKS (with iss/aud) and >=32-char secrets should emit no warnings."""
    cfg = Settings(
        truvanai_env="production",
        truvanai_jwt_jwks_url="https://idp.example.com/.well-known/jwks.json",
        truvanai_jwt_issuer="https://idp.example.com/",
        truvanai_jwt_audience="truvanai-api",
        truvanai_action_token="x" * 32,
        truvanai_eventbridge_secret="y" * 32,
    )
    with caplog.at_level(logging.WARNING, logger="backend.api.auth"):
        auth.validate_production_security(cfg)

    assert caplog.records == []


@pytest.mark.parametrize("env_value", ["production", "staging"])
def test_validate_production_security_still_raises_on_missing_required_secrets(
    env_value: str,
) -> None:
    """Missing auth or EventBridge secret must still raise RuntimeError in production-like envs."""
    cfg_no_auth = Settings(
        truvanai_env=env_value,
        truvanai_eventbridge_secret="y" * 32,
    )
    with pytest.raises(RuntimeError):
        auth.validate_production_security(cfg_no_auth)

    cfg_no_eb = Settings(
        truvanai_env=env_value,
        truvanai_action_token="x" * 32,
    )
    with pytest.raises(RuntimeError):
        auth.validate_production_security(cfg_no_eb)
