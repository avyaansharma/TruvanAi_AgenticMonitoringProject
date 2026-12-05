"""Configuration management with export-aware .env parsing."""

from __future__ import annotations

import os
from functools import lru_cache
from pathlib import Path
from typing import Dict, List

from pydantic import Field
from pydantic_settings import BaseSettings, SettingsConfigDict


def load_dotenv_export_aware(env_path: Path | str = ".env", override: bool = False) -> Dict[str, str]:
    """Load a .env file that may contain shell `export KEY=VALUE` lines and quoted values.

    Existing process environment variables are preserved unless `override=True`.
    """
    path = Path(env_path)
    loaded: Dict[str, str] = {}
    if not path.exists():
        return loaded

    for raw_line in path.read_text(encoding="utf-8").splitlines():
        line = raw_line.strip()
        if not line or line.startswith("#"):
            continue
        if line.startswith("export") and len(line) > 6 and line[6].isspace():
            line = line[6:].strip()
        if "=" not in line:
            continue
        key, val = line.split("=", 1)
        key = key.strip()
        val = val.strip()
        if not key:
            continue
        if len(val) >= 2 and (
            (val.startswith('"') and val.endswith('"'))
            or (val.startswith("'") and val.endswith("'"))
        ):
            val = val[1:-1]
        else:
            # Strip trailing inline comments separated by whitespace (unquoted values only)
            for idx in range(1, len(val)):
                if val[idx] == "#" and val[idx - 1].isspace():
                    val = val[:idx].strip()
                    break
        loaded[key] = val
        if override or key not in os.environ:
            os.environ[key] = val
    return loaded


_DEV_ENVS = frozenset({"development", "dev", "local", "test"})


class Settings(BaseSettings):
    """Application settings loaded from environment / .env."""

    model_config = SettingsConfigDict(extra="ignore")

    aws_access_key_id: str = Field(default="")
    aws_secret_access_key: str = Field(default="")
    aws_session_token: str = Field(default="")
    aws_region: str = Field(default="")
    aws_default_region: str = Field(default="ap-southeast-2")

    database_url: str = Field(default="")
    gemini_api_key: str = Field(default="")
    gemini_model: str = Field(default="gemini-3.5-flash-lite")
    truvanai_s3_bucket: str = Field(default="")

    truvanai_action_token: str = Field(default="")
    truvanai_eventbridge_secret: str = Field(default="")
    truvanai_webhook_secret: str = Field(default="")
    truvanai_allow_seed: bool | None = Field(default=None)
    truvanai_allow_public_view: bool = Field(default=False)
    truvanai_cors_origins: str = Field(default="")
    truvanai_cors_origin_regex: str = Field(default="")
    truvanai_eventbridge_target_arn: str = Field(default="")
    truvanai_eventbridge_role_arn: str = Field(default="")
    truvanai_eventbridge_webhook_url: str = Field(default="")
    truvanai_eventbridge_dlq_arn: str = Field(default="")
    truvanai_pricing_catalog_path: str = Field(default="")
    truvanai_detection_report_path: str = Field(default="")

    truvanai_jwt_jwks_url: str = Field(default="")
    truvanai_jwt_issuer: str = Field(default="")
    truvanai_jwt_audience: str = Field(default="")
    truvanai_jwt_secret: str = Field(default="")
    truvanai_jwt_role_claim: str = Field(default="role")

    truvanai_env: str = Field(default="development")
    truvanai_enable_docs: bool | None = Field(default=None)
    truvanai_auto_migrate: bool | None = Field(default=None)
    truvanai_db_sslmode: str = Field(default="")
    truvanai_telemetry_window_days: int = Field(default=30)
    truvanai_telemetry_retention_days: int = Field(default=90)
    truvanai_log_format: str = Field(default="text")

    @property
    def is_production(self) -> bool:
        """Return True for all environments except explicit local/dev/test names."""
        return self.truvanai_env.strip().lower() not in _DEV_ENVS

    @property
    def effective_enable_docs(self) -> bool:
        """Default to False in production, True otherwise unless explicitly set."""
        if self.truvanai_enable_docs is not None:
            return bool(self.truvanai_enable_docs)
        return not self.is_production

    @property
    def effective_allow_seed(self) -> bool:
        """Default to False in production, True in development unless explicitly set."""
        if self.truvanai_allow_seed is not None:
            return bool(self.truvanai_allow_seed)
        return not self.is_production

    @property
    def effective_auto_migrate(self) -> bool:
        """Default to True in development, False in production unless explicitly set."""
        if self.truvanai_auto_migrate is not None:
            return bool(self.truvanai_auto_migrate)
        return not self.is_production

    @property
    def effective_aws_region(self) -> str:
        """Return explicit AWS_REGION if set, else AWS_DEFAULT_REGION, else ap-southeast-2."""
        return self.aws_region.strip() or self.aws_default_region.strip() or "ap-southeast-2"

    @property
    def effective_eventbridge_secret(self) -> str:
        """Return TRUVANAI_EVENTBRIDGE_SECRET, falling back to TRUVANAI_WEBHOOK_SECRET."""
        return self.truvanai_eventbridge_secret.strip() or self.truvanai_webhook_secret.strip()

    @property
    def effective_cors_origins(self) -> List[str]:
        """Return localhost dev origins (non-production only) merged with TRUVANAI_CORS_ORIGINS."""
        origins: List[str] = []
        if not self.is_production:
            origins.extend(
                [
                    "http://localhost:5173",
                    "http://127.0.0.1:5173",
                    "http://localhost:4173",
                    "http://127.0.0.1:4173",
                    "http://localhost:3000",
                    "http://127.0.0.1:3000",
                ]
            )
        for raw in self.truvanai_cors_origins.split(","):
            item = raw.strip().rstrip("/")
            if item and item not in origins:
                origins.append(item)
        return origins


@lru_cache(maxsize=1)
def get_settings(env_path: str = ".env") -> Settings:
    """Load .env (supporting `export ` prefixes) and return cached Settings."""
    load_dotenv_export_aware(env_path)
    return Settings()


def reload_settings(env_path: str = ".env", override: bool = True) -> Settings:
    """Clear cache and reload Settings from disk/env."""
    get_settings.cache_clear()
    load_dotenv_export_aware(env_path, override=override)
    return get_settings(env_path)
