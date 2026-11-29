"""Shared AWS boto3 session builder."""

from __future__ import annotations

import boto3

from backend.config import Settings


def build_boto_session(settings: Settings) -> boto3.Session:
    """Create a boto3.Session configured from TruvanAI Settings."""
    return boto3.Session(
        aws_access_key_id=settings.aws_access_key_id or None,
        aws_secret_access_key=settings.aws_secret_access_key or None,
        aws_session_token=settings.aws_session_token or None,
        region_name=settings.effective_aws_region,
    )


def has_aws_credentials(settings: Settings) -> bool:
    """Return True if boto3 can resolve credentials (static keys, IAM role, IRSA, or SSO)."""
    try:
        return bool(build_boto_session(settings).get_credentials() is not None)
    except Exception:
        return False
