"""TDD security & production-hardening tests for WS-B (P0-2, P0-4, P0-6, P2-3)."""

from __future__ import annotations

from datetime import datetime, timedelta, timezone
from types import SimpleNamespace

import jwt
import pytest
from fastapi.testclient import TestClient

from backend.api.main import create_app
from backend.config import Settings

TEST_JWT_SECRET = "truvanai-ws-b-test-secret-key-at-least-32-bytes"
TEST_EB_SECRET = "truvanai-ws-b-eventbridge-secret"


def _make_jwt(
    role: str | list[str] | None = "viewer",
    *,
    secret: str = TEST_JWT_SECRET,
    issuer: str | None = None,
    audience: str | None = None,
    expired: bool = False,
    role_claim: str = "role",
    sub: str = "user-123",
) -> str:
    now = datetime.now(timezone.utc)
    exp = now - timedelta(minutes=5) if expired else now + timedelta(minutes=30)
    payload: dict = {"sub": sub, "iat": int(now.timestamp()), "exp": int(exp.timestamp())}
    if role is not None:
        payload[role_claim] = role
    if issuer:
        payload["iss"] = issuer
    if audience:
        payload["aud"] = audience
    return jwt.encode(payload, secret, algorithm="HS256")


def _prod_settings(**overrides) -> Settings:
    base = {
        "database_url": "sqlite:///:memory:",
        "aws_default_region": "ap-southeast-2",
        "gemini_api_key": "",
        "truvanai_env": "production",
        "truvanai_jwt_secret": TEST_JWT_SECRET,
        "truvanai_eventbridge_secret": TEST_EB_SECRET,
    }
    base.update(overrides)
    return Settings(**base)


# ---------------------------------------------------------------------------
# 1. Production Fail-Closed Startup Validation
# ---------------------------------------------------------------------------


def test_wsb_production_startup_fails_without_auth_or_eventbridge_secret():
    """Production create_app() must raise RuntimeError when auth or EventBridge secret is missing."""
    # Missing both auth and EventBridge secret
    with pytest.raises(RuntimeError, match="Production"):
        create_app(settings_override=Settings(truvanai_env="production"))

    # Has JWT secret, missing EventBridge secret
    with pytest.raises(RuntimeError, match="TRUVANAI_EVENTBRIDGE_SECRET"):
        create_app(
            settings_override=Settings(
                truvanai_env="production",
                truvanai_jwt_secret=TEST_JWT_SECRET,
                truvanai_eventbridge_secret="",
                truvanai_webhook_secret="",
            )
        )

    # Has EventBridge secret, missing both JWT and action token
    with pytest.raises(RuntimeError, match="JWT"):
        create_app(
            settings_override=Settings(
                truvanai_env="production",
                truvanai_jwt_secret="",
                truvanai_jwt_jwks_url="",
                truvanai_action_token="",
                truvanai_eventbridge_secret=TEST_EB_SECRET,
            )
        )


# ---------------------------------------------------------------------------
# 2. JWT Authentication & RBAC (viewer / operator / admin) in Production
# ---------------------------------------------------------------------------


def test_wsb_production_jwt_auth_and_rbac(db_session_factory, monkeypatch):
    """Production enforces JWT auth on reads (viewer+) and RBAC on actions (operator / admin)."""
    monkeypatch.setattr(
        "backend.api.main.run_crawler_agent",
        lambda *_a, **_kw: {"discovered_workloads": 0},
    )
    monkeypatch.setattr(
        "backend.api.main.run_observability_agent",
        lambda *_a, **_kw: {"spans_ingested": 0},
    )
    monkeypatch.setattr(
        "backend.api.main.seed_aws_estate",
        lambda *_a, **_kw: {"seeded": True},
    )

    cfg = _prod_settings(
        truvanai_jwt_issuer="https://idp.truvanai.example",
        truvanai_jwt_audience="truvanai-api",
    )
    app = create_app(session_factory_override=db_session_factory, settings_override=cfg)
    client = TestClient(app)

    # Unauthenticated read requests -> 401
    assert client.get("/api/overview").status_code == 401
    assert client.get("/api/registry").status_code == 401
    assert client.get("/api/telemetry/traces").status_code == 401
    assert client.get("/api/telemetry/metrics").status_code == 401
    assert client.get("/api/recommendations").status_code == 401
    assert client.get("/api/events/recent").status_code == 401

    # Invalid / expired / wrong-issuer JWT -> 401
    assert (
        client.get("/api/overview", headers={"Authorization": "Bearer not-a-jwt"}).status_code
        == 401
    )
    expired_tok = _make_jwt(
        "viewer",
        issuer="https://idp.truvanai.example",
        audience="truvanai-api",
        expired=True,
    )
    assert (
        client.get("/api/overview", headers={"Authorization": f"Bearer {expired_tok}"}).status_code
        == 401
    )
    wrong_iss_tok = _make_jwt(
        "viewer",
        issuer="https://evil.example",
        audience="truvanai-api",
    )
    assert (
        client.get("/api/overview", headers={"Authorization": f"Bearer {wrong_iss_tok}"}).status_code
        == 401
    )

    # Valid viewer JWT: 200 on reads, 403 on crawl/observe/seed
    viewer_tok = _make_jwt(
        "viewer",
        issuer="https://idp.truvanai.example",
        audience="truvanai-api",
    )
    viewer_hdrs = {"Authorization": f"Bearer {viewer_tok}"}
    assert client.get("/api/overview", headers=viewer_hdrs).status_code == 200
    assert client.get("/api/registry", headers=viewer_hdrs).status_code == 200
    assert client.post("/api/actions/crawl", headers=viewer_hdrs).status_code == 403
    assert client.post("/api/actions/observe", headers=viewer_hdrs).status_code == 403
    assert client.post("/api/actions/seed-aws", headers=viewer_hdrs).status_code == 403

    # Valid operator JWT: 200 on crawl/observe, 403 on seed-aws
    operator_tok = _make_jwt(
        "operator",
        issuer="https://idp.truvanai.example",
        audience="truvanai-api",
    )
    operator_hdrs = {"Authorization": f"Bearer {operator_tok}"}
    assert client.post("/api/actions/crawl", headers=operator_hdrs).status_code == 200
    assert client.post("/api/actions/observe", headers=operator_hdrs).status_code == 200
    assert client.post("/api/actions/seed-aws", headers=operator_hdrs).status_code == 403

    # Valid admin JWT: still 403 on seed-aws in prod when TRUVANAI_ALLOW_SEED defaults to False
    admin_tok = _make_jwt(
        "admin",
        issuer="https://idp.truvanai.example",
        audience="truvanai-api",
    )
    admin_hdrs = {"Authorization": f"Bearer {admin_tok}"}
    resp_seed_blocked = client.post("/api/actions/seed-aws", headers=admin_hdrs)
    assert resp_seed_blocked.status_code == 403
    assert "disabled" in resp_seed_blocked.json()["detail"].lower()

    # Admin JWT succeeds on seed-aws ONLY when truvanai_allow_seed=True is explicitly set
    cfg_allow_seed = _prod_settings(
        truvanai_jwt_issuer="https://idp.truvanai.example",
        truvanai_jwt_audience="truvanai-api",
        truvanai_allow_seed=True,
    )
    app_allow = create_app(session_factory_override=db_session_factory, settings_override=cfg_allow_seed)
    client_allow = TestClient(app_allow)
    assert client_allow.post("/api/actions/seed-aws", headers=admin_hdrs).status_code == 200
    # Operator is still 403 even when allow_seed=True
    assert client_allow.post("/api/actions/seed-aws", headers=operator_hdrs).status_code == 403


def test_wsb_jwt_list_role_claim_and_default_viewer(db_session_factory, monkeypatch):
    """JWT list role claims (e.g. cognito:groups) resolve highest role; unknown defaults to viewer."""
    monkeypatch.setattr(
        "backend.api.main.run_crawler_agent",
        lambda *_a, **_kw: {"discovered_workloads": 0},
    )
    cfg = _prod_settings(truvanai_jwt_role_claim="cognito:groups")
    app = create_app(session_factory_override=db_session_factory, settings_override=cfg)
    client = TestClient(app)

    list_op_tok = _make_jwt(["viewer", "operator"], role_claim="cognito:groups")
    assert (
        client.post("/api/actions/crawl", headers={"Authorization": f"Bearer {list_op_tok}"}).status_code
        == 200
    )

    unknown_tok = _make_jwt("guest", role_claim="cognito:groups")
    assert (
        client.get("/api/overview", headers={"Authorization": f"Bearer {unknown_tok}"}).status_code
        == 200
    )
    assert (
        client.post("/api/actions/crawl", headers={"Authorization": f"Bearer {unknown_tok}"}).status_code
        == 403
    )


# ---------------------------------------------------------------------------
# 3. Docs Disabled & Security Headers in Production
# ---------------------------------------------------------------------------


def test_wsb_production_disables_docs_and_adds_security_headers(db_session_factory):
    """Production returns 404 on /docs, /redoc, /openapi.json and sets HTTP security headers."""
    cfg = _prod_settings()
    app = create_app(session_factory_override=db_session_factory, settings_override=cfg)
    client = TestClient(app)

    assert client.get("/docs").status_code == 404
    assert client.get("/redoc").status_code == 404
    assert client.get("/openapi.json").status_code == 404

    resp = client.get("/api/live")
    assert resp.status_code == 200
    assert resp.headers.get("x-content-type-options") == "nosniff"
    assert resp.headers.get("x-frame-options") == "DENY"
    assert resp.headers.get("referrer-policy") == "strict-origin-when-cross-origin"
    assert "frame-ancestors 'none'" in (resp.headers.get("content-security-policy") or "")
    assert "max-age=31536000" in (resp.headers.get("strict-transport-security") or "")


# ---------------------------------------------------------------------------
# 4. Health 503 on Unreachable DB, /api/live, /api/ready & IAM Role Creds
# ---------------------------------------------------------------------------


def test_wsb_health_503_liveness_and_iam_role_credentials(db_session_factory, monkeypatch):
    """/api/live returns 200, /api/health & /api/ready return 503 on broken DB and detect IAM role creds."""

    class _FakeSessionWithRole:
        def get_credentials(self):
            return SimpleNamespace(access_key="ASIA_TEMP_ROLE", secret_key="SECRET", token="TOK")

    monkeypatch.setattr("backend.aws.session.build_boto_session", lambda _s: _FakeSessionWithRole())

    # 1) Healthy DB + empty static AWS keys -> 200 with aws_credentials_configured=True
    cfg_ok = Settings(
        database_url="sqlite:///:memory:",
        aws_access_key_id="",
        aws_secret_access_key="",
        truvanai_env="development",
    )
    app_ok = create_app(session_factory_override=db_session_factory, settings_override=cfg_ok)
    client_ok = TestClient(app_ok)

    live = client_ok.get("/api/live")
    assert live.status_code == 200
    assert live.json() == {"status": "ok"}

    health_ok = client_ok.get("/api/health")
    assert health_ok.status_code == 200
    assert health_ok.json()["aws_credentials_configured"] is True
    assert health_ok.json()["database_connected"] is True

    ready_ok = client_ok.get("/api/ready")
    assert ready_ok.status_code == 200
    assert ready_ok.json()["database_connected"] is True

    # 2) Unreachable DB -> 503 on /api/health and /api/ready, still 200 on /api/live
    def _broken_session():
        raise RuntimeError("DB connection refused")

    app_bad = create_app(session_factory_override=_broken_session, settings_override=cfg_ok)
    client_bad = TestClient(app_bad)

    assert client_bad.get("/api/live").status_code == 200
    health_bad = client_bad.get("/api/health")
    assert health_bad.status_code == 503
    assert health_bad.json()["status"] == "degraded"
    assert health_bad.json()["database_connected"] is False

    ready_bad = client_bad.get("/api/ready")
    assert ready_bad.status_code == 503


# ---------------------------------------------------------------------------
# 5. Production CORS excludes localhost & supports origin regex
# ---------------------------------------------------------------------------


def test_wsb_production_cors_excludes_localhost_and_allows_regex(db_session_factory):
    """Production CORS excludes http://localhost:5173 and honors TRUVANAI_CORS_ORIGIN_REGEX."""
    cfg = _prod_settings(
        truvanai_cors_origins="https://app.truvanai.com",
        truvanai_cors_origin_regex=r"^https://truvanai-[a-z0-9-]+\.vercel\.app$",
    )
    assert "http://localhost:5173" not in cfg.effective_cors_origins
    assert "https://app.truvanai.com" in cfg.effective_cors_origins

    app = create_app(session_factory_override=db_session_factory, settings_override=cfg)
    client = TestClient(app)

    # Localhost must NOT get Access-Control-Allow-Origin in production
    resp_local = client.options(
        "/api/live",
        headers={
            "Origin": "http://localhost:5173",
            "Access-Control-Request-Method": "GET",
        },
    )
    assert resp_local.headers.get("access-control-allow-origin") is None

    # Vercel preview URL matching regex MUST be allowed
    resp_preview = client.options(
        "/api/live",
        headers={
            "Origin": "https://truvanai-pr-42.vercel.app",
            "Access-Control-Request-Method": "GET",
        },
    )
    assert resp_preview.status_code == 200
    assert (
        resp_preview.headers.get("access-control-allow-origin")
        == "https://truvanai-pr-42.vercel.app"
    )


# ---------------------------------------------------------------------------
# 6. Opt-In Public View-Only Mode (TRUVANAI_ALLOW_PUBLIC_VIEW)
# ---------------------------------------------------------------------------


def test_wsb_public_view_only_disabled_by_default(db_session_factory):
    """By default in production, X-TruvanAI-View-Only is ignored and reads still return 401."""
    cfg = _prod_settings()
    app = create_app(session_factory_override=db_session_factory, settings_override=cfg)
    client = TestClient(app)

    health = client.get("/api/health")
    assert health.status_code == 200
    assert health.json()["public_view_enabled"] is False

    assert client.get("/api/overview", headers={"X-TruvanAI-View-Only": "1"}).status_code == 401
    assert client.get("/api/registry", headers={"X-TruvanAI-View-Only": "1"}).status_code == 401


def test_wsb_public_view_only_allows_reads_but_blocks_all_actions(db_session_factory):
    """When TRUVANAI_ALLOW_PUBLIC_VIEW=true, X-TruvanAI-View-Only grants read-only access only."""
    cfg = _prod_settings(
        truvanai_allow_public_view=True,
        truvanai_allow_seed=True,
        truvanai_cors_origins="https://app.truvanai.com",
    )
    app = create_app(session_factory_override=db_session_factory, settings_override=cfg)
    client = TestClient(app)

    # /api/health advertises public_view_enabled=True
    health = client.get("/api/health")
    assert health.status_code == 200
    assert health.json()["public_view_enabled"] is True

    # Without X-TruvanAI-View-Only header, reads still return 401 so UI presents Sign-In / View Only choice
    assert client.get("/api/overview").status_code == 401
    assert client.get("/api/registry").status_code == 401

    # With X-TruvanAI-View-Only: 1, all read endpoints succeed
    vo_hdrs = {"X-TruvanAI-View-Only": "1"}
    assert client.get("/api/overview", headers=vo_hdrs).status_code == 200
    assert client.get("/api/registry", headers=vo_hdrs).status_code == 200
    assert client.get("/api/telemetry/traces", headers=vo_hdrs).status_code == 200
    assert client.get("/api/telemetry/metrics", headers=vo_hdrs).status_code == 200
    assert client.get("/api/recommendations", headers=vo_hdrs).status_code == 200
    assert client.get("/api/events/recent", headers=vo_hdrs).status_code == 200
    assert client.get("/api/detection-quality", headers=vo_hdrs).status_code == 200

    # All mutating / action endpoints remain blocked (401) even with X-TruvanAI-View-Only: 1
    assert client.post("/api/actions/seed-aws", headers=vo_hdrs).status_code == 401
    assert client.post("/api/actions/crawl", headers=vo_hdrs).status_code == 401
    assert client.post("/api/actions/observe", headers=vo_hdrs).status_code == 401
    assert (
        client.post(
            "/api/registry/sys-1/attest",
            headers=vo_hdrs,
            json={"risk_tier_confirmed": "low"},
        ).status_code
        == 401
    )
    assert client.get("/api/jobs/job-123", headers=vo_hdrs).status_code == 401
    assert (
        client.post(
            "/api/events/aws-eventbridge",
            headers=vo_hdrs,
            json={"source": "aws.bedrock", "detail": {}},
        ).status_code
        == 401
    )

    # Invalid Bearer token + X-TruvanAI-View-Only still fails closed with 401
    assert (
        client.get(
            "/api/overview",
            headers={"Authorization": "Bearer bad-token", "X-TruvanAI-View-Only": "1"},
        ).status_code
        == 401
    )

    # CORS preflight permits X-TruvanAI-View-Only header
    preflight = client.options(
        "/api/overview",
        headers={
            "Origin": "https://app.truvanai.com",
            "Access-Control-Request-Method": "GET",
            "Access-Control-Request-Headers": "X-TruvanAI-View-Only",
        },
    )
    assert preflight.status_code == 200
    assert "x-truvanai-view-only" in (
        preflight.headers.get("access-control-allow-headers") or ""
    ).lower()
