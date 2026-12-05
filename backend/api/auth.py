"""Provider-agnostic JWT authentication, RBAC, and fail-closed production security."""

from __future__ import annotations

from dataclasses import dataclass
from functools import lru_cache
import hmac
import logging
from typing import Any, Callable, Dict, List

from fastapi import HTTPException, Request
import jwt

from backend.config import Settings

logger = logging.getLogger(__name__)

ROLE_LEVELS: Dict[str, int] = {
    "viewer": 1,
    "operator": 2,
    "admin": 3,
}


@dataclass(frozen=True)
class AuthPrincipal:
    """Authenticated caller identity and resolved RBAC role."""

    subject: str
    role: str
    auth_method: str


@lru_cache(maxsize=8)
def _get_jwk_client(jwks_url: str) -> jwt.PyJWKClient:
    """Return a cached PyJWKClient for JWKS key resolution."""
    return jwt.PyJWKClient(jwks_url, timeout=5, cache_keys=True)


def _lookup_claim(claims: Dict[str, Any], claim_path: str) -> Any:
    if claim_path in claims:
        return claims[claim_path]
    if "." in claim_path:
        cur: Any = claims
        for part in claim_path.split("."):
            if isinstance(cur, dict) and part in cur:
                cur = cur[part]
            else:
                return None
        return cur
    return None


def extract_role(claims: Dict[str, Any], role_claim: str = "role") -> str:
    """Extract the highest-privilege known RBAC role from JWT claims, defaulting to 'viewer'."""
    raw = _lookup_claim(claims, role_claim.strip() or "role")
    if isinstance(raw, str):
        norm = raw.strip().lower()
        return norm if norm in ROLE_LEVELS else "viewer"
    if isinstance(raw, (list, tuple, set)):
        best_role = "viewer"
        best_level = 0
        for item in raw:
            if isinstance(item, str):
                norm = item.strip().lower()
                lvl = ROLE_LEVELS.get(norm, 0)
                if lvl > best_level:
                    best_level = lvl
                    best_role = norm
        return best_role
    return "viewer"


def decode_jwt_token(token: str, cfg: Settings) -> AuthPrincipal:
    """Validate a Bearer JWT via JWKS (RS/ES) or HMAC secret (HS256+) and return AuthPrincipal."""
    jwks_url = cfg.truvanai_jwt_jwks_url.strip()
    secret = cfg.truvanai_jwt_secret.strip()
    issuer = cfg.truvanai_jwt_issuer.strip() or None
    audience = cfg.truvanai_jwt_audience.strip() or None

    options = {
        "require": ["exp"],
        "verify_exp": True,
        "verify_iss": bool(issuer),
        "verify_aud": bool(audience),
    }

    try:
        if jwks_url:
            signing_key = _get_jwk_client(jwks_url).get_signing_key_from_jwt(token)
            claims = jwt.decode(
                token,
                signing_key.key,
                algorithms=["RS256", "RS384", "RS512", "ES256", "ES384", "ES512"],
                issuer=issuer,
                audience=audience,
                options=options,
            )
        elif secret:
            claims = jwt.decode(
                token,
                secret,
                algorithms=["HS256", "HS384", "HS512"],
                issuer=issuer,
                audience=audience,
                options=options,
            )
        else:
            raise HTTPException(status_code=401, detail="Unauthorized")
    except HTTPException:
        raise
    except Exception as exc:
        raise HTTPException(status_code=401, detail="Invalid or expired token") from exc

    role = extract_role(claims, cfg.truvanai_jwt_role_claim)
    subject = str(claims.get("sub") or claims.get("email") or "jwt-user")
    return AuthPrincipal(subject=subject, role=role, auth_method="jwt")


def validate_production_security(cfg: Settings) -> None:
    """Fail closed at startup if TRUVANAI_ENV=production lacks required auth/webhook secrets."""
    if not cfg.is_production:
        return

    has_jwt = bool(cfg.truvanai_jwt_jwks_url.strip() or cfg.truvanai_jwt_secret.strip())
    has_action_token = bool(cfg.truvanai_action_token.strip())
    missing: List[str] = []

    if not (has_jwt or has_action_token):
        missing.append("JWT (TRUVANAI_JWT_JWKS_URL or TRUVANAI_JWT_SECRET) or TRUVANAI_ACTION_TOKEN")
    if not cfg.effective_eventbridge_secret:
        missing.append("TRUVANAI_EVENTBRIDGE_SECRET")

    if missing:
        raise RuntimeError(
            "Production mode (TRUVANAI_ENV=production) refuses to start without required security "
            f"configuration: {', '.join(missing)}"
        )

    if cfg.truvanai_jwt_jwks_url.strip():
        missing_claims = [
            name
            for name, val in (
                ("TRUVANAI_JWT_ISSUER", cfg.truvanai_jwt_issuer.strip()),
                ("TRUVANAI_JWT_AUDIENCE", cfg.truvanai_jwt_audience.strip()),
            )
            if not val
        ]
        if missing_claims:
            logger.warning(
                "TRUVANAI_JWT_JWKS_URL is configured without %s; JWT issuer/audience verification is disabled.",
                " and ".join(missing_claims),
            )

    for env_name, secret_val in (
        ("TRUVANAI_JWT_SECRET", cfg.truvanai_jwt_secret.strip()),
        ("TRUVANAI_ACTION_TOKEN", cfg.truvanai_action_token.strip()),
        ("TRUVANAI_EVENTBRIDGE_SECRET", cfg.effective_eventbridge_secret),
    ):
        if secret_val and len(secret_val) < 32:
            logger.warning(
                "Configured production secret %s is shorter than 32 characters (%d chars); consider rotating to >= 32 chars.",
                env_name,
                len(secret_val),
            )


def authenticate_request(
    request: Request,
    cfg: Settings,
    *,
    is_action_route: bool = False,
) -> AuthPrincipal:
    """Authenticate an incoming HTTP request according to environment and configured auth mode."""
    has_jwt = bool(cfg.truvanai_jwt_jwks_url.strip() or cfg.truvanai_jwt_secret.strip())
    action_token = cfg.truvanai_action_token.strip()

    x_token = request.headers.get("x-truvanai-token", "").strip()
    auth_header = request.headers.get("authorization", "").strip()
    bearer = auth_header[7:].strip() if auth_header.lower().startswith("bearer ") else ""
    view_only_requested = request.headers.get("x-truvanai-view-only", "").strip().lower() in {
        "1",
        "true",
        "yes",
    }

    def _matches_action_token() -> bool:
        if not action_token:
            return False
        if x_token and hmac.compare_digest(x_token, action_token):
            return True
        if bearer and hmac.compare_digest(bearer, action_token):
            return True
        return False

    def _allow_public_view() -> bool:
        return (
            bool(cfg.truvanai_allow_public_view)
            and not is_action_route
            and view_only_requested
            and not bearer
            and not x_token
        )

    if not cfg.is_production:
        if not has_jwt and not action_token:
            return AuthPrincipal(subject="local-dev", role="admin", auth_method="dev_bypass")
        if not has_jwt and action_token:
            if not is_action_route:
                return AuthPrincipal(subject="local-dev", role="admin", auth_method="dev_bypass")
            if _matches_action_token():
                return AuthPrincipal(subject="action-token", role="admin", auth_method="static_token")
            raise HTTPException(status_code=401, detail="Unauthorized")
        # JWT is explicitly configured in development
        if _matches_action_token():
            return AuthPrincipal(subject="action-token", role="admin", auth_method="static_token")
        if bearer:
            return decode_jwt_token(bearer, cfg)
        if _allow_public_view():
            return AuthPrincipal(subject="public-viewer", role="viewer", auth_method="public_view")
        raise HTTPException(status_code=401, detail="Unauthorized")

    # Production mode: fail closed on all protected routes
    if _matches_action_token():
        return AuthPrincipal(subject="action-token", role="admin", auth_method="static_token")
    if _allow_public_view():
        return AuthPrincipal(subject="public-viewer", role="viewer", auth_method="public_view")
    if has_jwt:
        if not bearer:
            raise HTTPException(status_code=401, detail="Unauthorized")
        return decode_jwt_token(bearer, cfg)
    raise HTTPException(status_code=401, detail="Unauthorized")


def require_role(
    min_role: str,
    get_cfg: Callable[[], Settings],
    *,
    is_action_route: bool = False,
) -> Callable[[Request], AuthPrincipal]:
    """Return a FastAPI dependency enforcing authentication and minimum RBAC role."""
    min_level = ROLE_LEVELS[min_role]

    def _dependency(request: Request) -> AuthPrincipal:
        cfg = get_cfg()
        principal = authenticate_request(request, cfg, is_action_route=is_action_route)
        if ROLE_LEVELS.get(principal.role, 0) < min_level:
            raise HTTPException(
                status_code=403,
                detail=f"Insufficient permissions: '{min_role}' role required.",
            )
        return principal

    return _dependency
