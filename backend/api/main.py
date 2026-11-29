"""FastAPI application serving TruvanAI AI Registry, OTel Telemetry, and Agent Triggers."""

from __future__ import annotations

from collections import defaultdict
from concurrent.futures import ThreadPoolExecutor
from contextlib import asynccontextmanager
from datetime import datetime, timedelta, timezone
import hmac
import logging
import threading
from typing import Any, Callable, Dict, Generator, List, Optional, Tuple
import uuid

from botocore.exceptions import BotoCoreError, ClientError
from fastapi import Depends, FastAPI, HTTPException, Query, Request
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import JSONResponse
from sqlalchemy import case, func, inspect, or_
from sqlalchemy.orm import Session, defer, load_only, sessionmaker

from backend.agents.crawler_agent import run_crawler_agent
from backend.agents.observability_agent import run_observability_agent
from backend.api.auth import AuthPrincipal, require_role, validate_production_security
from backend.api.metrics_service import (
    _SELF_DOGFOOD_WKEYS as _SELF_DOGFOOD_WKEYS,
    _build_audit_performance as _build_audit_performance,
    _build_governance_metrics as _build_governance_metrics,
    _compute_finops_and_pricing_coverage as _compute_finops_and_pricing_coverage,
    _compute_runtime_slos as _compute_runtime_slos,
    _percentile as _percentile,
    _query_trace_rollups as _query_trace_rollups,
    _resolve_trace_rollup as _resolve_trace_rollup,
    _trace_token_and_cost_totals as _trace_token_and_cost_totals,
)
from backend.api.schemas import (
    AttestationIn,
    EventBridgeEnvelopeIn,
    GovernanceEventOut,
    HealthResponse,
    JobStatusOut,
    RegistrySummary,
    TelemetrySpanOut,
    TraceGroupOut,
)
from backend.aws.eventbridge_trigger import process_eventbridge_event
from backend.aws.seeder import seed_aws_estate
from backend.aws.session import has_aws_credentials
from backend.config import Settings, get_settings
from backend.db.database import (
    dispose_cached_engines,
    ensure_postgres_database,
    get_engine,
    get_session_factory,
    init_db,
    verify_db_connection,
)
from backend.db.models import AIRegistry, AgentTelemetry, AWSGovernanceEvent, BackgroundJob
from backend.telemetry.otel_exporter import create_tracer
from backend.telemetry.pricing import lookup_model_pricing

logger = logging.getLogger(__name__)

MAX_EVENTBRIDGE_BYTES = 262_144


def _extract_auth_token(request: Request, custom_header: str) -> str:
    """Extract a token from `custom_header` or `Authorization: Bearer <token>`."""
    direct = request.headers.get(custom_header, "").strip()
    if direct:
        return direct
    auth = request.headers.get("authorization", "").strip()
    if auth.lower().startswith("bearer "):
        return auth[7:].strip()
    return ""


def _verify_shared_secret(provided: str, expected: str) -> None:
    """Enforce constant-time token verification when `expected` is configured."""
    if not expected:
        return
    if not provided or not hmac.compare_digest(provided, expected):
        raise HTTPException(status_code=401, detail="Unauthorized")


def _registry_to_dict(row: AIRegistry) -> Dict[str, Any]:
    return RegistrySummary(
        system_id=row.system_id,
        workload_key=row.workload_key,
        name=row.name,
        description=row.description or "",
        business_unit=row.business_unit or "",
        owner_email=row.owner_email or "",
        lifecycle_status=row.lifecycle_status or "prod",
        environment=row.environment or "production",
        is_agent=bool(row.is_agent),
        ai_type=row.ai_type or "",
        autonomy_level=row.autonomy_level or "human_in_loop",
        agent_indicators=row.agent_indicators or {},
        classification_confidence=float(row.classification_confidence or 0.0),
        classification_rationale=row.classification_rationale or "",
        classification_source=row.classification_source or "heuristic_fallback",
        org_ai_role=row.org_ai_role or "deployer",
        intended_use=row.intended_use or "",
        risk_tier=row.risk_tier_confirmed or row.risk_tier or "medium",
        risk_tier_suggested=row.risk_tier_suggested or row.risk_tier or "medium",
        risk_tier_confirmed=row.risk_tier_confirmed,
        eu_ai_act_category=row.eu_ai_act_confirmed or row.eu_ai_act_category or "limited_risk",
        eu_ai_act_confirmed=row.eu_ai_act_confirmed,
        confirmed_by=row.confirmed_by or "",
        confirmed_at=row.confirmed_at,
        attestation_notes=row.attestation_notes or "",
        data_classification=row.data_classification or "internal",
        guardrails_configured=list(row.guardrails_configured or []),
        impact_assessment_status=row.impact_assessment_status or "not_started",
        pii_exposure=bool(row.pii_exposure),
        human_oversight_mechanism=row.human_oversight_mechanism or "",
        compliance_score=int(row.compliance_score or 0),
        compliance_gaps=list(row.compliance_gaps or []),
        iso42001_controls_matrix=dict(row.iso42001_controls_matrix or {}),
        aws_account_id=row.aws_account_id or "",
        aws_region=row.aws_region or "",
        aws_service=row.aws_service or "",
        aws_resource_arns=list(row.aws_resource_arns or []),
        s3_artifact_uris=list(row.s3_artifact_uris or []),
        ssm_parameter_arn=row.ssm_parameter_arn or "",
        cloudwatch_log_group=row.cloudwatch_log_group or "",
        last_cloudwatch_event_at=row.last_cloudwatch_event_at,
        config_drift_detected=bool(row.config_drift_detected),
        drift_details=row.drift_details or "",
        current_model=row.current_model or "",
        model_provider=row.model_provider or "",
        data_sources=row.data_sources or [],
        tools_connected=row.tools_connected or [],
        iam_permission_scope=row.iam_permission_scope or "read_only",
        vendor_name=row.vendor_name or "",
        model_version=row.model_version or "1.0.0",
        deployment_date=row.deployment_date,
        monitoring_enabled=bool(row.monitoring_enabled),
        last_discovered_at=row.last_discovered_at,
        last_classified_at=row.last_classified_at,
        missing_since=row.missing_since,
        evidence_hash=row.evidence_hash or "",
        discovery_source=row.discovery_source or "s3_manifest",
        next_review_due=row.next_review_due,
        recommended_model=row.recommended_model or "",
        recommendation_rationale=row.recommendation_rationale or "",
        estimated_cost_savings_pct=float(row.estimated_cost_savings_pct or 0.0),
        task_complexity_tier=row.task_complexity_tier or "moderate",
    ).model_dump()


def _span_to_dict(row: AgentTelemetry) -> Dict[str, Any]:
    attrs = row.attributes_json if isinstance(row.attributes_json, dict) else {}
    return TelemetrySpanOut(
        span_id=row.span_id,
        trace_id=row.trace_id,
        parent_span_id=row.parent_span_id,
        system_id=row.system_id,
        workload_key=row.workload_key or "",
        conversation_id=row.conversation_id,
        timestamp_start=row.timestamp_start,
        timestamp_end=row.timestamp_end,
        duration_ms=float(row.duration_ms or 0.0),
        operation_name=row.operation_name or "invoke_agent",
        agent_name=row.agent_name or "",
        agent_version=row.agent_version or "1.0.0",
        service_name=row.service_name or "",
        span_kind=row.span_kind or "INTERNAL",
        provider_name=row.provider_name or "",
        request_model=row.request_model or "",
        response_model=row.response_model or "",
        input_tokens=int(row.input_tokens or 0),
        output_tokens=int(row.output_tokens or 0),
        estimated_cost_usd=float(row.estimated_cost_usd or 0.0),
        ttft_ms=float(row.ttft_ms or 0.0),
        ttft_estimated=bool(attrs.get("truvanai.ttft_estimated", False)),
        tokens_per_second=float(row.tokens_per_second or 0.0),
        finish_reasons=list(row.finish_reasons or []),
        tool_name=row.tool_name,
        tool_call_id=row.tool_call_id,
        tool_type=row.tool_type,
        step_index=int(row.step_index or 0),
        reasoning_steps_count=int(row.reasoning_steps_count or 0),
        loop_detected=bool(row.loop_detected),
        retry_count=int(row.retry_count or 0),
        status_code=row.status_code or "OK",
        error_type=row.error_type,
        guardrail_triggered=bool(row.guardrail_triggered),
        guardrail_reason=row.guardrail_reason,
        policy_violated=row.policy_violated,
        anomaly_summary=row.anomaly_summary,
        cloudwatch_log_stream=row.cloudwatch_log_stream,
        behavior_anomaly_flag=row.behavior_anomaly_flag or "none",
    ).model_dump()


def create_app(
    session_factory_override: sessionmaker[Session] | Callable[[], Session] | None = None,
    settings_override: Settings | None = None,
) -> FastAPI:
    """Build FastAPI application with optional session_factory injection for tests."""

    executor = ThreadPoolExecutor(max_workers=2)
    tracer_cache: Dict[str, Tuple[Any, Any]] = {}
    tracer_lock = threading.Lock()
    job_enqueue_lock = threading.Lock()

    def _mark_interrupted_jobs(factory: sessionmaker[Session] | Callable[[], Session]) -> None:
        try:
            with factory() as db:
                bind = db.get_bind()
                if bind is None or not inspect(bind).has_table("background_jobs"):
                    return
                now = datetime.now(timezone.utc)
                stale_jobs = (
                    db.query(BackgroundJob)
                    .filter(BackgroundJob.status.in_(["running", "queued"]))
                    .all()
                )
                if stale_jobs:
                    for job in stale_jobs:
                        job.status = "interrupted"
                        job.error = "Interrupted by server restart"
                        job.finished_at = now
                    db.commit()
        except Exception as exc:
            logger.debug("Skipping interrupted background job recovery on startup: %s", exc)

    @asynccontextmanager
    async def lifespan(_app: FastAPI):
        cfg = settings_override or get_settings()
        if session_factory_override is None and cfg.database_url:
            if cfg.effective_auto_migrate:
                try:
                    engine = get_engine(cfg.database_url)
                    init_db(engine)
                except Exception as exc:
                    orig = getattr(exc, "orig", None)
                    sqlstate = getattr(orig, "sqlstate", None) or getattr(orig, "pgcode", None)
                    if (
                        sqlstate == "3D000"
                        or "InvalidCatalogName" in repr(exc)
                        or "does not exist" in str(exc).lower()
                    ):
                        try:
                            ensure_postgres_database(cfg.database_url)
                            engine = get_engine(cfg.database_url)
                            init_db(engine)
                        except Exception as inner_exc:
                            logger.warning("Database initialization during startup skipped: %s", inner_exc)
                    else:
                        logger.warning("Database initialization during startup skipped: %s", exc)
            try:
                _mark_interrupted_jobs(get_session_factory(cfg.database_url))
            except Exception as exc:
                logger.debug("Startup job recovery skipped: %s", exc)
        elif session_factory_override is not None:
            _mark_interrupted_jobs(session_factory_override)
        yield
        with tracer_lock:
            for _tr, prov in tracer_cache.values():
                try:
                    prov.shutdown()
                except Exception as exc:
                    logger.debug("TracerProvider shutdown error: %s", exc)
            tracer_cache.clear()
        executor.shutdown(wait=False)
        if session_factory_override is None:
            dispose_cached_engines()

    startup_cfg = settings_override or get_settings()
    validate_production_security(startup_cfg)

    docs_enabled = startup_cfg.effective_enable_docs
    app = FastAPI(
        title="TruvanAI Governance & Observability API",
        version="0.1.0",
        lifespan=lifespan,
        docs_url="/docs" if docs_enabled else None,
        redoc_url="/redoc" if docs_enabled else None,
        openapi_url="/openapi.json" if docs_enabled else None,
    )

    @app.middleware("http")
    async def _security_headers_middleware(request: Request, call_next):
        response = await call_next(request)
        response.headers.setdefault("X-Content-Type-Options", "nosniff")
        response.headers.setdefault("X-Frame-Options", "DENY")
        response.headers.setdefault("Referrer-Policy", "strict-origin-when-cross-origin")
        if docs_enabled and request.url.path in ("/docs", "/redoc", "/docs/oauth2-redirect"):
            response.headers.setdefault(
                "Content-Security-Policy",
                "default-src 'self' https://cdn.jsdelivr.net; "
                "img-src 'self' data: https://fastapi.tiangolo.com; "
                "script-src 'self' 'unsafe-inline' https://cdn.jsdelivr.net; "
                "style-src 'self' 'unsafe-inline' https://cdn.jsdelivr.net; "
                "frame-ancestors 'none'",
            )
        else:
            response.headers.setdefault(
                "Content-Security-Policy",
                "default-src 'none'; frame-ancestors 'none'",
            )
        if startup_cfg.is_production:
            response.headers.setdefault(
                "Strict-Transport-Security",
                "max-age=31536000; includeSubDomains",
            )
        return response

    cors_origins = list(startup_cfg.effective_cors_origins)
    if "*" in cors_origins:
        logger.warning(
            "Wildcard '*' removed from CORS allow_origins because allow_credentials=True"
        )
        cors_origins = [origin for origin in cors_origins if origin != "*"]
    cors_origin_regex = startup_cfg.truvanai_cors_origin_regex.strip() or None
    app.add_middleware(
        CORSMiddleware,
        allow_origins=cors_origins,
        allow_origin_regex=cors_origin_regex,
        allow_credentials=True,
        allow_methods=["GET", "POST", "OPTIONS"],
        allow_headers=[
            "Content-Type",
            "Authorization",
            "X-TruvanAI-Token",
            "X-TruvanAI-EventBridge-Secret",
        ],
    )

    def _get_cfg() -> Settings:
        return settings_override or get_settings()

    require_viewer = require_role("viewer", _get_cfg, is_action_route=False)
    require_job_viewer = require_role("viewer", _get_cfg, is_action_route=True)
    require_operator = require_role("operator", _get_cfg, is_action_route=True)
    require_admin = require_role("admin", _get_cfg, is_action_route=True)

    def _get_session_factory() -> sessionmaker[Session] | Callable[[], Session]:
        if session_factory_override is not None:
            return session_factory_override
        cfg = settings_override or get_settings()
        if not cfg.database_url:
            raise HTTPException(
                status_code=503,
                detail="DATABASE_URL is not configured in .env. Add your PostgreSQL 19 URL to connect.",
            )
        return get_session_factory(cfg.database_url)

    def _db_dep() -> Generator[Session, None, None]:
        factory = _get_session_factory()
        db = factory()
        try:
            yield db
        finally:
            db.close()

    @app.get("/api/live")
    def liveness() -> Dict[str, str]:
        return {"status": "ok"}

    def _build_health_response() -> JSONResponse:
        cfg = settings_override or get_settings()
        db_configured = bool(cfg.database_url) or (session_factory_override is not None)
        db_ok = False
        if session_factory_override is not None:
            try:
                s = session_factory_override()
                s.query(AIRegistry).limit(1).all()
                s.close()
                db_ok = True
            except Exception:
                db_ok = False
        elif cfg.database_url:
            try:
                engine = get_engine(cfg.database_url)
                db_ok = verify_db_connection(engine)
            except Exception:
                db_ok = False

        payload = HealthResponse(
            status="ok" if db_ok else "degraded",
            database_connected=db_ok,
            database_configured=db_configured,
            aws_region=cfg.effective_aws_region,
            aws_credentials_configured=has_aws_credentials(cfg),
            gemini_configured=bool(cfg.gemini_api_key.strip()),
            gemini_model=cfg.gemini_model,
        )
        return JSONResponse(status_code=200 if db_ok else 503, content=payload.model_dump())

    @app.get("/api/health", response_model=HealthResponse)
    def health() -> JSONResponse:
        return _build_health_response()

    @app.get("/api/ready", response_model=HealthResponse)
    def readiness() -> JSONResponse:
        return _build_health_response()

    @app.get("/api/overview", dependencies=[Depends(require_viewer)])
    def overview(db: Session = Depends(_db_dep)) -> Dict[str, Any]:
        systems = (
            db.query(AIRegistry)
            .options(
                load_only(
                    AIRegistry.system_id,
                    AIRegistry.workload_key,
                    AIRegistry.is_agent,
                    AIRegistry.discovery_source,
                    AIRegistry.lifecycle_status,
                    AIRegistry.compliance_score,
                    AIRegistry.risk_tier,
                    AIRegistry.risk_tier_confirmed,
                    AIRegistry.impact_assessment_status,
                    AIRegistry.estimated_cost_savings_pct,
                    AIRegistry.eu_ai_act_category,
                    AIRegistry.eu_ai_act_confirmed,
                    AIRegistry.aws_service,
                    AIRegistry.config_drift_detected,
                    AIRegistry.ssm_parameter_arn,
                    AIRegistry.cloudwatch_log_group,
                    AIRegistry.business_unit,
                    AIRegistry.current_model,
                    AIRegistry.owner_email,
                    AIRegistry.human_oversight_mechanism,
                    AIRegistry.guardrails_configured,
                    AIRegistry.monitoring_enabled,
                    AIRegistry.iso42001_controls_matrix,
                    AIRegistry.compliance_gaps,
                )
            )
            .all()
        )
        cfg = settings_override or get_settings()
        trace_rollup_rows = _query_trace_rollups(db, window_days=cfg.truvanai_telemetry_window_days)
        recent_events_count = db.query(AWSGovernanceEvent).count()

        total_systems = len(systems)
        agents_count = sum(1 for s in systems if s.is_agent)
        non_agents_count = total_systems - agents_count
        self_dogfood_count = sum(1 for s in systems if s.discovery_source == "self_dogfood")
        missing_in_aws_count = sum(1 for s in systems if s.lifecycle_status == "missing_in_aws")
        active_discovered = [
            s
            for s in systems
            if s.discovery_source != "self_dogfood" and s.lifecycle_status != "missing_in_aws"
        ]
        self_dogfood_ids = {s.system_id for s in systems if s.discovery_source == "self_dogfood"}
        self_dogfood_wkeys = {
            s.workload_key for s in systems if s.discovery_source == "self_dogfood" and s.workload_key
        }

        avg_compliance = (
            round(sum(s.compliance_score for s in systems) / total_systems, 1)
            if total_systems
            else 0.0
        )
        high_risk_count = sum(
            1 for s in systems if (s.risk_tier_confirmed or s.risk_tier) in ("high", "prohibited")
        )
        missing_ia_count = sum(1 for s in systems if s.impact_assessment_status != "approved")
        avg_savings_pct = (
            round(sum(s.estimated_cost_savings_pct for s in systems) / total_systems, 1)
            if total_systems
            else 0.0
        )

        risk_counts: Dict[str, int] = defaultdict(int)
        eu_counts: Dict[str, int] = defaultdict(int)
        service_counts: Dict[str, int] = defaultdict(int)
        config_drift_count = 0
        ssm_synced_count = 0
        cloudwatch_active_count = 0
        bu_map: Dict[str, Dict[str, Any]] = {}
        for s in systems:
            risk_counts[s.risk_tier_confirmed or s.risk_tier] += 1
            eu_counts[s.eu_ai_act_confirmed or s.eu_ai_act_category or "limited_risk"] += 1
            service_counts[s.aws_service or "unknown"] += 1
            if bool(s.config_drift_detected):
                config_drift_count += 1
            if s.ssm_parameter_arn:
                ssm_synced_count += 1
            if s.cloudwatch_log_group:
                cloudwatch_active_count += 1
            bu = s.business_unit or "Other"
            if bu not in bu_map:
                bu_map[bu] = {"business_unit": bu, "agents": 0, "non_agents": 0, "avg_compliance": 0.0, "_scores": []}
            if s.is_agent:
                bu_map[bu]["agents"] += 1
            else:
                bu_map[bu]["non_agents"] += 1
            bu_map[bu]["_scores"].append(s.compliance_score)

        business_units = []
        for entry in bu_map.values():
            scores = entry.pop("_scores")
            entry["avg_compliance"] = round(sum(scores) / len(scores), 1) if scores else 0.0
            business_units.append(entry)

        total_spans = sum(int(r.span_count or 0) for r in trace_rollup_rows)
        total_anomalies = sum(int(r.anomaly_count or 0) for r in trace_rollup_rows)

        governance_metrics = _build_governance_metrics(active_discovered)
        audit_performance = _build_audit_performance(
            db, trace_rollup_rows, self_dogfood_ids, self_dogfood_wkeys
        )
        finops, _per_system_tel, total_tokens, total_cost_usd = _compute_finops_and_pricing_coverage(
            trace_rollup_rows, active_discovered, self_dogfood_ids, self_dogfood_wkeys
        )

        recent_anomaly_rows = (
            db.query(AgentTelemetry)
            .filter(AgentTelemetry.behavior_anomaly_flag != "none")
            .order_by(AgentTelemetry.timestamp_start.desc())
            .limit(10)
            .all()
        )
        recent_anomalies = [_span_to_dict(sp) for sp in recent_anomaly_rows]

        return {
            "scope": {
                "mode": "active_discovered",
                "active_discovered_count": len(active_discovered),
                "excluded_counts": {
                    "self_dogfood": self_dogfood_count,
                    "missing_in_aws": missing_in_aws_count,
                },
            },
            "governance_metrics": governance_metrics,
            "audit_performance": audit_performance,
            "finops": finops,
            "kpis": {
                "total_systems": total_systems,
                "agents_count": agents_count,
                "non_agents_count": non_agents_count,
                "avg_compliance_score": avg_compliance,
                "high_risk_count": high_risk_count,
                "missing_impact_assessment_count": missing_ia_count,
                "total_spans": total_spans,
                "total_anomalies": total_anomalies,
                "total_tokens": total_tokens,
                "total_telemetry_cost_usd": total_cost_usd,
                "avg_recommended_savings_pct": avg_savings_pct,
                "config_drift_count": config_drift_count,
                "ssm_synced_count": ssm_synced_count,
                "cloudwatch_active_count": cloudwatch_active_count,
                "self_dogfood_count": self_dogfood_count,
                "missing_in_aws_count": missing_in_aws_count,
                "recent_eventbridge_events_count": recent_events_count,
            },
            "risk_breakdown": [
                {"risk_tier": tier, "count": risk_counts.get(tier, 0)}
                for tier in ("low", "medium", "high", "prohibited")
            ],
            "eu_ai_act_breakdown": [
                {"category": cat, "count": eu_counts.get(cat, 0)}
                for cat in ("minimal_risk", "limited_risk", "high_risk", "unacceptable")
            ],
            "aws_services": [
                {"aws_service": svc, "count": cnt}
                for svc, cnt in sorted(service_counts.items(), key=lambda x: x[1], reverse=True)
            ],
            "business_units": sorted(business_units, key=lambda x: x["agents"] + x["non_agents"], reverse=True),
            "recent_anomalies": recent_anomalies,
        }

    @app.get("/api/registry", dependencies=[Depends(require_viewer)])
    def list_registry(
        is_agent: Optional[bool] = Query(default=None),
        risk_tier: Optional[str] = Query(default=None),
        eu_ai_act_category: Optional[str] = Query(default=None),
        config_drift: Optional[bool] = Query(default=None),
        business_unit: Optional[str] = Query(default=None),
        lifecycle_status: Optional[str] = Query(default=None),
        search: Optional[str] = Query(default=None),
        db: Session = Depends(_db_dep),
    ) -> List[Dict[str, Any]]:
        q = db.query(AIRegistry)
        if is_agent is not None:
            q = q.filter(AIRegistry.is_agent == is_agent)
        if risk_tier:
            q = q.filter(func.coalesce(AIRegistry.risk_tier_confirmed, AIRegistry.risk_tier) == risk_tier)
        if eu_ai_act_category:
            q = q.filter(
                func.coalesce(AIRegistry.eu_ai_act_confirmed, AIRegistry.eu_ai_act_category)
                == eu_ai_act_category
            )
        if config_drift is not None:
            q = q.filter(AIRegistry.config_drift_detected == config_drift)
        if business_unit:
            q = q.filter(AIRegistry.business_unit == business_unit)
        if lifecycle_status:
            q = q.filter(AIRegistry.lifecycle_status == lifecycle_status)
        if search and search.strip():
            escaped = (
                search.strip()
                .replace("\\", "\\\\")
                .replace("%", "\\%")
                .replace("_", "\\_")
            )
            pattern = f"%{escaped}%"
            q = q.filter(
                or_(
                    AIRegistry.name.ilike(pattern, escape="\\"),
                    AIRegistry.workload_key.ilike(pattern, escape="\\"),
                    AIRegistry.description.ilike(pattern, escape="\\"),
                    AIRegistry.business_unit.ilike(pattern, escape="\\"),
                    AIRegistry.current_model.ilike(pattern, escape="\\"),
                )
            )
        rows = q.order_by(AIRegistry.is_agent.desc(), AIRegistry.compliance_score.asc(), AIRegistry.name.asc()).all()
        return [_registry_to_dict(r) for r in rows]

    @app.get("/api/registry/{system_id}", dependencies=[Depends(require_viewer)])
    def get_registry_detail(system_id: str, db: Session = Depends(_db_dep)) -> Dict[str, Any]:
        row = db.query(AIRegistry).filter(AIRegistry.system_id == system_id).first()
        if not row:
            raise HTTPException(status_code=404, detail="AI system not found")
        spans = (
            db.query(AgentTelemetry)
            .filter(AgentTelemetry.system_id == system_id)
            .order_by(AgentTelemetry.timestamp_start.desc())
            .limit(50)
            .all()
        )
        data = _registry_to_dict(row)
        data["recent_telemetry"] = [_span_to_dict(sp) for sp in spans]
        return data

    @app.post("/api/registry/{system_id}/attest")
    def attest_registry_system(
        system_id: str,
        payload: AttestationIn,
        principal: AuthPrincipal = Depends(require_operator),
        db: Session = Depends(_db_dep),
    ) -> Dict[str, Any]:
        row = db.query(AIRegistry).filter(AIRegistry.system_id == system_id).first()
        if not row:
            raise HTTPException(status_code=404, detail="AI system not found")

        cfg = _get_cfg()
        now_dt = datetime.now(timezone.utc)
        if principal.auth_method == "jwt":
            actor = principal.subject
        else:
            actor = (payload.confirmed_by or "").strip() or principal.subject or "operator"

        if not (row.risk_tier_suggested or "").strip():
            row.risk_tier_suggested = row.risk_tier or "medium"
        row.risk_tier_confirmed = payload.risk_tier_confirmed
        if payload.eu_ai_act_confirmed is not None:
            row.eu_ai_act_confirmed = payload.eu_ai_act_confirmed
        row.confirmed_by = actor
        row.confirmed_at = now_dt
        row.attestation_notes = (payload.attestation_notes or "").strip()

        db.add(
            AWSGovernanceEvent(
                event_id=f"attest-{uuid.uuid4().hex[:24]}",
                event_time=now_dt,
                event_source="truvanai.attestation",
                event_name="HumanAttestation",
                aws_region=row.aws_region or cfg.effective_aws_region,
                aws_account_id=row.aws_account_id or "",
                actor_arn=actor,
                resource_key=row.workload_key,
                system_id=row.system_id,
                action_taken=f"attested:{payload.risk_tier_confirmed}",
                status="processed",
                trace_id="",
                raw_detail_json={
                    "risk_tier_suggested": row.risk_tier_suggested,
                    "risk_tier_confirmed": row.risk_tier_confirmed,
                    "eu_ai_act_confirmed": row.eu_ai_act_confirmed,
                    "attestation_notes": row.attestation_notes,
                    "confirmed_by": actor,
                },
            )
        )
        db.commit()
        db.refresh(row)
        return _registry_to_dict(row)

    @app.get("/api/telemetry/traces", dependencies=[Depends(require_viewer)])
    def list_traces(
        system_id: Optional[str] = Query(default=None),
        agent_name: Optional[str] = Query(default=None),
        anomaly_only: bool = Query(default=False),
        limit: int = Query(default=30, ge=1, le=200),
        db: Session = Depends(_db_dep),
    ) -> List[Dict[str, Any]]:
        id_q = db.query(
            AgentTelemetry.trace_id,
            func.max(AgentTelemetry.timestamp_start).label("latest_ts"),
        )
        if system_id:
            id_q = id_q.filter(AgentTelemetry.system_id == system_id)
        if agent_name:
            id_q = id_q.filter(
                (AgentTelemetry.agent_name == agent_name)
                | (AgentTelemetry.workload_key == agent_name)
            )
        if anomaly_only:
            id_q = id_q.filter(AgentTelemetry.behavior_anomaly_flag != "none")

        selected_trace_ids = [
            row[0]
            for row in id_q.group_by(AgentTelemetry.trace_id)
            .order_by(func.max(AgentTelemetry.timestamp_start).desc())
            .limit(limit)
            .all()
        ]
        if not selected_trace_ids:
            return []

        all_spans = (
            db.query(AgentTelemetry)
            .filter(AgentTelemetry.trace_id.in_(selected_trace_ids))
            .order_by(AgentTelemetry.timestamp_start.asc(), AgentTelemetry.step_index.asc())
            .all()
        )
        grouped: Dict[str, List[AgentTelemetry]] = defaultdict(list)
        for sp in all_spans:
            grouped[sp.trace_id].append(sp)

        traces: List[Dict[str, Any]] = []
        for tid, span_list in grouped.items():
            flags = sorted({sp.behavior_anomaly_flag for sp in span_list if sp.behavior_anomaly_flag != "none"})
            has_anomaly = len(flags) > 0
            if anomaly_only and not has_anomaly:
                continue

            root = next((s for s in span_list if s.parent_span_id is None), span_list[0])
            total_dur = max(float(s.duration_ms or 0.0) for s in span_list)
            t_in, t_out, t_cost = _trace_token_and_cost_totals(span_list)
            traces.append(
                TraceGroupOut(
                    trace_id=tid,
                    agent_name=root.agent_name or root.workload_key or "unknown",
                    workload_key=root.workload_key or "",
                    system_id=root.system_id,
                    root_operation=root.operation_name,
                    timestamp_start=min(s.timestamp_start for s in span_list),
                    total_duration_ms=round(total_dur, 2),
                    total_input_tokens=t_in,
                    total_output_tokens=t_out,
                    total_cost_usd=t_cost,
                    span_count=len(span_list),
                    has_anomaly=has_anomaly,
                    anomaly_flags=flags,
                    spans=[TelemetrySpanOut(**_span_to_dict(s)) for s in span_list],
                ).model_dump()
            )

        traces.sort(key=lambda t: t["timestamp_start"], reverse=True)
        return traces[:limit]

    @app.get("/api/telemetry/metrics", dependencies=[Depends(require_viewer)])
    def telemetry_metrics(
        window_days: Optional[int] = Query(default=None, ge=0, le=365),
        db: Session = Depends(_db_dep),
    ) -> Dict[str, Any]:
        cfg = settings_override or get_settings()
        effective_window = (
            cfg.truvanai_telemetry_window_days if window_days is None else int(window_days)
        )
        cutoff = (
            datetime.now(timezone.utc) - timedelta(days=effective_window)
            if effective_window > 0
            else None
        )

        anomaly_q = db.query(
            AgentTelemetry.behavior_anomaly_flag, func.count(AgentTelemetry.span_id)
        ).filter(AgentTelemetry.behavior_anomaly_flag != "none")
        if cutoff is not None:
            anomaly_q = anomaly_q.filter(AgentTelemetry.timestamp_start >= cutoff)
        anomaly_rows = anomaly_q.group_by(AgentTelemetry.behavior_anomaly_flag).all()

        tool_q = db.query(
            AgentTelemetry.tool_name, func.count(AgentTelemetry.span_id)
        ).filter(AgentTelemetry.tool_name.isnot(None), AgentTelemetry.tool_name != "")
        if cutoff is not None:
            tool_q = tool_q.filter(AgentTelemetry.timestamp_start >= cutoff)
        tool_rows = tool_q.group_by(AgentTelemetry.tool_name).all()

        agent_label_expr = func.coalesce(
            func.nullif(AgentTelemetry.agent_name, ""),
            func.nullif(AgentTelemetry.workload_key, ""),
            "unassigned",
        )
        agent_trace_q = db.query(
                agent_label_expr.label("agent_label"),
                AgentTelemetry.trace_id.label("trace_id"),
                func.count(AgentTelemetry.span_id).label("span_count"),
                func.sum(
                    case((AgentTelemetry.behavior_anomaly_flag != "none", 1), else_=0)
                ).label("anomaly_count"),
                func.sum(
                    case((AgentTelemetry.guardrail_triggered.is_(True), 1), else_=0)
                ).label("guardrail_count"),
                func.sum(
                    case(
                        (
                            (AgentTelemetry.parent_span_id.is_(None))
                            & (AgentTelemetry.operation_name == "invoke_agent")
                            & ((func.coalesce(AgentTelemetry.input_tokens, 0) + func.coalesce(AgentTelemetry.output_tokens, 0)) > 0),
                            1,
                        ),
                        else_=0,
                    )
                ).label("root_cnt"),
                func.sum(
                    case(
                        (
                            (AgentTelemetry.parent_span_id.is_(None))
                            & (AgentTelemetry.operation_name == "invoke_agent")
                            & ((func.coalesce(AgentTelemetry.input_tokens, 0) + func.coalesce(AgentTelemetry.output_tokens, 0)) > 0),
                            func.coalesce(AgentTelemetry.input_tokens, 0),
                        ),
                        else_=0,
                    )
                ).label("root_in"),
                func.sum(
                    case(
                        (
                            (AgentTelemetry.parent_span_id.is_(None))
                            & (AgentTelemetry.operation_name == "invoke_agent")
                            & ((func.coalesce(AgentTelemetry.input_tokens, 0) + func.coalesce(AgentTelemetry.output_tokens, 0)) > 0),
                            func.coalesce(AgentTelemetry.output_tokens, 0),
                        ),
                        else_=0,
                    )
                ).label("root_out"),
                func.sum(
                    case(
                        (
                            (AgentTelemetry.parent_span_id.is_(None))
                            & (AgentTelemetry.operation_name == "invoke_agent")
                            & ((func.coalesce(AgentTelemetry.input_tokens, 0) + func.coalesce(AgentTelemetry.output_tokens, 0)) > 0),
                            func.coalesce(AgentTelemetry.estimated_cost_usd, 0.0),
                        ),
                        else_=0.0,
                    )
                ).label("root_cost"),
                func.sum(
                    case(
                        (
                            (AgentTelemetry.parent_span_id.isnot(None))
                            & ((func.coalesce(AgentTelemetry.input_tokens, 0) + func.coalesce(AgentTelemetry.output_tokens, 0)) > 0),
                            1,
                        ),
                        else_=0,
                    )
                ).label("child_cnt"),
                func.sum(
                    case(
                        (
                            (AgentTelemetry.parent_span_id.isnot(None))
                            & ((func.coalesce(AgentTelemetry.input_tokens, 0) + func.coalesce(AgentTelemetry.output_tokens, 0)) > 0),
                            func.coalesce(AgentTelemetry.input_tokens, 0),
                        ),
                        else_=0,
                    )
                ).label("child_in"),
                func.sum(
                    case(
                        (
                            (AgentTelemetry.parent_span_id.isnot(None))
                            & ((func.coalesce(AgentTelemetry.input_tokens, 0) + func.coalesce(AgentTelemetry.output_tokens, 0)) > 0),
                            func.coalesce(AgentTelemetry.output_tokens, 0),
                        ),
                        else_=0,
                    )
                ).label("child_out"),
                func.sum(
                    case(
                        (
                            (AgentTelemetry.parent_span_id.isnot(None))
                            & ((func.coalesce(AgentTelemetry.input_tokens, 0) + func.coalesce(AgentTelemetry.output_tokens, 0)) > 0),
                            func.coalesce(AgentTelemetry.estimated_cost_usd, 0.0),
                        ),
                        else_=0.0,
                    )
                ).label("child_cost"),
                func.sum(func.coalesce(AgentTelemetry.input_tokens, 0)).label("all_in"),
                func.sum(func.coalesce(AgentTelemetry.output_tokens, 0)).label("all_out"),
                func.sum(func.coalesce(AgentTelemetry.estimated_cost_usd, 0.0)).label("all_cost"),
            )
        if cutoff is not None:
            agent_trace_q = agent_trace_q.filter(AgentTelemetry.timestamp_start >= cutoff)
        agent_trace_rows = agent_trace_q.group_by(agent_label_expr, AgentTelemetry.trace_id).all()
        agent_stats: Dict[str, Dict[str, Any]] = {}
        for r in agent_trace_rows:
            label = str(r.agent_label or "unassigned")
            if label not in agent_stats:
                agent_stats[label] = {
                    "agent_name": label,
                    "spans": 0,
                    "input_tokens": 0,
                    "output_tokens": 0,
                    "cost_usd": 0.0,
                    "anomalies": 0,
                    "guardrails": 0,
                }
            st = agent_stats[label]
            st["spans"] += int(r.span_count or 0)
            st["anomalies"] += int(r.anomaly_count or 0)
            st["guardrails"] += int(r.guardrail_count or 0)
            t_in, t_out, t_cost = _resolve_trace_rollup(
                int(r.root_cnt or 0),
                int(r.root_in or 0),
                int(r.root_out or 0),
                float(r.root_cost or 0.0),
                int(r.child_cnt or 0),
                int(r.child_in or 0),
                int(r.child_out or 0),
                float(r.child_cost or 0.0),
                int(r.all_in or 0),
                int(r.all_out or 0),
                float(r.all_cost or 0.0),
            )
            st["input_tokens"] += t_in
            st["output_tokens"] += t_out
            st["cost_usd"] = round(st["cost_usd"] + t_cost, 6)

        self_dogfood_rows = (
            db.query(AIRegistry.system_id, AIRegistry.workload_key)
            .filter(AIRegistry.discovery_source == "self_dogfood")
            .all()
        )
        self_dogfood_ids = {r.system_id for r in self_dogfood_rows if r.system_id}
        self_dogfood_wkeys = {r.workload_key for r in self_dogfood_rows if r.workload_key}
        trace_rollup_rows = _query_trace_rollups(db, window_days=effective_window)
        audit_performance = _build_audit_performance(
            db, trace_rollup_rows, self_dogfood_ids, self_dogfood_wkeys
        )
        finops_cov, _per_sys, total_tokens, _cost = _compute_finops_and_pricing_coverage(
            trace_rollup_rows, [], self_dogfood_ids, self_dogfood_wkeys
        )

        tps_q = db.query(
            func.avg(
                case(
                    (AgentTelemetry.tokens_per_second > 0, AgentTelemetry.tokens_per_second),
                    else_=None,
                )
            )
        )
        if cutoff is not None:
            tps_q = tps_q.filter(AgentTelemetry.timestamp_start >= cutoff)
        avg_tps_raw = tps_q.scalar()
        avg_tps = round(float(avg_tps_raw), 1) if avg_tps_raw is not None else None

        bind = db.get_bind()
        dialect_name = bind.dialect.name if bind is not None else ""
        if dialect_name == "postgresql":
            pg_ttft_q = db.query(func.avg(AgentTelemetry.ttft_ms)).filter(
                AgentTelemetry.ttft_ms > 0,
                func.coalesce(
                    AgentTelemetry.attributes_json["truvanai.ttft_estimated"].as_boolean(),
                    False,
                ).is_(False),
            )
            if cutoff is not None:
                pg_ttft_q = pg_ttft_q.filter(AgentTelemetry.timestamp_start >= cutoff)
            avg_ttft_raw = pg_ttft_q.scalar()
            avg_measured_ttft_ms = (
                round(float(avg_ttft_raw), 1) if avg_ttft_raw is not None else None
            )
        else:
            ttft_q = db.query(AgentTelemetry.ttft_ms, AgentTelemetry.attributes_json).filter(
                AgentTelemetry.ttft_ms > 0
            )
            if cutoff is not None:
                ttft_q = ttft_q.filter(AgentTelemetry.timestamp_start >= cutoff)
            ttft_sum = 0.0
            ttft_count = 0
            for ttft_val, attrs_val in ttft_q.yield_per(500):
                attrs_dict = attrs_val if isinstance(attrs_val, dict) else {}
                if not bool(attrs_dict.get("truvanai.ttft_estimated", False)):
                    ttft_sum += float(ttft_val)
                    ttft_count += 1
            avg_measured_ttft_ms = (
                round(ttft_sum / ttft_count, 1) if ttft_count else None
            )

        summary = {
            "total_traces": len(trace_rollup_rows),
            "total_spans": sum(int(r.span_count or 0) for r in trace_rollup_rows),
            "total_tokens": total_tokens,
            "total_cost_usd": round(
                float(finops_cov["observed_total_cost_usd"])
                + float(finops_cov["platform_self_dogfood_cost_usd"]),
                6,
            ),
            "anomalies": sum(int(r.anomaly_count or 0) for r in trace_rollup_rows),
            "guardrails": sum(int(st["guardrails"]) for st in agent_stats.values()),
            "avg_measured_ttft_ms": avg_measured_ttft_ms,
            "avg_tps": avg_tps,
        }

        return {
            "summary": summary,
            "anomaly_breakdown": [
                {"anomaly_type": k, "count": int(v)}
                for k, v in sorted(anomaly_rows, key=lambda x: x[1], reverse=True)
            ],
            "tool_frequency": [
                {"tool_name": k, "invocations": int(v)}
                for k, v in sorted(tool_rows, key=lambda x: x[1], reverse=True)
            ],
            "agent_breakdown": sorted(agent_stats.values(), key=lambda x: x["cost_usd"], reverse=True),
            "audit_performance": audit_performance,
            "pricing_coverage": {
                "priced_tokens": finops_cov["priced_tokens"],
                "unpriced_tokens": finops_cov["unpriced_tokens"],
                "pricing_coverage_pct": finops_cov["pricing_coverage_pct"],
                "pricing_catalog_version": finops_cov["pricing_catalog_version"],
            },
        }

    @app.get("/api/recommendations", dependencies=[Depends(require_viewer)])
    def model_recommendations(db: Session = Depends(_db_dep)) -> Dict[str, Any]:
        rows = (
            db.query(AIRegistry)
            .options(
                load_only(
                    AIRegistry.system_id,
                    AIRegistry.workload_key,
                    AIRegistry.name,
                    AIRegistry.business_unit,
                    AIRegistry.is_agent,
                    AIRegistry.risk_tier,
                    AIRegistry.risk_tier_confirmed,
                    AIRegistry.current_model,
                    AIRegistry.recommended_model,
                    AIRegistry.estimated_cost_savings_pct,
                    AIRegistry.task_complexity_tier,
                    AIRegistry.recommendation_rationale,
                    AIRegistry.classification_source,
                    AIRegistry.discovery_source,
                    AIRegistry.lifecycle_status,
                )
            )
            .order_by(AIRegistry.estimated_cost_savings_pct.desc(), AIRegistry.name.asc())
            .all()
        )
        active_discovered = [
            r
            for r in rows
            if r.discovery_source != "self_dogfood" and r.lifecycle_status != "missing_in_aws"
        ]
        self_dogfood_ids = {r.system_id for r in rows if r.discovery_source == "self_dogfood"}
        self_dogfood_wkeys = {
            r.workload_key for r in rows if r.discovery_source == "self_dogfood" and r.workload_key
        }
        cfg = settings_override or get_settings()
        trace_rollup_rows = _query_trace_rollups(db, window_days=cfg.truvanai_telemetry_window_days)
        finops, per_system_tel, _toks, _cost = _compute_finops_and_pricing_coverage(
            trace_rollup_rows, active_discovered, self_dogfood_ids, self_dogfood_wkeys
        )

        items = []
        for r in active_discovered:
            savings_pct = float(r.estimated_cost_savings_pct or 0.0)
            slot = per_system_tel.get(r.system_id) or {"trace_count": 0, "cost_usd": 0.0}
            obs_traces = int(slot["trace_count"])
            obs_cost = round(float(slot["cost_usd"]), 6)
            obs_cost_per_1k = (
                round((obs_cost / obs_traces) * 1000.0, 4) if obs_traces > 0 else None
            )
            obs_savings = round(obs_cost * (savings_pct / 100.0), 6) if obs_cost > 0.0 else 0.0
            obs_savings_per_1k = (
                round((obs_savings / obs_traces) * 1000.0, 4) if obs_traces > 0 else None
            )
            cur_status = lookup_model_pricing(r.current_model or "").pricing_status
            rec_status = lookup_model_pricing(r.recommended_model or "").pricing_status
            items.append(
                {
                    "system_id": r.system_id,
                    "workload_key": r.workload_key,
                    "name": r.name,
                    "business_unit": r.business_unit,
                    "is_agent": r.is_agent,
                    "risk_tier": r.risk_tier_confirmed or r.risk_tier,
                    "current_model": r.current_model,
                    "recommended_model": r.recommended_model,
                    "estimated_cost_savings_pct": savings_pct,
                    "task_complexity_tier": r.task_complexity_tier,
                    "recommendation_rationale": r.recommendation_rationale,
                    "classification_source": r.classification_source,
                    "observed_trace_count": obs_traces,
                    "observed_cost_usd": obs_cost,
                    "observed_cost_per_1k_invocations_usd": obs_cost_per_1k,
                    "observed_savings_on_recorded_spend_usd": obs_savings,
                    "observed_savings_per_1k_invocations_usd": obs_savings_per_1k,
                    "current_model_pricing_status": cur_status,
                    "recommended_model_pricing_status": rec_status,
                }
            )
        optimization_targets = [i for i in items if i["estimated_cost_savings_pct"] > 0]
        return {
            "total_systems": len(items),
            "optimizable_systems": len(optimization_targets),
            "avg_savings_pct": round(
                sum(i["estimated_cost_savings_pct"] for i in items) / len(items), 1
            )
            if items
            else 0.0,
            "finops": finops,
            "items": items,
        }

    @app.get("/api/events/recent", dependencies=[Depends(require_viewer)])
    def list_recent_events(
        limit: int = Query(default=30, ge=1, le=200),
        db: Session = Depends(_db_dep),
    ) -> List[Dict[str, Any]]:
        rows = (
            db.query(AWSGovernanceEvent)
            .order_by(AWSGovernanceEvent.event_time.desc())
            .limit(limit)
            .all()
        )
        return [
            GovernanceEventOut(
                event_id=r.event_id,
                event_time=r.event_time,
                event_source=r.event_source or "",
                event_name=r.event_name or "",
                aws_region=r.aws_region or "",
                actor_arn=r.actor_arn or "",
                resource_key=r.resource_key or "",
                action_taken=r.action_taken or "",
                status=r.status or "processed",
                trace_id=r.trace_id or "",
            ).model_dump()
            for r in rows
        ]

    async def _guard_eventbridge(request: Request) -> None:
        cfg = settings_override or get_settings()
        expected = cfg.effective_eventbridge_secret
        if cfg.is_production and not expected:
            raise HTTPException(status_code=401, detail="Unauthorized")
        provided = _extract_auth_token(request, "x-truvanai-eventbridge-secret")
        _verify_shared_secret(provided, expected)
        content_len = request.headers.get("content-length")
        if content_len is not None:
            try:
                if int(content_len) > MAX_EVENTBRIDGE_BYTES:
                    raise HTTPException(
                        status_code=413,
                        detail="EventBridge payload exceeds 256 KiB limit.",
                    )
            except ValueError:
                pass
        chunks: List[bytes] = []
        total = 0
        async for chunk in request.stream():
            total += len(chunk)
            if total > MAX_EVENTBRIDGE_BYTES:
                raise HTTPException(
                    status_code=413,
                    detail="EventBridge payload exceeds 256 KiB limit.",
                )
            chunks.append(chunk)
        request._body = b"".join(chunks)

    @app.post("/api/events/aws-eventbridge", dependencies=[Depends(_guard_eventbridge)])
    def ingest_eventbridge_event(request: Request) -> Dict[str, Any]:
        cfg = settings_override or get_settings()
        factory = _get_session_factory()
        try:
            raw_bytes = getattr(request, "_body", b"")
            payload = EventBridgeEnvelopeIn.model_validate_json(raw_bytes)
        except Exception as exc:
            logger.warning("Invalid EventBridge payload: %s", exc)
            raise HTTPException(status_code=422, detail="Invalid EventBridge payload") from exc
        tracer, provider = _get_app_tracer("truvanai-eventbridge", factory)
        try:
            return process_eventbridge_event(
                envelope=payload.model_dump(by_alias=True),
                session_factory=factory,
                settings=cfg,
                tracer=tracer,
            )
        except HTTPException:
            raise
        except (ClientError, BotoCoreError) as exc:
            logger.exception("AWS EventBridge request failed")
            raise HTTPException(
                status_code=502,
                detail="AWS EventBridge request failed. Check server logs for details.",
            ) from exc
        except Exception as exc:
            logger.exception("EventBridge trigger execution failed")
            raise HTTPException(
                status_code=500,
                detail="EventBridge trigger failed. Check server logs for details.",
            ) from exc
        finally:
            try:
                provider.force_flush()
            except Exception as flush_exc:
                logger.debug("EventBridge tracer flush skipped: %s", flush_exc)

    @app.post("/api/actions/seed-aws", dependencies=[Depends(require_admin)])
    def trigger_seed_aws() -> Dict[str, Any]:
        cfg = settings_override or get_settings()
        if not cfg.effective_allow_seed:
            raise HTTPException(
                status_code=403,
                detail="AWS seeding is disabled (TRUVANAI_ALLOW_SEED=false).",
            )
        try:
            return seed_aws_estate(cfg)
        except (ClientError, BotoCoreError) as exc:
            logger.exception("AWS seed request failed")
            raise HTTPException(
                status_code=502,
                detail="AWS seed request failed. Check server logs for details.",
            ) from exc
        except Exception as exc:
            logger.exception("AWS seed execution failed")
            raise HTTPException(
                status_code=500,
                detail="AWS seed execution failed. Check server logs for details.",
            ) from exc

    def _get_app_tracer(service_name: str, factory: sessionmaker[Session] | Callable[[], Session]) -> Tuple[Any, Any]:
        with tracer_lock:
            if service_name not in tracer_cache:
                tracer_cache[service_name] = create_tracer(service_name, factory)
            return tracer_cache[service_name]

    def _job_to_dict(row: BackgroundJob) -> Dict[str, Any]:
        return {
            "job_id": row.job_id,
            "job_type": row.job_type,
            "status": row.status,
            "created_at": row.created_at.isoformat() if row.created_at else "",
            "started_at": row.started_at.isoformat() if row.started_at else None,
            "finished_at": row.finished_at.isoformat() if row.finished_at else None,
            "result": row.result_json,
            "error": row.error,
        }

    def _enqueue_job(
        job_type: str,
        fn: Callable[[], Dict[str, Any]],
        provider: Any,
        factory: sessionmaker[Session] | Callable[[], Session],
    ) -> JSONResponse:
        with job_enqueue_lock:
            with factory() as db:
                existing = (
                    db.query(BackgroundJob)
                    .filter(
                        BackgroundJob.job_type == job_type,
                        BackgroundJob.status.in_(("queued", "running")),
                    )
                    .order_by(BackgroundJob.created_at.desc())
                    .first()
                )
                if existing is not None:
                    return JSONResponse(
                        status_code=202,
                        content={
                            "job_id": existing.job_id,
                            "job_type": existing.job_type,
                            "status": existing.status,
                            "created_at": existing.created_at.isoformat() if existing.created_at else "",
                            "deduplicated": True,
                        },
                    )
                job_id = str(uuid.uuid4())
                created_at = datetime.now(timezone.utc)
                db.add(
                    BackgroundJob(
                        job_id=job_id,
                        job_type=job_type,
                        status="queued",
                        created_at=created_at,
                    )
                )
                db.commit()

        def _worker() -> None:
            try:
                with factory() as db:
                    row = db.query(BackgroundJob).filter(BackgroundJob.job_id == job_id).first()
                    if row is not None:
                        row.status = "running"
                        row.started_at = datetime.now(timezone.utc)
                        db.commit()
            except Exception as exc:
                logger.debug("Failed to mark job %s running: %s", job_id, exc)

            try:
                res = fn()
                try:
                    provider.force_flush(timeout_millis=5000)
                except Exception as flush_exc:
                    logger.debug("force_flush error after %s job: %s", job_type, flush_exc)
                with factory() as db:
                    row = db.query(BackgroundJob).filter(BackgroundJob.job_id == job_id).first()
                    if row is not None:
                        row.status = "completed"
                        row.finished_at = datetime.now(timezone.utc)
                        row.result_json = res
                        db.commit()
            except Exception:
                logger.exception("Background %s job %s failed", job_type, job_id)
                try:
                    with factory() as db:
                        row = db.query(BackgroundJob).filter(BackgroundJob.job_id == job_id).first()
                        if row is not None:
                            row.status = "failed"
                            row.finished_at = datetime.now(timezone.utc)
                            row.error = (
                                f"{job_type.capitalize()} job failed. Check server logs for details."
                            )
                            db.commit()
                except Exception as db_exc:
                    logger.debug("Failed to persist failed status for job %s: %s", job_id, db_exc)

        executor.submit(_worker)
        return JSONResponse(
            status_code=202,
            content={
                "job_id": job_id,
                "job_type": job_type,
                "status": "queued",
                "created_at": created_at.isoformat(),
            },
        )

    @app.get("/api/jobs/{job_id}", dependencies=[Depends(require_job_viewer)], response_model=JobStatusOut)
    def get_job_status(job_id: str, db: Session = Depends(_db_dep)) -> Dict[str, Any]:
        row = db.query(BackgroundJob).filter(BackgroundJob.job_id == job_id).first()
        if row is None:
            raise HTTPException(status_code=404, detail="Job not found")
        return _job_to_dict(row)

    @app.post("/api/actions/crawl", dependencies=[Depends(require_operator)])
    def trigger_crawl(
        force_reclassify: bool = Query(default=False),
        async_mode: bool = Query(default=False, alias="async"),
    ) -> Any:
        cfg = settings_override or get_settings()
        factory = _get_session_factory()
        tracer, provider = _get_app_tracer("truvanai-crawler", factory)
        if async_mode:
            return _enqueue_job(
                "crawl",
                lambda: run_crawler_agent(
                    session_factory=factory,
                    settings=cfg,
                    tracer=tracer,
                    force_reclassify=force_reclassify,
                ),
                provider,
                factory,
            )
        try:
            res = run_crawler_agent(
                session_factory=factory,
                settings=cfg,
                tracer=tracer,
                force_reclassify=force_reclassify,
            )
            provider.force_flush(timeout_millis=5000)
            return res
        except (ClientError, BotoCoreError) as exc:
            logger.exception("AWS crawler request failed")
            raise HTTPException(
                status_code=502,
                detail="AWS crawler request failed. Check server logs for details.",
            ) from exc
        except HTTPException:
            raise
        except Exception as exc:
            logger.exception("Crawler execution failed")
            raise HTTPException(
                status_code=500,
                detail="Crawler execution failed. Check server logs for details.",
            ) from exc

    @app.post("/api/actions/observe", dependencies=[Depends(require_operator)])
    def trigger_observe(
        force_resummarize: bool = Query(default=False),
        async_mode: bool = Query(default=False, alias="async"),
    ) -> Any:
        cfg = settings_override or get_settings()
        factory = _get_session_factory()
        tracer, provider = _get_app_tracer("truvanai-observer", factory)
        if async_mode:
            return _enqueue_job(
                "observe",
                lambda: run_observability_agent(
                    session_factory=factory,
                    settings=cfg,
                    tracer=tracer,
                    force_resummarize=force_resummarize,
                ),
                provider,
                factory,
            )
        try:
            res = run_observability_agent(
                session_factory=factory,
                settings=cfg,
                tracer=tracer,
                force_resummarize=force_resummarize,
            )
            provider.force_flush(timeout_millis=5000)
            return res
        except (ClientError, BotoCoreError) as exc:
            logger.exception("AWS observer request failed")
            raise HTTPException(
                status_code=502,
                detail="AWS observer request failed. Check server logs for details.",
            ) from exc
        except HTTPException:
            raise
        except Exception as exc:
            logger.exception("Observer execution failed")
            raise HTTPException(
                status_code=500,
                detail="Observer execution failed. Check server logs for details.",
            ) from exc

    return app


app = create_app()
