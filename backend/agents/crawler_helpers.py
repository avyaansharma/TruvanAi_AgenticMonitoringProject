"""Pure helper functions, DB upserts, telemetry aggregation, and live AWS probes for TruvanAI Crawler."""

from __future__ import annotations

from collections import defaultdict
from datetime import date, datetime, timedelta
import fnmatch
import hashlib
import io
import json
import logging
import re
import threading
from concurrent.futures import ThreadPoolExecutor
from typing import Any, Dict, List, Tuple
import uuid
import zipfile

import boto3
import urllib3
from botocore.config import Config as BotoConfig
from botocore.exceptions import ClientError
from opentelemetry.trace import SpanKind
from sqlalchemy import case, func
from sqlalchemy.orm import Session

from backend.agents.behavioral_analyzer import (
    DEFAULT_BEDROCK_LOG_GROUP,
    DEFAULT_DNS_LOG_GROUP,
    analyze_behavioral_telemetry,
)
from backend.agents.classifier import (
    CLASSIFIER_VERSION,
    build_iso42001_controls_matrix,
    compute_evidence_hash,
    compute_iso42001_audit,
    compute_telemetry_fingerprint,
)
from backend.aws.session import build_boto_session
from backend.config import Settings
from backend.db.models import AIRegistry, AgentTelemetry
from backend.telemetry.pricing import load_pricing_catalog

logger = logging.getLogger(__name__)

_LAMBDA_AI_ENV_KEY_PREFIXES = (
    "BEDROCK_",
    "OPENAI_",
    "ANTHROPIC_",
    "GEMINI_",
    "GOOGLE_API_KEY",
    "LANGCHAIN_",
    "LANGSMITH_",
    "MCP_",
    "PINECONE_",
    "VECTOR_",
    "SAGEMAKER_",
    "MODEL_NAME",
    "LLM_",
    "AI_MODEL",
    "HF_TOKEN",
    "HUGGINGFACE_",
    "COHERE_",
    "MISTRAL_",
    "GROQ_",
    "AZURE_OPENAI_",
    "TOGETHER_",
    "PERPLEXITY_",
    "VLLM_",
    "OLLAMA_",
)
_LAMBDA_AI_KEYWORDS = (
    "bedrock",
    "langchain",
    "langgraph",
    "strands",
    "autogen",
    "crewai",
    "agent",
    "llm",
    "rag",
    "sagemaker",
    "gemini",
    "openai",
    "anthropic",
)
_LAMBDA_AGENT_MARKER_TOKENS = (
    "agent",
    "langgraph",
    "strands",
    "crewai",
    "autogen",
    "mcp",
)

_POOL_CONFIG = BotoConfig(max_pool_connections=32, retries={"max_attempts": 3, "mode": "standard"})

_AI_IAM_ACTION_PREFIXES = (
    "bedrock:invokemodel",
    "bedrock:converse",
    "bedrock:invokeagent",
    "bedrock:*",
    "sagemaker:invokeendpoint",
    "bedrock-agentcore:",
    "comprehend:",
    "rekognition:",
    "textract:",
    "translate:",
    "polly:",
    "transcribe:",
    "lex:",
    "kendra:",
)
_LLM_EGRESS_DOMAINS = (
    "api.openai.com",
    "api.anthropic.com",
    "generativelanguage.googleapis.com",
    "api.cohere.ai",
    "api.mistral.ai",
    "api.groq.com",
    "api.together.xyz",
    "api.perplexity.ai",
)
_ECS_AI_IMAGE_KEYWORDS = (
    "vllm",
    "ollama",
    "litellm",
    "langchain",
    "openai",
    "anthropic",
    "bedrock",
    "sagemaker",
    "huggingface",
    "triton",
)
_WILD_LOG_AI_PATTERNS = (
    "bedrock:invokemodel",
    "bedrock:converse",
    "openai.chat.completions",
    "anthropic.messages",
    "langchain",
    "generativelanguage.googleapis.com",
)


def _compute_s3_warm_hash(
    etag_pairs: List[Tuple[str, str]],
    ssm_slot: Dict[str, Any] | None,
    observed_telemetry: Dict[str, Any] | None,
    cfg: Settings,
) -> str:
    """Compute SHA-256 fingerprint of S3 ETags + SSM config/versions + coarse telemetry for warm-crawl S3 skip.

    Returns empty string if any S3 object lacks an ETag (e.g., minimal test fakes), forcing normal GetObject.
    """
    if not etag_pairs or any(not etag for _, etag in etag_pairs):
        return ""
    slot = ssm_slot or {}
    payload = {
        "classifier_version": CLASSIFIER_VERSION,
        "pricing_catalog_version": load_pricing_catalog().get("catalog_version", ""),
        "configured_model": (cfg.gemini_model or "").strip(),
        "s3_etags": sorted((k, str(e).strip('"')) for k, e in etag_pairs),
        "ssm_config": slot.get("ssm_config") or {},
        "ssm_governance": slot.get("ssm_governance") or {},
        "ssm_versions": slot.get("ssm_versions") or {},
        "telemetry_fingerprint": compute_telemetry_fingerprint(observed_telemetry),
    }
    encoded = json.dumps(payload, sort_keys=True, default=str).encode("utf-8")
    return hashlib.sha256(encoded).hexdigest()


def _parse_date(val: Any) -> date | None:
    if not val:
        return None
    if isinstance(val, date) and not isinstance(val, datetime):
        return val
    try:
        return date.fromisoformat(str(val)[:10])
    except Exception as exc:
        logger.debug(
            "Unable to parse ISO date %r: %s",
            val,
            exc,
            extra={"stage": "parse_date", "resource": str(val)},
        )
        return None


def _read_s3_json(s3_client: Any, bucket: str, key: str) -> Any:
    resp = s3_client.get_object(Bucket=bucket, Key=key)
    return json.loads(resp["Body"].read().decode("utf-8"))


def _build_aws_clients(
    cfg: Settings,
    region: str,
    boto_session: boto3.Session | None,
) -> Dict[str, Any]:
    """Pre-construct AWS clients once on the main thread with a 20-connection HTTP pool.

    Creating boto3 clients on a single thread avoids botocore's non-thread-safe loader while
    allowing worker threads to reuse persistent TLS/HTTP keep-alive connections safely.
    """
    sess = boto_session or build_boto_session(cfg)
    clients: Dict[str, Any] = {}
    for svc in ("sts", "s3", "ssm", "logs", "bedrock-agent", "bedrock", "sagemaker", "lambda"):
        if boto_session is not None:
            clients[svc] = sess.client(svc, region_name=region)
        else:
            clients[svc] = sess.client(svc, region_name=region, config=_POOL_CONFIG)
    for opt_svc in ("iam", "ecs", "stepfunctions", "apigateway", "apigatewayv2", "cloudtrail", "bedrock-agentcore-control"):
        try:
            if boto_session is not None:
                clients[opt_svc] = sess.client(opt_svc, region_name=region)
            else:
                clients[opt_svc] = sess.client(opt_svc, region_name=region, config=_POOL_CONFIG)
        except Exception as exc:
            logger.warning(
                "Optional AWS client '%s' initialization failed: %s",
                opt_svc,
                exc,
                extra={"stage": "client_init", "resource": opt_svc},
            )
            clients[opt_svc] = None
    return clients


def _extract_tools_from_evidence(ev: Dict[str, Any]) -> List[str]:
    manifest = ev.get("manifest", {}) or {}
    raw_tools = manifest.get("tools_connected")
    if isinstance(raw_tools, str):
        tools = [t.strip() for t in raw_tools.split(",") if t.strip()]
    elif isinstance(raw_tools, list):
        tools = [str(t).strip() for t in raw_tools if str(t).strip()]
    else:
        tools = []
    if tools:
        return tools
    openapi = ev.get("tools_openapi")
    if isinstance(openapi, dict):
        paths = openapi.get("paths", {}) or {}
        extracted: List[str] = []
        for path, methods in paths.items():
            if isinstance(methods, dict):
                for meta in methods.values():
                    if isinstance(meta, dict) and meta.get("operationId"):
                        extracted.append(str(meta["operationId"]))
                        break
                else:
                    extracted.append(str(path))
            else:
                extracted.append(str(path))
        return extracted
    return []


def _detect_ssm_config_drift(
    manifest: Dict[str, Any], ssm_config: Dict[str, Any] | None
) -> Tuple[bool, str]:
    """Compare live AWS SSM runtime parameter config against the S3 manifest to detect drift."""
    if not ssm_config or not isinstance(ssm_config, dict):
        return False, ""

    mismatches: List[str] = []
    ssm_model = str(ssm_config.get("current_model", "")).strip()
    man_model = str(manifest.get("current_model", "")).strip()
    if ssm_model and man_model and ssm_model.lower() != man_model.lower():
        mismatches.append(f"current_model (SSM='{ssm_model}' vs S3='{man_model}')")

    if "monitoring_enabled" in ssm_config and "monitoring_enabled" in manifest:
        if bool(ssm_config["monitoring_enabled"]) != bool(manifest["monitoring_enabled"]):
            mismatches.append(
                f"monitoring_enabled (SSM={bool(ssm_config['monitoring_enabled'])} vs S3={bool(manifest['monitoring_enabled'])})"
            )

    ssm_iam = str(ssm_config.get("iam_permission_scope", "")).strip().lower()
    man_iam = str(manifest.get("iam_permission_scope", "")).strip().lower()
    if ssm_iam and man_iam and ssm_iam != man_iam:
        mismatches.append(f"iam_permission_scope (SSM='{ssm_iam}' vs S3='{man_iam}')")

    if not mismatches:
        return False, ""

    note = str(ssm_config.get("drift_note", "")).strip()
    details = "SSM runtime parameter differs from S3 manifest: " + "; ".join(mismatches)
    if note:
        details = f"{details}. {note}"
    return True, details


def _slugify_key(raw: str) -> str:
    cleaned = re.sub(r"[^a-zA-Z0-9_-]+", "-", (raw or "").strip().lower()).strip("-")
    return cleaned[:80] or "shadow-ai"


def _extract_ai_actions_from_policy_doc(doc: Any) -> List[str]:
    if isinstance(doc, str):
        try:
            doc = json.loads(doc)
        except Exception as exc:
            logger.debug(
                "Skipping unparseable IAM policy JSON document: %s",
                exc,
                extra={"stage": "iam_policy_parse", "resource": "policy_document"},
            )
            return []
    if not isinstance(doc, dict):
        return []
    stmts = doc.get("Statement") or []
    if isinstance(stmts, dict):
        stmts = [stmts]

    deny_patterns: List[str] = []
    for st in stmts:
        if not isinstance(st, dict) or str(st.get("Effect", "")).lower() != "deny":
            continue
        res = st.get("Resource", "*")
        res_list = [res] if isinstance(res, str) else list(res or [])
        if any(str(r) == "*" or "*" in str(r) for r in res_list):
            d_actions = st.get("Action") or []
            if isinstance(d_actions, str):
                d_actions = [d_actions]
            deny_patterns.extend(str(a).lower() for a in d_actions)

    found: List[str] = []
    for st in stmts:
        if not isinstance(st, dict) or str(st.get("Effect", "")).lower() != "allow":
            continue
        actions = st.get("Action") or []
        if isinstance(actions, str):
            actions = [actions]
        for act in actions:
            act_l = str(act).lower()
            if act_l == "*":
                continue
            if any(fnmatch.fnmatch(act_l, dp) or fnmatch.fnmatch(dp, act_l) for dp in deny_patterns):
                continue
            if any(
                act_l.startswith(pref) or pref.startswith(act_l.rstrip("*"))
                for pref in _AI_IAM_ACTION_PREFIXES
            ):
                found.append(str(act))
    return sorted(set(found))


def _inspect_lambda_for_ai(
    fn: Dict[str, Any], ai_role_actions: Dict[str, List[str]] | None = None
) -> Tuple[bool, List[str]]:
    """Inspect Lambda metadata safely (ENV KEY NAMES ONLY — never reads or logs values) + IAM role correlation."""
    markers: List[str] = []

    # Safe: inspect ONLY environment variable key names, NEVER values!
    env_vars = (fn.get("Environment") or {}).get("Variables") or {}
    for key_name in env_vars.keys():
        upper_k = str(key_name).upper()
        if any(upper_k.startswith(pref) or upper_k == pref for pref in _LAMBDA_AI_ENV_KEY_PREFIXES):
            markers.append(f"env_key:{upper_k}")

    for layer in fn.get("Layers") or []:
        arn = str(layer.get("Arn", "")).lower()
        for kw in _LAMBDA_AI_KEYWORDS:
            if kw in arn:
                markers.append(f"layer:{kw}")
                break

    role_arn = str(fn.get("Role") or "")
    if ai_role_actions and role_arn in ai_role_actions:
        for act in ai_role_actions[role_arn][:3]:
            markers.append(f"iam_role:{act}")

    return bool(markers), sorted(set(markers))


_LAYER_AI_PACKAGES = (
    "openai/",
    "langchain/",
    "langgraph/",
    "anthropic/",
    "google/genai/",
    "crewai/",
    "autogen/",
    "vllm/",
    "litellm/",
    "bedrock",
)

_CODE_AI_SIGNALS = (
    "bedrock-runtime",
    "bedrock-agent-runtime",
    "sagemaker-runtime",
    "from openai",
    "import openai",
    "from anthropic",
    "import anthropic",
    "langchain",
    "langgraph",
    "google.genai",
    "litellm",
)


_ZIP_HTTP_POOL = urllib3.PoolManager(num_pools=8, maxsize=20)


def _download_zip_bytes(url: str, timeout: float = 5.0) -> bytes:
    resp = _ZIP_HTTP_POOL.request("GET", url, timeout=timeout, preload_content=True)
    if resp.status >= 400:
        raise RuntimeError(f"HTTP {resp.status} downloading Lambda package")
    return resp.data


# Process-lifetime caches. Lambda layer versions are immutable (keyed by version ARN) and a
# function's package is immutable for a given CodeSha256, so results can be reused across crawls
# and deduplicated across identical deployment packages. Failed/transient fetches are never cached.
_LAMBDA_CODE_CACHE: Dict[str, List[str]] = {}
_LAMBDA_LAYER_CACHE: Dict[str, List[str]] = {}
_LAMBDA_CACHE_LOCK = threading.Lock()


def clear_lambda_inspection_caches() -> None:
    """Reset in-process Lambda code/layer inspection caches (used by tests)."""
    with _LAMBDA_CACHE_LOCK:
        _LAMBDA_CODE_CACHE.clear()
        _LAMBDA_LAYER_CACHE.clear()


def _inspect_lambda_layer_zip(lam: Any, layer_arn: str) -> List[str]:
    """Download a Lambda layer zip (<=5MB) and scan entry paths for AI SDK packages.

    Cached per layer-version ARN (immutable); errors return [] without caching.
    """
    if not hasattr(lam, "get_layer_version_by_arn"):
        return []
    with _LAMBDA_CACHE_LOCK:
        if layer_arn in _LAMBDA_LAYER_CACHE:
            return list(_LAMBDA_LAYER_CACHE[layer_arn])
    try:
        resp = lam.get_layer_version_by_arn(Arn=layer_arn)
        content = resp.get("Content") or {}
        found: List[str] = []
        loc = content.get("Location")
        if int(content.get("CodeSize") or 0) <= 5_000_000 and loc:
            zbytes = _download_zip_bytes(str(loc))
            with zipfile.ZipFile(io.BytesIO(zbytes)) as zf:
                names = [n.lower() for n in zf.namelist()]
            for pkg in _LAYER_AI_PACKAGES:
                if any(pkg in n for n in names):
                    found.append(f"layer_pkg:{pkg.rstrip('/')}")
        result = sorted(set(found))
        with _LAMBDA_CACHE_LOCK:
            _LAMBDA_LAYER_CACHE[layer_arn] = result
        return list(result)
    except Exception as exc:
        logger.debug("Lambda layer zip inspection skipped for %s: %s", layer_arn, exc)
        return []


def _inspect_lambda_code_zip(lam: Any, fn_name: str, code_sha256: str = "") -> List[str]:
    """Download a small Lambda deployment package (<=512KB) and scan source files for AI SDK calls.

    When `code_sha256` is provided the result is cached on (fn_name, code_sha256), so unchanged
    functions are never re-downloaded on warm crawls. Errors return [] without caching.
    """
    if not hasattr(lam, "get_function"):
        return []
    cache_key = code_sha256 if code_sha256 else None
    if cache_key is not None:
        with _LAMBDA_CACHE_LOCK:
            if cache_key in _LAMBDA_CODE_CACHE:
                return list(_LAMBDA_CODE_CACHE[cache_key])
    try:
        resp = lam.get_function(FunctionName=fn_name)
        cfg = resp.get("Configuration") or {}
        found: List[str] = []
        loc = (resp.get("Code") or {}).get("Location")
        if int(cfg.get("CodeSize") or 0) <= 512_000 and loc:
            zbytes = _download_zip_bytes(str(loc))
            total_read = 0
            with zipfile.ZipFile(io.BytesIO(zbytes)) as zf:
                for info in zf.infolist():
                    if info.file_size <= 0 or total_read >= 200_000:
                        continue
                    if not info.filename.lower().endswith((".py", ".js", ".ts", ".mjs")):
                        continue
                    raw = zf.read(info.filename)[: 200_000 - total_read]
                    total_read += len(raw)
                    text_l = raw.decode("utf-8", errors="ignore").lower()
                    for sig in _CODE_AI_SIGNALS:
                        if sig in text_l:
                            found.append(f"code:{sig}")
        result = sorted(set(found))
        if cache_key is not None:
            with _LAMBDA_CACHE_LOCK:
                _LAMBDA_CODE_CACHE[cache_key] = result
        return list(result)
    except Exception as exc:
        logger.debug("Lambda code zip inspection skipped for %s: %s", fn_name, exc)
        return []


def _asl_has_agent_loop(defn_str: str) -> bool:
    """Return True if an ASL Step Functions definition invokes an agent or has a Choice/state cycle."""
    if "bedrock:invokeagent" in defn_str.lower():
        return True
    try:
        asl = json.loads(defn_str)
    except Exception:
        return False
    states = asl.get("States") if isinstance(asl, dict) else None
    if not isinstance(states, dict):
        return False
    adj: Dict[str, List[str]] = {}
    for sname, sdef in states.items():
        if not isinstance(sdef, dict):
            continue
        targets: List[str] = []
        if sdef.get("Next"):
            targets.append(str(sdef["Next"]))
        if sdef.get("Default"):
            targets.append(str(sdef["Default"]))
        for ch in sdef.get("Choices") or []:
            if isinstance(ch, dict) and ch.get("Next"):
                targets.append(str(ch["Next"]))
        adj[sname] = targets

    # Cycle detection via DFS
    visiting: set[str] = set()
    visited: set[str] = set()

    def _has_cycle(node: str) -> bool:
        if node in visiting:
            return True
        if node in visited:
            return False
        visiting.add(node)
        for nxt in adj.get(node, []):
            if _has_cycle(nxt):
                return True
        visiting.remove(node)
        visited.add(node)
        return False

    return any(_has_cycle(s) for s in states)


def _upsert_ai_registry(db: Session, record_data: Dict[str, Any]) -> None:
    """Atomically upsert an AIRegistry row by workload_key, preserving system_id on conflict."""
    dialect_name = db.bind.dialect.name if db.bind is not None else "sqlite"
    if dialect_name == "postgresql":
        from sqlalchemy.dialects.postgresql import insert as dialect_insert
    else:
        from sqlalchemy.dialects.sqlite import insert as dialect_insert

    _PRESERVED_ON_CONFLICT = frozenset(
        {
            "system_id",
            "workload_key",
            "risk_tier_confirmed",
            "eu_ai_act_confirmed",
            "confirmed_by",
            "confirmed_at",
            "attestation_notes",
        }
    )
    update_cols = {k: v for k, v in record_data.items() if k not in _PRESERVED_ON_CONFLICT}
    stmt = dialect_insert(AIRegistry).values(**record_data).on_conflict_do_update(
        index_elements=["workload_key"],
        set_=update_cols,
    )
    db.execute(stmt)


def _ensure_self_dogfood_agents(
    db: Session,
    account_id: str,
    region: str,
    cfg: Settings,
    now_dt: datetime,
) -> Dict[str, str]:
    """Register TruvanAI's own governance agents in `ai_registry` and backfill orphan telemetry spans."""
    model_name = (cfg.gemini_model or "gemini-3.5-flash-lite").strip()
    specs = [
        {
            "workload_key": "truvanai-crawler-agent",
            "name": "TruvanAI-Crawler",
            "description": "TruvanAI autonomous AWS AI Discovery, Drift Detection, and ISO/IEC 42001 Governance Crawler Agent.",
            "intended_use": "Discover enterprise AI workloads across AWS S3, SSM, CloudWatch, Bedrock, SageMaker, and Lambda and audit ISO 42001 posture.",
            "tools_connected": [
                "aws_s3_discover",
                "aws_ssm_discover",
                "aws_cloudwatch_discover",
                "aws_live_probes",
                "postgres_registry_upsert",
            ],
            "data_sources": ["aws:s3", "aws:ssm", "aws:cloudwatch-logs", "aws:bedrock", "aws:sagemaker", "aws:lambda"],
        },
        {
            "workload_key": "truvanai-observer-agent",
            "name": "TruvanAI-Observer",
            "description": "TruvanAI OpenTelemetry GenAI Behavioral Observability, Anomaly Detection, and Root-Cause Summarizer Agent.",
            "intended_use": "Ingest OTel GenAI traces and CloudWatch events, flag loops/guardrails/token spikes, and generate executive remediation summaries.",
            "tools_connected": [
                "aws_s3_fetch_otel_traces",
                "aws_cloudwatch_fetch_events",
                "behavioral_anomaly_detector",
                "postgres_telemetry_upsert",
            ],
            "data_sources": ["aws:s3:otel_traces", "aws:cloudwatch-logs", "postgres:agent_telemetry"],
        },
    ]

    ids: Dict[str, str] = {}
    for sp in specs:
        wkey = sp["workload_key"]
        existing = db.query(AIRegistry).filter(AIRegistry.workload_key == wkey).first()
        sys_id = existing.system_id if existing else str(uuid.uuid4())
        manifest = {
            "workload_key": wkey,
            "name": sp["name"],
            "owner_email": "ai-governance-platform@truvanai.internal",
            "intended_use": sp["intended_use"],
            "risk_tier": "low",
            "eu_ai_act_category": "minimal_risk",
            "data_classification": "internal",
            "guardrails_configured": [
                "read-only-aws-discovery",
                "no-secret-env-value-logging",
                "otel-span-audit-trail",
            ],
            "impact_assessment_status": "approved",
            "pii_exposure": False,
            "human_oversight_mechanism": "Human governance engineers trigger crawls and review all registry & drift recommendations.",
            "monitoring_enabled": True,
            "data_sources": sp["data_sources"],
            "tools_connected": sp["tools_connected"],
            "iam_permission_scope": "read_only",
            "vendor_name": "Google Gemini API / Internal Platform",
        }
        indicators = {
            "has_tools_spec": True,
            "tool_count": len(sp["tools_connected"]),
            "has_session_memory": False,
            "has_multi_step_traces": True,
            "has_write_iam_scope": False,
            "uses_agent_runtime": True,
            "agent_signal_score": 5,
        }
        score, gaps = compute_iso42001_audit(manifest, indicators, model_card={"model": model_name})
        matrix = build_iso42001_controls_matrix(manifest, indicators, model_card={"model": model_name})
        ev_hash = compute_evidence_hash(
            {"manifest": manifest, "discovery_source": "self_dogfood"},
            indicators,
            cfg,
        )

        record_data = dict(
            system_id=sys_id,
            workload_key=wkey,
            name=sp["name"],
            description=sp["description"],
            business_unit="AI Governance Platform",
            owner_email=manifest["owner_email"],
            lifecycle_status="prod",
            environment="production",
            is_agent=True,
            ai_type="autonomous_agent",
            autonomy_level="human_on_loop",
            agent_indicators=indicators,
            classification_confidence=1.0,
            classification_rationale="Self-registered TruvanAI governance agent executing multi-step AWS discovery/observability tools with OTel GenAI tracing.",
            classification_source="self_dogfood",
            org_ai_role="provider",
            intended_use=sp["intended_use"],
            risk_tier="low",
            risk_tier_suggested="low",
            eu_ai_act_category="minimal_risk",
            data_classification="internal",
            guardrails_configured=manifest["guardrails_configured"],
            impact_assessment_status="approved",
            pii_exposure=False,
            human_oversight_mechanism=manifest["human_oversight_mechanism"],
            compliance_score=score,
            compliance_gaps=gaps,
            iso42001_controls_matrix=matrix,
            aws_account_id=account_id,
            aws_region=region,
            aws_service="truvanai-platform",
            aws_resource_arns=[],
            s3_artifact_uris=[],
            ssm_parameter_arn="",
            cloudwatch_log_group="",
            last_cloudwatch_event_at=None,
            config_drift_detected=False,
            drift_details="",
            current_model=model_name,
            model_provider="google",
            data_sources=sp["data_sources"],
            tools_connected=sp["tools_connected"],
            iam_permission_scope="read_only",
            vendor_name=manifest["vendor_name"],
            model_version="2.0.0",
            deployment_date=now_dt.date(),
            monitoring_enabled=True,
            last_discovered_at=now_dt,
            last_classified_at=now_dt,
            missing_since=None,
            evidence_hash=ev_hash,
            discovery_source="self_dogfood",
            next_review_due=now_dt.date() + timedelta(days=180),
            recommended_model=model_name,
            recommendation_rationale=f"Already running on cost-optimal {model_name} with micro-batched incremental caching.",
            estimated_cost_savings_pct=0.0,
            task_complexity_tier="moderate",
        )
        _upsert_ai_registry(db, record_data)
        ids[wkey] = sys_id

    db.flush()

    # Backfill legacy/orphan telemetry spans (system_id, workload_key, service_name, tokens_per_second)
    reg_map = {r.workload_key: r.system_id for r in db.query(AIRegistry.workload_key, AIRegistry.system_id).all()}
    all_legacy = (
        db.query(AgentTelemetry)
        .filter(
            (AgentTelemetry.system_id.is_(None))
            | (AgentTelemetry.workload_key == "")
            | (AgentTelemetry.service_name == "")
            | (
                (AgentTelemetry.tokens_per_second == 0.0)
                & (AgentTelemetry.output_tokens > 0)
                & (AgentTelemetry.duration_ms > 0.0)
            )
        )
        .all()
    )
    for sp_row in all_legacy:
        if not sp_row.workload_key:
            if sp_row.agent_name == "TruvanAI-Crawler":
                sp_row.workload_key = "truvanai-crawler-agent"
            elif sp_row.agent_name == "TruvanAI-Observer":
                sp_row.workload_key = "truvanai-observer-agent"
        if sp_row.system_id is None:
            mapped_id = reg_map.get(sp_row.workload_key)
            if not mapped_id and sp_row.agent_name == "TruvanAI-Crawler":
                mapped_id = ids.get("truvanai-crawler-agent")
            elif not mapped_id and sp_row.agent_name == "TruvanAI-Observer":
                mapped_id = ids.get("truvanai-observer-agent")
            if mapped_id:
                sp_row.system_id = mapped_id
        if not sp_row.service_name:
            sp_row.service_name = (sp_row.agent_name or sp_row.workload_key or "truvanai-service").lower()
        if (
            float(sp_row.tokens_per_second or 0.0) <= 0.0
            and int(sp_row.output_tokens or 0) > 0
            and float(sp_row.duration_ms or 0.0) > 0.0
        ):
            sp_row.tokens_per_second = round(
                int(sp_row.output_tokens) / (float(sp_row.duration_ms) / 1000.0), 2
            )

    return ids


def _percentile_95(values: List[float]) -> float:
    """Compute linear-interpolated 95th percentile (matching PostgreSQL percentile_cont(0.95))."""
    if not values:
        return 0.0
    ordered = sorted(values)
    if len(ordered) == 1:
        return round(float(ordered[0]), 1)
    rank = 0.95 * (len(ordered) - 1)
    low = int(rank)
    high = min(len(ordered) - 1, low + 1)
    frac = rank - low
    return round(float(ordered[low] + (ordered[high] - ordered[low]) * frac), 1)


def _load_telemetry_stats_by_workload(db: Session) -> Dict[str, Dict[str, Any]]:
    """Aggregate historical observed telemetry per workload in SQL for closed-loop FinOps recommendations."""
    is_llm_span = (
        func.coalesce(AgentTelemetry.input_tokens, 0)
        + func.coalesce(AgentTelemetry.output_tokens, 0)
    ) > 0
    dialect_name = db.bind.dialect.name if db.bind is not None else "sqlite"

    if dialect_name == "postgresql":
        rows = (
            db.query(
                AgentTelemetry.workload_key.label("workload_key"),
                func.count(AgentTelemetry.span_id).label("observed_spans"),
                func.avg(case((is_llm_span, AgentTelemetry.input_tokens), else_=None)).label(
                    "avg_input_tokens"
                ),
                func.avg(case((is_llm_span, AgentTelemetry.output_tokens), else_=None)).label(
                    "avg_output_tokens"
                ),
                func.percentile_cont(0.95)
                .within_group(func.coalesce(AgentTelemetry.duration_ms, 0.0))
                .label("p95_duration_ms"),
                func.sum(case((AgentTelemetry.loop_detected.is_(True), 1), else_=0)).label(
                    "loop_count"
                ),
                func.sum(
                    case((AgentTelemetry.behavior_anomaly_flag != "none", 1), else_=0)
                ).label("anomaly_count"),
            )
            .filter(AgentTelemetry.workload_key != "")
            .group_by(AgentTelemetry.workload_key)
            .all()
        )
        p95_by_wkey: Dict[str, float] = {
            str(row.workload_key or ""): round(float(row.p95_duration_ms or 0.0), 1)
            for row in rows
            if row.workload_key
        }
    else:
        rows = (
            db.query(
                AgentTelemetry.workload_key.label("workload_key"),
                func.count(AgentTelemetry.span_id).label("observed_spans"),
                func.avg(case((is_llm_span, AgentTelemetry.input_tokens), else_=None)).label(
                    "avg_input_tokens"
                ),
                func.avg(case((is_llm_span, AgentTelemetry.output_tokens), else_=None)).label(
                    "avg_output_tokens"
                ),
                func.sum(case((AgentTelemetry.loop_detected.is_(True), 1), else_=0)).label(
                    "loop_count"
                ),
                func.sum(
                    case((AgentTelemetry.behavior_anomaly_flag != "none", 1), else_=0)
                ).label("anomaly_count"),
            )
            .filter(AgentTelemetry.workload_key != "")
            .group_by(AgentTelemetry.workload_key)
            .all()
        )
        durations_by_wkey: Dict[str, List[float]] = defaultdict(list)
        for wkey_val, dur_val in (
            db.query(AgentTelemetry.workload_key, AgentTelemetry.duration_ms)
            .filter(AgentTelemetry.workload_key != "")
            .all()
        ):
            if wkey_val:
                durations_by_wkey[str(wkey_val)].append(float(dur_val or 0.0))
        p95_by_wkey = {
            wkey: _percentile_95(durs) for wkey, durs in durations_by_wkey.items()
        }

    stats: Dict[str, Dict[str, Any]] = {}
    for row in rows:
        wkey = str(row.workload_key or "")
        if not wkey:
            continue
        stats[wkey] = {
            "observed_spans": int(row.observed_spans or 0),
            "avg_input_tokens": round(float(row.avg_input_tokens or 0.0), 1),
            "avg_output_tokens": round(float(row.avg_output_tokens or 0.0), 1),
            "p95_duration_ms": p95_by_wkey.get(wkey, 0.0),
            "loop_count": int(row.loop_count or 0),
            "anomaly_count": int(row.anomaly_count or 0),
        }
    return stats


def _probe_bedrock_agentcore(
    ac: Any, account_id: str, region: str
) -> Tuple[Dict[str, Dict[str, Any]], int, bool, List[str]]:
    """Probe Amazon Bedrock AgentCore Harnesses and Runtimes."""
    entries: Dict[str, Dict[str, Any]] = {}
    warn: List[str] = []
    if ac is None:
        return entries, 0, False, warn
    total = 0
    ok = False
    try:
        if hasattr(ac, "list_harnesses"):
            for h in ac.list_harnesses(maxResults=50).get("harnesses", []) or []:
                total += 1
                h_name = str(h.get("harnessName") or h.get("name") or "agentcore-harness")
                h_id = str(h.get("harnessId") or h.get("id") or h_name)
                h_arn = str(h.get("harnessArn") or h.get("arn") or f"arn:aws:bedrock-agentcore:{region}:{account_id}:harness/{h_id}")
                wkey = f"live-agentcore-{_slugify_key(h_name)}"
                entries[wkey] = {
                    "workload_key": wkey,
                    "discovery_source": "live_aws_api",
                    "s3_uris": [],
                    "otel_traces": [],
                    "aws_account_id": account_id,
                    "aws_region": region,
                    "manifest": {
                        "workload_key": wkey,
                        "name": h_name,
                        "description": "Live Amazon Bedrock AgentCore Harness discovered via AWS API",
                        "business_unit": "Cloud Platform",
                        "aws_service": "bedrock-agentcore",
                        "aws_resource_arns": [h_arn],
                        "runtime_framework": "aws-bedrock-agentcore",
                        "orchestration_pattern": "bedrock_agentcore_loop",
                        "iam_permission_scope": "read_write",
                        "monitoring_enabled": True,
                    },
                }
            ok = True
        if hasattr(ac, "list_agent_runtimes"):
            for rt in ac.list_agent_runtimes(maxResults=50).get("agentRuntimes", []) or []:
                total += 1
                rt_name = str(rt.get("agentRuntimeName") or "agentcore-runtime")
                rt_id = str(rt.get("agentRuntimeId") or rt_name)
                rt_arn = str(rt.get("agentRuntimeArn") or f"arn:aws:bedrock-agentcore:{region}:{account_id}:runtime/{rt_id}")
                wkey = f"live-agentcore-{_slugify_key(rt_name)}"
                entries[wkey] = {
                    "workload_key": wkey,
                    "discovery_source": "live_aws_api",
                    "s3_uris": [],
                    "otel_traces": [],
                    "aws_account_id": account_id,
                    "aws_region": region,
                    "manifest": {
                        "workload_key": wkey,
                        "name": rt_name,
                        "description": rt.get("description") or "Live Amazon Bedrock AgentCore Runtime discovered via AWS API",
                        "business_unit": "Cloud Platform",
                        "aws_service": "bedrock-agentcore",
                        "aws_resource_arns": [rt_arn],
                        "runtime_framework": "aws-bedrock-agentcore",
                        "orchestration_pattern": "bedrock_agentcore_loop",
                        "iam_permission_scope": "read_write",
                        "monitoring_enabled": True,
                    },
                }
            ok = True
    except ClientError as exc:
        warn.append(f"Live bedrock-agentcore probe skipped: {exc.response.get('Error', {}).get('Code', exc)}")
    except Exception as exc:
        warn.append(f"Live bedrock-agentcore probe note: {exc}")
    return entries, total, ok, warn


def _probe_bedrock_agents(
    ba: Any, account_id: str, region: str, max_pages: int
) -> Tuple[Dict[str, Dict[str, Any]], int, bool, List[str]]:
    entries: Dict[str, Dict[str, Any]] = {}
    warn: List[str] = []
    try:
        agents: List[Dict[str, Any]] = []
        next_token: str | None = None
        for _ in range(max_pages):
            req_kwargs: Dict[str, Any] = {"maxResults": 20}
            if next_token:
                req_kwargs["nextToken"] = next_token
            resp = ba.list_agents(**req_kwargs)
            agents.extend(resp.get("agentSummaries", []) or [])
            next_token = resp.get("nextToken")
            if not next_token:
                break
        for ag in agents:
            ag_name = ag.get("agentName", "bedrock-agent")
            wkey = f"live-bedrock-{ag.get('agentId', ag_name).lower()}"
            ag_guardrails: List[str] = []
            gr_cfg = ag.get("guardrailConfiguration")
            if isinstance(gr_cfg, dict) and gr_cfg.get("guardrailIdentifier"):
                ag_guardrails.append(str(gr_cfg["guardrailIdentifier"]))
            entries[wkey] = {
                "workload_key": wkey,
                "discovery_source": "live_aws_api",
                "s3_uris": [],
                "otel_traces": [],
                "aws_account_id": account_id,
                "aws_region": region,
                "manifest": {
                    "workload_key": wkey,
                    "name": ag_name,
                    "description": ag.get("description", "Live Amazon Bedrock Agent discovered via AWS API"),
                    "business_unit": "Cloud Platform",
                    "aws_service": "bedrock-agent",
                    "aws_resource_arns": [f"arn:aws:bedrock:{region}:{account_id}:agent/{ag.get('agentId', '')}"],
                    "guardrails_configured": ag_guardrails,
                    "runtime_framework": "aws-bedrock-agent",
                    "orchestration_pattern": "bedrock_agent_loop",
                    "iam_permission_scope": "read_write",
                    "monitoring_enabled": True,
                },
            }
        return entries, len(agents), True, warn
    except ClientError as exc:
        warn.append(f"Live bedrock-agent probe skipped: {exc.response.get('Error', {}).get('Code', exc)}")
    except Exception as exc:
        warn.append(f"Live bedrock-agent probe note: {exc}")
    return entries, 0, False, warn


def _probe_bedrock_kbs(
    ba: Any, account_id: str, region: str, max_pages: int
) -> Tuple[Dict[str, Dict[str, Any]], int, bool, List[str]]:
    entries: Dict[str, Dict[str, Any]] = {}
    warn: List[str] = []
    try:
        kbs: List[Dict[str, Any]] = []
        next_token: str | None = None
        for _ in range(max_pages):
            req_kwargs: Dict[str, Any] = {"maxResults": 20}
            if next_token:
                req_kwargs["nextToken"] = next_token
            kb_resp = ba.list_knowledge_bases(**req_kwargs)
            kbs.extend(kb_resp.get("knowledgeBaseSummaries", []) or [])
            next_token = kb_resp.get("nextToken")
            if not next_token:
                break
        for kb in kbs:
            kb_id = kb.get("knowledgeBaseId", "kb")
            kb_name = kb.get("name", kb_id)
            wkey = f"live-bedrock-kb-{kb_id.lower()}"
            entries[wkey] = {
                "workload_key": wkey,
                "discovery_source": "live_aws_api",
                "s3_uris": [],
                "otel_traces": [],
                "aws_account_id": account_id,
                "aws_region": region,
                "manifest": {
                    "workload_key": wkey,
                    "name": kb_name,
                    "description": kb.get("description", "Live Amazon Bedrock Knowledge Base discovered via AWS API"),
                    "business_unit": "Knowledge & Search",
                    "aws_service": "bedrock-knowledge-base",
                    "aws_resource_arns": [f"arn:aws:bedrock:{region}:{account_id}:knowledge-base/{kb_id}"],
                    "runtime_framework": "bedrock-knowledge-base",
                    "orchestration_pattern": "static_rag",
                    "iam_permission_scope": "read_only",
                    "monitoring_enabled": True,
                },
            }
        return entries, len(kbs), True, warn
    except ClientError as exc:
        warn.append(f"Live bedrock-knowledge-bases probe skipped: {exc.response.get('Error', {}).get('Code', exc)}")
    except Exception as exc:
        warn.append(f"Live bedrock-knowledge-bases probe note: {exc}")
    return entries, 0, False, warn


def _probe_bedrock_guardrails_and_logging(
    br: Any,
    max_pages: int,
) -> Tuple[List[str], int, bool, set[str], List[str]]:
    guardrails: List[str] = []
    bedrock_lgs: set[str] = set()
    warn: List[str] = []
    ok = False
    try:
        grs: List[Dict[str, Any]] = []
        next_token: str | None = None
        for _ in range(max_pages):
            req_kwargs: Dict[str, Any] = {"maxResults": 20}
            if next_token:
                req_kwargs["nextToken"] = next_token
            gr_resp = br.list_guardrails(**req_kwargs)
            grs.extend(gr_resp.get("guardrails", []) or [])
            next_token = gr_resp.get("nextToken")
            if not next_token:
                break
        ok = True
        for gr in grs:
            if gr.get("name"):
                guardrails.append(str(gr["name"]))
    except ClientError as exc:
        warn.append(f"Live bedrock-guardrails probe skipped: {exc.response.get('Error', {}).get('Code', exc)}")
    except Exception as exc:
        warn.append(f"Live bedrock-guardrails probe note: {exc}")

    try:
        if hasattr(br, "get_model_invocation_logging_configuration"):
            cfg_resp = br.get_model_invocation_logging_configuration() or {}
            lg_cfg = (cfg_resp.get("loggingConfig") or {}).get("cloudWatchConfig") or {}
            if lg_cfg.get("logGroupName"):
                bedrock_lgs.add(str(lg_cfg["logGroupName"]))
    except ClientError as exc:
        warn.append(f"Bedrock invocation logging config skipped: {exc.response.get('Error', {}).get('Code', exc)}")
    except Exception as exc:
        logger.debug("Bedrock model invocation logging configuration probe skipped: %s", exc)
    return guardrails, len(guardrails), ok, bedrock_lgs, warn


def _probe_sagemaker_endpoints(
    sm: Any, account_id: str, region: str, max_pages: int
) -> Tuple[Dict[str, Dict[str, Any]], int, bool, List[str]]:
    entries: Dict[str, Dict[str, Any]] = {}
    warn: List[str] = []
    try:
        endpoints: List[Dict[str, Any]] = []
        next_token: str | None = None
        for _ in range(max_pages):
            req_kwargs: Dict[str, Any] = {"MaxResults": 20}
            if next_token:
                req_kwargs["NextToken"] = next_token
            resp = sm.list_endpoints(**req_kwargs)
            endpoints.extend(resp.get("Endpoints", []) or [])
            next_token = resp.get("NextToken")
            if not next_token:
                break
        for ep in endpoints:
            ep_name = ep.get("EndpointName", "sagemaker-endpoint")
            wkey = f"live-sagemaker-{ep_name.lower()}"
            entries[wkey] = {
                "workload_key": wkey,
                "discovery_source": "live_aws_api",
                "s3_uris": [],
                "otel_traces": [],
                "aws_account_id": account_id,
                "aws_region": region,
                "manifest": {
                    "workload_key": wkey,
                    "name": ep_name,
                    "description": f"Live Amazon SageMaker Endpoint ({ep.get('EndpointStatus', 'InService')})",
                    "business_unit": "ML Platform",
                    "aws_service": "sagemaker",
                    "aws_resource_arns": [ep.get("EndpointArn", "")],
                    "runtime_framework": "sagemaker-endpoint",
                    "orchestration_pattern": "stateless_inference",
                    "iam_permission_scope": "read_only",
                    "monitoring_enabled": True,
                },
            }
        return entries, len(endpoints), True, warn
    except ClientError as exc:
        warn.append(f"Live sagemaker probe skipped: {exc.response.get('Error', {}).get('Code', exc)}")
    except Exception as exc:
        warn.append(f"Live sagemaker probe note: {exc}")
    return entries, 0, False, warn


def _probe_iam_principals(
    iam_client: Any, account_id: str, region: str
) -> Tuple[Dict[str, List[str]], Dict[str, Tuple[str, Dict[str, Any]]], int, bool, List[str]]:
    ai_role_actions: Dict[str, List[str]] = {}
    iam_candidates: Dict[str, Tuple[str, Dict[str, Any]]] = {}
    warn: List[str] = []
    if iam_client is None:
        return ai_role_actions, iam_candidates, 0, False, warn
    try:
        roles_list: List[Dict[str, Any]] = []
        marker_iam: str | None = None
        for _ in range(10):
            rq: Dict[str, Any] = {"MaxItems": 100}
            if marker_iam:
                rq["Marker"] = marker_iam
            r_resp = iam_client.list_roles(**rq)
            roles_list.extend(r_resp.get("Roles", []) or [])
            if not r_resp.get("IsTruncated"):
                break
            marker_iam = r_resp.get("Marker")

        filtered_roles = [
            r for r in roles_list
            if "/aws-service-role/" not in str(r.get("Path") or "")
            and not str(r.get("RoleName") or "").startswith("AWSServiceRoleFor")
        ]
        policy_doc_cache: Dict[str, List[str]] = {}
        policy_cache_lock = threading.Lock()

        def _inspect_role(role: Dict[str, Any]) -> Tuple[str, str, List[str]]:
            r_name = str(role.get("RoleName") or "")
            r_arn = str(role.get("Arn") or "")
            actions_found: List[str] = []
            try:
                for pol_name in iam_client.list_role_policies(RoleName=r_name).get("PolicyNames", []) or []:
                    pdoc = iam_client.get_role_policy(RoleName=r_name, PolicyName=pol_name).get("PolicyDocument")
                    actions_found.extend(_extract_ai_actions_from_policy_doc(pdoc))
            except ClientError as exc:
                logger.debug("IAM inline policy lookup skipped for role %s: %s", r_name, exc)
            try:
                for att in iam_client.list_attached_role_policies(RoleName=r_name).get("AttachedPolicies", []) or []:
                    p_name = str(att.get("PolicyName") or "")
                    p_arn = str(att.get("PolicyArn") or "")
                    if any(k in p_name.lower() for k in ("bedrock", "sagemaker")):
                        actions_found.append(f"attached:{p_name}")
                    elif ":iam::aws:policy/" not in p_arn and hasattr(iam_client, "get_policy"):
                        with policy_cache_lock:
                            cached = policy_doc_cache.get(p_arn)
                        if cached is None:
                            try:
                                ver_id = iam_client.get_policy(PolicyArn=p_arn).get("Policy", {}).get("DefaultVersionId")
                                cached = []
                                if ver_id:
                                    vdoc = iam_client.get_policy_version(PolicyArn=p_arn, VersionId=ver_id).get("PolicyVersion", {}).get("Document")
                                    cached = _extract_ai_actions_from_policy_doc(vdoc)
                                with policy_cache_lock:
                                    policy_doc_cache[p_arn] = cached
                            except ClientError as exc:
                                logger.debug("IAM policy version lookup skipped for %s: %s", p_arn, exc)
                                cached = []
                        actions_found.extend(cached)
            except ClientError as exc:
                logger.debug("IAM attached policy list skipped for role %s: %s", r_name, exc)
            return r_name, r_arn, sorted(set(actions_found))

        if filtered_roles:
            with ThreadPoolExecutor(max_workers=min(10, len(filtered_roles))) as pool:
                for r_name, r_arn, actions_found in pool.map(_inspect_role, filtered_roles):
                    if actions_found and r_arn:
                        ai_role_actions[r_arn] = actions_found
                        wkey = f"shadow-iam-{_slugify_key(r_name)}"
                        iam_candidates[wkey] = (
                            r_arn,
                            {
                                "workload_key": wkey,
                                "discovery_source": "iam_ai_principal",
                                "s3_uris": [],
                                "otel_traces": [],
                                "aws_account_id": account_id,
                                "aws_region": region,
                                "shadow_signals": [f"iam_action:{a}" for a in actions_found[:5]],
                                "manifest": {
                                    "workload_key": wkey,
                                    "name": r_name,
                                    "description": f"Shadow IAM Role granting AI permissions ({', '.join(actions_found[:3])}) without registered manifest.",
                                    "business_unit": "Unassigned (Shadow AI)",
                                    "owner_email": "",
                                    "aws_service": "iam",
                                    "aws_resource_arns": [r_arn],
                                    "runtime_framework": "iam-principal",
                                    "orchestration_pattern": "single_shot_llm",
                                    "iam_permission_scope": "read_write",
                                    "impact_assessment_status": "not_started",
                                    "monitoring_enabled": False,
                                },
                            },
                        )
        return ai_role_actions, iam_candidates, len(ai_role_actions), True, warn
    except ClientError as exc:
        warn.append(f"Live iam probe skipped: {exc.response.get('Error', {}).get('Code', exc)}")
    except Exception as exc:
        warn.append(f"Live iam probe note: {exc}")
    return ai_role_actions, iam_candidates, 0, False, warn


def _probe_lambda_list(lam: Any, max_pages: int) -> Tuple[List[Dict[str, Any]], bool, List[str]]:
    warn: List[str] = []
    try:
        fns: List[Dict[str, Any]] = []
        marker: str | None = None
        for _ in range(max_pages):
            req_kwargs: Dict[str, Any] = {"MaxItems": 50}
            if marker:
                req_kwargs["Marker"] = marker
            resp = lam.list_functions(**req_kwargs)
            fns.extend(resp.get("Functions", []) or [])
            marker = resp.get("NextMarker")
            if not marker:
                break
        return fns, True, warn
    except ClientError as exc:
        warn.append(f"Live lambda probe skipped: {exc.response.get('Error', {}).get('Code', exc)}")
    except Exception as exc:
        warn.append(f"Live lambda probe note: {exc}")
    return [], False, warn


def _probe_ecs_descriptions(ecs_client: Any) -> Tuple[List[Tuple[str, str, Dict[str, Any]]], bool, List[str]]:
    warn: List[str] = []
    if ecs_client is None:
        return [], False, warn
    try:
        td_arns: List[str] = []
        next_tok: str | None = None
        for _ in range(5):
            ek: Dict[str, Any] = {"status": "ACTIVE", "maxResults": 50}
            if next_tok:
                ek["nextToken"] = next_tok
            eresp = ecs_client.list_task_definitions(**ek)
            td_arns.extend(eresp.get("taskDefinitionArns", []) or [])
            next_tok = eresp.get("nextToken")
            if not next_tok or len(td_arns) >= 50:
                break
        latest_by_family: Dict[str, str] = {}
        for arn in td_arns[:50]:
            fam = arn.split("/")[-1].rsplit(":", 1)[0]
            latest_by_family[fam] = arn

        def _describe(item: Tuple[str, str]) -> Tuple[str, str, Dict[str, Any]] | None:
            fam, td_arn = item
            try:
                td = ecs_client.describe_task_definition(taskDefinition=td_arn).get("taskDefinition") or {}
                return fam, td_arn, td
            except ClientError as exc:
                logger.debug("ECS describe_task_definition skipped for %s: %s", td_arn, exc)
                return None

        described: List[Tuple[str, str, Dict[str, Any]]] = []
        items = list(latest_by_family.items())
        if items:
            with ThreadPoolExecutor(max_workers=min(8, len(items))) as pool:
                for res in pool.map(_describe, items):
                    if res is not None:
                        described.append(res)
        return described, True, warn
    except ClientError as exc:
        warn.append(f"Live ecs probe skipped: {exc.response.get('Error', {}).get('Code', exc)}")
    except Exception as exc:
        warn.append(f"Live ecs probe note: {exc}")
    return [], False, warn


def _probe_sfn_descriptions(sfn_client: Any) -> Tuple[List[Tuple[str, str, Dict[str, Any]]], bool, List[str]]:
    warn: List[str] = []
    if sfn_client is None:
        return [], False, warn
    try:
        sms: List[Dict[str, Any]] = []
        next_tok: str | None = None
        for _ in range(5):
            sk: Dict[str, Any] = {"maxResults": 50}
            if next_tok:
                sk["nextToken"] = next_tok
            sresp = sfn_client.list_state_machines(**sk)
            sms.extend(sresp.get("stateMachines", []) or [])
            next_tok = sresp.get("nextToken")
            if not next_tok or len(sms) >= 50:
                break

        def _describe(sm_item: Dict[str, Any]) -> Tuple[str, str, Dict[str, Any]] | None:
            sm_arn = str(sm_item.get("stateMachineArn") or "")
            sm_name = str(sm_item.get("name") or "sfn-ai")
            try:
                return sm_name, sm_arn, sfn_client.describe_state_machine(stateMachineArn=sm_arn)
            except ClientError as exc:
                logger.debug("StepFunctions describe_state_machine skipped for %s: %s", sm_arn, exc)
                return None

        described: List[Tuple[str, str, Dict[str, Any]]] = []
        targets = sms[:50]
        if targets:
            with ThreadPoolExecutor(max_workers=min(6, len(targets))) as pool:
                for res in pool.map(_describe, targets):
                    if res is not None:
                        described.append(res)
        return described, True, warn
    except ClientError as exc:
        warn.append(f"Live stepfunctions probe skipped: {exc.response.get('Error', {}).get('Code', exc)}")
    except Exception as exc:
        warn.append(f"Live stepfunctions probe note: {exc}")
    return [], False, warn


def _probe_apigw_raw(
    apigw_v1: Any, apigw_v2: Any
) -> Tuple[List[Tuple[str, str, List[str]]], List[Tuple[str, str]], bool, List[str]]:
    v2_apis: List[Tuple[str, str, List[str]]] = []
    v1_apis: List[Tuple[str, str]] = []
    warn: List[str] = []
    any_ok = False
    if apigw_v2 is not None:
        try:
            apis_v2 = apigw_v2.get_apis(MaxResults="50").get("Items", []) or []
            any_ok = True

            def _get_ints(api_item: Dict[str, Any]) -> Tuple[str, str, List[str]]:
                api_id = str(api_item.get("ApiId") or "")
                api_name = str(api_item.get("Name") or api_id)
                ints = apigw_v2.get_integrations(ApiId=api_id, MaxResults="50").get("Items", []) or []
                return api_id, api_name, [str(itg.get("IntegrationUri") or "") for itg in ints]

            if apis_v2:
                with ThreadPoolExecutor(max_workers=min(6, len(apis_v2))) as pool:
                    v2_apis.extend(pool.map(_get_ints, apis_v2))
        except ClientError as exc:
            warn.append(f"Live apigatewayv2 probe skipped: {exc.response.get('Error', {}).get('Code', exc)}")
        except Exception as exc:
            warn.append(f"Live apigatewayv2 probe note: {exc}")
    if apigw_v1 is not None:
        try:
            apis_v1 = apigw_v1.get_rest_apis(limit=50).get("items", []) or []
            any_ok = True
            for api_item in apis_v1:
                v1_apis.append((str(api_item.get("id") or ""), str(api_item.get("name") or api_item.get("id") or "")))
        except ClientError as exc:
            warn.append(f"Live apigateway probe skipped: {exc.response.get('Error', {}).get('Code', exc)}")
        except Exception as exc:
            warn.append(f"Live apigateway probe note: {exc}")
    return v2_apis, v1_apis, any_ok, warn


def _probe_cloudtrail(ct_client: Any) -> Tuple[Dict[str, Dict[str, Any]], int, bool, List[str]]:
    entries: Dict[str, Dict[str, Any]] = {}
    warn: List[str] = []
    if ct_client is None:
        return entries, 0, False, warn
    try:
        ev_names = ("InvokeModel", "Converse", "InvokeAgent", "InvokeEndpoint")

        def _lookup(ev_name: str) -> Tuple[str, List[Dict[str, Any]]]:
            ct_resp = ct_client.lookup_events(
                LookupAttributes=[{"AttributeKey": "EventName", "AttributeValue": ev_name}],
                MaxResults=10,
            )
            return ev_name, (ct_resp.get("Events", []) or [])

        total = 0
        with ThreadPoolExecutor(max_workers=4) as pool:
            for ev_name, evs in pool.map(_lookup, ev_names):
                for ev in evs:
                    total += 1
                    uname = str(ev.get("Username") or "unknown-caller")
                    wkey = f"shadow-ct-{_slugify_key(uname)}"
                    if wkey not in entries:
                        entries[wkey] = {
                            "workload_key": wkey,
                            "discovery_source": "cloudtrail_invoke",
                            "s3_uris": [],
                            "otel_traces": [],
                            "shadow_signals": [f"cloudtrail:{ev_name}"],
                            "manifest": {
                                "workload_key": wkey,
                                "name": f"CloudTrailCaller:{uname}",
                                "description": f"CloudTrail {ev_name} AI invocation by {uname}",
                                "business_unit": "Unassigned (Shadow AI)",
                                "owner_email": "",
                                "aws_service": "cloudtrail",
                                "runtime_framework": "aws-sdk-direct",
                                "orchestration_pattern": "single_shot_llm",
                                "iam_permission_scope": "read_write",
                                "impact_assessment_status": "not_started",
                                "monitoring_enabled": False,
                            },
                        }
        return entries, total, True, warn
    except ClientError as exc:
        warn.append(f"Live cloudtrail probe skipped: {exc.response.get('Error', {}).get('Code', exc)}")
    except Exception as exc:
        warn.append(f"Live cloudtrail probe note: {exc}")
    return entries, 0, False, warn


_LAMBDA_ARN_FN_RE = re.compile(r"arn:aws:lambda:[^:]*:[^:]*:function:([A-Za-z0-9_-]+)")


def _extract_assumed_role_session_name(identifier: str) -> str:
    """Return the STS session/function name from an assumed-role ARN or caller string."""
    s = str(identifier or "").strip()
    if "assumed-role/" in s:
        after = s.split("assumed-role/", 1)[1]
        parts = [p for p in after.split("/") if p]
        if len(parts) >= 2:
            return parts[-1]
    if "/" in s:
        return s.rsplit("/", 1)[-1]
    return s


def _match_behavioral_profile(
    wkey: str,
    entry: Dict[str, Any],
    profiles_by_identity: Dict[str, Dict[str, Any]],
    profiles_by_workload: Dict[str, Dict[str, Any]],
) -> Dict[str, Any] | None:
    """Find the most specific behavioral_profile for a live discovery entry."""
    manifest = entry.get("manifest") or {}
    for arn in manifest.get("aws_resource_arns") or []:
        if arn in profiles_by_identity:
            return profiles_by_identity[arn]

    fn_name = str(manifest.get("name") or "").strip()
    if fn_name:
        if f"lambda:{fn_name}" in profiles_by_identity:
            return profiles_by_identity[f"lambda:{fn_name}"]
        if fn_name in profiles_by_workload:
            return profiles_by_workload[fn_name]
        fn_lower = fn_name.lower()
        for wk, prof in profiles_by_workload.items():
            if wk.lower() == fn_lower:
                return prof
        for cid, prof in profiles_by_identity.items():
            if _extract_assumed_role_session_name(cid).lower() == fn_lower:
                return prof

    if wkey.startswith("live-lambda-"):
        short = wkey[len("live-lambda-") :]
        for wk, prof in profiles_by_workload.items():
            if _slugify_key(wk) == short or wk.lower() == short:
                return prof
    return None


def _correlate_live_entities(
    live_entries: Dict[str, Dict[str, Any]],
    behavioral_result: Dict[str, Any] | None = None,
    lambda_functions: List[Dict[str, Any]] | None = None,
    account_id: str = "",
    region: str = "",
) -> Dict[str, Dict[str, Any]]:
    """Correlate CloudTrail, Bedrock caller, and API Gateway entities into canonical workloads.

    - Stitches ``assumed-role/<role>/<fn-name>`` callers (CloudTrail + Bedrock logs) into
      ``live-lambda-<fn>`` by exact function/session name (never merging distinct Lambdas
      that happen to share an IAM role).
    - Stitches ``live-apigw-*`` entries pointing to ``arn:aws:lambda:...:function:<fn>``
      into ``live-lambda-<fn>``, attaching API Gateway metadata onto the canonical Lambda.
    - Attaches matched ``behavioral_profile`` dicts onto canonical workload entries.
    """
    beh = behavioral_result or {}
    profiles_by_identity: Dict[str, Dict[str, Any]] = beh.get("profiles_by_identity") or {}
    profiles_by_workload: Dict[str, Dict[str, Any]] = beh.get("profiles_by_workload") or {}

    # 0. Surface stealth Lambdas discovered only via behavioral telemetry (non-non_ai)
    if lambda_functions and profiles_by_workload:
        for fn in lambda_functions:
            fn_name = str(fn.get("FunctionName") or "").strip()
            if not fn_name:
                continue
            wkey = f"live-lambda-{fn_name.lower()}"
            if wkey in live_entries:
                continue
            prof = (
                profiles_by_identity.get(f"lambda:{fn_name}")
                or profiles_by_workload.get(fn_name)
                or next((p for k, p in profiles_by_workload.items() if k.lower() == fn_name.lower()), None)
            )
            if prof and prof.get("inferred_behavior_class") not in (None, "non_ai"):
                fn_arn = str(fn.get("FunctionArn") or "")
                live_entries[wkey] = {
                    "workload_key": wkey,
                    "discovery_source": "live_aws_api",
                    "s3_uris": [],
                    "otel_traces": [],
                    "aws_account_id": account_id,
                    "aws_region": region,
                    "shadow_signals": [f"behavioral:{prof.get('inferred_behavior_class')}"],
                    "manifest": {
                        "workload_key": wkey,
                        "name": fn_name,
                        "description": (
                            f"{fn.get('Description')} [Behavioral AI: {prof.get('inferred_behavior_class')}]"
                            if fn.get("Description")
                            else f"AWS Lambda AI workload detected via behavioral telemetry ({prof.get('inferred_behavior_class')})"
                        ),
                        "business_unit": "Unassigned (Shadow AI)",
                        "owner_email": "",
                        "aws_service": "lambda",
                        "aws_resource_arns": [fn_arn] if fn_arn else [],
                        "runtime_framework": str(fn.get("Runtime", "aws-lambda")),
                        "orchestration_pattern": (
                            "agent_loop"
                            if prof.get("inferred_behavior_class") == "autonomous_agent"
                            else str(prof.get("inferred_behavior_class") or "single_shot_llm")
                        ),
                        "iam_permission_scope": "read_write" if prof.get("observed_write_actions") else "read_only",
                        "impact_assessment_status": "not_started",
                        "monitoring_enabled": False,
                    },
                }

    # 1. Index canonical Lambda entries strictly by function name (never by IAM role)
    lambda_by_fn_lower: Dict[str, str] = {}
    lambda_by_fn_slug: Dict[str, str] = {}
    for wkey, entry in live_entries.items():
        if not wkey.startswith("live-lambda-"):
            continue
        fn_name = str((entry.get("manifest") or {}).get("name") or wkey[len("live-lambda-") :]).strip()
        if fn_name:
            lambda_by_fn_lower[fn_name.lower()] = wkey
            lambda_by_fn_slug[_slugify_key(fn_name)] = wkey
        lambda_by_fn_slug[wkey[len("live-lambda-") :]] = wkey

    def _resolve_lambda_wkey(candidate_name: str) -> str | None:
        c = str(candidate_name or "").strip()
        if not c:
            return None
        return lambda_by_fn_lower.get(c.lower()) or lambda_by_fn_slug.get(_slugify_key(c))

    def _merge_into_target(target_wkey: str, src_wkey: str, src_entry: Dict[str, Any]) -> None:
        target = live_entries[target_wkey]
        t_manifest = target.setdefault("manifest", {})
        s_manifest = src_entry.get("manifest") or {}

        merged_signals = list(target.get("shadow_signals") or [])
        for sig in src_entry.get("shadow_signals") or []:
            if sig not in merged_signals:
                merged_signals.append(sig)
        target["shadow_signals"] = merged_signals

        t_arns = list(t_manifest.get("aws_resource_arns") or [])
        for arn in s_manifest.get("aws_resource_arns") or []:
            if arn and arn not in t_arns:
                t_arns.append(arn)
        t_manifest["aws_resource_arns"] = t_arns

        if s_manifest.get("current_model") and not t_manifest.get("current_model"):
            t_manifest["current_model"] = s_manifest["current_model"]
            if s_manifest.get("model_provider"):
                t_manifest["model_provider"] = s_manifest["model_provider"]
        if src_entry.get("cloudwatch_log_group") and not target.get("cloudwatch_log_group"):
            target["cloudwatch_log_group"] = src_entry["cloudwatch_log_group"]

        correlated = list(target.get("correlated_entities") or [])
        if src_wkey not in correlated:
            correlated.append(src_wkey)
        target["correlated_entities"] = correlated

    to_remove: List[str] = []

    # 2. Stitch CloudTrail & Bedrock caller entries matching a canonical Lambda by session/fn name
    for src_wkey, src_entry in list(live_entries.items()):
        if src_wkey.startswith("shadow-bedrock-caller-") or src_wkey.startswith("shadow-ct-"):
            s_manifest = src_entry.get("manifest") or {}
            candidates: List[str] = []
            for arn in s_manifest.get("aws_resource_arns") or []:
                candidates.append(_extract_assumed_role_session_name(arn))
            raw_name = str(s_manifest.get("name") or "")
            for prefix in ("BedrockCaller:", "CloudTrailCaller:"):
                if raw_name.startswith(prefix):
                    candidates.append(_extract_assumed_role_session_name(raw_name[len(prefix) :]))
            if src_wkey.startswith("shadow-bedrock-caller-"):
                candidates.append(src_wkey[len("shadow-bedrock-caller-") :])
            elif src_wkey.startswith("shadow-ct-"):
                candidates.append(src_wkey[len("shadow-ct-") :])

            matched_target: str | None = None
            for cand in candidates:
                matched_target = _resolve_lambda_wkey(cand)
                if matched_target:
                    break
            if matched_target and matched_target != src_wkey:
                _merge_into_target(matched_target, src_wkey, src_entry)
                to_remove.append(src_wkey)

    # 3. Stitch live-apigw-* entries pointing to a canonical Lambda into live-lambda-<fn>
    for src_wkey, src_entry in list(live_entries.items()):
        if not src_wkey.startswith("live-apigw-"):
            continue
        s_manifest = src_entry.get("manifest") or {}
        text_blobs: List[str] = (
            list(src_entry.get("integration_uris") or [])
            + list(src_entry.get("shadow_signals") or [])
            + [str(s_manifest.get("description") or "")]
        )
        matched_targets: List[str] = []
        matched_uris: List[str] = []
        for blob in text_blobs:
            for m in _LAMBDA_ARN_FN_RE.finditer(str(blob)):
                t_wkey = _resolve_lambda_wkey(m.group(1))
                if t_wkey and t_wkey not in matched_targets:
                    matched_targets.append(t_wkey)
                matched_uris.append(m.group(0))
        if matched_targets:
            apigw_meta = {
                "workload_key": src_wkey,
                "api_name": str(s_manifest.get("name") or src_wkey),
                "arns": list(s_manifest.get("aws_resource_arns") or []),
                "integration_uris": sorted(set(src_entry.get("integration_uris") or matched_uris)),
            }
            for t_wkey in matched_targets:
                _merge_into_target(t_wkey, src_wkey, src_entry)
                endpoints = list(live_entries[t_wkey].get("api_gateway_endpoints") or [])
                endpoints.append(apigw_meta)
                live_entries[t_wkey]["api_gateway_endpoints"] = endpoints
            to_remove.append(src_wkey)

    for rk in to_remove:
        live_entries.pop(rk, None)

    # 4. Attach matched behavioral_profile onto every canonical workload
    if profiles_by_identity or profiles_by_workload:
        for wkey, entry in live_entries.items():
            prof = _match_behavioral_profile(wkey, entry, profiles_by_identity, profiles_by_workload)
            if prof is not None:
                entry["behavioral_profile"] = dict(prof)

    return live_entries


def collect_live_aws_probes(
    aws_clients: Dict[str, Any],
    account_id: str,
    region: str,
    tracer: Any,
    base_attrs: Dict[str, Any],
) -> Tuple[Dict[str, Dict[str, Any]], Dict[str, int], List[str], Dict[str, bool], List[str]]:
    """Probe live AWS AI services (Bedrock, SageMaker, IAM, Lambda, ECS, SFN, APIGW, CW, CloudTrail)."""
    local_warn: List[str] = []
    live_entries: Dict[str, Dict[str, Any]] = {}
    counts = {
        "bedrock_agents": 0,
        "bedrock_knowledge_bases": 0,
        "bedrock_guardrails": 0,
        "sagemaker_endpoints": 0,
        "lambda_functions": 0,
        "lambda_ai_detected": 0,
        "iam_ai_roles": 0,
        "ecs_ai_tasks": 0,
        "stepfunctions_ai": 0,
        "apigateway_ai": 0,
        "bedrock_invocation_callers": 0,
        "network_llm_egress": 0,
        "cloudwatch_wild_logs": 0,
        "cloudtrail_invocations": 0,
    }
    probe_ok = {
        "bedrock_agents": False,
        "bedrock_kb": False,
        "bedrock_guardrails": False,
        "sagemaker": False,
        "lambda": False,
        "iam": False,
        "ecs": False,
        "stepfunctions": False,
        "apigateway": False,
        "bedrock_invocation_logs": False,
        "egress_wild_logs": False,
        "cloudtrail": False,
    }
    discovered_guardrails: List[str] = []
    max_pages = 50

    with tracer.start_as_current_span(
        "execute_tool aws_live_ai_probes",
        kind=SpanKind.CLIENT,
        attributes={
            **base_attrs,
            "gen_ai.operation.name": "execute_tool",
            "gen_ai.tool.name": "aws_live_ai_probes",
            "gen_ai.tool.type": "aws_sdk",
        },
    ) as probe_span:
        # Wave 1: Run all independent AWS live API probes concurrently.
        with ThreadPoolExecutor(max_workers=11) as wave1_pool:
            f_ba = wave1_pool.submit(_probe_bedrock_agents, aws_clients["bedrock-agent"], account_id, region, max_pages)
            f_kb = wave1_pool.submit(_probe_bedrock_kbs, aws_clients["bedrock-agent"], account_id, region, max_pages)
            f_br = wave1_pool.submit(_probe_bedrock_guardrails_and_logging, aws_clients["bedrock"], max_pages)
            f_sm = wave1_pool.submit(_probe_sagemaker_endpoints, aws_clients["sagemaker"], account_id, region, max_pages)
            f_iam = wave1_pool.submit(_probe_iam_principals, aws_clients.get("iam"), account_id, region)
            f_lam = wave1_pool.submit(_probe_lambda_list, aws_clients["lambda"], max_pages)
            f_ecs = wave1_pool.submit(_probe_ecs_descriptions, aws_clients.get("ecs"))
            f_sfn = wave1_pool.submit(_probe_sfn_descriptions, aws_clients.get("stepfunctions"))
            f_apigw = wave1_pool.submit(_probe_apigw_raw, aws_clients.get("apigateway"), aws_clients.get("apigatewayv2"))
            f_ct = wave1_pool.submit(_probe_cloudtrail, aws_clients.get("cloudtrail"))
            f_ac = wave1_pool.submit(_probe_bedrock_agentcore, aws_clients.get("bedrock-agentcore-control"), account_id, region)

            logs_client = aws_clients["logs"]

            def _list_cw_lgs() -> Tuple[List[str], List[str]]:
                lgs: List[str] = []
                w: List[str] = []
                try:
                    lg_pag = logs_client.get_paginator("describe_log_groups")
                    for page in lg_pag.paginate():
                        for lg in page.get("logGroups", []) or []:
                            lgs.append(str(lg.get("logGroupName") or ""))
                        if len(lgs) >= 1000:
                            break
                except ClientError as exc:
                    w.append(f"Live egress/wild log probe skipped: {exc.response.get('Error', {}).get('Code', exc)}")
                except Exception as exc:
                    w.append(f"Live egress/wild log probe note: {exc}")
                return lgs, w

            f_cw_lgs = wave1_pool.submit(_list_cw_lgs)

            ba_entries, ba_cnt, ba_ok, ba_w = f_ba.result()
            kb_entries, kb_cnt, kb_ok, kb_w = f_kb.result()
            gr_list, gr_cnt, gr_ok, bedrock_log_groups, br_w = f_br.result()
            sm_entries, sm_cnt, sm_ok, sm_w = f_sm.result()
            ai_role_actions, iam_candidate_entries, iam_cnt, iam_ok, iam_w = f_iam.result()
            fns, lam_ok, lam_w = f_lam.result()
            ecs_described, ecs_ok, ecs_w = f_ecs.result()
            sfn_described, sfn_ok, sfn_w = f_sfn.result()
            v2_apis, v1_apis, apigw_ok, apigw_w = f_apigw.result()
            ct_entries, ct_cnt, ct_ok, ct_w = f_ct.result()
            ac_entries, ac_cnt, ac_ok, ac_w = f_ac.result()
            all_lgs, cw_list_w = f_cw_lgs.result()

        live_entries.update(ba_entries)
        live_entries.update(ac_entries)
        live_entries.update(kb_entries)
        live_entries.update(sm_entries)
        for wkey, entry in ct_entries.items():
            entry["aws_account_id"] = account_id
            entry["aws_region"] = region
            live_entries.setdefault(wkey, entry)
        discovered_guardrails.extend(gr_list)

        counts["bedrock_agents"] = ba_cnt
        counts["bedrock_agentcore"] = ac_cnt
        counts["bedrock_knowledge_bases"] = kb_cnt
        counts["bedrock_guardrails"] = gr_cnt
        counts["sagemaker_endpoints"] = sm_cnt
        counts["iam_ai_roles"] = iam_cnt
        counts["cloudtrail_invocations"] = ct_cnt

        probe_ok["bedrock_agents"] = ba_ok
        probe_ok["bedrock_kb"] = kb_ok
        probe_ok["bedrock_guardrails"] = gr_ok
        probe_ok["sagemaker"] = sm_ok
        probe_ok["iam"] = iam_ok
        probe_ok["lambda"] = lam_ok
        probe_ok["ecs"] = ecs_ok
        probe_ok["stepfunctions"] = sfn_ok
        probe_ok["apigateway"] = apigw_ok
        probe_ok["cloudtrail"] = ct_ok

        for wl in (ba_w, kb_w, br_w, sm_w, iam_w, lam_w, ecs_w, sfn_w, apigw_w, ct_w, cw_list_w):
            local_warn.extend(wl)

        claimed_role_arns: set[str] = set()
        discovered_ai_lambda_arns: set[str] = set()

        # Wave 2A: Lambda correlation + deduplicated layer/CodeSha256 zip inspection.
        if lam_ok:
            lam = aws_clients["lambda"]
            counts["lambda_functions"] = len(fns)
            pre_markers: Dict[str, List[str]] = {}
            for fn in fns:
                _, m0 = _inspect_lambda_for_ai(fn, ai_role_actions=ai_role_actions)
                pre_markers[str(fn.get("FunctionName", ""))] = m0

            distinct_layers = sorted(
                {str(layer.get("Arn") or "") for fn in fns for layer in (fn.get("Layers") or []) if layer.get("Arn")}
            )
            layer_results: Dict[str, List[str]] = {}
            if distinct_layers:
                with ThreadPoolExecutor(max_workers=min(8, len(distinct_layers))) as pool:
                    for l_arn, res in zip(distinct_layers, pool.map(lambda a: _inspect_lambda_layer_zip(lam, a), distinct_layers)):
                        layer_results[l_arn] = res

            def _needs_code_scan(f: Dict[str, Any]) -> bool:
                has_layer_hit = any(layer_results.get(str(la.get("Arn") or "")) for la in (f.get("Layers") or []))
                return not pre_markers.get(str(f.get("FunctionName", ""))) and not has_layer_hit

            scan_targets = [f for f in fns if _needs_code_scan(f)]
            # Deduplicate by CodeSha256 so identical deployment zips (e.g. 100 microservices) are fetched once.
            unique_sha_reps: Dict[str, Dict[str, Any]] = {}
            unhashed_targets: List[Dict[str, Any]] = []
            for f in scan_targets:
                sha = str(f.get("CodeSha256") or "")
                if sha:
                    unique_sha_reps.setdefault(sha, f)
                else:
                    unhashed_targets.append(f)
            dedup_targets = list(unique_sha_reps.values()) + unhashed_targets
            sha_results: Dict[str, List[str]] = {}
            unhashed_results: Dict[str, List[str]] = {}
            if dedup_targets:
                with ThreadPoolExecutor(max_workers=min(16, len(dedup_targets))) as pool:
                    for f, res in zip(
                        dedup_targets,
                        pool.map(
                            lambda f: _inspect_lambda_code_zip(lam, str(f.get("FunctionName", "")), str(f.get("CodeSha256") or "")),
                            dedup_targets,
                        ),
                    ):
                        sha = str(f.get("CodeSha256") or "")
                        if sha:
                            sha_results[sha] = res
                        else:
                            unhashed_results[str(f.get("FunctionName", ""))] = res

            for fn in fns:
                fn_name = str(fn.get("FunctionName", "lambda-ai"))
                markers = list(pre_markers.get(fn_name, []))
                for layer in fn.get("Layers") or []:
                    markers.extend(layer_results.get(str(layer.get("Arn") or ""), []))
                sha = str(fn.get("CodeSha256") or "")
                markers.extend(sha_results.get(sha, []) if sha else unhashed_results.get(fn_name, []))
                markers = sorted(set(markers))
                if markers:
                    counts["lambda_ai_detected"] += 1
                    fn_arn = str(fn.get("FunctionArn", ""))
                    if fn_arn:
                        discovered_ai_lambda_arns.add(fn_arn)
                    role_arn = str(fn.get("Role") or "")
                    if role_arn:
                        claimed_role_arns.add(role_arn)
                    wkey = f"live-lambda-{fn_name.lower()}"
                    meta_text = f"{fn_name} {fn.get('Description', '')}".lower()
                    is_agentic_marker = any(
                        tok in m.lower() for m in markers for tok in (*_LAMBDA_AGENT_MARKER_TOKENS, "langchain")
                    ) or any(tok in meta_text for tok in _LAMBDA_AGENT_MARKER_TOKENS)
                    has_iam_ai = any(m.startswith("iam_role:") for m in markers)
                    live_entries[wkey] = {
                        "workload_key": wkey,
                        "discovery_source": "live_aws_api",
                        "s3_uris": [],
                        "otel_traces": [],
                        "aws_account_id": account_id,
                        "aws_region": region,
                        "shadow_signals": markers,
                        "manifest": {
                            "workload_key": wkey,
                            "name": fn_name,
                            "description": (
                                f"{fn.get('Description')} [AI signals: {', '.join(markers[:3])}]"
                                if fn.get("Description")
                                else f"Wild AWS Lambda AI workload detected via {', '.join(markers[:3])}"
                            ),
                            "business_unit": "Unassigned (Shadow AI)",
                            "owner_email": "",
                            "aws_service": "lambda",
                            "aws_resource_arns": [fn_arn] if fn_arn else [],
                            "runtime_framework": str(fn.get("Runtime", "aws-lambda")),
                            "orchestration_pattern": "agent_loop" if is_agentic_marker else "single_shot_llm",
                            "iam_permission_scope": "read_write" if (is_agentic_marker or has_iam_ai) else "read_only",
                            "impact_assessment_status": "not_started",
                            "monitoring_enabled": False,
                        },
                    }

        # Wave 2B: ECS Task Definitions correlation
        for fam, td_arn, td in ecs_described:
            ecs_markers: List[str] = []
            t_role = str(td.get("taskRoleArn") or "")
            if t_role and t_role in ai_role_actions:
                ecs_markers.append(f"iam_role:{ai_role_actions[t_role][0]}")
                claimed_role_arns.add(t_role)
            for cdef in td.get("containerDefinitions", []) or []:
                img = str(cdef.get("image") or "").lower()
                for kw in _ECS_AI_IMAGE_KEYWORDS:
                    if kw in img:
                        ecs_markers.append(f"image:{kw}")
                        break
                for env_item in cdef.get("environment", []) or []:
                    ekey = str(env_item.get("name") or "").upper()
                    if any(ekey.startswith(pref) or ekey == pref for pref in _LAMBDA_AI_ENV_KEY_PREFIXES):
                        ecs_markers.append(f"env_key:{ekey}")
                for sec_item in cdef.get("secrets", []) or []:
                    skey = str(sec_item.get("name") or "").upper()
                    if any(skey.startswith(pref) or skey == pref for pref in _LAMBDA_AI_ENV_KEY_PREFIXES):
                        ecs_markers.append(f"secret_key:{skey}")
                cmd_parts = list(cdef.get("entryPoint") or []) + list(cdef.get("command") or [])
                cmd_str = " ".join(str(p) for p in cmd_parts).lower()
                if cmd_str:
                    for tok in ("langgraph", "langchain", "crewai", "autogen", "vllm", "ollama", "litellm", "strands", "openai", "anthropic", "bedrock"):
                        if tok in cmd_str:
                            ecs_markers.append(f"cmd:{tok}")
            if ecs_markers:
                counts["ecs_ai_tasks"] += 1
                wkey = f"live-ecs-{_slugify_key(fam)}"
                is_ecs_agent = any(tok in m.lower() for m in ecs_markers for tok in ("langchain", "langgraph", "agent", "crewai", "autogen", "strands"))
                live_entries[wkey] = {
                    "workload_key": wkey,
                    "discovery_source": "ecs_task_def",
                    "s3_uris": [],
                    "otel_traces": [],
                    "aws_account_id": account_id,
                    "aws_region": region,
                    "shadow_signals": sorted(set(ecs_markers)),
                    "manifest": {
                        "workload_key": wkey,
                        "name": fam,
                        "description": f"Wild ECS Task Definition detected via {', '.join(sorted(set(ecs_markers))[:3])}",
                        "business_unit": "Unassigned (Shadow AI)",
                        "owner_email": "",
                        "aws_service": "ecs",
                        "aws_resource_arns": [td_arn],
                        "runtime_framework": "aws-ecs",
                        "orchestration_pattern": "agent_loop" if is_ecs_agent else "single_shot_llm",
                        "iam_permission_scope": "read_write" if t_role in ai_role_actions else "read_only",
                        "impact_assessment_status": "not_started",
                        "monitoring_enabled": False,
                    },
                }

        # Wave 2C: Step Functions correlation
        for sm_name, sm_arn, sm_desc in sfn_described:
            sfn_role = str(sm_desc.get("roleArn") or "")
            defn_str = str(sm_desc.get("definition") or "")
            defn_l = defn_str.lower()
            sfn_markers: List[str] = []
            for pat in ("bedrock:invokemodel", "bedrock:invokeagent", "sagemaker:invokeendpoint", "sagemaker:createtransformjob"):
                if pat in defn_l:
                    sfn_markers.append(f"asl:{pat}")
            for l_arn in discovered_ai_lambda_arns:
                if l_arn and l_arn.lower() in defn_l:
                    sfn_markers.append(f"asl_lambda:{l_arn.split(':')[-1]}")
            if sfn_markers:
                if sfn_role:
                    claimed_role_arns.add(sfn_role)
                counts["stepfunctions_ai"] += 1
                wkey = f"live-sfn-{_slugify_key(sm_name)}"
                live_entries[wkey] = {
                    "workload_key": wkey,
                    "discovery_source": "step_functions",
                    "s3_uris": [],
                    "otel_traces": [],
                    "aws_account_id": account_id,
                    "aws_region": region,
                    "shadow_signals": sorted(set(sfn_markers)),
                    "manifest": {
                        "workload_key": wkey,
                        "name": sm_name,
                        "description": f"AWS Step Functions AI workflow detected via {', '.join(sfn_markers[:3])}",
                        "business_unit": "Unassigned (Shadow AI)",
                        "owner_email": "",
                        "aws_service": "stepfunctions",
                        "aws_resource_arns": [sm_arn],
                        "runtime_framework": "aws-step-functions",
                        "orchestration_pattern": "step_functions_agent_workflow" if _asl_has_agent_loop(defn_str) else "single_shot_llm",
                        "iam_permission_scope": "read_write",
                        "impact_assessment_status": "not_started",
                        "monitoring_enabled": True,
                    },
                }

        # Wave 2D: API Gateway correlation
        for api_id, api_name, int_uris in v2_apis:
            matched_uris = [
                uri for uri in int_uris
                if any(k in uri.lower() for k in ("bedrock", "sagemaker"))
                or any(l_arn.lower() in uri.lower() for l_arn in discovered_ai_lambda_arns if l_arn)
            ]
            if matched_uris:
                counts["apigateway_ai"] += 1
                wkey = f"live-apigw-{_slugify_key(api_name)}"
                live_entries[wkey] = {
                    "workload_key": wkey,
                    "discovery_source": "api_gateway",
                    "s3_uris": [],
                    "otel_traces": [],
                    "aws_account_id": account_id,
                    "aws_region": region,
                    "integration_uris": matched_uris,
                    "shadow_signals": [f"apigw_integration:{u[:60]}" for u in matched_uris[:3]],
                    "manifest": {
                        "workload_key": wkey,
                        "name": api_name,
                        "description": f"API Gateway HTTP API fronting AI backend ({matched_uris[0][:80]})",
                        "business_unit": "Unassigned (Shadow AI)",
                        "owner_email": "",
                        "aws_service": "apigateway",
                        "aws_resource_arns": [f"arn:aws:apigateway:{region}::/apis/{api_id}"],
                        "runtime_framework": "aws-apigateway-v2",
                        "orchestration_pattern": "single_shot_llm",
                        "iam_permission_scope": "read_only",
                        "impact_assessment_status": "not_started",
                        "monitoring_enabled": True,
                    },
                }
        for api_id, api_name in v1_apis:
            if any(k in api_name.lower() for k in ("ai", "llm", "bedrock", "agent", "rag", "ml")):
                counts["apigateway_ai"] += 1
                wkey = f"live-apigw-{_slugify_key(api_name)}"
                live_entries.setdefault(wkey, {
                    "workload_key": wkey,
                    "discovery_source": "api_gateway",
                    "s3_uris": [],
                    "otel_traces": [],
                    "aws_account_id": account_id,
                    "aws_region": region,
                    "shadow_signals": [f"apigw_rest:{api_name}"],
                    "manifest": {
                        "workload_key": wkey,
                        "name": api_name,
                        "description": f"API Gateway REST API ({api_name}) with AI naming signal",
                        "business_unit": "Unassigned (Shadow AI)",
                        "owner_email": "",
                        "aws_service": "apigateway",
                        "aws_resource_arns": [f"arn:aws:apigateway:{region}::/restapis/{api_id}"],
                        "runtime_framework": "aws-apigateway",
                        "orchestration_pattern": "single_shot_llm",
                        "iam_permission_scope": "read_only",
                        "impact_assessment_status": "not_started",
                        "monitoring_enabled": True,
                    },
                })

        # Wave 2E: Register unclaimed standalone IAM AI principals
        for wkey, (r_arn, entry) in iam_candidate_entries.items():
            if r_arn not in claimed_role_arns and wkey not in live_entries:
                live_entries[wkey] = entry

        # Wave 2F: Parallel CloudWatch Bedrock Invocation Logs, Route53 Egress & Wild CW Logs sampling
        if not cw_list_w:
            if "/aws/bedrock/modelinvocations" in all_lgs:
                bedrock_log_groups.add("/aws/bedrock/modelinvocations")

            def _sample_recent_log_messages(lg_name: str, limit: int = 25, max_streams: int = 5) -> List[str]:
                msgs: List[str] = []
                if hasattr(logs_client, "describe_log_streams") and hasattr(logs_client, "get_log_events"):
                    st_resp = logs_client.describe_log_streams(
                        logGroupName=lg_name,
                        orderBy="LastEventTime",
                        descending=True,
                        limit=max_streams,
                    )
                    for st in (st_resp.get("logStreams", []) or [])[:max_streams]:
                        sname = st.get("logStreamName")
                        if not sname:
                            continue
                        ev_r = logs_client.get_log_events(
                            logGroupName=lg_name,
                            logStreamName=sname,
                            limit=limit,
                            startFromHead=False,
                        )
                        msgs.extend(str(e.get("message") or "") for e in ev_r.get("events", []) or [])
                if not msgs and hasattr(logs_client, "filter_log_events"):
                    f_r = logs_client.filter_log_events(logGroupName=lg_name, limit=limit)
                    msgs = [str(e.get("message") or "") for e in f_r.get("events", []) or []]
                return msgs

            cw_targets: List[Tuple[str, bool, bool, bool]] = []
            for b_lg in sorted(bedrock_log_groups):
                cw_targets.append((b_lg, True, False, False))
            for lg_name in all_lgs:
                if not lg_name or lg_name.startswith("/truvanai/ai/") or lg_name in bedrock_log_groups:
                    continue
                lg_l = lg_name.lower()
                is_egress = any(k in lg_l for k in ("route53", "resolver", "flowlog", "vpc", "egress"))
                is_wild = any(k in lg_l for k in ("ai", "llm", "agent", "rag", "bedrock", "openai", "anthropic", "shadow"))
                if is_egress or is_wild:
                    cw_targets.append((lg_name, False, is_egress, is_wild))

            def _fetch_target(item: Tuple[str, bool, bool, bool]) -> Tuple[str, bool, bool, bool, List[str]]:
                lg_n, is_b, is_e, is_w = item
                try:
                    return lg_n, is_b, is_e, is_w, _sample_recent_log_messages(lg_n, limit=50 if is_b else 25)
                except ClientError as exc:
                    logger.debug("CW log sampling skipped for %s: %s", lg_n, exc)
                    return lg_n, is_b, is_e, is_w, []

            sampled_cw: List[Tuple[str, bool, bool, bool, List[str]]] = []
            if cw_targets:
                with ThreadPoolExecutor(max_workers=min(8, len(cw_targets))) as pool:
                    sampled_cw = list(pool.map(_fetch_target, cw_targets))

            for lg_name, is_bedrock_lg, is_egress_lg, is_wild_ai_lg, msgs in sampled_cw:
                if is_bedrock_lg:
                    for msg in msgs:
                        try:
                            rec = json.loads(msg)
                        except Exception as exc:
                            logger.debug("Skipping non-JSON Bedrock invocation log line in %s: %s", lg_name, exc)
                            continue
                        caller_arn = str(((rec.get("identity") or {}).get("arn")) or "")
                        model_id = str(rec.get("modelId") or "")
                        if not caller_arn and not model_id:
                            continue
                        caller_short = caller_arn.split("/")[-1] or "unknown"
                        wkey = f"shadow-bedrock-caller-{_slugify_key(caller_short)}"
                        if wkey not in live_entries:
                            counts["bedrock_invocation_callers"] += 1
                            live_entries[wkey] = {
                                "workload_key": wkey,
                                "discovery_source": "bedrock_invocation_log",
                                "s3_uris": [],
                                "otel_traces": [],
                                "aws_account_id": account_id,
                                "aws_region": region,
                                "cloudwatch_log_group": lg_name,
                                "shadow_signals": [f"bedrock_log:{rec.get('operation', 'InvokeModel')}:{model_id}"],
                                "manifest": {
                                    "workload_key": wkey,
                                    "name": f"BedrockCaller:{caller_short}",
                                    "description": f"Unregistered Bedrock caller ({caller_arn}) invoking {model_id} in {lg_name}",
                                    "business_unit": "Unassigned (Shadow AI)",
                                    "owner_email": "",
                                    "aws_service": "bedrock-runtime",
                                    "aws_resource_arns": [caller_arn] if caller_arn else [],
                                    "current_model": model_id,
                                    "model_provider": "anthropic" if "claude" in model_id.lower() else "aws.bedrock",
                                    "runtime_framework": "aws-sdk-direct",
                                    "orchestration_pattern": "single_shot_llm",
                                    "iam_permission_scope": "read_write",
                                    "impact_assessment_status": "not_started",
                                    "monitoring_enabled": True,
                                },
                            }
                if is_egress_lg:
                    domains_hit: set[str] = set()
                    for m in msgs:
                        qname = ""
                        try:
                            parsed_m = json.loads(m)
                            if isinstance(parsed_m, dict) and parsed_m.get("query_name"):
                                qname = str(parsed_m["query_name"]).strip().rstrip(".").lower()
                        except Exception:
                            qname = ""
                        if qname:
                            for dom in _LLM_EGRESS_DOMAINS:
                                if qname == dom:
                                    domains_hit.add(dom)
                        else:
                            m_l = m.lower()
                            for dom in _LLM_EGRESS_DOMAINS:
                                if re.search(rf"(?<![a-z0-9.-]){re.escape(dom)}(?![a-z0-9.-])", m_l):
                                    domains_hit.add(dom)
                    for dom in sorted(domains_hit):
                        counts["network_llm_egress"] += 1
                        wkey = f"shadow-egress-{_slugify_key(dom)}"
                        live_entries.setdefault(wkey, {
                            "workload_key": wkey,
                            "discovery_source": "network_llm_egress",
                            "s3_uris": [],
                            "otel_traces": [],
                            "aws_account_id": account_id,
                            "aws_region": region,
                            "cloudwatch_log_group": lg_name,
                            "shadow_signals": [f"dns_egress:{dom}"],
                            "manifest": {
                                "workload_key": wkey,
                                "name": f"ExternalLLM-Egress:{dom}",
                                "description": f"VPC/Route53 DNS egress to external LLM provider {dom} observed in {lg_name}",
                                "business_unit": "Unassigned (Shadow AI)",
                                "owner_email": "",
                                "aws_service": "vpc-egress",
                                "current_model": "gpt-4o" if "openai" in dom else ("claude-3-5-sonnet" if "anthropic" in dom else "external-llm"),
                                "model_provider": dom.split(".")[1] if "." in dom else "external",
                                "runtime_framework": "external-http-api",
                                "orchestration_pattern": "single_shot_llm",
                                "iam_permission_scope": "read_only",
                                "impact_assessment_status": "not_started",
                                "monitoring_enabled": False,
                            },
                        })
                if is_wild_ai_lg:
                    matched_pats: set[str] = set()
                    for m in msgs:
                        m_l = m.lower()
                        for pat in _WILD_LOG_AI_PATTERNS:
                            if pat in m_l:
                                matched_pats.add(pat)
                    if matched_pats:
                        counts["cloudwatch_wild_logs"] += 1
                        wkey = f"shadow-cw-{_slugify_key(lg_name)}"
                        live_entries.setdefault(wkey, {
                            "workload_key": wkey,
                            "discovery_source": "cloudwatch_wild_log",
                            "s3_uris": [],
                            "otel_traces": [],
                            "aws_account_id": account_id,
                            "aws_region": region,
                            "cloudwatch_log_group": lg_name,
                            "shadow_signals": [f"wild_log:{p}" for p in sorted(matched_pats)],
                            "manifest": {
                                "workload_key": wkey,
                                "name": lg_name.strip("/").split("/")[-1],
                                "description": f"Wild non-convention CloudWatch log group {lg_name} showing AI SDK calls ({', '.join(sorted(matched_pats)[:3])})",
                                "business_unit": "Unassigned (Shadow AI)",
                                "owner_email": "",
                                "aws_service": "cloudwatch",
                                "runtime_framework": "wild-runtime",
                                "orchestration_pattern": "single_shot_llm",
                                "iam_permission_scope": "read_write",
                                "impact_assessment_status": "not_started",
                                "monitoring_enabled": True,
                            },
                        })
            probe_ok["bedrock_invocation_logs"] = True
            probe_ok["egress_wild_logs"] = True

        # Wave 3: Zero-Interference Behavioral Telemetry & Entity Correlation
        lambda_fn_names = [str(fn.get("FunctionName") or "") for fn in fns if fn.get("FunctionName")]
        behavioral_result: Dict[str, Any] = {}
        try:
            b_lg = sorted(bedrock_log_groups)[0] if bedrock_log_groups else DEFAULT_BEDROCK_LOG_GROUP
            dns_lg = next(
                (lg for lg in all_lgs if "route53" in lg.lower() or "resolver" in lg.lower()),
                DEFAULT_DNS_LOG_GROUP,
            )
            behavioral_result = analyze_behavioral_telemetry(
                logs_client=aws_clients.get("logs"),
                cloudtrail_client=aws_clients.get("cloudtrail"),
                s3_client=aws_clients.get("s3"),
                bedrock_log_group=b_lg,
                dns_log_group=dns_lg,
                lambda_names=lambda_fn_names or None,
                iam_role_permissions=ai_role_actions or None,
            )
            for bw in (behavioral_result.get("summary") or {}).get("warnings") or []:
                logger.debug("Behavioral telemetry note: %s", bw)
        except Exception as exc:
            local_warn.append(f"Behavioral telemetry analysis skipped: {exc}")
            behavioral_result = {}

        _correlate_live_entities(
            live_entries,
            behavioral_result=behavioral_result,
            lambda_functions=fns,
            account_id=account_id,
            region=region,
        )

        for k, v in counts.items():
            probe_span.set_attribute(f"truvanai.live_{k}", v)

    return live_entries, counts, discovered_guardrails, probe_ok, local_warn
