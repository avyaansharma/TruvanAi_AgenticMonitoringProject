"""AWS AI Discovery Crawler Agent v2 — Parallel I/O, Incremental SHA-256 Caching, Micro-Batched Gemini, Wild Discovery & Self-Dogfooding."""

from __future__ import annotations

from collections import defaultdict
from concurrent.futures import ThreadPoolExecutor, as_completed
from datetime import datetime, timedelta, timezone
import json
import logging
import time
from typing import Any, Callable, Dict, List, Tuple
import uuid

import boto3
from botocore.exceptions import ClientError
from opentelemetry import context as otel_context
from opentelemetry.trace import SpanKind, Status, StatusCode
from sqlalchemy.orm import Session, sessionmaker

from backend.agents.classifier import (
    build_iso42001_controls_matrix,
    classify_and_recommend,
    classify_and_recommend_batch,
    compute_evidence_hash,
    extract_structural_indicators,
    is_high_confidence_behavioral,
)
from backend.agents.crawler_helpers import (
    _AI_IAM_ACTION_PREFIXES,
    _ECS_AI_IMAGE_KEYWORDS,
    _LAMBDA_AGENT_MARKER_TOKENS,
    _LAMBDA_AI_ENV_KEY_PREFIXES,
    _LAMBDA_AI_KEYWORDS,
    _LLM_EGRESS_DOMAINS,
    _POOL_CONFIG,
    _WILD_LOG_AI_PATTERNS,
    _build_aws_clients,
    _compute_s3_warm_hash,
    _correlate_live_entities,
    _detect_ssm_config_drift,
    _ensure_self_dogfood_agents,
    _extract_ai_actions_from_policy_doc,
    _extract_tools_from_evidence,
    _inspect_lambda_for_ai,
    _load_telemetry_stats_by_workload,
    _parse_date,
    _percentile_95,
    _read_s3_json,
    _slugify_key,
    _upsert_ai_registry,
    collect_live_aws_probes,
)
from backend.aws.seeder import resolve_bucket_name
from backend.config import Settings, get_settings
from backend.db.models import AIRegistry
from backend.telemetry.otel_exporter import current_trace_id_hex

__all__ = [
    "_AI_IAM_ACTION_PREFIXES",
    "_ECS_AI_IMAGE_KEYWORDS",
    "_LAMBDA_AGENT_MARKER_TOKENS",
    "_LAMBDA_AI_ENV_KEY_PREFIXES",
    "_LAMBDA_AI_KEYWORDS",
    "_LLM_EGRESS_DOMAINS",
    "_POOL_CONFIG",
    "_WILD_LOG_AI_PATTERNS",
    "_build_aws_clients",
    "_compute_s3_warm_hash",
    "_correlate_live_entities",
    "_detect_ssm_config_drift",
    "_ensure_self_dogfood_agents",
    "_extract_ai_actions_from_policy_doc",
    "_extract_tools_from_evidence",
    "_inspect_lambda_for_ai",
    "_load_telemetry_stats_by_workload",
    "_parse_date",
    "_percentile_95",
    "_read_s3_json",
    "_slugify_key",
    "_upsert_ai_registry",
    "collect_live_aws_probes",
    "run_crawler_agent",
]

logger = logging.getLogger(__name__)


def run_crawler_agent(
    session_factory: sessionmaker[Session] | Callable[[], Session],
    settings: Settings | None = None,
    tracer: Any = None,
    boto_session: boto3.Session | None = None,
    force_reclassify: bool = False,
) -> Dict[str, Any]:
    """Crawl AWS concurrently (S3, SSM, CloudWatch, Bedrock, SageMaker, Lambda), incrementally classify, and upsert `ai_registry`."""
    t_start = time.perf_counter()
    cfg = settings or get_settings()
    region = cfg.effective_aws_region
    now_dt = datetime.now(timezone.utc)

    if tracer is None:
        from opentelemetry import trace as otel_trace

        tracer = otel_trace.get_tracer("truvanai.crawler", "0.3.0")

    genai_client = None
    if cfg.gemini_api_key.strip():
        try:
            from google import genai

            genai_client = genai.Client(api_key=cfg.gemini_api_key.strip())
        except Exception as exc:
            logger.warning("Could not initialize Gemini client (%s); will fallback per workload.", exc)

    aws_clients = _build_aws_clients(cfg, region, boto_session)
    sts = aws_clients["sts"]
    account_id = sts.get_caller_identity()["Account"]
    bucket = resolve_bucket_name(account_id, region, cfg.truvanai_s3_bucket)

    # Pre-register self-dogfood agents so crawler OTel spans carry real system_id immediately
    init_db_sess = session_factory()
    try:
        self_ids = _ensure_self_dogfood_agents(init_db_sess, account_id, region, cfg, now_dt)
        init_db_sess.commit()
    except Exception as exc:
        logger.warning(
            "Self-dogfood agent pre-registration failed; rolling back: %s",
            exc,
            extra={"stage": "self_dogfood_init", "resource": "ai_registry"},
        )
        init_db_sess.rollback()
        self_ids = {}
    finally:
        init_db_sess.close()

    crawler_sys_id = self_ids.get("truvanai-crawler-agent")
    warnings: List[str] = []
    evidence_by_key: Dict[str, Dict[str, Any]] = {}
    live_probes: Dict[str, int] = {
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
    trace_id_hex = ""

    def _base_attrs(step_idx: int | None = None) -> Dict[str, Any]:
        attrs: Dict[str, Any] = {
            "gen_ai.agent.name": "TruvanAI-Crawler",
            "truvanai.workload_key": "truvanai-crawler-agent",
        }
        if crawler_sys_id:
            attrs["truvanai.system_id"] = crawler_sys_id
        if step_idx is not None:
            attrs["truvanai.step_index"] = step_idx
        return attrs

    with tracer.start_as_current_span(
        "invoke_agent TruvanAI-Crawler",
        kind=SpanKind.INTERNAL,
        attributes={
            **_base_attrs(0),
            "gen_ai.operation.name": "invoke_agent",
            "gen_ai.agent.version": "0.3.0",
            "gen_ai.provider.name": "gcp.gemini" if cfg.gemini_api_key.strip() else "truvanai.heuristic",
            "gen_ai.request.model": cfg.gemini_model if cfg.gemini_api_key.strip() else "heuristic",
            "truvanai.force_reclassify": bool(force_reclassify),
        },
    ) as root_span:
        trace_id_hex = current_trace_id_hex()
        parent_otel_ctx = otel_context.get_current()

        def _with_ctx(fn: Callable[..., Any], *args: Any, **kwargs: Any) -> Any:
            tok = otel_context.attach(parent_otel_ctx)
            try:
                return fn(*args, **kwargs)
            finally:
                otel_context.detach(tok)

        # ---- Stage 1A: Parallel top-level AWS discovery (S3 list, SSM, CloudWatch list, Live APIs) ----
        s3_scan_ok = False
        s3_objects_to_fetch: List[Tuple[str, str, str]] = []  # (wkey, kind, s3_key)
        s3_trace_candidates: Dict[str, List[str]] = defaultdict(list)
        s3_uris_by_wkey: Dict[str, List[str]] = defaultdict(list)
        s3_has_traces: Dict[str, bool] = defaultdict(bool)
        s3_etags_by_wkey: Dict[str, List[Tuple[str, str]]] = defaultdict(list)

        def _collect_s3_list() -> Tuple[bool, List[str]]:
            local_warn: List[str] = []
            ok = False
            s3 = aws_clients["s3"]
            with tracer.start_as_current_span(
                "execute_tool aws_s3_discover",
                kind=SpanKind.CLIENT,
                attributes={
                    **_base_attrs(1),
                    "gen_ai.operation.name": "execute_tool",
                    "gen_ai.tool.name": "aws_s3_discover",
                    "gen_ai.tool.type": "aws_sdk",
                    "aws.s3.bucket": bucket,
                },
            ) as s3_span:
                listed = 0
                try:
                    paginator = s3.get_paginator("list_objects_v2")
                    for page in paginator.paginate(Bucket=bucket, Prefix="workloads/"):
                        for obj in page.get("Contents", []):
                            key = obj["Key"]
                            size = int(obj.get("Size", 512) or 512)
                            etag = str(obj.get("ETag") or "").strip('"')
                            parts = key.split("/")
                            if len(parts) < 3:
                                continue
                            wkey = parts[1].strip().lower()
                            listed += 1
                            s3_uris_by_wkey[wkey].append(f"s3://{bucket}/{key}")
                            if "/otel_traces/" not in key:
                                s3_etags_by_wkey[wkey].append((key, etag))
                            if key.endswith("/manifest.json"):
                                s3_objects_to_fetch.append((wkey, "manifest", key))
                            elif key.endswith("/model_card.json"):
                                s3_objects_to_fetch.append((wkey, "model_card", key))
                            elif key.endswith("/guardrails_policy.json"):
                                s3_objects_to_fetch.append((wkey, "guardrails_policy", key))
                            elif key.endswith("/tools_openapi.json"):
                                s3_objects_to_fetch.append((wkey, "tools_openapi", key))
                            elif "/agent_sessions/" in key and key.endswith(".json"):
                                s3_objects_to_fetch.append((wkey, "session_state", key))
                            elif "/otel_traces/" in key and key.endswith(".json"):
                                # Avoid downloading every trace body during crawl — infer trace presence from metadata!
                                if size > 200:
                                    s3_has_traces[wkey] = True
                                s3_trace_candidates[wkey].append(key)
                    ok = True
                except ClientError as exc:
                    msg = f"S3 discovery error on {bucket}: {exc.response.get('Error', {}).get('Code', exc)}"
                    local_warn.append(msg)
                    s3_span.set_status(Status(StatusCode.ERROR, msg))
                s3_span.set_attribute("truvanai.s3_objects_listed", listed)
            return ok, local_warn

        def _collect_ssm() -> Tuple[Dict[str, Dict[str, Any]], bool, List[str]]:
            local_warn: List[str] = []
            ssm_by_wkey: Dict[str, Dict[str, Any]] = {}
            ssm_ok = False
            ssm = aws_clients["ssm"]
            with tracer.start_as_current_span(
                "execute_tool aws_ssm_discover",
                kind=SpanKind.CLIENT,
                attributes={
                    **_base_attrs(2),
                    "gen_ai.operation.name": "execute_tool",
                    "gen_ai.tool.name": "aws_ssm_discover",
                    "gen_ai.tool.type": "aws_sdk",
                },
            ) as ssm_span:
                ssm_params_read = 0
                try:
                    paginator = ssm.get_paginator("get_parameters_by_path")
                    for page in paginator.paginate(Path="/truvanai/ai-workloads", Recursive=True):
                        for param in page.get("Parameters", []):
                            try:
                                pname = str(param.get("Name", ""))
                                parn = str(
                                    param.get("ARN")
                                    or f"arn:aws:ssm:{region}:{account_id}:parameter{pname}"
                                )
                                cfg_val = json.loads(param["Value"])
                                wkey = cfg_val.get("workload_key")
                                if not wkey and pname.startswith("/truvanai/ai-workloads/"):
                                    segs = pname.split("/")
                                    if len(segs) >= 4:
                                        wkey = segs[3]
                                if wkey:
                                    wkey = str(wkey).strip().lower()
                                    slot = ssm_by_wkey.setdefault(wkey, {})
                                    if param.get("Version") is not None:
                                        slot.setdefault("ssm_versions", {})[pname] = param.get("Version")
                                    if pname.endswith("/governance"):
                                        slot["ssm_governance"] = cfg_val
                                        slot.setdefault("ssm_parameter_arn", parn)
                                    else:
                                        slot["ssm_config"] = cfg_val
                                        slot["ssm_parameter_arn"] = parn
                                    ssm_params_read += 1
                            except Exception as exc:
                                logger.debug(
                                    "Skipping unreadable SSM parameter %s: %s",
                                    param.get("Name", ""),
                                    exc,
                                    extra={"stage": "ssm_discover", "resource": str(param.get("Name", ""))},
                                )
                                continue
                    ssm_ok = True
                except ClientError as exc:
                    local_warn.append(
                        f"SSM discovery skipped: {exc.response.get('Error', {}).get('Code', exc)}"
                    )
                ssm_span.set_attribute("truvanai.ssm_params_read", ssm_params_read)
            return ssm_by_wkey, ssm_ok, local_warn

        def _collect_cw_groups() -> Tuple[Dict[str, str], bool, List[str]]:
            local_warn: List[str] = []
            groups: Dict[str, str] = {}
            cw_ok = False
            logs_client = aws_clients["logs"]
            with tracer.start_as_current_span(
                "execute_tool aws_cloudwatch_discover",
                kind=SpanKind.CLIENT,
                attributes={
                    **_base_attrs(3),
                    "gen_ai.operation.name": "execute_tool",
                    "gen_ai.tool.name": "aws_cloudwatch_discover",
                    "gen_ai.tool.type": "aws_sdk",
                },
            ) as cw_span:
                try:
                    paginator = logs_client.get_paginator("describe_log_groups")
                    for page in paginator.paginate(logGroupNamePrefix="/truvanai/ai/"):
                        for lg in page.get("logGroups", []):
                            lg_name = str(lg.get("logGroupName", ""))
                            wkey = lg_name.removeprefix("/truvanai/ai/").strip("/").lower()
                            if wkey:
                                groups[wkey] = lg_name
                    cw_ok = True
                except ClientError as exc:
                    local_warn.append(
                        f"CloudWatch discovery skipped: {exc.response.get('Error', {}).get('Code', exc)}"
                    )
                cw_span.set_attribute("truvanai.cloudwatch_groups_found", len(groups))
            return groups, cw_ok, local_warn

        def _collect_live_probes() -> Tuple[
            Dict[str, Dict[str, Any]], Dict[str, int], List[str], Dict[str, bool], List[str]
        ]:
            return collect_live_aws_probes(
                aws_clients=aws_clients,
                account_id=account_id,
                region=region,
                tracer=tracer,
                base_attrs=_base_attrs(4),
            )

        db = session_factory()
        discovered_count = 0
        agents_count = 0
        non_agents_count = 0
        gemini_classified_count = 0
        heuristic_classified_count = 0
        deterministic_classified_count = 0
        cached_count = 0
        reclassified_count = 0
        gemini_calls_made = 0
        ssm_synced_count = 0
        cloudwatch_active_count = 0
        config_drift_count = 0
        missing_reconciled_count = 0
        scores: List[int] = []
        s3_etag_skipped_count = 0
        account_guardrails: List[str] = []

        try:
            existing_map = {row.workload_key: row for row in db.query(AIRegistry).all()}
            telemetry_stats_map = _load_telemetry_stats_by_workload(db)

            with ThreadPoolExecutor(max_workers=10) as pool:
                f_s3 = pool.submit(_with_ctx, _collect_s3_list)
                f_ssm = pool.submit(_with_ctx, _collect_ssm)
                f_cw = pool.submit(_with_ctx, _collect_cw_groups)
                f_live = pool.submit(_with_ctx, _collect_live_probes)

                s3_scan_ok, s3_warn = f_s3.result()
                ssm_by_wkey, ssm_scan_ok, ssm_warn = f_ssm.result()
                cw_groups_by_wkey, cw_scan_ok, cw_warn = f_cw.result()
                live_entries, live_probes, account_guardrails, live_probe_ok, live_warn = f_live.result()

                warnings.extend(s3_warn)
                warnings.extend(ssm_warn)
                warnings.extend(cw_warn)
                warnings.extend(live_warn)

                # Compute S3 ETag + SSM + telemetry warm-crawl hash per S3 workload
                s3_etag_hash_by_wkey: Dict[str, str] = {}
                warm_s3_skipped_wkeys: set[str] = set()
                for wkey, uris in s3_uris_by_wkey.items():
                    cur_s3_hash = _compute_s3_warm_hash(
                        s3_etags_by_wkey.get(wkey, []),
                        ssm_by_wkey.get(wkey),
                        telemetry_stats_map.get(wkey),
                        cfg,
                    )
                    s3_etag_hash_by_wkey[wkey] = cur_s3_hash
                    existing_row = existing_map.get(wkey)
                    if (
                        not force_reclassify
                        and cur_s3_hash
                        and existing_row is not None
                        and existing_row.s3_etag_hash == cur_s3_hash
                        and existing_row.classification_source == "gemini"
                    ):
                        warm_s3_skipped_wkeys.add(wkey)

                    evidence_by_key[wkey] = {
                        "workload_key": wkey,
                        "discovery_source": "s3_manifest",
                        "s3_uris": uris,
                        "otel_traces": [],
                        "has_s3_otel_traces": bool(s3_has_traces.get(wkey, False)),
                        "aws_account_id": account_id,
                        "aws_region": region,
                    }
                s3_etag_skipped_count = len(warm_s3_skipped_wkeys)

                # ---- Stage 1B: Concurrent S3 JSON artifact reads (skipped for warm ETag hits) + CloudWatch latest timestamps ----
                def _fetch_s3_artifact(wkey: str, kind: str, key: str) -> Tuple[str, str, Any, str | None]:
                    s3c = aws_clients["s3"]
                    try:
                        return wkey, kind, _read_s3_json(s3c, bucket, key), None
                    except (ClientError, json.JSONDecodeError, UnicodeDecodeError) as exc:
                        return wkey, kind, None, f"Skipped unreadable S3 object {key}: {exc}"

                def _fetch_cw_latest(wkey: str, lg_name: str) -> Tuple[str, str, datetime | None, str | None]:
                    lc = aws_clients["logs"]
                    try:
                        # Fast & accurate: describe_log_streams ordered by LastEventTime descending!
                        if hasattr(lc, "describe_log_streams"):
                            ds_resp = lc.describe_log_streams(
                                logGroupName=lg_name,
                                orderBy="LastEventTime",
                                descending=True,
                                limit=1,
                            )
                            streams = ds_resp.get("logStreams", []) or []
                            if streams:
                                ts_ms = int(
                                    streams[0].get("lastEventTimestamp")
                                    or streams[0].get("lastIngestionTime")
                                    or 0
                                )
                                if ts_ms > 0:
                                    return wkey, lg_name, datetime.fromtimestamp(ts_ms / 1000.0, tz=timezone.utc), None
                        # Fallback for minimal mock clients without describe_log_streams
                        ev_resp = lc.filter_log_events(logGroupName=lg_name, limit=20)
                        evs = ev_resp.get("events", []) or []
                        if evs:
                            max_ts_ms = max(int(e.get("timestamp", 0) or 0) for e in evs)
                            if max_ts_ms > 0:
                                return wkey, lg_name, datetime.fromtimestamp(max_ts_ms / 1000.0, tz=timezone.utc), None
                        return wkey, lg_name, None, None
                    except ClientError as exc:
                        return (
                            wkey,
                            lg_name,
                            None,
                            f"CloudWatch event read skipped for {lg_name}: {exc.response.get('Error', {}).get('Code', exc)}",
                        )

                s3_futs = [
                    pool.submit(_with_ctx, _fetch_s3_artifact, wkey, kind, key)
                    for wkey, kind, key in s3_objects_to_fetch
                    if wkey not in warm_s3_skipped_wkeys
                ]
                cw_futs = [
                    pool.submit(_with_ctx, _fetch_cw_latest, wkey, lg_name)
                    for wkey, lg_name in cw_groups_by_wkey.items()
                ]

                for fut in as_completed(s3_futs):
                    wkey, kind, data, err = fut.result()
                    if err:
                        warnings.append(err)
                    elif data is not None and wkey in evidence_by_key:
                        evidence_by_key[wkey][kind] = data

                cw_latest_by_wkey: Dict[str, datetime | None] = {}
                for fut in as_completed(cw_futs):
                    wkey, lg_name, latest_dt, err = fut.result()
                    if err:
                        warnings.append(err)
                    cw_latest_by_wkey[wkey] = latest_dt

                # Sample at most 1 trace only if a workload lacks manifest orchestration metadata
                sample_trace_futs = []
                for wkey, trace_keys in s3_trace_candidates.items():
                    if wkey in warm_s3_skipped_wkeys:
                        continue
                    ev = evidence_by_key.get(wkey)
                    if not ev:
                        continue
                    man = ev.get("manifest") or {}
                    if not man.get("orchestration_pattern") and trace_keys:
                        sample_trace_futs.append(
                            pool.submit(_with_ctx, _fetch_s3_artifact, wkey, "otel_trace_sample", trace_keys[0])
                        )
                for fut in as_completed(sample_trace_futs):
                    wkey, _kind, data, err = fut.result()
                    if err:
                        warnings.append(err)
                    elif data is not None and wkey in evidence_by_key:
                        evidence_by_key[wkey]["otel_traces"].append(data)

            # ---- Stage 2: Zero-Manifest Wild Synthesis (SSM Orphans, CloudWatch Orphans, Live APIs) ----
            for wkey, ssm_slot in ssm_by_wkey.items():
                if wkey in evidence_by_key:
                    evidence_by_key[wkey].update(ssm_slot)
                else:
                    # SSM-only orphan Shadow AI workload!
                    cfg_data = ssm_slot.get("ssm_config") or {}
                    gov_data = ssm_slot.get("ssm_governance") or {}
                    evidence_by_key[wkey] = {
                        "workload_key": wkey,
                        "discovery_source": "ssm_orphan",
                        "s3_uris": [],
                        "otel_traces": [],
                        "aws_account_id": account_id,
                        "aws_region": region,
                        **ssm_slot,
                        "manifest": {
                            "workload_key": wkey,
                            "name": cfg_data.get("name", wkey),
                            "description": f"Unregistered SSM-only AI workload discovered at {ssm_slot.get('ssm_parameter_arn', '')} without S3 manifest.",
                            "business_unit": "Unassigned (Shadow AI)",
                            "owner_email": gov_data.get("owner_email", ""),
                            "aws_service": cfg_data.get("aws_service", "ssm"),
                            "current_model": cfg_data.get("current_model", ""),
                            "runtime_framework": cfg_data.get("runtime_framework", ""),
                            "orchestration_pattern": cfg_data.get("orchestration_pattern", ""),
                            "iam_permission_scope": cfg_data.get("iam_permission_scope", "read_write"),
                            "impact_assessment_status": gov_data.get("impact_assessment_status", "not_started"),
                            "eu_ai_act_category": gov_data.get("eu_ai_act_category", "high_risk"),
                            "data_classification": gov_data.get("data_classification", "confidential"),
                            "pii_exposure": bool(gov_data.get("pii_exposure", False)),
                            "guardrails_configured": gov_data.get("guardrails_configured", []),
                            "monitoring_enabled": bool(cfg_data.get("monitoring_enabled", False)),
                        },
                    }

            for wkey, lg_name in cw_groups_by_wkey.items():
                if wkey in evidence_by_key:
                    evidence_by_key[wkey]["cloudwatch_log_group"] = lg_name
                    evidence_by_key[wkey]["last_cloudwatch_event_at"] = cw_latest_by_wkey.get(wkey)
                else:
                    # CloudWatch-only orphan Shadow AI workload!
                    evidence_by_key[wkey] = {
                        "workload_key": wkey,
                        "discovery_source": "cloudwatch_orphan",
                        "s3_uris": [],
                        "otel_traces": [],
                        "aws_account_id": account_id,
                        "aws_region": region,
                        "cloudwatch_log_group": lg_name,
                        "last_cloudwatch_event_at": cw_latest_by_wkey.get(wkey),
                        "manifest": {
                            "workload_key": wkey,
                            "name": wkey,
                            "description": f"Unregistered CloudWatch-only AI workload emitting logs to {lg_name} without S3 manifest or SSM config.",
                            "business_unit": "Unassigned (Shadow AI)",
                            "owner_email": "",
                            "aws_service": "cloudwatch",
                            "iam_permission_scope": "read_write",
                            "impact_assessment_status": "not_started",
                            "monitoring_enabled": True,
                        },
                    }

            for wkey, live_ev in live_entries.items():
                if wkey not in evidence_by_key:
                    evidence_by_key[wkey] = live_ev
                else:
                    if live_ev.get("behavioral_profile") and not evidence_by_key[wkey].get("behavioral_profile"):
                        evidence_by_key[wkey]["behavioral_profile"] = live_ev["behavioral_profile"]
                    if live_ev.get("api_gateway_endpoints"):
                        evidence_by_key[wkey].setdefault("api_gateway_endpoints", []).extend(
                            live_ev["api_gateway_endpoints"]
                        )
                    if live_ev.get("correlated_entities"):
                        evidence_by_key[wkey].setdefault("correlated_entities", []).extend(
                            live_ev["correlated_entities"]
                        )

            # Cross-check / attach account-level Bedrock Guardrails metadata
            unique_account_guardrails = sorted(set(account_guardrails))
            if unique_account_guardrails:
                for ev in evidence_by_key.values():
                    ev["account_bedrock_guardrails"] = unique_account_guardrails

            # ---- Stage 3 & 4: SHA-256 Hash Gate + Closed-Loop Telemetry Join + Micro-Batched Gemini ----
            workloads_to_classify: List[Dict[str, Any]] = []
            prepared_meta: Dict[str, Dict[str, Any]] = {}
            cached_results: Dict[str, Dict[str, Any]] = {}

            for wkey, ev in sorted(evidence_by_key.items()):
                if wkey in warm_s3_skipped_wkeys:
                    continue
                manifest = ev.get("manifest")
                if not manifest:
                    continue
                drift_detected, drift_details = _detect_ssm_config_drift(
                    manifest, ev.get("ssm_config")
                )
                ev["config_drift_detected"] = drift_detected
                ev["drift_details"] = drift_details
                if wkey in telemetry_stats_map:
                    ev["observed_telemetry"] = telemetry_stats_map[wkey]

                indicators = extract_structural_indicators(ev)
                ev_hash = compute_evidence_hash(ev, indicators, cfg)
                prepared_meta[wkey] = {
                    "indicators": indicators,
                    "evidence_hash": ev_hash,
                    "drift_detected": drift_detected,
                    "drift_details": drift_details,
                }

                existing = existing_map.get(wkey)
                if (
                    not force_reclassify
                    and existing is not None
                    and existing.evidence_hash == ev_hash
                    and existing.classification_source in ("gemini", "behavioral_deterministic")
                ):
                    # Cache Hit! Zero Gemini calls — still refresh deterministic Annex A matrix & timestamps
                    eff_manifest = dict(manifest)
                    eff_manifest["risk_tier"] = existing.risk_tier
                    model_card_arg = ev.get("model_card") if "model_card" in ev else None
                    matrix = build_iso42001_controls_matrix(
                        eff_manifest,
                        indicators,
                        config_drift_detected=drift_detected,
                        drift_details=drift_details,
                        model_card=model_card_arg,
                    )
                    cached_results[wkey] = {
                        "is_agent": bool(existing.is_agent),
                        "ai_type": existing.ai_type,
                        "autonomy_level": existing.autonomy_level,
                        "agent_indicators": indicators,
                        "classification_confidence": float(existing.classification_confidence or 0.0),
                        "classification_rationale": existing.classification_rationale or "",
                        "classification_source": existing.classification_source,
                        "risk_tier": existing.risk_tier,
                        "eu_ai_act_category": existing.eu_ai_act_category,
                        "data_classification": str(manifest.get("data_classification") or existing.data_classification or "internal"),
                        "guardrails_configured": list(manifest.get("guardrails_configured") or existing.guardrails_configured or []),
                        "compliance_score": int(existing.compliance_score or 0),
                        "compliance_gaps": list(existing.compliance_gaps or []),
                        "iso42001_controls_matrix": matrix,
                        "recommended_model": existing.recommended_model,
                        "recommendation_rationale": existing.recommendation_rationale,
                        "estimated_cost_savings_pct": float(existing.estimated_cost_savings_pct or 0.0),
                        "task_complexity_tier": existing.task_complexity_tier,
                        "_was_cached": True,
                    }
                    cached_count += 1
                else:
                    workloads_to_classify.append(ev)

            # Micro-batched Gemini classification for changed/new workloads with confidence <= 0.8 (batch_size=5).
            # Workloads with high-confidence behavioral telemetry (> 0.8) short-circuit deterministically.
            batch_results: Dict[str, Dict[str, Any]] = {}
            gemini_queue: List[Dict[str, Any]] = []
            for ev in workloads_to_classify:
                wk = str(ev.get("workload_key") or "")
                if is_high_confidence_behavioral(ev, threshold=0.8):
                    det = classify_and_recommend(ev, cfg, genai_client=None)
                    det["classification_source"] = "behavioral_deterministic"
                    batch_results[wk] = det
                else:
                    gemini_queue.append(ev)

            step_cursor = 5

            def _next_chat_attrs() -> Dict[str, Any]:
                nonlocal step_cursor
                attrs = _base_attrs(step_cursor)
                step_cursor += 1
                return attrs

            if gemini_queue:
                g_results, batch_telemetries = classify_and_recommend_batch(
                    gemini_queue,
                    cfg,
                    genai_client=genai_client,
                    batch_size=5,
                    tracer=tracer,
                    span_attrs_fn=_next_chat_attrs,
                )
                batch_results.update(g_results)
                for b_tel in batch_telemetries:
                    wkeys_in_batch = b_tel.get("workload_keys") or []
                    if b_tel.get("gemini_call_made"):
                        gemini_calls_made += 1
                    if b_tel.get("model_auto_migrated_from"):
                        warnings.append(
                            f"Deprecated Gemini model '{b_tel['model_auto_migrated_from']}' auto-migrated to '{b_tel.get('request_model')}'"
                        )
                    if b_tel.get("fallback_reason"):
                        warnings.append(
                            f"Gemini fallback on {','.join(wkeys_in_batch)}: {b_tel['fallback_reason']}"
                        )

            # ---- Stage 5: Upsert all discovered workloads & reconcile missing workloads ----
            seen_keys = set()
            for wkey, ev in sorted(evidence_by_key.items()):
                ssm_arn = str(ev.get("ssm_parameter_arn", "") or "")
                cw_group = str(ev.get("cloudwatch_log_group", "") or "")
                last_cw_at = ev.get("last_cloudwatch_event_at")

                # Warm S3 ETag fast-path hit: 0 S3 GetObject calls, 0 Gemini calls; refresh timestamps only
                if wkey in warm_s3_skipped_wkeys:
                    existing = existing_map.get(wkey)
                    if existing is None:
                        continue
                    seen_keys.add(wkey)
                    existing.last_discovered_at = now_dt
                    existing.missing_since = None
                    existing.s3_artifact_uris = sorted(ev.get("s3_uris", []))
                    if ssm_arn:
                        existing.ssm_parameter_arn = ssm_arn
                    if cw_scan_ok:
                        existing.cloudwatch_log_group = cw_group
                        existing.last_cloudwatch_event_at = last_cw_at
                    elif cw_group:
                        existing.cloudwatch_log_group = cw_group
                        if last_cw_at is not None:
                            existing.last_cloudwatch_event_at = last_cw_at
                    if existing.lifecycle_status == "missing_in_aws":
                        existing.lifecycle_status = "prod"

                    cached_count += 1
                    gemini_classified_count += 1
                    discovered_count += 1
                    if existing.ssm_parameter_arn:
                        ssm_synced_count += 1
                    if existing.cloudwatch_log_group:
                        cloudwatch_active_count += 1
                    if existing.config_drift_detected:
                        config_drift_count += 1
                    if existing.is_agent:
                        agents_count += 1
                    else:
                        non_agents_count += 1
                    scores.append(int(existing.compliance_score or 0))
                    continue

                manifest = ev.get("manifest")
                if not manifest:
                    continue
                seen_keys.add(wkey)
                classified = cached_results.get(wkey) or batch_results.get(wkey)
                if not classified:
                    continue
                was_cached = bool(classified.pop("_was_cached", False))
                classified.pop("llm_telemetry", None)
                meta = prepared_meta[wkey]

                if not was_cached:
                    reclassified_count += 1
                if classified["classification_source"] == "gemini":
                    gemini_classified_count += 1
                elif classified["classification_source"] == "behavioral_deterministic":
                    deterministic_classified_count += 1
                else:
                    heuristic_classified_count += 1

                if ssm_arn:
                    ssm_synced_count += 1
                if cw_group:
                    cloudwatch_active_count += 1
                if meta["drift_detected"]:
                    config_drift_count += 1

                existing = existing_map.get(wkey)
                system_id = existing.system_id if existing else str(uuid.uuid4())
                dep_date = _parse_date(manifest.get("deployment_date"))
                next_rev = now_dt.date() + timedelta(
                    days=90 if classified["risk_tier"] in ("high", "prohibited") else 180
                )
                last_classified_at = (
                    existing.last_classified_at
                    if (was_cached and existing and existing.last_classified_at)
                    else now_dt
                )

                record_data = dict(
                    system_id=system_id,
                    workload_key=wkey,
                    name=manifest.get("name", wkey),
                    description=manifest.get("description", ""),
                    business_unit=manifest.get("business_unit", "Engineering"),
                    owner_email=manifest.get("owner_email", ""),
                    lifecycle_status=manifest.get("lifecycle_status", "prod"),
                    environment=manifest.get("environment", "production"),
                    is_agent=bool(classified["is_agent"]),
                    ai_type=classified["ai_type"],
                    autonomy_level=classified["autonomy_level"],
                    agent_indicators=classified["agent_indicators"],
                    classification_confidence=float(classified["classification_confidence"]),
                    classification_rationale=classified["classification_rationale"],
                    classification_source=classified["classification_source"],
                    org_ai_role=manifest.get("org_ai_role", "deployer"),
                    intended_use=manifest.get("intended_use", ""),
                    risk_tier=classified["risk_tier"],
                    risk_tier_suggested=classified["risk_tier"],
                    eu_ai_act_category=classified["eu_ai_act_category"],
                    data_classification=classified["data_classification"],
                    guardrails_configured=classified["guardrails_configured"],
                    impact_assessment_status=manifest.get("impact_assessment_status", "not_started"),
                    pii_exposure=bool(manifest.get("pii_exposure", False)),
                    human_oversight_mechanism=manifest.get("human_oversight_mechanism", ""),
                    compliance_score=int(classified["compliance_score"]),
                    compliance_gaps=classified["compliance_gaps"],
                    iso42001_controls_matrix=classified["iso42001_controls_matrix"],
                    aws_account_id=account_id,
                    aws_region=region,
                    aws_service=manifest.get("aws_service", "s3"),
                    aws_resource_arns=manifest.get("aws_resource_arns", []),
                    s3_artifact_uris=sorted(ev.get("s3_uris", [])),
                    ssm_parameter_arn=ssm_arn,
                    cloudwatch_log_group=cw_group,
                    last_cloudwatch_event_at=last_cw_at,
                    config_drift_detected=meta["drift_detected"],
                    drift_details=meta["drift_details"],
                    current_model=manifest.get("current_model", ""),
                    model_provider=manifest.get("model_provider", ""),
                    data_sources=manifest.get("data_sources", []),
                    tools_connected=_extract_tools_from_evidence(ev),
                    iam_permission_scope=manifest.get("iam_permission_scope", "read_only"),
                    vendor_name=manifest.get("vendor_name", ""),
                    model_version=manifest.get("model_version", "1.0.0"),
                    deployment_date=dep_date,
                    monitoring_enabled=bool(manifest.get("monitoring_enabled", False)),
                    last_discovered_at=now_dt,
                    last_classified_at=last_classified_at,
                    missing_since=None,
                    evidence_hash=meta["evidence_hash"],
                    s3_etag_hash=s3_etag_hash_by_wkey.get(wkey, ""),
                    discovery_source=str(ev.get("discovery_source", "s3_manifest")),
                    next_review_due=next_rev,
                    recommended_model=classified["recommended_model"],
                    recommendation_rationale=classified["recommendation_rationale"],
                    estimated_cost_savings_pct=float(classified["estimated_cost_savings_pct"]),
                    task_complexity_tier=classified["task_complexity_tier"],
                )

                # Atomic upsert via crawler_helpers._upsert_ai_registry (on_conflict_do_update on workload_key)
                _upsert_ai_registry(db, record_data)

                discovered_count += 1
                if classified["is_agent"]:
                    agents_count += 1
                else:
                    non_agents_count += 1
                scores.append(int(classified["compliance_score"]))

            # Stale workload reconciliation gated per collector success flag
            def _collector_succeeded_for(row: AIRegistry) -> bool:
                src = str(row.discovery_source or "s3_manifest")
                if src == "self_dogfood":
                    return False
                if src == "s3_manifest":
                    return s3_scan_ok
                if src == "ssm_orphan":
                    return ssm_scan_ok
                if src == "cloudwatch_orphan":
                    return cw_scan_ok
                if src == "iam_ai_principal":
                    return bool(live_probe_ok.get("iam", False))
                if src == "ecs_task_def":
                    return bool(live_probe_ok.get("ecs", False))
                if src == "step_functions":
                    return bool(live_probe_ok.get("stepfunctions", False))
                if src == "api_gateway":
                    return bool(live_probe_ok.get("apigateway", False))
                if src == "bedrock_invocation_log":
                    return bool(live_probe_ok.get("bedrock_invocation_logs", False))
                if src in ("network_llm_egress", "cloudwatch_wild_log"):
                    return bool(live_probe_ok.get("egress_wild_logs", False))
                if src == "cloudtrail_invoke":
                    return bool(live_probe_ok.get("cloudtrail", False))
                if src == "live_aws_api":
                    wkey_l = str(row.workload_key or "").lower()
                    svc_l = str(row.aws_service or "").lower()
                    if wkey_l.startswith("live-bedrock-kb-") or svc_l == "bedrock-knowledge-base":
                        return bool(live_probe_ok.get("bedrock_kb", False))
                    if wkey_l.startswith("live-bedrock-") or svc_l == "bedrock-agent":
                        return bool(live_probe_ok.get("bedrock_agents", False))
                    if wkey_l.startswith("live-sagemaker-") or svc_l == "sagemaker":
                        return bool(live_probe_ok.get("sagemaker", False))
                    if wkey_l.startswith("live-lambda-") or svc_l == "lambda":
                        return bool(live_probe_ok.get("lambda", False))
                    return all(
                        bool(live_probe_ok.get(k, False))
                        for k in ("bedrock_agents", "bedrock_kb", "sagemaker", "lambda")
                    )
                return s3_scan_ok

            for wkey, row in existing_map.items():
                if row.aws_region == region and wkey not in seen_keys and _collector_succeeded_for(row):
                    was_missing = row.lifecycle_status == "missing_in_aws"
                    row.lifecycle_status = "missing_in_aws"
                    row.config_drift_detected = False
                    row.drift_details = ""
                    if row.missing_since is None:
                        row.missing_since = now_dt
                    if not was_missing:
                        missing_reconciled_count += 1

            with tracer.start_as_current_span(
                "execute_tool postgres_registry_upsert",
                kind=SpanKind.CLIENT,
                attributes={
                    **_base_attrs(step_cursor),
                    "gen_ai.operation.name": "execute_tool",
                    "gen_ai.tool.name": "postgres_registry_upsert",
                    "gen_ai.tool.type": "database",
                    "truvanai.upserted_count": discovered_count,
                    "truvanai.cached_count": cached_count,
                    "truvanai.s3_etag_skipped_count": s3_etag_skipped_count,
                    "truvanai.reclassified_count": reclassified_count,
                    "truvanai.missing_reconciled_count": missing_reconciled_count,
                },
            ):
                db.commit()
        except Exception as exc:
            db.rollback()
            root_span.set_status(Status(StatusCode.ERROR, str(exc)))
            raise
        finally:
            db.close()

        crawl_duration_ms = round((time.perf_counter() - t_start) * 1000.0, 1)
        avg_score = round(sum(scores) / len(scores), 1) if scores else 0.0
        root_span.set_attribute("truvanai.discovered_count", discovered_count)
        root_span.set_attribute("truvanai.cached_count", cached_count)
        root_span.set_attribute("truvanai.s3_etag_skipped_count", s3_etag_skipped_count)
        root_span.set_attribute("truvanai.s3_manifests_total", len(s3_uris_by_wkey))
        root_span.set_attribute("truvanai.reclassified_count", reclassified_count)
        root_span.set_attribute("truvanai.gemini_calls_made", gemini_calls_made)
        root_span.set_attribute("truvanai.crawl_duration_ms", crawl_duration_ms)
        root_span.set_attribute("truvanai.ssm_synced_count", ssm_synced_count)
        root_span.set_attribute("truvanai.cloudwatch_active_count", cloudwatch_active_count)
        root_span.set_attribute("truvanai.config_drift_count", config_drift_count)
        root_span.set_attribute(
            "truvanai.account_bedrock_guardrails_count", len(set(account_guardrails))
        )

    return {
        "aws_account_id": account_id,
        "aws_region": region,
        "s3_bucket": bucket,
        "discovered_count": discovered_count,
        "agents_count": agents_count,
        "non_agents_count": non_agents_count,
        "gemini_classified_count": gemini_classified_count,
        "heuristic_classified_count": heuristic_classified_count,
        "cached_count": cached_count,
        "s3_etag_skipped_count": s3_etag_skipped_count,
        "s3_manifests_total": len(s3_uris_by_wkey),
        "reclassified_count": reclassified_count,
        "gemini_calls_made": gemini_calls_made,
        "crawl_duration_ms": crawl_duration_ms,
        "ssm_synced_count": ssm_synced_count,
        "cloudwatch_active_count": cloudwatch_active_count,
        "config_drift_count": config_drift_count,
        "missing_reconciled_count": missing_reconciled_count,
        "self_dogfood_registered": sorted(self_ids.keys()),
        "account_bedrock_guardrails": sorted(set(account_guardrails)),
        "live_probes": live_probes,
        "avg_compliance_score": avg_score,
        "warnings": sorted(set(warnings)),
        "trace_id": trace_id_hex,
    }
