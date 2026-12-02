"""Zero-Interference Behavioral Session Analyzer for TruvanAI.

Correlates read-only AWS telemetry across four sources without touching or
instrumenting live workloads:
1. Amazon Bedrock ``ModelInvocationLog`` (CloudWatch Logs + optional S3)
2. AWS CloudTrail data & management events (CloudWatch Logs + ``lookup_events`` fallback)
3. Lambda execution logs (``/aws/lambda/<fn>``) for external-LLM agents
4. Route53 Resolver DNS query logs (``/aws/route53/resolver-query-logs-live``)

Produces deterministic ``behavioral_profile`` classifications keyed by
canonical identity (preserving full STS assumed-role session names so workloads
sharing an IAM role are never merged).
"""

from __future__ import annotations

from collections import defaultdict
from datetime import datetime, timezone
import gzip
import json
import logging
import re
from typing import Any, Dict, Iterable, List, Optional, Sequence, Set, Tuple

from botocore.exceptions import ClientError

logger = logging.getLogger(__name__)

BEHAVIOR_CLASSES = (
    "autonomous_agent",
    "rag_pipeline",
    "single_shot_llm",
    "non_ai",
)

DEFAULT_BEDROCK_LOG_GROUP = "/aws/bedrock/modelinvocations"
DEFAULT_CLOUDTRAIL_LOG_GROUP = "/aws/cloudtrail/truvanai-behavioral"
DEFAULT_DNS_LOG_GROUP = "/aws/route53/resolver-query-logs-live"

_EXTERNAL_AI_DOMAINS: Tuple[str, ...] = (
    "generativelanguage.googleapis.com",
    "api.openai.com",
    "api.anthropic.com",
    "api.cohere.ai",
    "api.mistral.ai",
    "api.groq.com",
    "api.together.xyz",
    "api.perplexity.ai",
)

_WRITE_ACTION_PREFIXES: Tuple[str, ...] = (
    "Put",
    "Update",
    "Delete",
    "Create",
    "BatchWrite",
    "TransactWrite",
    "Copy",
    "Publish",
    "Send",
    "Invoke",
)

_READ_ACTION_PREFIXES: Tuple[str, ...] = (
    "Get",
    "BatchGet",
    "Query",
    "Scan",
    "List",
    "Describe",
    "Head",
    "Select",
)

# Generic AWS runtime plumbing actions (logging, tracing, KMS envelope, ENI, STS, secret/config bootstrap)
# that are NOT application-level agent tool writes or RAG retrievals.
_AWS_RUNTIME_PLUMBING_ACTIONS: frozenset[str] = frozenset(
    {
        "logs:createlogstream",
        "logs:createloggroup",
        "logs:putlogevents",
        "logs:describelogstreams",
        "kms:decrypt",
        "kms:generatedatakey",
        "kms:describekey",
        "xray:puttracesegments",
        "xray:puttelemetryrecords",
        "sts:assumerole",
        "sts:getcalleridentity",
        "ec2:createnetworkinterface",
        "ec2:deletenetworkinterface",
        "ec2:attachnetworkinterface",
        "ec2:describenetworkinterfaces",
        "ssm:getparameter",
        "ssm:getparameters",
        "secretsmanager:getsecretvalue",
    }
)

_DEFAULT_PII_INDICATORS: Tuple[str, ...] = (
    "pii",
    "customer",
    "order",
    "refund",
    "payment",
    "invoice",
    "user",
    "patient",
    "ssn",
    "truvanai-orders-live",
    "truvanai-refund-actions-live",
)

_BROAD_IAM_WRITE_PATTERNS: Tuple[str, ...] = (
    "*",
    "dynamodb:*",
    "dynamodb:putitem",
    "dynamodb:updateitem",
    "dynamodb:deleteitem",
    "dynamodb:batchwriteitem",
    "s3:*",
    "s3:putobject",
    "s3:deleteobject",
    "lambda:*",
    "lambda:invokefunction",
)


# ---------------------------------------------------------------------------
# Timestamp, JSON & Identity Helpers
# ---------------------------------------------------------------------------


def _parse_timestamp_ms(value: Any, fallback_ms: int = 0) -> int:
    """Parse an ISO-8601 string or numeric epoch into milliseconds."""
    if value is None or value == "":
        return fallback_ms
    if isinstance(value, (int, float)):
        num = float(value)
        # Heuristic: values < 1e11 are seconds, >= 1e11 are milliseconds.
        return int(num * 1000) if num < 1e11 else int(num)
    if isinstance(value, datetime):
        dt = value if value.tzinfo else value.replace(tzinfo=timezone.utc)
        return int(dt.timestamp() * 1000)
    if isinstance(value, str):
        text = value.strip()
        if text.isdigit():
            return _parse_timestamp_ms(int(text), fallback_ms)
        try:
            if text.endswith("Z"):
                text = text[:-1] + "+00:00"
            dt = datetime.fromisoformat(text)
            if dt.tzinfo is None:
                dt = dt.replace(tzinfo=timezone.utc)
            return int(dt.timestamp() * 1000)
        except ValueError:
            return fallback_ms
    return fallback_ms


def _safe_json_loads(raw: Any) -> Any:
    """Decode JSON string safely, returning dict/list or None."""
    if isinstance(raw, (dict, list)):
        return raw
    if not isinstance(raw, str):
        return None
    text = raw.strip()
    if not text:
        return None
    try:
        return json.loads(text)
    except (json.JSONDecodeError, TypeError, ValueError):
        return None


def _extract_workload_name(identity: str) -> str:
    """Extract human-readable workload/session name without collapsing identity."""
    if not identity:
        return "unknown"
    if identity.startswith("lambda:"):
        return identity.split(":", 1)[1] or "unknown"
    if "/" in identity:
        return identity.rsplit("/", 1)[-1] or identity
    if ":" in identity:
        return identity.rsplit(":", 1)[-1] or identity
    return identity


def _extract_role_name_from_arn(identity: str) -> str:
    """Extract IAM role name from an STS assumed-role or IAM role ARN."""
    # arn:aws:sts::123456789012:assumed-role/<role_name>/<session_name>
    if ":assumed-role/" in identity:
        after = identity.split(":assumed-role/", 1)[1]
        return after.split("/", 1)[0]
    if ":role/" in identity:
        return identity.split(":role/", 1)[1].rsplit("/", 1)[-1]
    return ""


def _cluster_into_windows(
    timestamps_ms: Sequence[int],
    window_seconds: int = 60,
) -> List[Tuple[int, int]]:
    """Cluster sorted timestamps into tumbling/sliding windows of ``window_seconds``."""
    if not timestamps_ms:
        return []
    win_ms = max(1, int(window_seconds)) * 1000
    sorted_ts = sorted(timestamps_ms)
    windows: List[Tuple[int, int]] = []
    win_start = sorted_ts[0]
    win_end = win_start + win_ms
    for ts in sorted_ts[1:]:
        if ts > win_end:
            windows.append((win_start, win_end))
            win_start = ts
            win_end = win_start + win_ms
    windows.append((win_start, win_end))
    return windows


# ---------------------------------------------------------------------------
# CloudWatch Logs Safe Reader
# ---------------------------------------------------------------------------


def _filter_cw_log_events(
    logs_client: Any,
    log_group_name: str,
    *,
    start_time_ms: int | None = None,
    end_time_ms: int | None = None,
    filter_pattern: str | None = None,
    limit: int = 500,
    warnings: List[str] | None = None,
) -> List[Dict[str, Any]]:
    """Read CloudWatch log events via ``filter_log_events`` with graceful error handling."""
    if logs_client is None or not log_group_name:
        return []
    events: List[Dict[str, Any]] = []
    next_token: str | None = None
    remaining = max(1, int(limit))

    while remaining > 0:
        kwargs: Dict[str, Any] = {
            "logGroupName": log_group_name,
            "limit": min(remaining, 1000),
        }
        if start_time_ms is not None:
            kwargs["startTime"] = int(start_time_ms)
        if end_time_ms is not None:
            kwargs["endTime"] = int(end_time_ms)
        if filter_pattern:
            kwargs["filterPattern"] = filter_pattern
        if next_token:
            kwargs["nextToken"] = next_token

        try:
            resp = logs_client.filter_log_events(**kwargs)
        except ClientError as exc:
            code = exc.response.get("Error", {}).get("Code", str(exc))
            if code != "ResourceNotFoundException" and warnings is not None:
                warnings.append(f"CloudWatch filter_log_events skipped for {log_group_name}: {code}")
            logger.debug("CW filter_log_events skipped for %s: %s", log_group_name, exc)
            break
        except (AttributeError, KeyError, TypeError) as exc:
            if warnings is not None:
                warnings.append(f"CloudWatch filter_log_events failed for {log_group_name}: {exc}")
            logger.debug("CW filter_log_events failed for %s: %s", log_group_name, exc)
            break

        batch = resp.get("events") or []
        events.extend(batch)
        remaining -= len(batch)
        next_token = resp.get("nextToken")
        if not next_token:
            break
        pages = locals().get("_pages", 0) + 1
        _pages = pages
        if pages >= 25:
            break

    if not events and not filter_pattern and hasattr(logs_client, "describe_log_streams") and hasattr(logs_client, "get_log_events"):
        try:
            streams_resp = logs_client.describe_log_streams(
                logGroupName=log_group_name,
                orderBy="LastEventTime",
                descending=True,
                limit=3,
            )
            for st in streams_resp.get("logStreams") or []:
                st_name = st.get("logStreamName")
                if not st_name:
                    continue
                ev_resp = logs_client.get_log_events(
                    logGroupName=log_group_name,
                    logStreamName=st_name,
                    limit=min(limit, 500),
                    startFromHead=False,
                )
                for ev in ev_resp.get("events") or []:
                    ts = int(ev.get("timestamp") or 0)
                    if start_time_ms is not None and ts < int(start_time_ms):
                        continue
                    if end_time_ms is not None and ts > int(end_time_ms):
                        continue
                    events.append(ev)
        except (ClientError, AttributeError, KeyError, TypeError):
            pass

    return events


def _discover_lambda_log_groups(
    logs_client: Any,
    warnings: List[str] | None = None,
) -> List[str]:
    """Discover ``/aws/lambda/*`` log groups when ``lambda_names`` is omitted."""
    if logs_client is None or not hasattr(logs_client, "describe_log_groups"):
        return []
    found: List[str] = []
    try:
        if hasattr(logs_client, "get_paginator"):
            pag = logs_client.get_paginator("describe_log_groups")
            for page in pag.paginate(logGroupNamePrefix="/aws/lambda/"):
                for lg in page.get("logGroups") or []:
                    name = lg.get("logGroupName")
                    if name:
                        found.append(str(name))
        else:
            resp = logs_client.describe_log_groups(logGroupNamePrefix="/aws/lambda/")
            for lg in resp.get("logGroups") or []:
                name = lg.get("logGroupName")
                if name:
                    found.append(str(name))
    except (ClientError, AttributeError, KeyError, TypeError) as exc:
        if warnings is not None:
            warnings.append(f"Lambda log group discovery skipped: {exc}")
        logger.debug("Lambda log group discovery skipped: %s", exc)
    return found


# ---------------------------------------------------------------------------
# 2a. Bedrock ModelInvocationLog Deep Parser
# ---------------------------------------------------------------------------


def parse_bedrock_invocation_record(
    rec: Dict[str, Any],
    fallback_ts_ms: int = 0,
) -> Dict[str, Any] | None:
    """Parse a single Bedrock ``ModelInvocationLog`` record into normalized signals."""
    if not isinstance(rec, dict):
        return None

    identity_arn = str(((rec.get("identity") or {}).get("arn")) or "").strip()
    model_id = str(rec.get("modelId") or "").strip()
    if not identity_arn and not model_id:
        return None

    ts_ms = _parse_timestamp_ms(rec.get("timestamp"), fallback_ms=fallback_ts_ms)
    inp = rec.get("input") or {}
    out = rec.get("output") or {}

    input_tokens = int(inp.get("inputTokenCount") or 0)
    output_tokens = int(out.get("outputTokenCount") or 0)

    input_body = _safe_json_loads(inp.get("inputBodyJson"))
    output_body = _safe_json_loads(out.get("outputBodyJson"))
    has_bodies = isinstance(input_body, dict) or isinstance(output_body, dict)

    tools_declared: List[str] = []
    messages_count = 0
    has_guardrail = False
    stop_reason = ""
    tool_use_blocks = 0

    # Guardrail detection across top-level, input, and inputBodyJson
    for container in (rec, inp, input_body if isinstance(input_body, dict) else {}):
        if container.get("guardrailConfig") or container.get("guardrailIdentifier"):
            has_guardrail = True

    if isinstance(input_body, dict):
        msgs = input_body.get("messages")
        if isinstance(msgs, list):
            messages_count = len(msgs)
            # Check if prior assistant/user toolUse/toolResult blocks exist in history
            for msg in msgs:
                if not isinstance(msg, dict):
                    continue
                content = msg.get("content")
                if isinstance(content, list):
                    for blk in content:
                        if isinstance(blk, dict) and (
                            "toolUse" in blk or blk.get("type") == "tool_use"
                        ):
                            tool_use_blocks += 1

        tool_cfg = input_body.get("toolConfig") or {}
        raw_tools = tool_cfg.get("tools") if isinstance(tool_cfg, dict) else None
        if not raw_tools:
            raw_tools = input_body.get("tools")
        if isinstance(raw_tools, list):
            for t in raw_tools:
                if not isinstance(t, dict):
                    continue
                if "toolSpec" in t and isinstance(t["toolSpec"], dict):
                    tname = t["toolSpec"].get("name")
                else:
                    tname = t.get("name")
                if tname:
                    tools_declared.append(str(tname))

    if isinstance(output_body, dict):
        stop_reason = str(
            output_body.get("stopReason") or output_body.get("stop_reason") or ""
        ).strip()
        # Converse format: output.message.content; Anthropic format: content
        out_msg = (output_body.get("output") or {}).get("message") or {}
        content_blocks = out_msg.get("content") or output_body.get("content") or []
        if isinstance(content_blocks, list):
            for blk in content_blocks:
                if isinstance(blk, dict) and (
                    "toolUse" in blk or blk.get("type") == "tool_use"
                ):
                    tool_use_blocks += 1

    is_tool_use = stop_reason == "tool_use" or tool_use_blocks > 0

    return {
        "identity": identity_arn or f"bedrock:{model_id or 'unknown'}",
        "model_id": model_id,
        "operation": str(rec.get("operation") or "InvokeModel"),
        "timestamp_ms": ts_ms,
        "input_tokens": input_tokens,
        "output_tokens": output_tokens,
        "has_bodies": has_bodies,
        "tools_declared": tools_declared,
        "messages_count": messages_count,
        "has_guardrail": has_guardrail,
        "stop_reason": stop_reason,
        "tool_use_blocks": tool_use_blocks,
        "is_tool_use": is_tool_use,
    }


def fetch_bedrock_invocation_records(
    logs_client: Any = None,
    s3_client: Any = None,
    *,
    log_group_name: str = DEFAULT_BEDROCK_LOG_GROUP,
    s3_bucket: str | None = None,
    s3_prefix: str = "bedrock-logs/",
    start_time_ms: int | None = None,
    end_time_ms: int | None = None,
    limit: int = 500,
    warnings: List[str] | None = None,
) -> List[Dict[str, Any]]:
    """Fetch and parse Bedrock ``ModelInvocationLog`` records from CW Logs and optional S3."""
    parsed: List[Dict[str, Any]] = []

    cw_events = _filter_cw_log_events(
        logs_client,
        log_group_name,
        start_time_ms=start_time_ms,
        end_time_ms=end_time_ms,
        limit=limit,
        warnings=warnings,
    )
    for ev in cw_events:
        obj = _safe_json_loads(ev.get("message"))
        if isinstance(obj, dict):
            rec = parse_bedrock_invocation_record(obj, fallback_ts_ms=int(ev.get("timestamp") or 0))
            if rec is not None:
                parsed.append(rec)

    if s3_client is not None and s3_bucket:
        try:
            resp = s3_client.list_objects_v2(Bucket=s3_bucket, Prefix=s3_prefix, MaxKeys=100)
            for item in (resp.get("Contents") or [])[:50]:
                key = str(item.get("Key") or "")
                if not key or key.endswith("/"):
                    continue
                obj_resp = s3_client.get_object(Bucket=s3_bucket, Key=key)
                raw_bytes = obj_resp["Body"].read()
                if key.endswith(".gz"):
                    raw_bytes = gzip.decompress(raw_bytes)
                text = raw_bytes.decode("utf-8", errors="replace")
                for line in text.splitlines():
                    rec_json = _safe_json_loads(line)
                    if isinstance(rec_json, dict):
                        rec = parse_bedrock_invocation_record(rec_json)
                        if rec is not None:
                            parsed.append(rec)
        except (ClientError, AttributeError, KeyError, OSError) as exc:
            if warnings is not None:
                warnings.append(f"Bedrock S3 log read skipped for s3://{s3_bucket}/{s3_prefix}: {exc}")
            logger.debug("Bedrock S3 log read skipped: %s", exc)

    return parsed


def detect_token_growth_bursts(
    records: Sequence[Dict[str, Any]],
    window_seconds: int = 60,
) -> int:
    """Detect 60s session bursts with monotonic ``inputTokenCount`` growth across >=2 calls.

    Used primarily as the metadata-only fallback when Bedrock request/response
    bodies are redacted or omitted, and also captures multi-turn context growth.
    """
    if len(records) < 2:
        return 0

    by_model: Dict[str, List[Dict[str, Any]]] = defaultdict(list)
    for r in records:
        by_model[str(r.get("model_id") or "")].append(r)

    bursts = 0
    win_ms = max(1, int(window_seconds)) * 1000
    for model_recs in by_model.values():
        ordered = sorted(model_recs, key=lambda x: int(x.get("timestamp_ms") or 0))
        # Group into 60s windows
        window: List[Dict[str, Any]] = []
        win_start = 0
        for rec in ordered:
            ts = int(rec.get("timestamp_ms") or 0)
            if not window:
                window = [rec]
                win_start = ts
            elif ts - win_start <= win_ms:
                window.append(rec)
            else:
                if _window_has_monotonic_token_growth(window):
                    bursts += 1
                window = [rec]
                win_start = ts
        if window and _window_has_monotonic_token_growth(window):
            bursts += 1
    return bursts


def _window_has_monotonic_token_growth(window: Sequence[Dict[str, Any]]) -> bool:
    if len(window) < 2:
        return False
    tokens = [int(r.get("input_tokens") or 0) for r in window]
    if any(t <= 0 for t in tokens):
        return False
    return all(b > a for a, b in zip(tokens, tokens[1:]))


# ---------------------------------------------------------------------------
# 2b. CloudTrail Trail Reader
# ---------------------------------------------------------------------------


def _normalize_aws_action(event_source: str, event_name: str) -> str:
    """Convert CloudTrail ``eventSource`` + ``eventName`` into ``service:Action``."""
    svc = str(event_source or "").split(".", 1)[0].lower().strip()
    name = str(event_name or "").strip()
    if not svc or not name:
        return name or svc
    if svc == "lambda" and name == "Invoke":
        name = "InvokeFunction"
    return f"{svc}:{name}"


def _is_plumbing_action(action: str) -> bool:
    return str(action or "").strip().lower() in _AWS_RUNTIME_PLUMBING_ACTIONS


def _is_write_action(action: str) -> bool:
    if _is_plumbing_action(action):
        return False
    op = action.split(":", 1)[-1] if ":" in action else action
    return any(op.startswith(pref) for pref in _WRITE_ACTION_PREFIXES)


def _is_read_action(action: str) -> bool:
    if _is_plumbing_action(action):
        return False
    op = action.split(":", 1)[-1] if ":" in action else action
    return any(op.startswith(pref) for pref in _READ_ACTION_PREFIXES)


def _extract_cloudtrail_identity(ev: Dict[str, Any]) -> str:
    """Extract canonical identity from CloudTrail event, preserving STS session names."""
    ui = ev.get("userIdentity") or {}
    arn = str(ui.get("arn") or "").strip()
    if arn:
        return arn
    session_ctx = ui.get("sessionContext") or {}
    issuer = (session_ctx.get("sessionIssuer") or {}).get("arn")
    principal_id = str(ui.get("principalId") or "").strip()
    if issuer and principal_id and ":" in principal_id:
        # Fallback if arn omitted but principalId has <role_id>:<session_name>
        return f"{issuer}/{principal_id.split(':', 1)[1]}"
    return str(
        ui.get("userName")
        or principal_id
        or ev.get("Username")
        or "unknown-principal"
    ).strip()


def _extract_cloudtrail_resources(ev: Dict[str, Any]) -> List[str]:
    """Extract resource ARNs / names touched by a CloudTrail event."""
    out: List[str] = []
    for res in ev.get("resources") or ev.get("Resources") or []:
        if not isinstance(res, dict):
            continue
        arn = res.get("ARN") or res.get("ResourceName") or res.get("resourceName")
        if arn:
            out.append(str(arn))
    req = ev.get("requestParameters") or {}
    if isinstance(req, dict):
        for key in ("tableName", "bucketName", "functionName", "key"):
            val = req.get(key)
            if val:
                out.append(str(val))
    return out


def fetch_cloudtrail_events(
    logs_client: Any = None,
    cloudtrail_client: Any = None,
    *,
    log_group_name: str = DEFAULT_CLOUDTRAIL_LOG_GROUP,
    start_time_ms: int | None = None,
    end_time_ms: int | None = None,
    limit: int = 500,
    warnings: List[str] | None = None,
) -> List[Dict[str, Any]]:
    """Fetch CloudTrail events from CW log group, falling back to ``lookup_events``."""
    raw_events: List[Dict[str, Any]] = []

    cw_events = _filter_cw_log_events(
        logs_client,
        log_group_name,
        start_time_ms=start_time_ms,
        end_time_ms=end_time_ms,
        limit=limit,
        warnings=warnings,
    )
    for ev in cw_events:
        parsed = _safe_json_loads(ev.get("message"))
        fallback_ts = int(ev.get("timestamp") or 0)
        if isinstance(parsed, dict):
            if "Records" in parsed and isinstance(parsed["Records"], list):
                for rec in parsed["Records"]:
                    if isinstance(rec, dict):
                        rec.setdefault("_cw_timestamp_ms", fallback_ts)
                        raw_events.append(rec)
            else:
                parsed.setdefault("_cw_timestamp_ms", fallback_ts)
                raw_events.append(parsed)

    # Fallback to cloudtrail.lookup_events if CW log group was empty or unavailable
    if not raw_events and cloudtrail_client is not None:
        try:
            kwargs: Dict[str, Any] = {"MaxResults": min(50, max(1, int(limit)))}
            if start_time_ms is not None:
                kwargs["StartTime"] = datetime.fromtimestamp(start_time_ms / 1000.0, tz=timezone.utc)
            if end_time_ms is not None:
                kwargs["EndTime"] = datetime.fromtimestamp(end_time_ms / 1000.0, tz=timezone.utc)
            resp = cloudtrail_client.lookup_events(**kwargs)
            for item in resp.get("Events") or []:
                ct_str = item.get("CloudTrailEvent")
                ct_obj = _safe_json_loads(ct_str)
                if isinstance(ct_obj, dict):
                    ct_obj.setdefault("_cw_timestamp_ms", _parse_timestamp_ms(item.get("EventTime")))
                    raw_events.append(ct_obj)
                else:
                    raw_events.append(
                        {
                            "eventName": item.get("EventName", ""),
                            "eventSource": item.get("EventSource", ""),
                            "eventTime": item.get("EventTime"),
                            "Username": item.get("Username", ""),
                            "Resources": item.get("Resources") or [],
                        }
                    )
        except (ClientError, AttributeError, KeyError, TypeError) as exc:
            if warnings is not None:
                warnings.append(f"CloudTrail lookup_events skipped: {exc}")
            logger.debug("CloudTrail lookup_events skipped: %s", exc)

    normalized: List[Dict[str, Any]] = []
    for ev in raw_events:
        identity = _extract_cloudtrail_identity(ev)
        action = _normalize_aws_action(ev.get("eventSource", ""), ev.get("eventName", ""))
        ts_ms = _parse_timestamp_ms(
            ev.get("eventTime") or ev.get("EventTime"),
            fallback_ms=int(ev.get("_cw_timestamp_ms") or 0),
        )
        resources = _extract_cloudtrail_resources(ev)
        normalized.append(
            {
                "identity": identity,
                "action": action,
                "is_write": _is_write_action(action),
                "is_read": _is_read_action(action),
                "timestamp_ms": ts_ms,
                "resources": resources,
            }
        )
    return normalized


# ---------------------------------------------------------------------------
# 2c. Lambda Execution Log & Route53 DNS Correlator
# ---------------------------------------------------------------------------


def fetch_lambda_execution_signals(
    logs_client: Any = None,
    *,
    lambda_names: Sequence[str] | None = None,
    start_time_ms: int | None = None,
    end_time_ms: int | None = None,
    limit_per_fn: int = 200,
    warnings: List[str] | None = None,
) -> Dict[str, Dict[str, Any]]:
    """Read ``/aws/lambda/<fn>`` logs and extract LLM turn, tool, and RAG signals."""
    if logs_client is None:
        return {}

    if lambda_names is None:
        log_groups = _discover_lambda_log_groups(logs_client, warnings=warnings)
    else:
        log_groups = [f"/aws/lambda/{name}" if not name.startswith("/aws/lambda/") else name for name in lambda_names]

    results: Dict[str, Dict[str, Any]] = {}
    for lg in log_groups:
        fn_name = lg.rsplit("/", 1)[-1]
        events = _filter_cw_log_events(
            logs_client,
            lg,
            start_time_ms=start_time_ms,
            end_time_ms=end_time_ms,
            limit=limit_per_fn,
            warnings=warnings,
        )
        if not events:
            continue

        turns = 0
        tool_calls = 0
        external_llm_calls = 0
        rag_signals = 0
        single_shot_signals = 0
        bedrock_tool_use_logs = 0
        timestamps_ms: List[int] = []
        traces: Set[str] = set()

        for ev in events:
            ts = int(ev.get("timestamp") or 0)
            if ts:
                timestamps_ms.append(ts)
            msg = str(ev.get("message") or "")
            parsed = _safe_json_loads(msg)
            if isinstance(parsed, dict):
                ev_type = str(parsed.get("event") or "").lower()
                trace_id = parsed.get("trace_id")
                if trace_id:
                    traces.add(str(trace_id))
                if ev_type in ("agent_turn", "llm_turn_start"):
                    turns += 1
                    external_llm_calls += 1
                elif ev_type == "llm_turn_end":
                    if parsed.get("stop_reason") == "tool_use":
                        bedrock_tool_use_logs += 1
                elif ev_type == "tool_call":
                    tool_calls += 1
                elif ev_type == "agent_complete":
                    t_count = int(parsed.get("turns") or 0)
                    tc_count = int(parsed.get("tool_calls") or parsed.get("tool_calls_count") or 0)
                    turns = max(turns, t_count)
                    tool_calls = max(tool_calls, tc_count)
                    if t_count > 0 and external_llm_calls == 0:
                        external_llm_calls += t_count
                elif ev_type in ("rag_lookup_complete", "rag_complete"):
                    rag_signals += 1
                    external_llm_calls += 1
                elif ev_type in ("single_shot_complete",):
                    single_shot_signals += 1
                    external_llm_calls += 1
            else:
                msg_l = msg.lower()
                if any(tok in msg_l for tok in ("functioncall", '"tooluse"', "tool_use", "functiondeclarations")):
                    tool_calls += 1
                    external_llm_calls += 1
                elif any(dom in msg_l for dom in _EXTERNAL_AI_DOMAINS):
                    external_llm_calls += 1

        results[fn_name] = {
            "lambda_name": fn_name,
            "log_group": lg,
            "event_count": len(events),
            "turns": turns,
            "tool_calls": tool_calls + bedrock_tool_use_logs,
            "external_llm_calls": external_llm_calls,
            "rag_signals": rag_signals,
            "single_shot_signals": single_shot_signals,
            "timestamps_ms": timestamps_ms,
            "trace_ids": sorted(traces),
        }

    return results


def fetch_route53_dns_ai_queries(
    logs_client: Any = None,
    *,
    log_group_name: str = DEFAULT_DNS_LOG_GROUP,
    start_time_ms: int | None = None,
    end_time_ms: int | None = None,
    limit: int = 500,
    warnings: List[str] | None = None,
) -> List[Dict[str, Any]]:
    """Read Route53 Resolver query logs and extract external AI provider DNS queries."""
    events = _filter_cw_log_events(
        logs_client,
        log_group_name,
        start_time_ms=start_time_ms,
        end_time_ms=end_time_ms,
        limit=limit,
        warnings=warnings,
    )
    queries: List[Dict[str, Any]] = []
    for ev in events:
        msg = str(ev.get("message") or "")
        parsed = _safe_json_loads(msg)
        qname = ""
        workload_hint = ""
        ts_ms = int(ev.get("timestamp") or 0)

        if isinstance(parsed, dict):
            qname = str(parsed.get("query_name") or parsed.get("queryName") or "").strip().rstrip(".").lower()
            workload_hint = str(
                parsed.get("workload")
                or parsed.get("src_workload")
                or (parsed.get("srcids") or {}).get("instance")
                or ""
            ).strip()
            ts_ms = _parse_timestamp_ms(parsed.get("query_timestamp") or parsed.get("timestamp"), fallback_ms=ts_ms)
        else:
            msg_l = msg.lower()
            for dom in _EXTERNAL_AI_DOMAINS:
                if re.search(rf"(?<![a-z0-9.-]){re.escape(dom)}(?![a-z0-9.-])", msg_l):
                    qname = dom
                    break

        matched_domain = next((dom for dom in _EXTERNAL_AI_DOMAINS if qname == dom or qname.endswith(f".{dom}")), "")
        if matched_domain:
            queries.append(
                {
                    "domain": matched_domain,
                    "timestamp_ms": ts_ms,
                    "workload_hint": workload_hint,
                }
            )
    return queries


# ---------------------------------------------------------------------------
# Classification & Profile Assembly
# ---------------------------------------------------------------------------


def _matches_pii(resource: str, indicators: Tuple[str, ...]) -> bool:
    res_l = resource.lower()
    return any(ind in res_l for ind in indicators)


def _check_iam_least_privilege_gap(
    identity: str,
    observed_actions: Set[str],
    observed_writes: Set[str],
    has_runtime_guardrail: bool,
    iam_role_permissions: Dict[str, Sequence[str]] | None,
) -> Tuple[bool, List[str]]:
    """Detect IAM least-privilege gaps from role permissions and unguarded writes."""
    reasons: List[str] = []
    if observed_writes and not has_runtime_guardrail:
        reasons.append(f"unguarded_write_actions:{','.join(sorted(observed_writes))}")

    if iam_role_permissions:
        role_name = _extract_role_name_from_arn(identity)
        perms = (
            iam_role_permissions.get(identity)
            or iam_role_permissions.get(role_name)
            or []
        )
        perms_l = {str(p).lower().strip() for p in perms}
        obs_l = {a.lower() for a in observed_actions}
        for pat in _BROAD_IAM_WRITE_PATTERNS:
            if pat in perms_l and pat not in obs_l:
                reasons.append(f"unused_broad_permission:{pat}")

    return bool(reasons), reasons


def _classify_identity(
    *,
    tool_use_count: int,
    llm_turn_count: int,
    llm_call_count: int,
    interleaved_tool_loops: int,
    token_growth_bursts: int,
    read_then_llm_only: int,
    rag_signals: int,
    observed_reads: Set[str],
    observed_writes: Set[str],
    external_llm_calls: int,
    dns_ai_queries: int,
    has_any_aws_activity: bool,
) -> Tuple[str, float]:
    """Deterministically classify a workload into one of the 4 behavior classes."""
    is_agent = (
        tool_use_count >= 1
        or interleaved_tool_loops >= 1
        or token_growth_bursts >= 1
        or (llm_turn_count >= 2 and (bool(observed_writes) or len(observed_reads) >= 2))
    )
    if is_agent:
        conf = 0.72
        if tool_use_count >= 1:
            conf += 0.12
        if interleaved_tool_loops >= 1:
            conf += 0.08
        if token_growth_bursts >= 1:
            conf += 0.05
        if observed_writes:
            conf += 0.05
        if dns_ai_queries >= 1 or external_llm_calls >= 1:
            conf += 0.03
        return "autonomous_agent", round(min(0.99, conf), 2)

    is_rag = (
        read_then_llm_only >= 1
        or rag_signals >= 1
        or (llm_call_count >= 1 and len(observed_reads) >= 1 and len(observed_writes) == 0)
    )
    if is_rag:
        conf = 0.84
        if rag_signals >= 1 and len(observed_reads) >= 1:
            conf = 0.92
        return "rag_pipeline", round(conf, 2)

    if llm_call_count >= 1 or external_llm_calls >= 1 or dns_ai_queries >= 1:
        conf = 0.85 if (llm_call_count >= 1 or external_llm_calls >= 1) else 0.72
        return "single_shot_llm", round(conf, 2)

    conf = 0.90 if has_any_aws_activity else 0.50
    return "non_ai", round(conf, 2)


def analyze_behavioral_telemetry(
    logs_client: Any = None,
    cloudtrail_client: Any = None,
    s3_client: Any = None,
    *,
    bedrock_log_group: str = DEFAULT_BEDROCK_LOG_GROUP,
    bedrock_s3_bucket: str | None = None,
    bedrock_s3_prefix: str = "bedrock-logs/",
    cloudtrail_log_group: str = DEFAULT_CLOUDTRAIL_LOG_GROUP,
    dns_log_group: str = DEFAULT_DNS_LOG_GROUP,
    lambda_names: Sequence[str] | None = None,
    iam_role_permissions: Dict[str, Sequence[str]] | None = None,
    pii_resource_hints: Sequence[str] | None = None,
    start_time_ms: int | None = None,
    end_time_ms: int | None = None,
    window_seconds: int = 60,
    max_events_per_source: int = 500,
) -> Dict[str, Any]:
    """Correlate Bedrock, CloudTrail, Lambda, and Route53 DNS logs into behavioral profiles.

    Returns a dictionary containing:
    - ``profiles_by_identity``: dict keyed by canonical identity (full ARN or ``lambda:<name>``)
    - ``profiles_by_workload``: dict keyed by short workload/session name
    - ``summary``: aggregate counts and non-fatal warnings
    """
    warnings: List[str] = []
    pii_indicators = tuple(
        list(_DEFAULT_PII_INDICATORS) + [str(h).lower() for h in (pii_resource_hints or []) if h]
    )

    # 1. Fetch all 4 telemetry streams
    bedrock_records = fetch_bedrock_invocation_records(
        logs_client=logs_client,
        s3_client=s3_client,
        log_group_name=bedrock_log_group,
        s3_bucket=bedrock_s3_bucket,
        s3_prefix=bedrock_s3_prefix,
        start_time_ms=start_time_ms,
        end_time_ms=end_time_ms,
        limit=max_events_per_source,
        warnings=warnings,
    )
    ct_events = fetch_cloudtrail_events(
        logs_client=logs_client,
        cloudtrail_client=cloudtrail_client,
        log_group_name=cloudtrail_log_group,
        start_time_ms=start_time_ms,
        end_time_ms=end_time_ms,
        limit=max_events_per_source,
        warnings=warnings,
    )
    lambda_signals = fetch_lambda_execution_signals(
        logs_client=logs_client,
        lambda_names=lambda_names,
        start_time_ms=start_time_ms,
        end_time_ms=end_time_ms,
        limit_per_fn=min(max_events_per_source, 250),
        warnings=warnings,
    )
    dns_queries = fetch_route53_dns_ai_queries(
        logs_client=logs_client,
        log_group_name=dns_log_group,
        start_time_ms=start_time_ms,
        end_time_ms=end_time_ms,
        limit=max_events_per_source,
        warnings=warnings,
    )

    # 2. Index Bedrock & CloudTrail by canonical identity (preserving STS session name!)
    bedrock_by_id: Dict[str, List[Dict[str, Any]]] = defaultdict(list)
    for rec in bedrock_records:
        bedrock_by_id[rec["identity"]].append(rec)

    ct_by_id: Dict[str, List[Dict[str, Any]]] = defaultdict(list)
    for ev in ct_events:
        ct_by_id[ev["identity"]].append(ev)

    # Map workload short name -> canonical ARN(s) already seen in Bedrock/CloudTrail
    known_identities: Set[str] = set(bedrock_by_id.keys()) | set(ct_by_id.keys())
    short_to_canonical: Dict[str, str] = {}
    for cid in sorted(known_identities):
        short = _extract_workload_name(cid)
        short_to_canonical.setdefault(short, cid)

    lambda_by_id: Dict[str, Dict[str, Any]] = {}
    for fn_name, sig in lambda_signals.items():
        cid = short_to_canonical.get(fn_name, f"lambda:{fn_name}")
        known_identities.add(cid)
        lambda_by_id[cid] = sig

    # Correlate Route53 DNS queries to identities by workload_hint or 60s window overlap
    dns_by_id: Dict[str, List[Dict[str, Any]]] = defaultdict(list)
    win_ms = max(1, int(window_seconds)) * 1000
    for dq in dns_queries:
        hint = dq.get("workload_hint") or ""
        if hint and hint in short_to_canonical:
            dns_by_id[short_to_canonical[hint]].append(dq)
            continue
        if hint and f"lambda:{hint}" in known_identities:
            dns_by_id[f"lambda:{hint}"].append(dq)
            continue
        # Temporal correlation within 60s window for external-LLM Lambda workloads
        dq_ts = int(dq.get("timestamp_ms") or 0)
        matched_any = False
        for cid, lsig in lambda_by_id.items():
            if lsig.get("external_llm_calls", 0) > 0:
                if dq_ts == 0 or not lsig["timestamps_ms"] or any(
                    abs(dq_ts - lts) <= win_ms for lts in lsig["timestamps_ms"]
                ):
                    dns_by_id[cid].append(dq)
                    matched_any = True
        if not matched_any and hint:
            cid = f"lambda:{hint}"
            known_identities.add(cid)
            dns_by_id[cid].append(dq)

    # 3. Build deterministic behavioral profile per canonical identity
    profiles_by_identity: Dict[str, Dict[str, Any]] = {}
    profiles_by_workload: Dict[str, Dict[str, Any]] = {}
    class_counts: Dict[str, int] = {cls: 0 for cls in BEHAVIOR_CLASSES}

    for cid in sorted(known_identities):
        b_recs = bedrock_by_id.get(cid, [])
        c_evs = ct_by_id.get(cid, [])
        l_sig = lambda_by_id.get(cid)
        d_qs = dns_by_id.get(cid, [])

        workload_name = _extract_workload_name(cid)
        models_observed = sorted({r["model_id"] for r in b_recs if r.get("model_id")})
        has_runtime_guardrail = any(r.get("has_guardrail") for r in b_recs)
        bedrock_tool_use = sum(1 for r in b_recs if r.get("is_tool_use"))
        bedrock_turns = max([int(r.get("messages_count") or 0) for r in b_recs] or [0])
        bedrock_turns = max(bedrock_turns, len(b_recs))
        token_growth_bursts = detect_token_growth_bursts(b_recs, window_seconds=window_seconds)

        observed_actions: Set[str] = {ev["action"] for ev in c_evs if ev.get("action")}
        observed_writes: Set[str] = {
            ev["action"]
            for ev in c_evs
            if ev.get("is_write") and ev.get("action") and not _is_plumbing_action(ev["action"])
        }
        observed_reads: Set[str] = {
            ev["action"]
            for ev in c_evs
            if ev.get("is_read") and ev.get("action") and not _is_plumbing_action(ev["action"])
        }
        touched_pii: Set[str] = set()
        for ev in c_evs:
            for res in ev.get("resources") or []:
                if _matches_pii(res, pii_indicators):
                    touched_pii.add(res)

        # Window-based correlation: interleaved tool loops & read_then_llm_only
        all_ts = (
            [int(r.get("timestamp_ms") or 0) for r in b_recs]
            + [int(ev.get("timestamp_ms") or 0) for ev in c_evs]
            + (list(l_sig.get("timestamps_ms") or []) if l_sig else [])
        )
        windows = _cluster_into_windows(all_ts, window_seconds=window_seconds)
        sessions_analyzed = max(1, len(windows)) if all_ts else 0

        interleaved_tool_loops = 0
        read_then_llm_only = 0
        ext_calls = int(l_sig.get("external_llm_calls") or 0) if l_sig else 0
        l_turns = int(l_sig.get("turns") or 0) if l_sig else 0
        l_tools = int(l_sig.get("tool_calls") or 0) if l_sig else 0
        rag_signals = int(l_sig.get("rag_signals") or 0) if l_sig else 0

        for w_start, w_end in windows:
            w_ct = [
                e
                for e in c_evs
                if w_start <= int(e.get("timestamp_ms") or 0) <= w_end
                and not _is_plumbing_action(str(e.get("action") or ""))
            ]
            w_br = [r for r in b_recs if w_start <= int(r.get("timestamp_ms") or 0) <= w_end]
            w_lam_ts = [t for t in (l_sig.get("timestamps_ms") or [] if l_sig else []) if w_start <= t <= w_end]

            w_reads = [e for e in w_ct if e.get("is_read")]
            w_writes = [e for e in w_ct if e.get("is_write")]
            w_distinct_actions = {e.get("action") for e in w_ct if e.get("action")}
            has_w_llm = bool(w_br) or (bool(w_lam_ts) and ext_calls > 0)

            if has_w_llm and (len(w_distinct_actions) >= 2 or (len(w_ct) >= 2 and bool(w_writes))):
                interleaved_tool_loops += 1
            elif has_w_llm and len(w_reads) == 1 and len(w_writes) == 0 and len(w_distinct_actions) == 1:
                read_then_llm_only += 1

        total_tool_use = bedrock_tool_use + l_tools
        total_llm_turns = max(bedrock_turns, l_turns)
        total_llm_calls = len(b_recs) + ext_calls

        iam_gap, iam_gap_reasons = _check_iam_least_privilege_gap(
            identity=cid,
            observed_actions=observed_actions,
            observed_writes=observed_writes,
            has_runtime_guardrail=has_runtime_guardrail,
            iam_role_permissions=iam_role_permissions,
        )

        behavior_class, confidence = _classify_identity(
            tool_use_count=total_tool_use,
            llm_turn_count=total_llm_turns,
            llm_call_count=total_llm_calls,
            interleaved_tool_loops=interleaved_tool_loops,
            token_growth_bursts=token_growth_bursts,
            read_then_llm_only=read_then_llm_only,
            rag_signals=rag_signals,
            observed_reads=observed_reads,
            observed_writes=observed_writes,
            external_llm_calls=ext_calls,
            dns_ai_queries=len(d_qs),
            has_any_aws_activity=bool(c_evs or l_sig),
        )
        class_counts[behavior_class] += 1

        evidence_sources: List[str] = []
        if b_recs:
            evidence_sources.append("bedrock_invocation_log")
        if c_evs:
            evidence_sources.append("cloudtrail")
        if l_sig:
            evidence_sources.append("lambda_logs")
        if d_qs:
            evidence_sources.append("route53_dns")

        profile: Dict[str, Any] = {
            "identity": cid,
            "workload_name": workload_name,
            "inferred_behavior_class": behavior_class,
            "behavior_confidence": confidence,
            "has_runtime_guardrail": has_runtime_guardrail,
            "observed_aws_actions": sorted(observed_actions),
            "observed_write_actions": sorted(observed_writes),
            "touched_pii_resources": sorted(touched_pii),
            "iam_least_privilege_gap": iam_gap,
            "iam_gap_reasons": iam_gap_reasons,
            "tool_use_count": total_tool_use,
            "llm_turn_count": total_llm_turns,
            "interleaved_tool_loops": interleaved_tool_loops,
            "external_llm_calls": ext_calls,
            "dns_ai_queries": len(d_qs),
            "token_growth_bursts": token_growth_bursts,
            "read_then_llm_only": read_then_llm_only,
            "sessions_analyzed": sessions_analyzed,
            "models_observed": models_observed,
            "dns_domains_queried": sorted({q["domain"] for q in d_qs}),
            "evidence_sources": evidence_sources,
        }
        profiles_by_identity[cid] = profile
        profiles_by_workload.setdefault(workload_name, profile)

    return {
        "profiles_by_identity": profiles_by_identity,
        "profiles_by_workload": profiles_by_workload,
        "summary": {
            "total_identities": len(profiles_by_identity),
            "by_behavior_class": class_counts,
            "total_bedrock_records": len(bedrock_records),
            "total_cloudtrail_events": len(ct_events),
            "total_lambda_log_events": sum(s["event_count"] for s in lambda_signals.values()),
            "total_dns_ai_queries": len(dns_queries),
            "warnings": warnings,
        },
    }
