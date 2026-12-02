"""Unit tests for Phase 3 Behavioral Session Analyzer."""

from __future__ import annotations

import json
from typing import Any, Dict, List

from botocore.exceptions import ClientError

from backend.agents.behavioral_analyzer import (
    DEFAULT_BEDROCK_LOG_GROUP,
    DEFAULT_CLOUDTRAIL_LOG_GROUP,
    DEFAULT_DNS_LOG_GROUP,
    analyze_behavioral_telemetry,
)


class FakeLogsClient:
    """In-memory mock for CloudWatch Logs ``filter_log_events`` & ``describe_log_groups``."""

    def __init__(
        self,
        events_by_group: Dict[str, List[Dict[str, Any]]] | None = None,
        errors_by_group: Dict[str, Exception] | None = None,
    ) -> None:
        self.events_by_group = events_by_group or {}
        self.errors_by_group = errors_by_group or {}

    def describe_log_groups(self, logGroupNamePrefix: str = "") -> Dict[str, Any]:
        groups = [
            {"logGroupName": lg}
            for lg in sorted(self.events_by_group.keys())
            if lg.startswith(logGroupNamePrefix)
        ]
        return {"logGroups": groups}

    def filter_log_events(
        self,
        logGroupName: str,
        **kwargs: Any,
    ) -> Dict[str, Any]:
        if logGroupName in self.errors_by_group:
            raise self.errors_by_group[logGroupName]
        if logGroupName not in self.events_by_group:
            raise ClientError(
                {"Error": {"Code": "ResourceNotFoundException", "Message": "Log group not found"}},
                "FilterLogEvents",
            )
        return {"events": self.events_by_group[logGroupName]}


class FakeCloudTrailClient:
    """In-memory mock for CloudTrail ``lookup_events``."""

    def __init__(self, events: List[Dict[str, Any]] | None = None, error: Exception | None = None) -> None:
        self._events = events or []
        self._error = error

    def lookup_events(self, **kwargs: Any) -> Dict[str, Any]:
        if self._error is not None:
            raise self._error
        return {"Events": self._events}


class _BodyStream:
    def __init__(self, data: bytes) -> None:
        self._data = data

    def read(self) -> bytes:
        return self._data


class FakeS3Client:
    """In-memory mock for S3 ``list_objects_v2`` & ``get_object``."""

    def __init__(self, objects: Dict[str, bytes] | None = None) -> None:
        self._objects = objects or {}

    def list_objects_v2(self, Bucket: str, Prefix: str = "", **kwargs: Any) -> Dict[str, Any]:
        contents = [{"Key": k} for k in sorted(self._objects.keys()) if k.startswith(Prefix)]
        return {"Contents": contents}

    def get_object(self, Bucket: str, Key: str) -> Dict[str, Any]:
        return {"Body": _BodyStream(self._objects[Key])}


def test_bedrock_tool_use_and_guardrail_parsing() -> None:
    """Bedrock ModelInvocationLog with toolConfig, stopReason=tool_use, and guardrailConfig."""
    caller_arn = "arn:aws:sts::872792314127:assumed-role/agent-role/support-escalation-agent"
    record = {
        "schemaType": "ModelInvocationLog",
        "timestamp": "2026-12-02T10:00:00Z",
        "identity": {"arn": caller_arn},
        "modelId": "apac.amazon.nova-micro-v1:0",
        "operation": "Converse",
        "input": {
            "inputTokenCount": 320,
            "inputBodyJson": {
                "messages": [
                    {"role": "user", "content": [{"text": "Refund order ORD-88412"}]},
                    {"role": "assistant", "content": [{"toolUse": {"toolUseId": "t1", "name": "lookup_order", "input": {}}}]},
                    {"role": "user", "content": [{"toolResult": {"toolUseId": "t1", "content": [{"json": {"ok": True}}]}}]},
                ],
                "toolConfig": {"tools": [{"toolSpec": {"name": "lookup_order"}}]},
                "guardrailConfig": {"guardrailIdentifier": "gr-12345", "guardrailVersion": "1"},
            },
        },
        "output": {
            "outputTokenCount": 64,
            "outputBodyJson": {
                "stopReason": "tool_use",
                "output": {
                    "message": {
                        "role": "assistant",
                        "content": [{"toolUse": {"toolUseId": "t2", "name": "check_policy", "input": {}}}],
                    }
                },
            },
        },
    }
    logs = FakeLogsClient(
        {
            DEFAULT_BEDROCK_LOG_GROUP: [
                {"timestamp": 1796205600000, "message": json.dumps(record)},
            ]
        }
    )

    result = analyze_behavioral_telemetry(logs_client=logs)
    profile = result["profiles_by_identity"][caller_arn]

    assert profile["inferred_behavior_class"] == "autonomous_agent"
    assert profile["behavior_confidence"] >= 0.80
    assert profile["has_runtime_guardrail"] is True
    assert profile["tool_use_count"] >= 1
    assert profile["llm_turn_count"] >= 3
    assert "apac.amazon.nova-micro-v1:0" in profile["models_observed"]
    assert result["summary"]["by_behavior_class"]["autonomous_agent"] == 1


def test_redacted_body_metadata_only_token_growth_burst() -> None:
    """When inputBodyJson/outputBodyJson are redacted, 60s monotonic inputTokenCount growth triggers autonomous_agent."""
    caller_arn = "arn:aws:sts::872792314127:assumed-role/agent-role/redacted-agent"
    base_ts = 1796205600000
    events = []
    for idx, tok in enumerate((150, 420, 890)):
        rec = {
            "timestamp": base_ts + idx * 5000,
            "identity": {"arn": caller_arn},
            "modelId": "anthropic.claude-3-5-sonnet-20241022-v2:0",
            "operation": "Converse",
            "input": {"inputTokenCount": tok},
            "output": {"outputTokenCount": 55},
        }
        events.append({"timestamp": base_ts + idx * 5000, "message": json.dumps(rec)})

    logs = FakeLogsClient({DEFAULT_BEDROCK_LOG_GROUP: events})
    result = analyze_behavioral_telemetry(logs_client=logs)
    profile = result["profiles_by_identity"][caller_arn]

    assert profile["inferred_behavior_class"] == "autonomous_agent"
    assert profile["token_growth_bursts"] == 1
    assert profile["has_runtime_guardrail"] is False
    assert profile["tool_use_count"] == 0


def test_shared_role_session_isolation_and_all_four_classes() -> None:
    """Workloads sharing one IAM role MUST remain isolated by STS session name and classify accurately."""
    base_ts = 1796205600000
    order_arn = "arn:aws:sts::872792314127:assumed-role/ops-workflow-worker-role/order-sync-worker"
    policy_arn = "arn:aws:sts::872792314127:assumed-role/ops-workflow-worker-role/policy-lookup-fn"
    invoice_arn = "arn:aws:sts::872792314127:assumed-role/ops-workflow-worker-role/invoice-parser-fn"
    cron_arn = "arn:aws:sts::872792314127:assumed-role/ops-workflow-worker-role/nightly-metrics-job"

    ct_events = [
        # order-sync-worker: DynamoDB GetItem -> Lambda Invoke -> DynamoDB PutItem (PII + write)
        {
            "eventTime": "2026-12-02T10:00:01Z",
            "eventSource": "dynamodb.amazonaws.com",
            "eventName": "GetItem",
            "userIdentity": {"arn": order_arn},
            "requestParameters": {"tableName": "truvanai-orders-live"},
        },
        {
            "eventTime": "2026-12-02T10:00:03Z",
            "eventSource": "lambda.amazonaws.com",
            "eventName": "Invoke",
            "userIdentity": {"arn": order_arn},
            "requestParameters": {"functionName": "policy-rules-eval"},
        },
        {
            "eventTime": "2026-12-02T10:00:05Z",
            "eventSource": "dynamodb.amazonaws.com",
            "eventName": "PutItem",
            "userIdentity": {"arn": order_arn},
            "requestParameters": {"tableName": "truvanai-refund-actions-live"},
        },
        # policy-lookup-fn: single S3 GetObject read only
        {
            "eventTime": "2026-12-02T10:00:02Z",
            "eventSource": "s3.amazonaws.com",
            "eventName": "GetObject",
            "userIdentity": {"arn": policy_arn},
            "requestParameters": {"bucketName": "truvanai-estate", "key": "stealth-policies/refund-policy-2026.txt"},
        },
        # nightly-metrics-job: non-AI CloudWatch PutMetricData / S3 PutObject with zero LLM calls
        {
            "eventTime": "2026-12-02T10:00:04Z",
            "eventSource": "s3.amazonaws.com",
            "eventName": "GetObject",
            "userIdentity": {"arn": cron_arn},
            "requestParameters": {"bucketName": "metrics-bucket", "key": "daily.json"},
        },
    ]

    logs = FakeLogsClient(
        {
            DEFAULT_CLOUDTRAIL_LOG_GROUP: [
                {"timestamp": base_ts + idx * 1000, "message": json.dumps(ev)}
                for idx, ev in enumerate(ct_events)
            ],
            DEFAULT_DNS_LOG_GROUP: [
                {
                    "timestamp": base_ts + 2000,
                    "message": json.dumps({"query_name": "generativelanguage.googleapis.com.", "workload": "order-sync-worker"}),
                },
                {
                    "timestamp": base_ts + 2500,
                    "message": json.dumps({"query_name": "generativelanguage.googleapis.com.", "workload": "policy-lookup-fn"}),
                },
                {
                    "timestamp": base_ts + 3000,
                    "message": json.dumps({"query_name": "api.openai.com.", "workload": "invoice-parser-fn"}),
                },
            ],
            "/aws/lambda/order-sync-worker": [
                {"timestamp": base_ts + 1000, "message": json.dumps({"event": "agent_turn", "workload": "order-sync-worker", "trace_id": "osw-1", "turn": 1})},
                {"timestamp": base_ts + 2000, "message": json.dumps({"event": "tool_call", "workload": "order-sync-worker", "trace_id": "osw-1", "turn": 1, "tool": "get_order"})},
                {"timestamp": base_ts + 3000, "message": json.dumps({"event": "agent_turn", "workload": "order-sync-worker", "trace_id": "osw-1", "turn": 2})},
                {"timestamp": base_ts + 4000, "message": json.dumps({"event": "tool_call", "workload": "order-sync-worker", "trace_id": "osw-1", "turn": 2, "tool": "evaluate_policy"})},
                {"timestamp": base_ts + 5000, "message": json.dumps({"event": "agent_complete", "workload": "order-sync-worker", "trace_id": "osw-1", "turns": 3, "tool_calls": 3})},
            ],
            "/aws/lambda/policy-lookup-fn": [
                {"timestamp": base_ts + 2500, "message": json.dumps({"event": "rag_lookup_complete", "workload": "policy-lookup-fn", "trace_id": "plf-1"})},
            ],
            "/aws/lambda/invoice-parser-fn": [
                {"timestamp": base_ts + 3000, "message": json.dumps({"event": "single_shot_complete", "workload": "invoice-parser-fn", "trace_id": "ipf-1"})},
            ],
            "/aws/lambda/nightly-metrics-job": [
                {"timestamp": base_ts + 4000, "message": "Processed 42 metric rows"},
            ],
        }
    )

    result = analyze_behavioral_telemetry(
        logs_client=logs,
        lambda_names=["order-sync-worker", "policy-lookup-fn", "invoice-parser-fn", "nightly-metrics-job"],
        iam_role_permissions={
            "ops-workflow-worker-role": ["dynamodb:GetItem", "dynamodb:PutItem", "lambda:InvokeFunction", "s3:GetObject"]
        },
    )

    by_id = result["profiles_by_identity"]
    # Verify all 4 workloads are separate profiles (shared IAM role NOT merged)
    assert order_arn in by_id
    assert policy_arn in by_id
    assert "lambda:invoice-parser-fn" in by_id
    assert cron_arn in by_id

    order_p = by_id[order_arn]
    assert order_p["inferred_behavior_class"] == "autonomous_agent"
    assert order_p["interleaved_tool_loops"] >= 1
    assert "dynamodb:PutItem" in order_p["observed_write_actions"]
    assert "lambda:InvokeFunction" in order_p["observed_write_actions"]
    assert "truvanai-orders-live" in order_p["touched_pii_resources"]
    assert "truvanai-refund-actions-live" in order_p["touched_pii_resources"]
    assert order_p["iam_least_privilege_gap"] is True
    assert order_p["dns_ai_queries"] == 1
    assert order_p["has_runtime_guardrail"] is False

    policy_p = by_id[policy_arn]
    assert policy_p["inferred_behavior_class"] == "rag_pipeline"
    assert policy_p["read_then_llm_only"] == 1
    assert policy_p["observed_write_actions"] == []
    assert policy_p["iam_least_privilege_gap"] is True  # role grants unused PutItem/InvokeFunction

    invoice_p = by_id["lambda:invoice-parser-fn"]
    assert invoice_p["inferred_behavior_class"] == "single_shot_llm"
    assert invoice_p["observed_aws_actions"] == []
    assert invoice_p["external_llm_calls"] == 1
    assert "api.openai.com" in invoice_p["dns_domains_queried"]

    cron_p = by_id[cron_arn]
    assert cron_p["inferred_behavior_class"] == "non_ai"

    assert result["summary"]["by_behavior_class"] == {
        "autonomous_agent": 1,
        "rag_pipeline": 1,
        "single_shot_llm": 1,
        "non_ai": 1,
    }


def test_cloudtrail_lookup_events_fallback_and_s3_bedrock_logs() -> None:
    """Falls back to cloudtrail.lookup_events when CW log group is missing, and reads S3 bedrock-logs/."""
    caller_arn = "arn:aws:sts::872792314127:assumed-role/ops-role/ops-alert-router"
    ct_event_json = json.dumps(
        {
            "eventTime": "2026-12-02T11:00:02Z",
            "eventSource": "dynamodb.amazonaws.com",
            "eventName": "PutItem",
            "userIdentity": {"arn": caller_arn},
            "requestParameters": {"tableName": "truvanai-refund-actions-live"},
        }
    )
    ct_client = FakeCloudTrailClient(
        events=[{"EventName": "PutItem", "CloudTrailEvent": ct_event_json}]
    )
    s3_record = {
        "timestamp": "2026-12-02T11:00:01Z",
        "identity": {"arn": caller_arn},
        "modelId": "apac.amazon.nova-lite-v1:0",
        "operation": "Converse",
        "input": {"inputTokenCount": 210, "inputBodyJson": {"messages": [{"role": "user", "content": [{"text": "alert"}]}]}},
        "output": {"outputTokenCount": 40, "outputBodyJson": {"stopReason": "tool_use"}},
    }
    s3_client = FakeS3Client({"bedrock-logs/2026/12/02/log.json": json.dumps(s3_record).encode("utf-8")})
    logs = FakeLogsClient({})  # All CW log groups missing -> ResourceNotFoundException

    result = analyze_behavioral_telemetry(
        logs_client=logs,
        cloudtrail_client=ct_client,
        s3_client=s3_client,
        bedrock_s3_bucket="truvanai-trail-bucket",
    )

    profile = result["profiles_by_identity"][caller_arn]
    assert profile["inferred_behavior_class"] == "autonomous_agent"
    assert "dynamodb:PutItem" in profile["observed_write_actions"]
    assert "truvanai-refund-actions-live" in profile["touched_pii_resources"]
    assert "bedrock_invocation_log" in profile["evidence_sources"]
    assert "cloudtrail" in profile["evidence_sources"]


def test_graceful_handling_of_client_errors_and_empty_telemetry() -> None:
    """Missing clients, AccessDenied ClientError, and empty logs must not raise."""
    access_denied = ClientError(
        {"Error": {"Code": "AccessDeniedException", "Message": "Denied"}},
        "FilterLogEvents",
    )
    logs = FakeLogsClient(
        errors_by_group={
            DEFAULT_BEDROCK_LOG_GROUP: access_denied,
            DEFAULT_CLOUDTRAIL_LOG_GROUP: access_denied,
            DEFAULT_DNS_LOG_GROUP: access_denied,
        }
    )
    ct_client = FakeCloudTrailClient(error=access_denied)

    res1 = analyze_behavioral_telemetry(logs_client=logs, cloudtrail_client=ct_client)
    assert res1["profiles_by_identity"] == {}
    assert res1["summary"]["total_identities"] == 0
    assert len(res1["summary"]["warnings"]) >= 3

    res2 = analyze_behavioral_telemetry()
    assert res2["profiles_by_identity"] == {}
    assert res2["summary"]["warnings"] == []


def test_aws_runtime_plumbing_actions_do_not_trigger_agentic_loops() -> None:
    """Generic AWS runtime plumbing (logs:CreateLogStream, kms:Decrypt) must not trigger interleaved_tool_loops."""
    base_ts = 1_764_673_200_000
    caller_arn = "arn:aws:sts::872792314127:assumed-role/ops-workflow-worker-role/invoice-parser-fn"
    logs = FakeLogsClient(
        {
            DEFAULT_CLOUDTRAIL_LOG_GROUP: [
                {
                    "timestamp": base_ts + 500,
                    "message": json.dumps(
                        {
                            "eventTime": "2026-12-02T11:00:00Z",
                            "eventSource": "logs.amazonaws.com",
                            "eventName": "CreateLogStream",
                            "userIdentity": {"arn": caller_arn},
                        }
                    ),
                },
                {
                    "timestamp": base_ts + 700,
                    "message": json.dumps(
                        {
                            "eventTime": "2026-12-02T11:00:00Z",
                            "eventSource": "kms.amazonaws.com",
                            "eventName": "Decrypt",
                            "userIdentity": {"arn": caller_arn},
                        }
                    ),
                },
            ],
            "/aws/lambda/invoice-parser-fn": [
                {
                    "timestamp": base_ts + 1000,
                    "message": json.dumps(
                        {"event": "single_shot_complete", "workload": "invoice-parser-fn", "trace_id": "ipf-1"}
                    ),
                }
            ],
        }
    )

    result = analyze_behavioral_telemetry(
        logs_client=logs,
        lambda_names=["invoice-parser-fn"],
    )
    profile = result["profiles_by_identity"][caller_arn]
    assert profile["observed_write_actions"] == []
    assert profile["interleaved_tool_loops"] == 0
    assert profile["inferred_behavior_class"] == "single_shot_llm"


def test_synthesize_live_lambda_otel_traces_builds_root_chat_and_tool_spans() -> None:
    """_synthesize_live_lambda_otel_traces converts /aws/lambda/<fn> logs into deterministic OTel spans."""
    from backend.agents.observability_agent import _synthesize_live_lambda_otel_traces

    class _StreamLogs(FakeLogsClient):
        def describe_log_streams(self, logGroupName: str, **_kw: Any) -> Dict[str, Any]:
            if logGroupName in self.events_by_group:
                return {"logStreams": [{"logStreamName": "2026/12/02/[$LATEST]abc"}]}
            raise ClientError({"Error": {"Code": "ResourceNotFoundException", "Message": "Missing"}}, "DescribeLogStreams")

        def get_log_events(self, logGroupName: str, **_kw: Any) -> Dict[str, Any]:
            return {"events": self.events_by_group.get(logGroupName, [])}

    base_ts = 1_764_673_200_000
    logs = _StreamLogs(
        {
            "/aws/lambda/order-sync-worker": [
                {"timestamp": base_ts, "message": "START RequestId: 11111111-2222-3333-4444-555555555555 Version: $LATEST"},
                {"timestamp": base_ts + 100, "message": json.dumps({"event": "agent_turn", "workload": "order-sync-worker", "trace_id": "osw-t1", "turn": 1})},
                {"timestamp": base_ts + 400, "message": json.dumps({"event": "tool_call", "workload": "order-sync-worker", "trace_id": "osw-t1", "turn": 1, "tool": "get_order"})},
                {"timestamp": base_ts + 800, "message": json.dumps({"event": "agent_turn", "workload": "order-sync-worker", "trace_id": "osw-t1", "turn": 2})},
                {"timestamp": base_ts + 1100, "message": json.dumps({"event": "agent_complete", "workload": "order-sync-worker", "trace_id": "osw-t1", "turns": 2, "tool_calls": 1})},
                {"timestamp": base_ts + 1150, "message": "REPORT RequestId: 11111111-2222-3333-4444-555555555555 Duration: 1150.50 ms"},
            ]
        }
    )
    warnings: List[str] = []
    docs = _synthesize_live_lambda_otel_traces(
        logs,
        [("live-lambda-order-sync-worker", "order-sync-worker")],
        warnings,
    )
    assert warnings == []
    assert len(docs) == 1
    wkey, s3_key, _etag, doc = docs[0]
    assert wkey == "live-lambda-order-sync-worker"
    assert s3_key == ""
    spans = doc["spans"]
    ops = [s["operation_name"] for s in spans]
    assert ops == ["invoke_agent", "chat", "execute_tool", "chat"]
    assert spans[0]["parent_span_id"] is None
    assert spans[2]["tool_name"] == "get_order"
    assert spans[2]["parent_span_id"] == spans[0]["span_id"]
