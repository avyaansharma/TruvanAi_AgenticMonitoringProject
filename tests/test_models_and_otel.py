"""Tests for SQLAlchemy models and real OpenTelemetry PostgresSpanExporter."""

from __future__ import annotations

from opentelemetry.trace import SpanKind, Status, StatusCode

from backend.db.models import AIRegistry, AgentTelemetry
from backend.telemetry.otel_exporter import create_tracer


def test_otel_exporter_persists_parent_child_genai_spans(db_session_factory):
    tracer, provider = create_tracer("test-agent-service", db_session_factory)

    with tracer.start_as_current_span(
        "invoke_agent CustomerRefundAgent",
        kind=SpanKind.CLIENT,
        attributes={
            "gen_ai.operation.name": "invoke_agent",
            "gen_ai.agent.name": "CustomerRefundAgent",
            "gen_ai.agent.version": "1.2.0",
            "gen_ai.conversation.id": "conv-test-1",
            "gen_ai.provider.name": "aws.bedrock",
            "gen_ai.request.model": "claude-3-5-sonnet",
            "truvanai.workload_key": "customer-refund-agent",
            "truvanai.step_index": 0,
        },
    ):
        with tracer.start_as_current_span(
            "chat claude-3-5-sonnet",
            kind=SpanKind.CLIENT,
            attributes={
                "gen_ai.operation.name": "chat",
                "gen_ai.agent.name": "CustomerRefundAgent",
                "gen_ai.provider.name": "aws.bedrock",
                "gen_ai.request.model": "claude-3-5-sonnet",
                "gen_ai.usage.input_tokens": 1000,
                "gen_ai.usage.output_tokens": 200,
                "gen_ai.response.finish_reasons": ["tool_calls"],
                "truvanai.step_index": 1,
            },
        ):
            pass

        with tracer.start_as_current_span(
            "execute_tool issue_stripe_refund",
            kind=SpanKind.CLIENT,
            attributes={
                "gen_ai.operation.name": "execute_tool",
                "gen_ai.agent.name": "CustomerRefundAgent",
                "gen_ai.tool.name": "issue_stripe_refund",
                "gen_ai.tool.call.id": "call_123",
                "gen_ai.tool.type": "aws_lambda",
                "truvanai.step_index": 2,
                "truvanai.behavior_anomaly_flag": "tool_loop",
                "truvanai.loop_detected": True,
            },
        ) as tool_span:
            tool_span.set_status(Status(StatusCode.ERROR, "Timeout"))

    provider.shutdown()

    db = db_session_factory()
    try:
        rows = db.query(AgentTelemetry).order_by(AgentTelemetry.step_index.asc()).all()
        assert len(rows) == 3
        root, chat_span, exec_span = rows

        assert root.operation_name == "invoke_agent"
        assert root.parent_span_id is None
        assert len(root.trace_id) == 32
        assert len(root.span_id) == 16

        assert chat_span.trace_id == root.trace_id
        assert chat_span.parent_span_id == root.span_id
        assert chat_span.input_tokens == 1000
        assert chat_span.output_tokens == 200
        assert chat_span.estimated_cost_usd > 0.0
        assert chat_span.finish_reasons == ["tool_calls"]

        assert exec_span.parent_span_id == root.span_id
        assert exec_span.tool_name == "issue_stripe_refund"
        assert exec_span.status_code == "ERROR"
        assert exec_span.loop_detected is True
        assert exec_span.behavior_anomaly_flag == "tool_loop"
    finally:
        db.close()


def test_ai_registry_persistence(db_session_factory):
    db = db_session_factory()
    try:
        item = AIRegistry(
            workload_key="demo-agent",
            name="DemoAgent",
            is_agent=True,
            risk_tier="high",
            compliance_score=75,
        )
        db.add(item)
        db.commit()
        fetched = db.query(AIRegistry).filter_by(workload_key="demo-agent").first()
        assert fetched is not None
        assert fetched.is_agent is True
        assert fetched.compliance_score == 75
    finally:
        db.close()


def test_pricing_longest_key_match_and_zero_cost_heuristic():
    from backend.telemetry.pricing import estimate_span_cost

    # Heuristic spans must cost $0.00
    assert estimate_span_cost("heuristic", 10000, 5000) == 0.0

    # gpt-4o-mini must NOT be shadowed by gpt-4o
    mini_cost = estimate_span_cost("openai/gpt-4o-mini-2024-07-18", 1_000_000, 1_000_000)
    full_cost = estimate_span_cost("openai/gpt-4o-2024-08-06", 1_000_000, 1_000_000)
    assert mini_cost == 0.75
    assert full_cost == 12.5

    # gemini-3.5-flash-lite must NOT be shadowed by gemini-3.5-flash
    lite_cost = estimate_span_cost("models/gemini-3.5-flash-lite", 1_000_000, 1_000_000)
    flash_cost = estimate_span_cost("models/gemini-3.5-flash", 1_000_000, 1_000_000)
    assert lite_cost == 0.375
    assert flash_cost == 0.75
