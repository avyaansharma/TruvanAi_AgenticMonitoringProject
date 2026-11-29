"""Custom OpenTelemetry SpanExporter persisting GenAI spans directly to PostgreSQL."""

from __future__ import annotations

import json
import logging
from datetime import datetime, timezone
from typing import Any, Callable, Dict, List, Sequence, Tuple

from opentelemetry import trace
from opentelemetry.sdk.resources import Resource
from opentelemetry.sdk.trace import ReadableSpan, TracerProvider
from opentelemetry.sdk.trace.export import BatchSpanProcessor, SpanExporter, SpanExportResult
from opentelemetry.trace import StatusCode, Tracer
from sqlalchemy.orm import Session, sessionmaker

from backend.db.models import AgentTelemetry
from backend.telemetry.pricing import estimate_cost_detailed

logger = logging.getLogger(__name__)


def _ns_to_dt(ns: int | None) -> datetime:
    if not ns:
        return datetime.now(timezone.utc)
    return datetime.fromtimestamp(ns / 1_000_000_000.0, tz=timezone.utc)


def _format_trace_id(trace_id: int) -> str:
    return f"{trace_id:032x}"


def _format_span_id(span_id: int) -> str:
    return f"{span_id:016x}"


def _safe_json_attrs(raw_attrs: Dict[str, Any]) -> Dict[str, Any]:
    out: Dict[str, Any] = {}
    for k, v in raw_attrs.items():
        if isinstance(v, (str, int, float, bool)) or v is None:
            out[k] = v
        elif isinstance(v, (list, tuple)):
            out[k] = list(v)
        else:
            out[k] = str(v)
    return out


def bulk_upsert_telemetry(
    session: Session,
    rows: Sequence[Dict[str, Any]],
    chunk_size: int = 100,
) -> None:
    """Bulk-upsert AgentTelemetry rows in chunks using dialect-aware ON CONFLICT (span_id)."""
    if not rows:
        return
    deduped: Dict[str, Dict[str, Any]] = {}
    for row in rows:
        deduped[str(row["span_id"])] = row
    unique_rows = list(deduped.values())

    dialect_name = session.bind.dialect.name if session.bind is not None else "sqlite"
    if dialect_name == "postgresql":
        from sqlalchemy.dialects.postgresql import insert as dialect_insert
    else:
        from sqlalchemy.dialects.sqlite import insert as dialect_insert

    for idx in range(0, len(unique_rows), chunk_size):
        chunk = unique_rows[idx : idx + chunk_size]
        stmt = dialect_insert(AgentTelemetry).values(chunk)
        update_cols = {
            col.name: stmt.excluded[col.name]
            for col in AgentTelemetry.__table__.columns
            if col.name != "span_id"
        }
        stmt = stmt.on_conflict_do_update(
            index_elements=["span_id"],
            set_=update_cols,
        )
        session.execute(stmt)


class PostgresSpanExporter(SpanExporter):
    """Exports OpenTelemetry ReadableSpans into the `agent_telemetry` SQL table."""

    def __init__(self, session_factory: sessionmaker[Session] | Callable[[], Session]) -> None:
        self._session_factory = session_factory

    def export(self, spans: Sequence[ReadableSpan]) -> SpanExportResult:
        if not spans:
            return SpanExportResult.SUCCESS

        rows: List[Dict[str, Any]] = []
        for span in spans:
            ctx = span.get_span_context()
            if ctx is None:
                continue

            attrs = dict(span.attributes or {})
            start_dt = _ns_to_dt(span.start_time)
            end_dt = _ns_to_dt(span.end_time)
            duration_ms = round(
                max(0.0, ((span.end_time or 0) - (span.start_time or 0)) / 1_000_000.0), 3
            )

            request_model = str(attrs.get("gen_ai.request.model", ""))
            response_model = str(attrs.get("gen_ai.response.model", request_model))
            in_tokens = int(attrs.get("gen_ai.usage.input_tokens", 0) or 0)
            out_tokens = int(attrs.get("gen_ai.usage.output_tokens", 0) or 0)

            raw_finish = attrs.get("gen_ai.response.finish_reasons", [])
            if isinstance(raw_finish, str):
                try:
                    finish_reasons = json.loads(raw_finish) if raw_finish.startswith("[") else [raw_finish]
                except Exception:
                    finish_reasons = [raw_finish]
            elif isinstance(raw_finish, (list, tuple)):
                finish_reasons = [str(x) for x in raw_finish]
            else:
                finish_reasons = []

            parent_span_id = (
                _format_span_id(span.parent.span_id) if span.parent is not None else None
            )
            status_str = "ERROR" if span.status.status_code == StatusCode.ERROR else "OK"

            res_attrs = dict(span.resource.attributes) if getattr(span, "resource", None) else {}
            service_name = str(
                attrs.get("service.name") or res_attrs.get("service.name") or ""
            )
            ttft_ms = float(attrs.get("gen_ai.server.time_to_first_token_ms", 0.0) or 0.0)
            ttft_estimated = False
            if ttft_ms <= 0.0 and out_tokens > 0 and duration_ms > 0.0:
                ttft_ms = round(min(duration_ms * 0.25, 800.0), 2)
                ttft_estimated = True
            tps = float(attrs.get("truvanai.tokens_per_second", 0.0) or 0.0)
            if tps <= 0.0 and out_tokens > 0 and duration_ms > 0.0:
                tps = round(out_tokens / (duration_ms / 1000.0), 2)

            pricing_res = estimate_cost_detailed(
                response_model or request_model, in_tokens, out_tokens
            )
            safe_attrs = _safe_json_attrs(attrs)
            if ttft_estimated:
                safe_attrs["truvanai.ttft_estimated"] = True
            safe_attrs["truvanai.pricing_status"] = pricing_res.pricing_status
            safe_attrs["truvanai.pricing_catalog_version"] = pricing_res.catalog_version

            rows.append(
                {
                    "span_id": _format_span_id(ctx.span_id),
                    "trace_id": _format_trace_id(ctx.trace_id),
                    "parent_span_id": parent_span_id,
                    "system_id": attrs.get("truvanai.system_id"),
                    "workload_key": str(attrs.get("truvanai.workload_key", "")),
                    "conversation_id": attrs.get("gen_ai.conversation.id"),
                    "timestamp_start": start_dt,
                    "timestamp_end": end_dt,
                    "duration_ms": duration_ms,
                    "operation_name": str(attrs.get("gen_ai.operation.name", span.name)),
                    "agent_name": str(attrs.get("gen_ai.agent.name", "")),
                    "agent_version": str(attrs.get("gen_ai.agent.version", "1.0.0")),
                    "service_name": service_name,
                    "span_kind": str(span.kind.name if span.kind else "INTERNAL"),
                    "provider_name": str(attrs.get("gen_ai.provider.name", "")),
                    "request_model": request_model,
                    "response_model": response_model,
                    "input_tokens": in_tokens,
                    "output_tokens": out_tokens,
                    "estimated_cost_usd": pricing_res.cost_usd,
                    "ttft_ms": ttft_ms,
                    "tokens_per_second": tps,
                    "finish_reasons": finish_reasons,
                    "tool_name": attrs.get("gen_ai.tool.name"),
                    "tool_call_id": attrs.get("gen_ai.tool.call.id"),
                    "tool_type": attrs.get("gen_ai.tool.type"),
                    "step_index": int(attrs.get("truvanai.step_index", 0) or 0),
                    "reasoning_steps_count": int(attrs.get("truvanai.reasoning_steps_count", 0) or 0),
                    "loop_detected": bool(attrs.get("truvanai.loop_detected", False)),
                    "retry_count": int(attrs.get("truvanai.retry_count", 0) or 0),
                    "status_code": status_str,
                    "error_type": attrs.get("error.type"),
                    "guardrail_triggered": bool(attrs.get("truvanai.guardrail_triggered", False)),
                    "guardrail_reason": attrs.get("truvanai.guardrail_reason"),
                    "policy_violated": attrs.get("truvanai.policy_violated"),
                    "anomaly_summary": attrs.get("truvanai.anomaly_summary"),
                    "cloudwatch_log_stream": attrs.get("aws.cloudwatch.log_stream"),
                    "behavior_anomaly_flag": str(
                        attrs.get("truvanai.behavior_anomaly_flag", "none") or "none"
                    ),
                    "attributes_json": safe_attrs,
                }
            )

        if not rows:
            return SpanExportResult.SUCCESS

        session = self._session_factory()
        try:
            bulk_upsert_telemetry(session, rows)
            session.commit()
            return SpanExportResult.SUCCESS
        except Exception as exc:
            session.rollback()
            logger.warning("PostgresSpanExporter failed to export spans: %s", exc)
            return SpanExportResult.FAILURE
        finally:
            session.close()

    def shutdown(self) -> None:
        return None


def create_tracer(
    service_name: str,
    session_factory: sessionmaker[Session] | Callable[[], Session] | None = None,
) -> Tuple[Tracer, TracerProvider]:
    """Create an isolated OpenTelemetry TracerProvider + Tracer.

    If `session_factory` is supplied, spans are batched via BatchSpanProcessor and PostgresSpanExporter.
    """
    resource = Resource.create({"service.name": service_name, "telemetry.sdk.language": "python"})
    provider = TracerProvider(resource=resource)
    if session_factory is not None:
        provider.add_span_processor(
            BatchSpanProcessor(
                PostgresSpanExporter(session_factory),
                max_queue_size=2048,
                schedule_delay_millis=1000,
                max_export_batch_size=128,
            )
        )
    tracer = provider.get_tracer(service_name, "0.1.0")
    return tracer, provider


def current_trace_id_hex() -> str:
    """Return the active span's 32-char hex trace_id, or empty string if none."""
    span = trace.get_current_span()
    ctx = span.get_span_context() if span else None
    if ctx and ctx.trace_id:
        return _format_trace_id(ctx.trace_id)
    return ""
