"""Metrics, FinOps, Governance, and Runtime SLO computation helpers for TruvanAI API."""

from __future__ import annotations

from datetime import datetime, timedelta, timezone
from typing import Any, Dict, List, Optional, Tuple

from sqlalchemy import case, func
from sqlalchemy.orm import Session, load_only

from backend.db.models import AIRegistry, AgentTelemetry
from backend.telemetry.pricing import load_pricing_catalog, lookup_model_pricing

_SELF_DOGFOOD_WKEYS = frozenset({"truvanai-crawler-agent", "truvanai-observer-agent"})


def _percentile(values: List[float], pct: float) -> float:
    """Compute linear-interpolated percentile (0-100) for a list of floats."""
    if not values:
        return 0.0
    ordered = sorted(values)
    if len(ordered) == 1:
        return round(float(ordered[0]), 1)
    rank = (pct / 100.0) * (len(ordered) - 1)
    low = int(rank)
    high = min(len(ordered) - 1, low + 1)
    frac = rank - low
    val = ordered[low] + (ordered[high] - ordered[low]) * frac
    return round(float(val), 1)


def _query_trace_rollups(db: Session, window_days: int | None = None) -> List[Any]:
    """Run a single SQL GROUP BY trace_id query returning trace-level token, cost, latency, and error rollups."""
    non_zero_tokens = (
        func.coalesce(AgentTelemetry.input_tokens, 0)
        + func.coalesce(AgentTelemetry.output_tokens, 0)
    ) > 0
    is_root_rollup = (
        (AgentTelemetry.parent_span_id.is_(None))
        & (AgentTelemetry.operation_name == "invoke_agent")
        & non_zero_tokens
    )
    is_child_llm = (AgentTelemetry.parent_span_id.isnot(None)) & non_zero_tokens
    model_expr = func.coalesce(
        func.nullif(AgentTelemetry.response_model, ""),
        AgentTelemetry.request_model,
    )

    q = db.query(
        AgentTelemetry.trace_id.label("trace_id"),
        func.max(AgentTelemetry.system_id).label("system_id"),
        func.max(AgentTelemetry.workload_key).label("workload_key"),
        func.count(AgentTelemetry.span_id).label("span_count"),
        func.sum(
            case((AgentTelemetry.behavior_anomaly_flag != "none", 1), else_=0)
        ).label("anomaly_count"),
        func.sum(
            case((AgentTelemetry.status_code == "ERROR", 1), else_=0)
        ).label("error_count"),
        func.max(func.coalesce(AgentTelemetry.duration_ms, 0.0)).label("trace_duration_ms"),
        func.max(case((non_zero_tokens, model_expr), else_=None)).label("llm_model"),
        func.sum(case((is_root_rollup, 1), else_=0)).label("root_cnt"),
        func.sum(
            case((is_root_rollup, func.coalesce(AgentTelemetry.input_tokens, 0)), else_=0)
        ).label("root_in"),
        func.sum(
            case((is_root_rollup, func.coalesce(AgentTelemetry.output_tokens, 0)), else_=0)
        ).label("root_out"),
        func.sum(
            case((is_root_rollup, func.coalesce(AgentTelemetry.estimated_cost_usd, 0.0)), else_=0.0)
        ).label("root_cost"),
        func.sum(case((is_child_llm, 1), else_=0)).label("child_cnt"),
        func.sum(
            case((is_child_llm, func.coalesce(AgentTelemetry.input_tokens, 0)), else_=0)
        ).label("child_in"),
        func.sum(
            case((is_child_llm, func.coalesce(AgentTelemetry.output_tokens, 0)), else_=0)
        ).label("child_out"),
        func.sum(
            case((is_child_llm, func.coalesce(AgentTelemetry.estimated_cost_usd, 0.0)), else_=0.0)
        ).label("child_cost"),
        func.sum(func.coalesce(AgentTelemetry.input_tokens, 0)).label("all_in"),
        func.sum(func.coalesce(AgentTelemetry.output_tokens, 0)).label("all_out"),
        func.sum(func.coalesce(AgentTelemetry.estimated_cost_usd, 0.0)).label("all_cost"),
    )
    if window_days is not None and window_days > 0:
        cutoff = datetime.now(timezone.utc) - timedelta(days=int(window_days))
        q = q.filter(AgentTelemetry.timestamp_start >= cutoff)
    return q.group_by(AgentTelemetry.trace_id).all()


def _resolve_trace_rollup(
    root_cnt: int,
    root_in: int,
    root_out: int,
    root_cost: float,
    child_cnt: int,
    child_in: int,
    child_out: int,
    child_cost: float,
    all_in: int,
    all_out: int,
    all_cost: float,
) -> Tuple[int, int, float]:
    """Reconcile root invoke_agent rollup vs child LLM spans from SQL aggregates."""
    if root_cnt > 0 and child_cnt > 0:
        if (child_in + child_out) > (root_in + root_out):
            return child_in, child_out, round(child_cost, 6)
        return root_in, root_out, round(root_cost, 6)
    return all_in, all_out, round(all_cost, 6)


def _trace_token_and_cost_totals(span_list: List[AgentTelemetry]) -> Tuple[int, int, float]:
    """Compute non-double-counted (input_tokens, output_tokens, cost_usd) for a single trace.

    If a trace has both a root `invoke_agent` rollup span with token counts AND child `chat`
    spans with token counts, avoid double-counting by counting whichever is larger (root rollup
    vs. sum of child LLM spans).
    """
    root_rollup_spans = [
        s
        for s in span_list
        if s.parent_span_id is None
        and s.operation_name == "invoke_agent"
        and (int(s.input_tokens or 0) + int(s.output_tokens or 0)) > 0
    ]
    child_llm_spans = [
        s
        for s in span_list
        if s.parent_span_id is not None
        and (int(s.input_tokens or 0) + int(s.output_tokens or 0)) > 0
    ]

    if root_rollup_spans and child_llm_spans:
        root_in = sum(int(s.input_tokens or 0) for s in root_rollup_spans)
        root_out = sum(int(s.output_tokens or 0) for s in root_rollup_spans)
        root_cost = sum(float(s.estimated_cost_usd or 0.0) for s in root_rollup_spans)

        child_in = sum(int(s.input_tokens or 0) for s in child_llm_spans)
        child_out = sum(int(s.output_tokens or 0) for s in child_llm_spans)
        child_cost = sum(float(s.estimated_cost_usd or 0.0) for s in child_llm_spans)

        if (child_in + child_out) > (root_in + root_out):
            return child_in, child_out, round(child_cost, 6)
        return root_in, root_out, round(root_cost, 6)

    total_in = sum(int(s.input_tokens or 0) for s in span_list)
    total_out = sum(int(s.output_tokens or 0) for s in span_list)
    total_cost = sum(float(s.estimated_cost_usd or 0.0) for s in span_list)
    return total_in, total_out, round(total_cost, 6)


def _build_governance_metrics(active_discovered: List[AIRegistry]) -> Dict[str, Any]:
    """Compute Pillar A verifiable governance metrics over active discovered workloads."""
    n = len(active_discovered)

    # A1: Annex A evidence coverage
    passing = 0
    partial = 0
    failing = 0
    for s in active_discovered:
        matrix = s.iso42001_controls_matrix or {}
        if isinstance(matrix, dict):
            for ctrl in matrix.values():
                if not isinstance(ctrl, dict):
                    continue
                st = str(ctrl.get("status", "")).lower()
                if st == "pass":
                    passing += 1
                elif st == "partial":
                    partial += 1
                elif st == "fail":
                    failing += 1
    annex_total = passing + partial + failing
    pass_rate_pct = round((passing / annex_total) * 100.0, 1) if annex_total > 0 else 0.0

    # A2: Discovery channel coverage
    manifest_registered = sum(
        1 for s in active_discovered if (s.discovery_source or "s3_manifest") == "s3_manifest"
    )
    wild_discovered = n - manifest_registered
    manifest_rate_pct = round((manifest_registered / n) * 100.0, 1) if n > 0 else 0.0

    # A3: Governance readiness counts (5 exact X/N controls)
    def _readiness(met: int) -> Dict[str, Any]:
        return {
            "met": met,
            "total": n,
            "rate_pct": round((met / n) * 100.0, 1) if n > 0 else 0.0,
        }

    assigned_owner = sum(1 for s in active_discovered if bool((s.owner_email or "").strip()))
    approved_aiia = sum(
        1 for s in active_discovered if (s.impact_assessment_status or "").lower() == "approved"
    )
    human_oversight = sum(
        1 for s in active_discovered if bool((s.human_oversight_mechanism or "").strip())
    )
    runtime_guardrails = sum(
        1 for s in active_discovered if len(s.guardrails_configured or []) > 0
    )
    monitoring_active = sum(1 for s in active_discovered if bool(s.monitoring_enabled))

    # A4: Findings by severity
    sev_counts = {"critical": 0, "high": 0, "medium": 0, "low": 0}
    systems_with_critical = 0
    for s in active_discovered:
        gaps = s.compliance_gaps or []
        has_crit = False
        for g in gaps:
            if not isinstance(g, dict):
                continue
            sev = str(g.get("severity", "low")).lower()
            if sev not in sev_counts:
                sev = "low"
            sev_counts[sev] += 1
            if sev == "critical":
                has_crit = True
        if has_crit:
            systems_with_critical += 1
    findings_total = sum(sev_counts.values())

    return {
        "annex_a_evidence_coverage": {
            "passing": passing,
            "partial": partial,
            "failing": failing,
            "total": annex_total,
            "pass_rate_pct": pass_rate_pct,
        },
        "discovery_channel_coverage": {
            "manifest_registered": manifest_registered,
            "wild_discovered": wild_discovered,
            "total": n,
            "manifest_registration_rate_pct": manifest_rate_pct,
        },
        "governance_readiness_counts": {
            "assigned_owner": _readiness(assigned_owner),
            "approved_aiia": _readiness(approved_aiia),
            "human_oversight": _readiness(human_oversight),
            "runtime_guardrails": _readiness(runtime_guardrails),
            "monitoring_active": _readiness(monitoring_active),
        },
        "findings_by_severity": {
            "critical": sev_counts["critical"],
            "high": sev_counts["high"],
            "medium": sev_counts["medium"],
            "low": sev_counts["low"],
            "total": findings_total,
            "systems_with_critical_findings": systems_with_critical,
        },
    }


def _compute_runtime_slos(
    trace_rollup_rows: List[Any],
    self_dogfood_ids: set[str],
    self_dogfood_wkeys: set[str],
) -> Dict[str, Dict[str, Any]]:
    """Compute Runtime Observability SLOs split into discovered vs self_dogfood buckets."""
    buckets: Dict[str, Dict[str, Any]] = {
        "discovered": {"traces": 0, "spans": 0, "anom_traces": 0, "err_spans": 0, "durations": []},
        "self_dogfood": {"traces": 0, "spans": 0, "anom_traces": 0, "err_spans": 0, "durations": []},
    }
    for r in trace_rollup_rows:
        wkey = str(getattr(r, "workload_key", "") or "")
        sid = str(getattr(r, "system_id", "") or "")
        is_self = (sid in self_dogfood_ids) or (wkey in self_dogfood_wkeys) or (wkey in _SELF_DOGFOOD_WKEYS)
        b = buckets["self_dogfood" if is_self else "discovered"]
        b["traces"] += 1
        b["spans"] += int(r.span_count or 0)
        if int(r.anomaly_count or 0) > 0:
            b["anom_traces"] += 1
        b["err_spans"] += int(getattr(r, "error_count", 0) or 0)
        b["durations"].append(float(getattr(r, "trace_duration_ms", 0.0) or 0.0))

    def _finalize_slo(b: Dict[str, Any]) -> Dict[str, Any]:
        tc = b["traces"]
        sc = b["spans"]
        return {
            "trace_count": tc,
            "span_count": sc,
            "trace_anomaly_rate_pct": round((b["anom_traces"] / tc) * 100.0, 1) if tc > 0 else 0.0,
            "span_error_rate_pct": round((b["err_spans"] / sc) * 100.0, 1) if sc > 0 else 0.0,
            "p50_trace_duration_ms": _percentile(b["durations"], 50.0),
            "p95_trace_duration_ms": _percentile(b["durations"], 95.0),
        }

    return {
        "discovered": _finalize_slo(buckets["discovered"]),
        "self_dogfood": _finalize_slo(buckets["self_dogfood"]),
    }


def _build_audit_performance(
    db: Session,
    trace_rollup_rows: List[Any],
    self_dogfood_ids: set[str],
    self_dogfood_wkeys: set[str],
) -> Dict[str, Any]:
    """Compute Pillar B audit/crawl/observer performance and runtime SLOs using bounded LIMIT queries."""
    # B1 & B2: Crawl history (bounded LIMIT 20)
    crawler_spans = (
        db.query(AgentTelemetry)
        .options(
            load_only(
                AgentTelemetry.span_id,
                AgentTelemetry.trace_id,
                AgentTelemetry.timestamp_start,
                AgentTelemetry.duration_ms,
                AgentTelemetry.attributes_json,
            )
        )
        .filter(
            AgentTelemetry.workload_key == "truvanai-crawler-agent",
            AgentTelemetry.parent_span_id.is_(None),
            AgentTelemetry.operation_name == "invoke_agent",
        )
        .order_by(AgentTelemetry.timestamp_start.desc())
        .limit(20)
        .all()
    )

    crawl_history: List[Dict[str, Any]] = []
    cold_durations: List[float] = []
    warm_durations: List[float] = []
    latest_s3_manifests_total = 0

    for idx, row in enumerate(crawler_spans):
        attrs = row.attributes_json if isinstance(row.attributes_json, dict) else {}
        dur_ms = round(float(attrs.get("truvanai.crawl_duration_ms") or row.duration_ms or 0.0), 1)
        discovered_cnt = int(attrs.get("truvanai.discovered_count") or 0)
        cached_cnt = int(attrs.get("truvanai.cached_count") or 0)
        reclassified_cnt = int(attrs.get("truvanai.reclassified_count") or 0)
        s3_etag_skipped = int(attrs.get("truvanai.s3_etag_skipped_count") or 0)
        s3_manifests_total = int(attrs.get("truvanai.s3_manifests_total") or 0)
        gemini_calls = int(attrs.get("truvanai.gemini_calls_made") or 0)
        force_reclass = bool(attrs.get("truvanai.force_reclassify", False))

        if force_reclass or (cached_cnt == 0 and reclassified_cnt > 0):
            run_type = "cold"
            if dur_ms > 0:
                cold_durations.append(dur_ms)
        elif cached_cnt > 0 and reclassified_cnt == 0:
            run_type = "warm"
            if dur_ms > 0:
                warm_durations.append(dur_ms)
        else:
            run_type = "incremental"

        if idx == 0:
            latest_s3_manifests_total = s3_manifests_total

        ts_str = row.timestamp_start.isoformat() if row.timestamp_start else ""
        crawl_history.append(
            {
                "trace_id": row.trace_id,
                "timestamp": ts_str,
                "duration_ms": dur_ms,
                "run_type": run_type,
                "discovered_count": discovered_cnt,
                "cached_count": cached_cnt,
                "reclassified_count": reclassified_cnt,
                "s3_etag_skipped_count": s3_etag_skipped,
                "gemini_calls_made": gemini_calls,
            }
        )

    latest_crawl = crawl_history[0] if crawl_history else None
    prev_crawl = crawl_history[1] if len(crawl_history) > 1 else None
    latest_dur = latest_crawl["duration_ms"] if latest_crawl else None
    prev_dur = prev_crawl["duration_ms"] if prev_crawl else None
    delta_ms = round(latest_dur - prev_dur, 1) if (latest_dur is not None and prev_dur is not None) else None

    warm_vs_cold_speedup_pct: Optional[float] = None
    if cold_durations and warm_durations:
        avg_cold = sum(cold_durations) / len(cold_durations)
        avg_warm = sum(warm_durations) / len(warm_durations)
        if avg_cold > 0:
            warm_vs_cold_speedup_pct = round(((avg_cold - avg_warm) / avg_cold) * 100.0, 1)

    if latest_crawl:
        cache_denom = latest_crawl["cached_count"] + latest_crawl["reclassified_count"]
        if cache_denom <= 0:
            cache_denom = latest_crawl["discovered_count"]
        cache_hit_rate_pct = (
            round((latest_crawl["cached_count"] / cache_denom) * 100.0, 1) if cache_denom > 0 else 0.0
        )
        s3_denom = latest_s3_manifests_total or latest_crawl["discovered_count"]
        s3_skip_rate_pct = (
            round(min(100.0, (latest_crawl["s3_etag_skipped_count"] / s3_denom) * 100.0), 1)
            if s3_denom > 0
            else 0.0
        )
        crawl_efficiency = {
            "cache_hit_rate_pct": cache_hit_rate_pct,
            "s3_etag_skip_rate_pct": s3_skip_rate_pct,
            "gemini_calls_made": latest_crawl["gemini_calls_made"],
            "reclassified_count": latest_crawl["reclassified_count"],
        }
    else:
        crawl_efficiency = {
            "cache_hit_rate_pct": 0.0,
            "s3_etag_skip_rate_pct": 0.0,
            "gemini_calls_made": 0,
            "reclassified_count": 0,
        }

    # B3: Observer performance (bounded LIMIT 10)
    observer_spans = (
        db.query(AgentTelemetry)
        .options(
            load_only(
                AgentTelemetry.span_id,
                AgentTelemetry.trace_id,
                AgentTelemetry.timestamp_start,
                AgentTelemetry.duration_ms,
                AgentTelemetry.attributes_json,
            )
        )
        .filter(
            AgentTelemetry.workload_key == "truvanai-observer-agent",
            AgentTelemetry.parent_span_id.is_(None),
            AgentTelemetry.operation_name == "invoke_agent",
        )
        .order_by(AgentTelemetry.timestamp_start.desc())
        .limit(10)
        .all()
    )

    if observer_spans:
        latest_obs = observer_spans[0]
        obs_attrs = latest_obs.attributes_json if isinstance(latest_obs.attributes_json, dict) else {}
        skipped_s3 = int(obs_attrs.get("truvanai.skipped_s3_objects") or 0)
        traces_proc = int(obs_attrs.get("truvanai.traces_processed") or 0)
        wm_total = skipped_s3 + traces_proc
        observer_performance = {
            "latest_observe_duration_ms": round(float(latest_obs.duration_ms or 0.0), 1),
            "spans_ingested": int(obs_attrs.get("truvanai.spans_ingested") or 0),
            "anomalies_detected": int(obs_attrs.get("truvanai.anomalies_detected") or 0),
            "s3_watermark_skip_rate_pct": round((skipped_s3 / wm_total) * 100.0, 1) if wm_total > 0 else 0.0,
        }
    else:
        observer_performance = {
            "latest_observe_duration_ms": None,
            "spans_ingested": 0,
            "anomalies_detected": 0,
            "s3_watermark_skip_rate_pct": 0.0,
        }

    # B4: Runtime Observability SLOs split into discovered vs self_dogfood
    runtime_slos = _compute_runtime_slos(trace_rollup_rows, self_dogfood_ids, self_dogfood_wkeys)

    return {
        "crawl_performance": {
            "latest_crawl_duration_ms": latest_dur,
            "previous_crawl_duration_ms": prev_dur,
            "duration_delta_ms": delta_ms,
            "latest_run_type": latest_crawl["run_type"] if latest_crawl else None,
            "warm_vs_cold_speedup_pct": warm_vs_cold_speedup_pct,
            "crawl_history": crawl_history,
        },
        "crawl_efficiency": crawl_efficiency,
        "observer_performance": observer_performance,
        "runtime_observability_slos": runtime_slos,
    }


def _compute_finops_and_pricing_coverage(
    trace_rollup_rows: List[Any],
    active_discovered: List[AIRegistry],
    self_dogfood_ids: set[str],
    self_dogfood_wkeys: set[str],
) -> Tuple[Dict[str, Any], Dict[str, Dict[str, Any]], int, float]:
    """Compute Pillar C verifiable FinOps metrics, per-system trace costs, and total tokens/cost."""
    total_tokens = 0
    total_cost_raw = 0.0
    observed_discovered_cost = 0.0
    self_dogfood_cost = 0.0
    observed_discovered_traces = 0
    priced_tokens = 0
    unpriced_tokens = 0
    per_system_telemetry: Dict[str, Dict[str, Any]] = {}
    per_wkey_telemetry: Dict[str, Dict[str, Any]] = {}

    for r in trace_rollup_rows:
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
        t_tokens = t_in + t_out
        total_tokens += t_tokens
        total_cost_raw += t_cost

        if t_tokens > 0:
            llm_model = str(getattr(r, "llm_model", "") or "").strip()
            if t_cost > 0.0:
                priced_tokens += t_tokens
            elif llm_model and lookup_model_pricing(llm_model).pricing_status != "unpriced":
                priced_tokens += t_tokens
            else:
                unpriced_tokens += t_tokens

        wkey = str(getattr(r, "workload_key", "") or "")
        sid = str(getattr(r, "system_id", "") or "")
        is_self = (sid in self_dogfood_ids) or (wkey in self_dogfood_wkeys) or (wkey in _SELF_DOGFOOD_WKEYS)
        active_ids = {s.system_id for s in active_discovered}
        active_wkeys = {s.workload_key for s in active_discovered if s.workload_key}
        is_active = (sid in active_ids) or (wkey in active_wkeys) or (not active_discovered)
        if is_self:
            self_dogfood_cost += t_cost
        elif is_active:
            observed_discovered_cost += t_cost
            observed_discovered_traces += 1

        if sid:
            slot = per_system_telemetry.setdefault(sid, {"trace_count": 0, "cost_usd": 0.0})
            slot["trace_count"] += 1
            slot["cost_usd"] += t_cost
        if wkey:
            wslot = per_wkey_telemetry.setdefault(wkey, {"trace_count": 0, "cost_usd": 0.0})
            wslot["trace_count"] += 1
            wslot["cost_usd"] += t_cost

    # Attach workload_key fallback for any system whose spans matched by workload_key rather than system_id
    for s in active_discovered:
        if s.system_id not in per_system_telemetry and s.workload_key in per_wkey_telemetry:
            per_system_telemetry[s.system_id] = dict(per_wkey_telemetry[s.workload_key])

    observed_savings = 0.0
    for s in active_discovered:
        slot = per_system_telemetry.get(s.system_id)
        if not slot:
            continue
        sys_cost = float(slot["cost_usd"])
        pct = float(s.estimated_cost_savings_pct or 0.0)
        if sys_cost > 0.0 and pct > 0.0:
            observed_savings += sys_cost * (pct / 100.0)

    total_priced_denom = priced_tokens + unpriced_tokens
    pricing_coverage_pct = (
        round((priced_tokens / total_priced_denom) * 100.0, 1) if total_priced_denom > 0 else 100.0
    )
    catalog_version = load_pricing_catalog()["catalog_version"]

    finops = {
        "observed_total_cost_usd": round(observed_discovered_cost, 6),
        "platform_self_dogfood_cost_usd": round(self_dogfood_cost, 6),
        "observed_trace_count": observed_discovered_traces,
        "observed_avg_cost_per_trace_usd": round(
            observed_discovered_cost / observed_discovered_traces, 6
        )
        if observed_discovered_traces > 0
        else 0.0,
        "observed_savings_on_recorded_spend_usd": round(observed_savings, 6),
        "spend_weighted_savings_pct": round((observed_savings / observed_discovered_cost) * 100.0, 1)
        if observed_discovered_cost > 0.0
        else 0.0,
        "priced_tokens": priced_tokens,
        "unpriced_tokens": unpriced_tokens,
        "pricing_coverage_pct": pricing_coverage_pct,
        "pricing_catalog_version": catalog_version,
    }
    return finops, per_system_telemetry, total_tokens, round(total_cost_raw, 4)
