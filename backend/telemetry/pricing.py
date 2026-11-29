"""External versioned model token pricing catalog and deterministic FinOps cost helpers."""

from __future__ import annotations

import json
import os
from dataclasses import dataclass
from functools import lru_cache
from pathlib import Path
from typing import Any, Dict, Literal, Optional, Tuple

PricingStatus = Literal["exact", "prefix_match", "non_token_zero", "unpriced"]

DEFAULT_PRICING_CATALOG_PATH = Path(__file__).with_name("pricing_catalog.json")


@dataclass(frozen=True)
class PricingResult:
    """Structured pricing evaluation result — never fabricates rates for unknown models."""

    cost_usd: float
    pricing_status: PricingStatus
    matched_key: Optional[str]
    input_rate_per_1m: Optional[float]
    output_rate_per_1m: Optional[float]
    catalog_version: str
    pricing_source: str


def _resolve_catalog_path(catalog_path: str | Path | None = None) -> Path:
    if catalog_path:
        return Path(catalog_path).expanduser().resolve()
    env_override = os.environ.get("TRUVANAI_PRICING_CATALOG_PATH", "").strip()
    if env_override:
        return Path(env_override).expanduser().resolve()
    try:
        from backend.config import get_settings

        cfg_path = get_settings().truvanai_pricing_catalog_path.strip()
        if cfg_path:
            return Path(cfg_path).expanduser().resolve()
    except Exception:
        pass
    return DEFAULT_PRICING_CATALOG_PATH.resolve()


@lru_cache(maxsize=16)
def _load_catalog_from_resolved_path(resolved_path: str) -> Dict[str, Any]:
    path = Path(resolved_path)
    raw = json.loads(path.read_text(encoding="utf-8"))
    raw_models = raw.get("models") or {}
    normalized_models: Dict[str, Dict[str, Any]] = {}
    for k, v in raw_models.items():
        if not isinstance(v, dict):
            continue
        key_l = str(k).strip().lower()
        normalized_models[key_l] = {
            "input_per_1m": float(v.get("input_per_1m", 0.0)),
            "output_per_1m": float(v.get("output_per_1m", 0.0)),
            "zero_cost": bool(v.get("zero_cost", False)),
            "source": str(v.get("source", "") or "catalog"),
            "rubric_featured": bool(v.get("rubric_featured", False)),
        }
    # Longest keys first so e.g. "gpt-4o-mini" matches before "gpt-4o"
    # and "gemini-3.5-flash-lite" matches before "gemini-3.5-flash".
    sorted_keys = tuple(sorted(normalized_models.keys(), key=len, reverse=True))
    return {
        "catalog_version": str(raw.get("catalog_version", "unknown")),
        "effective_date": str(raw.get("effective_date", "")),
        "currency": str(raw.get("currency", "USD")),
        "unit": str(raw.get("unit", "per_1m_tokens")),
        "models": normalized_models,
        "_sorted_keys": sorted_keys,
    }


def load_pricing_catalog(catalog_path: str | Path | None = None) -> Dict[str, Any]:
    """Load the versioned JSON pricing catalog (cached by resolved path)."""
    resolved = _resolve_catalog_path(catalog_path)
    return _load_catalog_from_resolved_path(str(resolved))


def clear_pricing_catalog_cache() -> None:
    """Clear the LRU cache for pricing catalog files (useful in tests)."""
    _load_catalog_from_resolved_path.cache_clear()


def lookup_model_pricing(
    model: str,
    catalog_path: str | Path | None = None,
) -> PricingResult:
    """Look up per-1M-token rates for a model without inventing fallback rates."""
    catalog = load_pricing_catalog(catalog_path)
    version = catalog["catalog_version"]
    models: Dict[str, Dict[str, Any]] = catalog["models"]
    normalized = (model or "").strip().lower()

    if not normalized:
        return PricingResult(
            cost_usd=0.0,
            pricing_status="unpriced",
            matched_key=None,
            input_rate_per_1m=None,
            output_rate_per_1m=None,
            catalog_version=version,
            pricing_source="unpriced",
        )

    if normalized in models:
        entry = models[normalized]
        status: PricingStatus = "non_token_zero" if entry["zero_cost"] else "exact"
        return PricingResult(
            cost_usd=0.0,
            pricing_status=status,
            matched_key=normalized,
            input_rate_per_1m=entry["input_per_1m"],
            output_rate_per_1m=entry["output_per_1m"],
            catalog_version=version,
            pricing_source=entry["source"],
        )

    for key in catalog["_sorted_keys"]:
        if key in normalized:
            entry = models[key]
            status = "non_token_zero" if entry["zero_cost"] else "prefix_match"
            return PricingResult(
                cost_usd=0.0,
                pricing_status=status,
                matched_key=key,
                input_rate_per_1m=entry["input_per_1m"],
                output_rate_per_1m=entry["output_per_1m"],
                catalog_version=version,
                pricing_source=entry["source"],
            )

    return PricingResult(
        cost_usd=0.0,
        pricing_status="unpriced",
        matched_key=None,
        input_rate_per_1m=None,
        output_rate_per_1m=None,
        catalog_version=version,
        pricing_source="unpriced",
    )


def estimate_cost_detailed(
    model: str,
    input_tokens: int,
    output_tokens: int,
    catalog_path: str | Path | None = None,
) -> PricingResult:
    """Estimate USD cost for a span with explicit pricing_status and catalog provenance."""
    lookup = lookup_model_pricing(model, catalog_path=catalog_path)
    if lookup.pricing_status in ("unpriced", "non_token_zero"):
        return lookup
    in_tok = max(0, int(input_tokens or 0))
    out_tok = max(0, int(output_tokens or 0))
    if in_tok <= 0 and out_tok <= 0:
        return lookup
    in_rate = float(lookup.input_rate_per_1m or 0.0)
    out_rate = float(lookup.output_rate_per_1m or 0.0)
    cost = (in_tok / 1_000_000.0) * in_rate + (out_tok / 1_000_000.0) * out_rate
    return PricingResult(
        cost_usd=round(cost, 6),
        pricing_status=lookup.pricing_status,
        matched_key=lookup.matched_key,
        input_rate_per_1m=lookup.input_rate_per_1m,
        output_rate_per_1m=lookup.output_rate_per_1m,
        catalog_version=lookup.catalog_version,
        pricing_source=lookup.pricing_source,
    )


def estimate_cost_usd(
    model: str,
    input_tokens: int,
    output_tokens: int,
    catalog_path: str | Path | None = None,
) -> float:
    """Return estimated USD cost for a span (returns 0.0 when unpriced)."""
    return estimate_cost_detailed(
        model, input_tokens, output_tokens, catalog_path=catalog_path
    ).cost_usd


def estimate_span_cost(
    model: str,
    input_tokens: int,
    output_tokens: int,
    catalog_path: str | Path | None = None,
) -> float:
    """Backward-compatible wrapper returning estimated USD cost (0.0 when unpriced)."""
    return estimate_cost_usd(model, input_tokens, output_tokens, catalog_path=catalog_path)


def compute_model_savings_pct(
    current_model: str,
    recommended_model: str,
    observed_telemetry: Optional[Dict[str, Any]] = None,
    catalog_path: str | Path | None = None,
) -> Tuple[float, bool]:
    """Deterministically compute blended token savings percentage from the pricing catalog.

    Uses observed input/output token ratio when available in `observed_telemetry`; otherwise
    uses a 75%/25% input/output blend. Returns `(savings_pct, both_priced)`.
    """
    cur = lookup_model_pricing(current_model, catalog_path=catalog_path)
    rec = lookup_model_pricing(recommended_model, catalog_path=catalog_path)

    if cur.pricing_status in ("unpriced", "non_token_zero") or rec.pricing_status in (
        "unpriced",
        "non_token_zero",
    ):
        return 0.0, False

    if (current_model or "").strip().lower() == (recommended_model or "").strip().lower() or (
        cur.matched_key is not None and cur.matched_key == rec.matched_key
    ):
        return 0.0, True

    w_in, w_out = 0.75, 0.25
    if isinstance(observed_telemetry, dict):
        avg_in = max(0.0, float(observed_telemetry.get("avg_input_tokens", 0.0) or 0.0))
        avg_out = max(0.0, float(observed_telemetry.get("avg_output_tokens", 0.0) or 0.0))
        total_avg = avg_in + avg_out
        if total_avg > 0.0:
            w_in = avg_in / total_avg
            w_out = avg_out / total_avg

    cur_blend = float(cur.input_rate_per_1m or 0.0) * w_in + float(cur.output_rate_per_1m or 0.0) * w_out
    rec_blend = float(rec.input_rate_per_1m or 0.0) * w_in + float(rec.output_rate_per_1m or 0.0) * w_out

    if cur_blend <= 0.0 or rec_blend >= cur_blend:
        return 0.0, True

    savings = round(max(0.0, min(99.0, (1.0 - (rec_blend / cur_blend)) * 100.0)), 1)
    return savings, True


def _format_rate(rate: float) -> str:
    if rate == int(rate):
        return f"${int(rate)}"
    formatted = f"{rate:.3f}".rstrip("0").rstrip(".")
    return f"${formatted}"


def format_pricing_rubric_lines(catalog_path: str | Path | None = None) -> str:
    """Format catalog-featured models for the Gemini audit prompt rubric."""
    catalog = load_pricing_catalog(catalog_path)
    featured = [
        (k, v)
        for k, v in catalog["models"].items()
        if v.get("rubric_featured") and not v.get("zero_cost")
    ]
    featured.sort(key=lambda kv: (kv[1]["input_per_1m"], kv[1]["output_per_1m"]), reverse=True)
    if not featured:
        return "   - (no featured models configured in pricing catalog)"
    lines = []
    for idx in range(0, len(featured), 3):
        chunk = featured[idx : idx + 3]
        parts = [
            f"{k} ({_format_rate(v['input_per_1m'])}/{_format_rate(v['output_per_1m'])})"
            for k, v in chunk
        ]
        lines.append("   - " + ", ".join(parts))
    return "\n".join(lines)


# Backward-compatible export of the default catalog's (input_per_1m, output_per_1m) mapping
MODEL_PRICING_PER_1M: Dict[str, Tuple[float, float]] = {
    k: (v["input_per_1m"], v["output_per_1m"])
    for k, v in load_pricing_catalog(DEFAULT_PRICING_CATALOG_PATH)["models"].items()
}
