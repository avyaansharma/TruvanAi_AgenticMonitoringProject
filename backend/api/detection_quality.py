"""Read-only loader for the discovery-quality report produced by `scripts/eval_discovery.py`.

Ground truth is a local, git-ignored artifact (never stored in AWS), so the API can only surface
the *measured results* (precision / recall / F1, misses) when a report file exists next to the
service. When absent (e.g. in the production container) the endpoint returns `available=false`.
"""

from __future__ import annotations

import json
import logging
import math
from pathlib import Path
from typing import Any, Dict, List

logger = logging.getLogger(__name__)

DEFAULT_REPORT_PATH = "eval/latest.json"
_MAX_LIST_ITEMS = 100


def _num(value: Any) -> float | None:
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        return None
    fval = float(value)
    return fval if math.isfinite(fval) else None


def _prf_block(raw: Any) -> Dict[str, Any]:
    raw = raw if isinstance(raw, dict) else {}
    return {
        "tp": int(_num(raw.get("tp")) or 0),
        "fp": int(_num(raw.get("fp")) or 0),
        "fn": int(_num(raw.get("fn")) or 0),
        "precision": _num(raw.get("precision")),
        "recall": _num(raw.get("recall")),
        "f1": _num(raw.get("f1")),
    }


def _accuracy_block(raw: Any) -> Dict[str, Any]:
    raw = raw if isinstance(raw, dict) else {}
    return {
        "correct": int(_num(raw.get("correct")) or 0),
        "total": int(_num(raw.get("total")) or 0),
        "accuracy": _num(raw.get("accuracy")),
    }


def _name_list(raw: Any) -> List[Dict[str, str]]:
    out: List[Dict[str, str]] = []
    if not isinstance(raw, list):
        return out
    for item in raw[:_MAX_LIST_ITEMS]:
        if not isinstance(item, dict):
            continue
        out.append(
            {
                "name": str(item.get("name") or ""),
                "resource_type": str(item.get("resource_type") or ""),
                "note": str(item.get("note") or ""),
            }
        )
    return out


def load_detection_report(path: str | Path | None = None) -> Dict[str, Any]:
    """Return a sanitized detection-quality payload, or `{"available": False, ...}`."""
    report_path = Path(str(path).strip() if path and str(path).strip() else DEFAULT_REPORT_PATH)
    if not report_path.is_file():
        return {
            "available": False,
            "reason": "No detection-quality report found. Run scripts/eval_discovery.py against a seeded estate.",
        }
    try:
        raw = json.loads(report_path.read_text(encoding="utf-8"))
    except (OSError, ValueError) as exc:
        logger.warning("Unreadable detection-quality report %s: %s", report_path, exc)
        return {"available": False, "reason": "Detection-quality report is unreadable."}
    if not isinstance(raw, dict) or not isinstance(raw.get("overall"), dict):
        return {"available": False, "reason": "Detection-quality report has an unexpected shape."}

    per_tier_raw = raw.get("per_tier") if isinstance(raw.get("per_tier"), dict) else {}
    return {
        "available": True,
        "phase": str(raw.get("phase") or ""),
        "generated_at": raw.get("generated_at") if isinstance(raw.get("generated_at"), str) else None,
        "expected_positives": int(_num(raw.get("expected_positives")) or 0),
        "expected_negatives": int(_num(raw.get("expected_negatives")) or 0),
        "expected_ambiguous": int(_num(raw.get("expected_ambiguous")) or 0),
        "overall": _prf_block(raw.get("overall")),
        "per_tier": {str(k): _prf_block(v) for k, v in per_tier_raw.items()},
        "agentic_accuracy": _accuracy_block(raw.get("agentic_accuracy")),
        "risk_tier_accuracy": _accuracy_block(raw.get("risk_tier_accuracy")),
        "false_positives": _name_list(raw.get("false_positives")),
        "false_negatives": _name_list(raw.get("false_negatives")),
    }
