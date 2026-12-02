"""Evaluate TruvanAI AWS discovery crawler accuracy against .truvanai/ground_truth.json."""

from __future__ import annotations

import argparse
from datetime import datetime, timezone
import json
import re
import sys
from pathlib import Path
from typing import Any, Dict, List, Optional

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from backend.config import get_settings
from backend.db.database import build_engine, build_session_factory
from backend.db.models import AIRegistry


def _slug(value: str) -> str:
    return re.sub(r"[^a-z0-9]+", "-", value.lower()).strip("-")


def _match_registry_row(
    gt_item: Dict[str, Any],
    rows: List[AIRegistry],
) -> Optional[AIRegistry]:
    """Match a ground-truth item to an AIRegistry row by ARN first, then by name/key."""
    gt_arn = (gt_item.get("arn") or "").strip()
    gt_name = (gt_item.get("name") or "").strip()
    gt_display = (gt_item.get("display_name") or "").strip()
    gt_slug = _slug(gt_name)

    # 1. Match by ARN (exact, or ECS task-definition family prefix before :revision)
    if gt_arn:
        for row in rows:
            for r_arn in row.aws_resource_arns or []:
                if r_arn == gt_arn:
                    return row
                if ":task-definition/" in gt_arn and r_arn.rsplit(":", 1)[0] == gt_arn:
                    return row
            if row.ssm_parameter_arn and row.ssm_parameter_arn == gt_arn:
                return row

    # 2. Match by exact workload_key, name, or known crawler prefix+slug
    candidate_keys = {
        gt_name,
        gt_slug,
        f"live-lambda-{gt_slug}",
        f"live-ecs-{gt_slug}",
        f"live-sfn-{gt_slug}",
        f"live-bedrock-{gt_slug}",
        f"live-agentcore-{gt_slug}",
        f"shadow-iam-{gt_slug}",
        f"shadow-bedrock-caller-{gt_slug}",
        f"shadow-egress-{gt_slug}",
        f"shadow-cw-{gt_slug}",
    }
    for row in rows:
        if row.workload_key in candidate_keys:
            return row
        if gt_name and row.name == gt_name:
            return row
        if gt_display and row.name == gt_display:
            return row
        if row.cloudwatch_log_group and row.cloudwatch_log_group == gt_name:
            return row
    return None


def _prf(tp: int, fp: int, fn: int) -> Dict[str, Any]:
    precision = tp / (tp + fp) if (tp + fp) > 0 else (1.0 if fn == 0 else 0.0)
    recall = tp / (tp + fn) if (tp + fn) > 0 else 1.0
    f1 = (2 * precision * recall / (precision + recall)) if (precision + recall) > 0 else 0.0
    return {
        "tp": tp,
        "fp": fp,
        "fn": fn,
        "precision": round(precision, 4),
        "recall": round(recall, 4),
        "f1": round(f1, 4),
    }


def evaluate(gt_path: Path, phase: str, include_missing: bool = False) -> Dict[str, Any]:
    gt_items: List[Dict[str, Any]] = json.loads(gt_path.read_text(encoding="utf-8"))

    cfg = get_settings()
    engine = build_engine(cfg.database_url)
    try:
        sess = build_session_factory(engine)()
        try:
            all_rows = sess.query(AIRegistry).order_by(AIRegistry.workload_key).all()
        finally:
            sess.close()
    finally:
        engine.dispose()

    # Exclude self-dogfood platform agents from AWS estate evaluation, and (by default) rows the
    # crawler itself has reconciled as no-longer-present (same rule the API applies to live counts).
    registry_rows = [
        r
        for r in all_rows
        if r.aws_service != "truvanai-platform"
        and (include_missing or r.lifecycle_status != "missing_in_aws")
    ]
    excluded_missing = sum(
        1
        for r in all_rows
        if r.aws_service != "truvanai-platform" and r.lifecycle_status == "missing_in_aws"
    )

    tp = fp = fn = tn = 0
    per_tier_counts: Dict[int, List[int]] = {0: [0, 0, 0], 1: [0, 0, 0], 2: [0, 0, 0], 3: [0, 0, 0]}
    false_positives: List[Dict[str, Any]] = []
    false_negatives: List[Dict[str, Any]] = []
    ambiguous_results: List[Dict[str, Any]] = []

    agentic_total = agentic_correct = 0
    agentic_mismatches: List[Dict[str, Any]] = []
    risk_total = risk_correct = 0
    risk_mismatches: List[Dict[str, Any]] = []

    matched_row_ids = set()

    for gt in gt_items:
        label = gt.get("label", "positive")
        tier = int(gt.get("tier", 0))
        row = _match_registry_row(gt, registry_rows)
        if row is not None:
            matched_row_ids.add(row.system_id)

        if label == "ambiguous":
            ambiguous_results.append(
                {
                    "name": gt["name"],
                    "resource_type": gt.get("resource_type"),
                    "detected": row is not None,
                    "matched_workload_key": row.workload_key if row else None,
                    "note": gt.get("note", ""),
                }
            )
            continue

        if label == "positive":
            if row is not None:
                tp += 1
                per_tier_counts.setdefault(tier, [0, 0, 0])[0] += 1
                if gt.get("agentic") is not None:
                    agentic_total += 1
                    if bool(row.is_agent) == bool(gt["agentic"]):
                        agentic_correct += 1
                    else:
                        agentic_mismatches.append(
                            {
                                "name": gt["name"],
                                "expected_agentic": bool(gt["agentic"]),
                                "actual_agentic": bool(row.is_agent),
                                "workload_key": row.workload_key,
                            }
                        )
                if gt.get("expected_risk_tier"):
                    risk_total += 1
                    if row.risk_tier == gt["expected_risk_tier"]:
                        risk_correct += 1
                    else:
                        risk_mismatches.append(
                            {
                                "name": gt["name"],
                                "expected_risk_tier": gt["expected_risk_tier"],
                                "actual_risk_tier": row.risk_tier,
                                "workload_key": row.workload_key,
                            }
                        )
            else:
                fn += 1
                per_tier_counts.setdefault(tier, [0, 0, 0])[2] += 1
                false_negatives.append(
                    {
                        "name": gt["name"],
                        "resource_type": gt.get("resource_type"),
                        "tier": tier,
                        "expected_channels": gt.get("expected_channels", []),
                        "note": gt.get("note", ""),
                    }
                )
        elif label == "negative":
            if row is not None:
                fp += 1
                per_tier_counts.setdefault(tier, [0, 0, 0])[1] += 1
                false_positives.append(
                    {
                        "name": gt["name"],
                        "resource_type": gt.get("resource_type"),
                        "tier": tier,
                        "matched_workload_key": row.workload_key,
                        "note": gt.get("note", ""),
                    }
                )
            else:
                tn += 1

    unmatched_registry = [
        {
            "workload_key": r.workload_key,
            "name": r.name,
            "aws_service": r.aws_service,
            "arns": r.aws_resource_arns,
        }
        for r in registry_rows
        if r.system_id not in matched_row_ids
    ]

    overall = _prf(tp, fp, fn)
    overall["tn"] = tn

    per_tier = {
        f"tier_{t}": _prf(counts[0], counts[1], counts[2])
        for t, counts in sorted(per_tier_counts.items())
        if sum(counts) > 0
    }

    report: Dict[str, Any] = {
        "phase": phase,
        "expected_positives": sum(1 for g in gt_items if g.get("label") == "positive"),
        "expected_negatives": sum(1 for g in gt_items if g.get("label") == "negative"),
        "expected_ambiguous": sum(1 for g in gt_items if g.get("label") == "ambiguous"),
        "registry_discovered_non_platform": len(registry_rows),
        "excluded_missing_in_aws_rows": excluded_missing,
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "overall": overall,
        "per_tier": per_tier,
        "agentic_accuracy": {
            "correct": agentic_correct,
            "total": agentic_total,
            "accuracy": round(agentic_correct / agentic_total, 4) if agentic_total > 0 else None,
            "mismatches": agentic_mismatches,
        },
        "risk_tier_accuracy": {
            "correct": risk_correct,
            "total": risk_total,
            "accuracy": round(risk_correct / risk_total, 4) if risk_total > 0 else None,
            "mismatches": risk_mismatches,
        },
        "false_positives": false_positives,
        "false_negatives": false_negatives,
        "ambiguous": ambiguous_results,
        "unmatched_registry_rows": unmatched_registry,
    }
    return report


def main() -> None:
    parser = argparse.ArgumentParser(description="Evaluate AWS discovery crawler against ground truth.")
    parser.add_argument("--phase", default="phase_b", help="Phase name for eval/report_<phase>.json")
    parser.add_argument(
        "--ground-truth",
        default=".truvanai/ground_truth.json",
        help="Path to ground_truth.json",
    )
    parser.add_argument(
        "--include-missing",
        action="store_true",
        help="Also count rows with lifecycle_status=missing_in_aws (default: excluded).",
    )
    args = parser.parse_args()

    gt_path = Path(args.ground_truth)
    if not gt_path.exists():
        print(f"ERROR: Ground truth file not found at {gt_path}", file=sys.stderr)
        sys.exit(1)

    report = evaluate(gt_path, args.phase, include_missing=args.include_missing)
    out_dir = Path("eval")
    out_dir.mkdir(parents=True, exist_ok=True)
    out_path = out_dir / f"report_{args.phase}.json"
    out_path.write_text(json.dumps(report, indent=2), encoding="utf-8")
    (out_dir / "latest.json").write_text(json.dumps(report, indent=2), encoding="utf-8")
    print(json.dumps(report, indent=2))
    print(f"\nSaved {out_path}", file=sys.stderr)


if __name__ == "__main__":
    main()
