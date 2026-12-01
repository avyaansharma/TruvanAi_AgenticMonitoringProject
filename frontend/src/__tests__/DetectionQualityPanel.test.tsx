import { render, screen } from "@testing-library/react";
import { describe, expect, it } from "vitest";
import { DetectionQualityPanel } from "../components/DetectionQualityPanel";
import type { DetectionQualityResponse } from "../types";

const report: DetectionQualityResponse = {
  available: true,
  phase: "phase_e_hardened",
  generated_at: "2026-11-30T00:00:00+00:00",
  expected_positives: 38,
  expected_negatives: 14,
  expected_ambiguous: 3,
  overall: { tp: 36, fp: 2, fn: 2, precision: 0.9474, recall: 0.9474, f1: 0.9474 },
  per_tier: {
    tier_0: { tp: 12, fp: 0, fn: 0, precision: 1, recall: 1, f1: 1 },
    tier_2: { tp: 9, fp: 2, fn: 0, precision: 0.8182, recall: 1, f1: 0.9 },
  },
  agentic_accuracy: { correct: 36, total: 36, accuracy: 1 },
  risk_tier_accuracy: { correct: 0, total: 0, accuracy: null },
  false_positives: [{ name: "fp-lambda", resource_type: "lambda", note: "" }],
  false_negatives: [{ name: "fn-role", resource_type: "iam_role", note: "" }],
};

describe("DetectionQualityPanel", () => {
  it("renders nothing without a report", () => {
    const { container } = render(<DetectionQualityPanel report={null} />);
    expect(container.firstChild).toBeNull();
  });

  it("explains when no report is available", () => {
    render(<DetectionQualityPanel report={{ available: false, reason: "No report found." }} />);
    expect(screen.getByText("No report found.")).toBeInTheDocument();
  });

  it("shows precision, recall, F1, tiers and misses", () => {
    render(<DetectionQualityPanel report={report} />);
    expect(screen.getAllByText("94.7%").length).toBe(3);
    expect(screen.getByText("36 TP / 2 FP")).toBeInTheDocument();
    expect(screen.getByText("Tier 2")).toBeInTheDocument();
    expect(screen.getByText("81.8%")).toBeInTheDocument();
    expect(screen.getByText("100.0% (36/36)")).toBeInTheDocument();
    expect(screen.getByText("n/a")).toBeInTheDocument();
    expect(screen.getByText(/fp-lambda/)).toBeInTheDocument();
    expect(screen.getByText(/fn-role/)).toBeInTheDocument();
  });
});
