import { render, screen } from "@testing-library/react";
import { beforeEach, describe, expect, it, vi } from "vitest";
import { RegistryDrawer } from "../components/RegistryDrawer";
import type { RegistrySystem } from "../types";

const mockSystem: RegistrySystem = {
  system_id: "sys-001",
  workload_key: "customer-refund-agent",
  name: "CustomerRefundAgent",
  description: "Autonomous refund processing agent.",
  business_unit: "Customer Operations",
  owner_email: "ops@example.com",
  lifecycle_status: "active",
  environment: "production",
  is_agent: true,
  ai_type: "agent",
  autonomy_level: "autonomous",
  agent_indicators: { has_tools_spec: true },
  classification_confidence: 0.92,
  classification_rationale: "Uses tool calls and multi-step planning.",
  classification_source: "gemini",
  org_ai_role: "deployer",
  intended_use: "Process customer refund requests",
  risk_tier: "high",
  impact_assessment_status: "not_started",
  pii_exposure: true,
  guardrails_configured: [],
  human_oversight_mechanism: "Manager escalation above $500",
  compliance_score: 62,
  compliance_gaps: [],
  aws_account_id: "000000000000",
  aws_region: "ap-southeast-2",
  aws_service: "bedrock",
  aws_resource_arns: [],
  s3_artifact_uris: ["s3://truvanai-demo/workloads/customer-refund-agent/manifest.json"],
  current_model: "gpt-4o",
  model_provider: "openai",
  data_sources: ["orders-db"],
  tools_connected: ["issue_refund"],
  iam_permission_scope: "write_scoped",
  vendor_name: "OpenAI",
  model_version: "2024-08-06",
  deployment_date: "2026-01-15",
  monitoring_enabled: true,
  last_discovered_at: "2026-11-28T00:00:00Z",
  next_review_due: "2027-01-15",
  recommended_model: "gemini-3.5-flash-lite",
  recommendation_rationale: "Lower cost for structured refund workflows.",
  estimated_cost_savings_pct: 60,
  task_complexity_tier: "moderate",
};

describe("RegistryDrawer", () => {
  beforeEach(() => {
    vi.stubGlobal(
      "fetch",
      vi.fn().mockResolvedValue(
        new Response(JSON.stringify({ ...mockSystem, recent_telemetry: [] }), {
          status: 200,
          headers: { "Content-Type": "application/json" },
        })
      )
    );
  });

  it("shows preliminary disclaimer, 'Yes — Unguarded' for unguarded PII, and Human Attestation form", () => {
    render(
      <RegistryDrawer
        system={mockSystem}
        onClose={vi.fn()}
        onAttestSystem={vi.fn().mockResolvedValue(undefined)}
      />
    );

    expect(
      screen.getByText(/Preliminary Automated Assessment — Not Legal Advice/i)
    ).toBeInTheDocument();
    expect(screen.getByText("Yes — Unguarded")).toBeInTheDocument();
    expect(screen.getByText(/Human Attestation & Risk Override/i)).toBeInTheDocument();
    expect(screen.getByRole("button", { name: /Save Attestation/i })).toBeInTheDocument();
  });
});
