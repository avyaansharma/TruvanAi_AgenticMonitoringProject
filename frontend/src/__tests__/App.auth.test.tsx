import { fireEvent, render, screen, waitFor } from "@testing-library/react";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { App } from "../App";
import { setAuthTokenProvider, setViewOnlyMode } from "../api";

describe("App auth 401/403 state", () => {
  beforeEach(() => {
    sessionStorage.clear();
    localStorage.clear();
    setAuthTokenProvider(null);
    setViewOnlyMode(false);
    vi.restoreAllMocks();
  });

  afterEach(() => {
    sessionStorage.clear();
    setAuthTokenProvider(null);
    setViewOnlyMode(false);
    vi.restoreAllMocks();
  });

  it("shows Sign-In Required state with Bearer JWT input when API returns 401", async () => {
    const fetchMock = vi.fn().mockImplementation((input: RequestInfo | URL) => {
      const url = String(input);
      if (url.includes("/api/health")) {
        return Promise.resolve(
          new Response(
            JSON.stringify({
              status: "ok",
              database_connected: true,
              database_configured: true,
              aws_region: "ap-southeast-2",
              aws_credentials_configured: true,
              gemini_configured: true,
              gemini_model: "gemini-3.5-flash-lite",
            }),
            { status: 200, headers: { "Content-Type": "application/json" } }
          )
        );
      }
      return Promise.resolve(
        new Response(JSON.stringify({ detail: "Authentication required" }), {
          status: 401,
          headers: { "Content-Type": "application/json" },
        })
      );
    });
    vi.stubGlobal("fetch", fetchMock);

    render(<App />);

    await waitFor(() => {
      expect(screen.getByText(/Sign-In Required/i)).toBeInTheDocument();
    });
    expect(screen.getByLabelText(/Bearer JWT/i)).toBeInTheDocument();
    expect(screen.getByRole("button", { name: /Save Token & Retry/i })).toBeInTheDocument();
  });

  it("shows View Only button when public_view_enabled is true and loads read-only dashboard on click", async () => {
    const fetchMock = vi.fn().mockImplementation((input: RequestInfo | URL, init?: RequestInit) => {
      const url = String(input);
      const headers = new Headers(init?.headers);
      if (url.includes("/api/health")) {
        return Promise.resolve(
          new Response(
            JSON.stringify({
              status: "ok",
              database_connected: true,
              database_configured: true,
              aws_region: "ap-southeast-2",
              aws_credentials_configured: true,
              gemini_configured: true,
              gemini_model: "gemini-3.5-flash-lite",
              public_view_enabled: true,
            }),
            { status: 200, headers: { "Content-Type": "application/json" } }
          )
        );
      }
      if (headers.get("X-TruvanAI-View-Only") !== "1") {
        return Promise.resolve(
          new Response(JSON.stringify({ detail: "Unauthorized" }), {
            status: 401,
            headers: { "Content-Type": "application/json" },
          })
        );
      }
      if (url.includes("/api/overview")) {
        return Promise.resolve(
          new Response(
            JSON.stringify({
              kpis: {
                total_systems: 0,
                agents_count: 0,
                non_agents_count: 0,
                avg_compliance_score: 0,
                high_risk_count: 0,
                missing_impact_assessment_count: 0,
                total_spans: 0,
                total_anomalies: 0,
                total_tokens: 0,
                total_telemetry_cost_usd: 0,
                avg_recommended_savings_pct: 0,
              },
              risk_breakdown: [],
              business_units: [],
              recent_anomalies: [],
            }),
            { status: 200, headers: { "Content-Type": "application/json" } }
          )
        );
      }
      if (url.includes("/api/telemetry/metrics")) {
        return Promise.resolve(
          new Response(
            JSON.stringify({ anomaly_breakdown: [], tool_frequency: [], agent_breakdown: [] }),
            { status: 200, headers: { "Content-Type": "application/json" } }
          )
        );
      }
      if (url.includes("/api/recommendations")) {
        return Promise.resolve(
          new Response(
            JSON.stringify({
              total_systems: 0,
              optimizable_systems: 0,
              avg_savings_pct: 0,
              items: [],
            }),
            { status: 200, headers: { "Content-Type": "application/json" } }
          )
        );
      }
      if (url.includes("/api/detection-quality")) {
        return Promise.resolve(
          new Response(JSON.stringify({ available: false }), {
            status: 200,
            headers: { "Content-Type": "application/json" },
          })
        );
      }
      return Promise.resolve(
        new Response(JSON.stringify([]), {
          status: 200,
          headers: { "Content-Type": "application/json" },
        })
      );
    });
    vi.stubGlobal("fetch", fetchMock);

    render(<App />);

    const viewOnlyButton = await screen.findByRole("button", { name: /View Only/i });
    expect(screen.getByLabelText(/Bearer JWT/i)).toBeInTheDocument();

    fireEvent.click(viewOnlyButton);

    await waitFor(() => {
      expect(screen.queryByText(/Sign-In Required/i)).not.toBeInTheDocument();
    });
    expect(screen.getByRole("button", { name: /Seed AWS Estate/i })).toBeDisabled();
    expect(screen.getByRole("button", { name: /Run AWS Crawl/i })).toBeDisabled();
    expect(screen.getByRole("button", { name: /Force Re-audit/i })).toBeDisabled();
    expect(screen.getByRole("button", { name: /Sync OTel Traces/i })).toBeDisabled();

    // User can switch back to Sign In from View-Only mode
    fireEvent.click(screen.getByRole("button", { name: /Sign In/i }));
    await waitFor(() => {
      expect(screen.getByText(/Sign-In Required/i)).toBeInTheDocument();
    });
  });

  it("shows Access Denied state when API returns 403", async () => {
    const fetchMock = vi.fn().mockImplementation((input: RequestInfo | URL) => {
      const url = String(input);
      if (url.includes("/api/health")) {
        return Promise.resolve(
          new Response(
            JSON.stringify({
              status: "ok",
              database_connected: true,
              database_configured: true,
              aws_region: "ap-southeast-2",
              aws_credentials_configured: true,
              gemini_configured: true,
              gemini_model: "gemini-3.5-flash-lite",
            }),
            { status: 200, headers: { "Content-Type": "application/json" } }
          )
        );
      }
      return Promise.resolve(
        new Response(JSON.stringify({ detail: "Insufficient role permissions" }), {
          status: 403,
          headers: { "Content-Type": "application/json" },
        })
      );
    });
    vi.stubGlobal("fetch", fetchMock);

    render(<App />);

    await waitFor(() => {
      expect(screen.getByText(/Access Denied/i)).toBeInTheDocument();
    });
    expect(screen.getByText(/Insufficient role permissions/i)).toBeInTheDocument();
  });
});
