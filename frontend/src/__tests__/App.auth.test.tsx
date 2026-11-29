import { render, screen, waitFor } from "@testing-library/react";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { App } from "../App";
import { setAuthTokenProvider } from "../api";

describe("App auth 401/403 state", () => {
  beforeEach(() => {
    sessionStorage.clear();
    localStorage.clear();
    setAuthTokenProvider(null);
    vi.restoreAllMocks();
  });

  afterEach(() => {
    sessionStorage.clear();
    setAuthTokenProvider(null);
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
