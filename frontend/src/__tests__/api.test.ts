import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import {
  ApiError,
  api,
  getStoredAuthToken,
  pollJob,
  resolveApiUrl,
  setAuthTokenProvider,
  setStoredAuthToken,
} from "../api";

function jsonResponse(body: unknown, status = 200): Response {
  return new Response(JSON.stringify(body), {
    status,
    headers: { "Content-Type": "application/json" },
  });
}

describe("api client", () => {
  beforeEach(() => {
    sessionStorage.clear();
    setAuthTokenProvider(null);
    vi.restoreAllMocks();
  });

  afterEach(() => {
    sessionStorage.clear();
    setAuthTokenProvider(null);
    vi.restoreAllMocks();
  });

  it("resolveApiUrl prepends configured base URL and strips trailing slashes", () => {
    expect(resolveApiUrl("/api/health", "https://api.example.test")).toBe(
      "https://api.example.test/api/health"
    );
    expect(resolveApiUrl("/api/overview", "https://api.example.test///")).toBe(
      "https://api.example.test/api/overview"
    );
    expect(resolveApiUrl("/api/health", "")).toBe("/api/health");
  });

  it("attaches Authorization Bearer header from stored token and custom provider", async () => {
    const fetchMock = vi.fn().mockImplementation(() => Promise.resolve(jsonResponse({ kpis: {} })));
    vi.stubGlobal("fetch", fetchMock);

    setStoredAuthToken("session-jwt-123");
    expect(getStoredAuthToken()).toBe("session-jwt-123");

    await api.overview();
    const firstHeaders = new Headers(fetchMock.mock.calls[0][1]?.headers);
    expect(firstHeaders.get("Authorization")).toBe("Bearer session-jwt-123");

    setAuthTokenProvider(() => "custom-provider-jwt");
    await api.overview();
    const secondHeaders = new Headers(fetchMock.mock.calls[1][1]?.headers);
    expect(secondHeaders.get("Authorization")).toBe("Bearer custom-provider-jwt");
  });

  it("accepts 200 direct result from runObserve for backward compatibility", async () => {
    const fetchMock = vi.fn().mockResolvedValue(
      jsonResponse({ spans_ingested: 24, anomalies_detected: 2 }, 200)
    );
    vi.stubGlobal("fetch", fetchMock);

    const res = await api.runObserve(false);
    expect(fetchMock.mock.calls[0][0]).toContain(
      "/api/actions/observe?force_resummarize=false&async=true"
    );
    expect(res.spans_ingested).toBe(24);
  });

  it("parses 503 /api/health JSON cleanly when database_connected is present", async () => {
    const degradedPayload = {
      status: "degraded",
      database_connected: false,
      database_configured: false,
      aws_region: "ap-southeast-2",
      aws_credentials_configured: true,
      gemini_configured: true,
      gemini_model: "gemini-3.5-flash-lite",
    };
    const fetchMock = vi.fn().mockResolvedValue(jsonResponse(degradedPayload, 503));
    vi.stubGlobal("fetch", fetchMock);

    const health = await api.health();
    expect(health.database_connected).toBe(false);
    expect(health.status).toBe("degraded");
  });

  it("throws ApiError with status 401 on unauthorized responses", async () => {
    const fetchMock = vi
      .fn()
      .mockResolvedValue(jsonResponse({ detail: "Missing or invalid Bearer token" }, 401));
    vi.stubGlobal("fetch", fetchMock);

    await expect(api.overview()).rejects.toSatisfy((err: unknown) => {
      return (
        err instanceof ApiError &&
        err.status === 401 &&
        err.message.includes("Missing or invalid Bearer token")
      );
    });
  });

  it("polls queued -> running -> completed via pollJob and runCrawl(?async=true)", async () => {
    const statuses: string[] = [];
    const fetchMock = vi
      .fn()
      .mockResolvedValueOnce(
        jsonResponse(
          {
            job_id: "job-123",
            job_type: "crawl",
            status: "queued",
            created_at: "2026-11-28T00:00:00Z",
          },
          202
        )
      )
      .mockResolvedValueOnce(
        jsonResponse({
          job_id: "job-123",
          job_type: "crawl",
          status: "running",
          created_at: "2026-11-28T00:00:00Z",
          started_at: "2026-11-28T00:00:01Z",
        })
      )
      .mockResolvedValueOnce(
        jsonResponse({
          job_id: "job-123",
          job_type: "crawl",
          status: "completed",
          created_at: "2026-11-28T00:00:00Z",
          finished_at: "2026-11-28T00:00:02Z",
          result: { discovered_count: 14, cached_count: 12, gemini_calls_made: 0 },
        })
      );
    vi.stubGlobal("fetch", fetchMock);

    const result = await api.runCrawl(false, {
      intervalMs: 5,
      onStatus: (job) => statuses.push(job.status),
    });

    expect(fetchMock.mock.calls[0][0]).toContain("/api/actions/crawl?force_reclassify=false&async=true");
    expect(statuses).toEqual(["queued", "running", "completed"]);
    expect(result.discovered_count).toBe(14);
  });

  it("aborts pollJob cleanly when AbortSignal is triggered", async () => {
    const controller = new AbortController();
    const fetchMock = vi.fn().mockImplementation(() =>
      Promise.resolve(
        jsonResponse({
          job_id: "job-abort",
          job_type: "crawl",
          status: "running",
          created_at: "2026-11-28T00:00:00Z",
        })
      )
    );
    vi.stubGlobal("fetch", fetchMock);

    const promise = pollJob("job-abort", {
      intervalMs: 200,
      signal: controller.signal,
    });
    setTimeout(() => controller.abort(), 15);

    await expect(promise).rejects.toSatisfy(
      (err: unknown) => err instanceof DOMException && err.name === "AbortError"
    );
  });

  it("times out pollJob when timeoutMs is exceeded", async () => {
    const fetchMock = vi.fn().mockImplementation(() =>
      Promise.resolve(
        jsonResponse({
          job_id: "job-timeout",
          job_type: "observe",
          status: "running",
          created_at: "2026-11-28T00:00:00Z",
        })
      )
    );
    vi.stubGlobal("fetch", fetchMock);

    await expect(
      pollJob("job-timeout", { intervalMs: 10, timeoutMs: 25 })
    ).rejects.toThrow(/timed out/i);
  });
});
