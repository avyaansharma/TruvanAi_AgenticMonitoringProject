import type {
  AttestationPayload,
  CrawlActionResponse,
  DetectionQualityResponse,
  GovernanceEvent,
  HealthResponse,
  JobStatusResponse,
  OverviewResponse,
  RecommendationsResponse,
  RegistrySystem,
  TelemetryMetricsResponse,
  TraceGroup,
} from "./types";

const DEFAULT_API_BASE = (import.meta.env.VITE_API_BASE_URL ?? "").trim().replace(/\/+$/, "");

export const AUTH_TOKEN_STORAGE_KEY = "truvanai-auth-token";
export const VIEW_ONLY_STORAGE_KEY = "truvanai-view-only";

export type AuthTokenProvider = () =>
  | string
  | null
  | undefined
  | Promise<string | null | undefined>;

export class ApiError extends Error {
  public readonly status: number;

  constructor(message: string, status: number) {
    super(message);
    this.name = "ApiError";
    this.status = status;
  }
}

export function resolveApiUrl(path: string, baseOverride?: string): string {
  if (/^https?:\/\//i.test(path)) {
    return path;
  }
  const base = (baseOverride ?? DEFAULT_API_BASE).trim().replace(/\/+$/, "");
  const normalizedPath = path.startsWith("/") ? path : `/${path}`;
  return `${base}${normalizedPath}`;
}

export function getStoredAuthToken(): string | null {
  try {
    const raw = sessionStorage.getItem(AUTH_TOKEN_STORAGE_KEY);
    if (!raw) return null;
    const trimmed = raw.trim();
    return trimmed.length > 0 ? trimmed : null;
  } catch {
    return null;
  }
}

export function setStoredAuthToken(token: string | null): void {
  try {
    const trimmed = (token ?? "").trim();
    if (trimmed) {
      sessionStorage.setItem(AUTH_TOKEN_STORAGE_KEY, trimmed);
    } else {
      sessionStorage.removeItem(AUTH_TOKEN_STORAGE_KEY);
    }
  } catch {
    // Ignore storage access errors in restricted environments
  }
}

export function getViewOnlyMode(): boolean {
  try {
    return sessionStorage.getItem(VIEW_ONLY_STORAGE_KEY) === "1";
  } catch {
    return false;
  }
}

export function setViewOnlyMode(enabled: boolean): void {
  try {
    if (enabled) {
      sessionStorage.setItem(VIEW_ONLY_STORAGE_KEY, "1");
    } else {
      sessionStorage.removeItem(VIEW_ONLY_STORAGE_KEY);
    }
  } catch {
    // Ignore storage access errors in restricted environments
  }
}

let authTokenProvider: AuthTokenProvider = getStoredAuthToken;

export function setAuthTokenProvider(fn: AuthTokenProvider | null): void {
  authTokenProvider = fn ?? getStoredAuthToken;
}

function getApiTargetDisplay(): string {
  if (DEFAULT_API_BASE) return DEFAULT_API_BASE;
  if (typeof window !== "undefined" && window.location?.origin) {
    return window.location.origin;
  }
  return "the configured API origin";
}

function extractErrorMessage(raw: string, status: number): string {
  if (!raw) return `Request failed (HTTP ${status})`;
  try {
    const parsed = JSON.parse(raw) as { detail?: unknown; message?: unknown };
    if (typeof parsed.detail === "string" && parsed.detail.trim()) {
      return parsed.detail;
    }
    if (typeof parsed.message === "string" && parsed.message.trim()) {
      return parsed.message;
    }
  } catch {
    // Response was plain text or HTML
  }
  return raw.length > 240 ? `${raw.slice(0, 240)}…` : raw;
}

async function buildHeaders(initHeaders?: HeadersInit): Promise<Headers> {
  const headers = new Headers(initHeaders);
  if (!headers.has("Authorization")) {
    const token = await authTokenProvider();
    if (token && token.trim()) {
      headers.set("Authorization", `Bearer ${token.trim()}`);
    } else if (getViewOnlyMode() && !headers.has("X-TruvanAI-View-Only")) {
      headers.set("X-TruvanAI-View-Only", "1");
    }
  }
  return headers;
}

async function rawFetch(path: string, init?: RequestInit): Promise<Response> {
  const url = resolveApiUrl(path);
  const headers = await buildHeaders(init?.headers);
  try {
    return await fetch(url, { ...init, headers });
  } catch (err) {
    if (err instanceof DOMException && err.name === "AbortError") {
      throw err;
    }
    throw new Error(
      `Unable to reach the TruvanAI API at ${getApiTargetDisplay()}. Verify the backend service is reachable.`
    );
  }
}

async function request<T>(path: string, init?: RequestInit): Promise<T> {
  const res = await rawFetch(path, init);
  if (!res.ok) {
    const text = await res.text();
    throw new ApiError(extractErrorMessage(text, res.status), res.status);
  }
  return res.json() as Promise<T>;
}

export interface PollJobOptions {
  onStatus?: (job: JobStatusResponse<unknown>) => void;
  signal?: AbortSignal;
  intervalMs?: number;
  timeoutMs?: number;
}

function createAbortError(): DOMException {
  return new DOMException("The operation was aborted.", "AbortError");
}

function sleepWithSignal(ms: number, signal?: AbortSignal): Promise<void> {
  if (signal?.aborted) {
    return Promise.reject(createAbortError());
  }
  return new Promise<void>((resolve, reject) => {
    const timer = setTimeout(() => {
      signal?.removeEventListener("abort", onAbort);
      resolve();
    }, ms);

    function onAbort() {
      clearTimeout(timer);
      reject(createAbortError());
    }

    signal?.addEventListener("abort", onAbort, { once: true });
  });
}

export async function pollJob<T = Record<string, unknown>>(
  jobId: string,
  opts: PollJobOptions = {}
): Promise<T> {
  const intervalMs = opts.intervalMs ?? 1500;
  const timeoutMs = opts.timeoutMs ?? 5 * 60 * 1000;
  const deadline = Date.now() + timeoutMs;

  while (true) {
    if (opts.signal?.aborted) {
      throw createAbortError();
    }
    if (Date.now() > deadline) {
      throw new Error("Background job timed out while polling.");
    }

    const job = await api.getJobStatus<T>(jobId, opts.signal);
    opts.onStatus?.(job);

    if (job.status === "completed") {
      return (job.result ?? {}) as T;
    }
    if (job.status === "failed") {
      throw new Error(job.error || "Background job failed.");
    }

    if (Date.now() >= deadline) {
      throw new Error("Background job timed out while polling.");
    }

    const remaining = Math.max(0, deadline - Date.now());
    await sleepWithSignal(Math.min(intervalMs, remaining), opts.signal);
  }
}

async function runAsyncAction<T>(path: string, opts?: PollJobOptions): Promise<T> {
  const res = await rawFetch(path, { method: "POST", signal: opts?.signal });
  if (!res.ok) {
    const text = await res.text();
    throw new ApiError(extractErrorMessage(text, res.status), res.status);
  }

  const data = (await res.json()) as Record<string, unknown>;
  if (res.status === 202 || (typeof data.job_id === "string" && typeof data.status === "string")) {
    const initialJob = data as unknown as JobStatusResponse<T>;
    opts?.onStatus?.(initialJob);
    if (initialJob.status === "completed") {
      return (initialJob.result ?? {}) as T;
    }
    if (initialJob.status === "failed") {
      throw new Error(initialJob.error || "Background job failed.");
    }
    return pollJob<T>(initialJob.job_id, opts);
  }

  return data as T;
}

export const api = {
  health: async (signal?: AbortSignal): Promise<HealthResponse> => {
    const res = await rawFetch("/api/health", { signal });
    if (res.status === 503) {
      const text = await res.text();
      try {
        const parsed = JSON.parse(text) as Record<string, unknown>;
        if (parsed && typeof parsed === "object" && "database_connected" in parsed) {
          return parsed as unknown as HealthResponse;
        }
      } catch {
        // Fall through to ApiError
      }
      throw new ApiError(extractErrorMessage(text, res.status), res.status);
    }
    if (!res.ok) {
      const text = await res.text();
      throw new ApiError(extractErrorMessage(text, res.status), res.status);
    }
    return res.json() as Promise<HealthResponse>;
  },
  overview: (signal?: AbortSignal) => request<OverviewResponse>("/api/overview", { signal }),
  registry: (params?: URLSearchParams, signal?: AbortSignal) =>
    request<RegistrySystem[]>(`/api/registry${params ? `?${params.toString()}` : ""}`, { signal }),
  registryDetail: (id: string, signal?: AbortSignal) =>
    request<RegistrySystem>(`/api/registry/${encodeURIComponent(id)}`, { signal }),
  attestSystem: (systemId: string, payload: AttestationPayload) =>
    request<RegistrySystem>(`/api/registry/${encodeURIComponent(systemId)}/attest`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify(payload),
    }),
  traces: (params?: URLSearchParams, signal?: AbortSignal) =>
    request<TraceGroup[]>(`/api/telemetry/traces${params ? `?${params.toString()}` : ""}`, {
      signal,
    }),
  telemetryMetrics: (signal?: AbortSignal) =>
    request<TelemetryMetricsResponse>("/api/telemetry/metrics", { signal }),
  recommendations: (signal?: AbortSignal) =>
    request<RecommendationsResponse>("/api/recommendations", { signal }),
  recentEvents: (limit = 20, signal?: AbortSignal) =>
    request<GovernanceEvent[]>(`/api/events/recent?limit=${limit}`, { signal }),
  detectionQuality: (signal?: AbortSignal) =>
    request<DetectionQualityResponse>("/api/detection-quality", { signal }),
  sendEventBridgeEvent: (payload: Record<string, unknown>) =>
    request<Record<string, unknown>>("/api/events/aws-eventbridge", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify(payload),
    }),
  getJobStatus: <T = Record<string, unknown>>(jobId: string, signal?: AbortSignal) =>
    request<JobStatusResponse<T>>(`/api/jobs/${encodeURIComponent(jobId)}`, { signal }),
  seedAws: () => request<Record<string, unknown>>("/api/actions/seed-aws", { method: "POST" }),
  runCrawl: (forceReclassify = false, opts?: PollJobOptions) =>
    runAsyncAction<CrawlActionResponse>(
      `/api/actions/crawl?force_reclassify=${forceReclassify ? "true" : "false"}&async=true`,
      opts
    ),
  runObserve: (forceResummarize = false, opts?: PollJobOptions) =>
    runAsyncAction<Record<string, unknown>>(
      `/api/actions/observe?force_resummarize=${forceResummarize ? "true" : "false"}&async=true`,
      opts
    ),
};
