// API client for the Heimdall dashboard (issue #159).
//
// Every call goes through /api, which the dev server proxies to the FastAPI
// backend and which, for the built bundle, is the backend's own origin. The
// types mirror the Pydantic models in src/api/dashboard.py; they are the
// contract between the two halves, so they live next to the fetch calls rather
// than being scattered through the components.

const BASE = "/api";

export interface SeverityCount { severity: string; count: number; }
export interface SourceCount { source: string; count: number; }
export interface HostCount { host: string; count: number; }
export interface SeriesPoint { bucket: string; count: number; }

export interface Backend {
  dialect: string;
  database?: string | null;
  alert_count?: number;
  error?: string;
}

export interface Overview {
  total_alerts: number;
  by_severity: SeverityCount[];
  by_source: SourceCount[];
  top_hosts: HostCount[];
  last_24h: number;
  last_7d: number;
  backend: Backend;
  generated_at: string;
}

export interface AlertsOverTime {
  interval: string;
  since: string;
  until: string;
  points: SeriesPoint[];
}

export interface AlertRow {
  id: string;
  timestamp: string | null;
  severity: string | null;
  severity_raw: number | null;
  rule_id: string | null;
  rule_description: string | null;
  host: string | null;
  source_ip: string | null;
  source: string | null;
  is_demo: boolean;
}

export interface AlertList {
  total: number;
  limit: number | null;
  offset: number;
  rows: AlertRow[];
}

export class ApiError extends Error {
  constructor(public status: number, message: string) {
    super(message);
  }
}

async function get<T>(path: string): Promise<T> {
  let response: Response;
  try {
    response = await fetch(`${BASE}${path}`, { headers: { Accept: "application/json" } });
  } catch (cause) {
    // A network failure is the backend being down, which the UI shows as a
    // banner rather than a blank page.
    throw new ApiError(0, `cannot reach the backend: ${String(cause)}`);
  }
  if (!response.ok) {
    const detail = await response.text().catch(() => response.statusText);
    throw new ApiError(response.status, detail || `request failed (${response.status})`);
  }
  return (await response.json()) as T;
}

export const api = {
  overview: () => get<Overview>("/dashboard/overview"),
  alertsOverTime: (hours: number, buckets: number) =>
    get<AlertsOverTime>(`/dashboard/alerts-over-time?hours=${hours}&buckets=${buckets}`),
  alerts: (params: { limit?: number; offset?: number; severity?: string }) => {
    const q = new URLSearchParams();
    if (params.limit) q.set("limit", String(params.limit));
    if (params.offset) q.set("offset", String(params.offset));
    if (params.severity) q.set("severity", params.severity);
    return get<AlertList>(`/dashboard/alerts?${q.toString()}`);
  },
  health: () => get<{ status: string }>("/healthz"),
};
