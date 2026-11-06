// The dashboard overview (issue #159). One screen of useful operational
// information, every number from the backend. It refreshes on an interval so a
// continuously-ingesting system (issue #155) shows new alerts without a manual
// reload, and it shows a banner rather than a blank page when the backend is
// unreachable.
import { useCallback, useEffect, useState } from "react";
import { api, ApiError } from "../lib/api";
import type { AlertList, AlertsOverTime, Overview } from "../lib/api";
import { BarList, Card, Kpi, SeverityTag, TimeChart } from "./widgets";

const REFRESH_MS = 15_000;
const SEVERITY_COLOR: Record<string, string> = {
  critical: "var(--critical)", high: "var(--high)",
  medium: "var(--medium)", low: "var(--low)", info: "var(--info)",
};

export function Dashboard() {
  const [overview, setOverview] = useState<Overview | null>(null);
  const [series, setSeries] = useState<AlertsOverTime | null>(null);
  const [recent, setRecent] = useState<AlertList | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [loading, setLoading] = useState(true);

  const load = useCallback(async () => {
    try {
      const [o, s, r] = await Promise.all([
        api.overview(),
        api.alertsOverTime(24, 24),
        api.alerts({ limit: 15 }),
      ]);
      setOverview(o);
      setSeries(s);
      setRecent(r);
      setError(null);
    } catch (cause) {
      setError(cause instanceof ApiError ? cause.message : String(cause));
    } finally {
      setLoading(false);
    }
  }, []);

  useEffect(() => {
    void load();
    const timer = setInterval(() => void load(), REFRESH_MS);
    return () => clearInterval(timer);
  }, [load]);

  if (loading && !overview) return <p className="muted">Loading…</p>;

  const sev = Object.fromEntries((overview?.by_severity ?? []).map((s) => [s.severity, s.count]));
  const demoRows = (recent?.rows ?? []).some((r) => r.is_demo);
  const backend = overview?.backend;

  return (
    <div className="app">
      <div className="topbar">
        <h1>Heimdall · SOC Dashboard</h1>
        {backend ? (
          <span className="backend-pill">
            {backend.error
              ? `database error`
              : `${backend.dialect} · ${backend.database ?? ""} · ${backend.alert_count ?? "?"} alerts`}
          </span>
        ) : null}
      </div>

      {demoRows ? (
        <div className="mode-strip">DEMO MODE — SYNTHETIC DATA PRESENT</div>
      ) : null}

      {error ? (
        <div className="banner">
          The dashboard could not reach the backend: {error}. Showing the last data it had.
        </div>
      ) : null}

      <div className="grid">
        <Card><Kpi value={overview?.total_alerts ?? 0} label="Total alerts" /></Card>
        <Card><Kpi value={sev.critical ?? 0} label="Critical" severity="critical" /></Card>
        <Card><Kpi value={sev.high ?? 0} label="High" severity="high" /></Card>
        <Card><Kpi value={overview?.last_24h ?? 0} label="Last 24 hours" /></Card>
        <Card><Kpi value={overview?.last_7d ?? 0} label="Last 7 days" /></Card>
      </div>

      <div style={{ height: 16 }} />

      <div className="grid">
        <Card title="Alerts over time (24h)" full>
          <TimeChart points={series?.points ?? []} />
        </Card>
      </div>

      <div style={{ height: 16 }} />

      <div className="grid">
        <Card title="By severity">
          <BarList
            items={(overview?.by_severity ?? []).map((s) => ({ name: s.severity, count: s.count }))}
            colorFor={(name) => SEVERITY_COLOR[name]}
          />
        </Card>
        <Card title="By source">
          <BarList items={(overview?.by_source ?? []).map((s) => ({ name: s.source, count: s.count }))} />
        </Card>
        <Card title="Top affected hosts">
          <BarList items={(overview?.top_hosts ?? []).map((h) => ({ name: h.host, count: h.count }))} />
        </Card>
      </div>

      <div style={{ height: 16 }} />

      <Card title="Recent alerts" full>
        <table>
          <thead>
            <tr>
              <th>Time</th><th>Severity</th><th>Rule</th><th>Host</th>
              <th>Source IP</th><th>Description</th>
            </tr>
          </thead>
          <tbody>
            {(recent?.rows ?? []).map((row) => (
              <tr key={row.id}>
                <td>{row.timestamp ? new Date(row.timestamp).toLocaleString() : "—"}</td>
                <td><SeverityTag severity={row.severity} /></td>
                <td>{row.rule_id ?? "—"}</td>
                <td>{row.host ?? "—"}</td>
                <td>{row.source_ip ?? "—"}</td>
                <td>
                  {row.is_demo ? <span className="demo-badge">DEMO</span> : null}
                  {row.rule_description ?? "—"}
                </td>
              </tr>
            ))}
          </tbody>
        </table>
        {(recent?.rows.length ?? 0) === 0 ? <p className="muted">No alerts.</p> : null}
      </Card>
    </div>
  );
}
