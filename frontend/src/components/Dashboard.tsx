// The dashboard overview (issue #159). One screen of useful operational
// information, every number from the backend. It refreshes on an interval so a
// continuously-ingesting system (issue #155) shows new alerts without a manual
// reload, and it shows a banner rather than a blank page when the backend is
// unreachable.
import { useCallback, useEffect, useState } from "react";
import { api, ApiError } from "../lib/api";
import type { AlertList, AlertsOverTime, AttackCoverage, Overview } from "../lib/api";
import { AttackList, BarList, Card, Kpi, SeverityTag, TimeChart } from "./widgets";

const REFRESH_MS = 15_000;
const SEVERITY_COLOR: Record<string, string> = {
  critical: "var(--critical)", high: "var(--high)",
  medium: "var(--medium)", low: "var(--low)", info: "var(--info)",
};

// The volume chart was pinned to 24 hours, which shows an empty chart whenever
// ingestion is older than a day -- a replayed dataset, or a quiet weekend. The
// window is the analyst's to choose. Buckets stay readable at every span.
const WINDOWS = [
  { label: "24H", hours: 24, buckets: 24, caption: "EVENTS OVER THE LAST 24 HOURS" },
  { label: "7D", hours: 24 * 7, buckets: 28, caption: "EVENTS OVER THE LAST 7 DAYS" },
  { label: "30D", hours: 24 * 30, buckets: 30, caption: "EVENTS OVER THE LAST 30 DAYS" },
  { label: "90D", hours: 24 * 90, buckets: 45, caption: "EVENTS OVER THE LAST 90 DAYS" },
];

export function Dashboard() {
  const [overview, setOverview] = useState<Overview | null>(null);
  const [series, setSeries] = useState<AlertsOverTime | null>(null);
  const [recent, setRecent] = useState<AlertList | null>(null);
  const [coverage, setCoverage] = useState<AttackCoverage | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [loading, setLoading] = useState(true);
  const [windowIndex, setWindowIndex] = useState(0);
  const win = WINDOWS[windowIndex];

  // Settled, not all: these four panels are independent, and `Promise.all`
  // rejects on the first failure, so a single endpoint being unavailable --
  // an older backend without /dashboard/mitre, one slow query -- blanked every
  // panel including the ones that had answered. Each panel now keeps whatever
  // it last had, and the banner names only what actually failed.
  const load = useCallback(async () => {
    const results = await Promise.allSettled([
      api.overview(),
      api.alertsOverTime(win.hours, win.buckets),
      api.alerts({ limit: 15 }),
      api.attackCoverage(8),
    ]);
    const [o, s, r, c] = results;
    if (o.status === "fulfilled") setOverview(o.value);
    if (s.status === "fulfilled") setSeries(s.value);
    if (r.status === "fulfilled") setRecent(r.value);
    setCoverage(c.status === "fulfilled" ? c.value : null);

    const failed = ["overview", "alert volume", "recent alerts", "ATT&CK coverage"]
      .filter((_, i) => results[i].status === "rejected");
    if (failed.length === results.length) {
      const reason = (o as PromiseRejectedResult).reason;
      setError(reason instanceof ApiError ? reason.message : String(reason));
    } else {
      setError(failed.length > 0 ? `could not refresh: ${failed.join(", ")}` : null);
    }
    setLoading(false);
  }, [win.hours, win.buckets]);

  useEffect(() => {
    void load();
    const timer = setInterval(() => void load(), REFRESH_MS);
    return () => clearInterval(timer);
  }, [load]);

  if (loading && !overview) return <p className="muted">Loading…</p>;

  const sev = Object.fromEntries((overview?.by_severity ?? []).map((s) => [s.severity, s.count]));
  const demoRows = (recent?.rows ?? []).some((r) => r.is_demo);
  const backend = overview?.backend;
  const total = overview?.total_alerts ?? 0;
  // A raw count does not say whether 3 criticals is a quiet day or the whole
  // picture. The share against the total does.
  const share = (n: number) => (total > 0 ? `${Math.round((n / total) * 100)}% OF TOTAL` : "NO DATA YET");
  const actionable = (sev.critical ?? 0) + (sev.high ?? 0);

  return (
    <div className="shell">
      <aside className="sidebar">
        <div className="brand"><span className="brand-mark">H</span><span>HEIMDALL<span className="brand-sub">SECURITY OPERATIONS</span></span></div>
        <div className="nav-label">WORKSPACE</div>
        <div className="nav-item active"><span className="nav-icon">▦</span> Overview</div>
        <div className="nav-item"><span className="nav-icon">◉</span> Alert stream</div>
        <div className="nav-item"><span className="nav-icon">⌖</span> Investigations</div>
        <div className="sidebar-bottom"><span className="live-dot" /> Monitoring active<span className="sidebar-version">HEIMDALL · SOC</span></div>
      </aside>

      <main className="main-area">
      <header className="topbar">
        <div><div className="eyebrow">SECURITY OPERATIONS CENTER <span className="slash">/</span> OVERVIEW</div><h1>Threat overview</h1><p className="subtitle">Your environment at a glance. Stay ahead of what matters.</p></div>
        <div className="topbar-right">
          <span className={`connection ${backend?.error || (error && !overview) ? "offline" : ""}`}><span className="live-dot" />{backend?.error ? "Database issue" : backend ? "System connected" : error ? "Backend offline" : "Connecting"}</span>
          {backend && !backend.error ? <span className="backend-pill">{backend.dialect} · {backend.database ?? "default"}</span> : null}
          <button className="refresh-button" onClick={() => void load()} aria-label="Refresh dashboard">↻ <span>Refresh</span></button>
        </div>
      </header>

      {demoRows ? (
        <div className="mode-strip"><span>◆</span> DEMO MODE — SYNTHETIC DATA PRESENT</div>
      ) : null}

      {error ? (
        // A panel that failed while the rest answered is not the backend being
        // down, and saying so would send an analyst to debug the wrong thing.
        <div className={overview ? "banner partial" : "banner"}>
          <span className="banner-icon">!</span>
          <span>
            <strong>{overview ? "Some panels are stale" : "Backend unavailable"}</strong><br />
            {overview
              ? `The rest of the dashboard is current. Heimdall ${error}.`
              : `The dashboard could not load fresh data: ${error}. Showing the last data it had.`}
          </span>
        </div>
      ) : null}

      <section className="section-heading"><div><h2>Alert activity</h2><p>Live security events across your monitored environment</p></div><span className="updated"><span className="live-dot"/> AUTO-REFRESH · 15 SEC</span></section>

      <div className="grid kpi-grid">
        <Card><Kpi value={total} label="Total alerts" icon="◈" tone="blue" caption="ACROSS ALL TIME" /></Card>
        <Card><Kpi value={sev.critical ?? 0} label="Critical severity" severity="critical" icon="⚠" tone="red" caption={share(sev.critical ?? 0)} /></Card>
        <Card><Kpi value={sev.high ?? 0} label="High severity" severity="high" icon="↗" tone="orange" caption={share(sev.high ?? 0)} /></Card>
        <Card><Kpi value={actionable} label="Needs triage" icon="⌖" tone="violet" caption="CRITICAL + HIGH" /></Card>
        <Card><Kpi value={overview?.last_24h ?? 0} label="In the last 24 hours" icon="◷" tone="teal" caption={`${(overview?.last_7d ?? 0).toLocaleString()} IN THE LAST 7 DAYS`} /></Card>
      </div>

      <div className="grid chart-grid">
        <Card title="Alert volume" full>
          <div className="card-head">
            <div className="card-meta">{win.caption}</div>
            <div className="window-switch" role="group" aria-label="Chart time window">
              {WINDOWS.map((w, i) => (
                <button key={w.label} type="button" className={i === windowIndex ? "window-option active" : "window-option"}
                  aria-pressed={i === windowIndex} onClick={() => setWindowIndex(i)}>{w.label}</button>
              ))}
            </div>
          </div>
          <TimeChart points={series?.points ?? []} />
        </Card>
      </div>

      {/* Hidden rather than shown empty when the endpoint did not answer: an
          empty panel reads as "no ATT&CK activity", which is a different and
          much more reassuring claim than "this did not load". */}
      {coverage ? (
        <>
          <section className="section-heading compact"><div><h2>Adversary behaviour</h2><p>What the mapped alerts say the attacker is doing</p></div>
            <span className="updated">{coverage.mapped.toLocaleString()} OF {coverage.total_alerts.toLocaleString()} ALERTS MAPPED</span></section>
          <div className="grid attack-grid">
            <Card title="ATT&CK tactics"><div className="card-meta">RANKED BY ALERT VOLUME</div><AttackList items={coverage.tactics} total={coverage.mapped} /></Card>
            <Card title="ATT&CK techniques"><div className="card-meta">RANKED BY ALERT VOLUME</div><AttackList items={coverage.techniques} total={coverage.mapped} /></Card>
          </div>
        </>
      ) : null}

      <section className="section-heading compact"><div><h2>Threat breakdown</h2><p>Understand where activity is coming from</p></div></section>
      <div className="grid breakdown-grid">
        <Card title="By severity"><BarList items={(overview?.by_severity ?? []).map((s) => ({ name: s.severity, count: s.count }))} colorFor={(name) => SEVERITY_COLOR[name]} /></Card>
        <Card title="By source"><BarList items={(overview?.by_source ?? []).map((s) => ({ name: s.source, count: s.count }))} /></Card>
        <Card title="Top affected hosts"><BarList items={(overview?.top_hosts ?? []).map((h) => ({ name: h.host, count: h.count }))} /></Card>
      </div>

      <div className="recent-heading"><div><h2>Recent alerts</h2><p>Latest events requiring your attention</p></div><span className="table-count">{(recent?.rows.length ?? 0).toLocaleString()} EVENTS</span></div>
      <Card full>
        <div className="table-wrap"><table>
          <thead><tr><th>Time</th><th>Severity</th><th>Rule</th><th>Host</th><th>Source IP</th><th>Description</th></tr></thead>
          <tbody>
            {(recent?.rows ?? []).map((row) => (
              <tr key={row.id}>
                <td className="time-cell">{row.timestamp ? new Date(row.timestamp).toLocaleString() : "—"}</td>
                <td><SeverityTag severity={row.severity} /></td><td className="rule-cell">{row.rule_id ?? "—"}</td><td>{row.host ?? "—"}</td><td className="ip-cell">{row.source_ip ?? "—"}</td>
                <td>{row.is_demo ? <span className="demo-badge">DEMO</span> : null}{row.rule_description ?? "—"}</td>
              </tr>
            ))}
          </tbody>
        </table></div>
        {(recent?.rows.length ?? 0) === 0 ? (
          // An empty table and a broken backend look identical if all the UI
          // says is "no alerts". Name which database was read, so the analyst
          // can tell "nothing happened" from "nothing is wired up".
          <div className="empty-state">
            <div className="empty-mark">◌</div>
            <p className="empty-title">No alerts to display yet</p>
            <p className="muted">
              {!backend
                ? "The backend is not answering, so the alert store could not be read. Start it with ./Heimdall-GUI.sh --api-only."
                : backend.error
                ? `The alert store reported: ${backend.error}`
                : `${backend.database ?? "The alert store"} is reachable and holds no alerts. Ingest events, or start the dashboard in demo mode to explore it with sample data.`}
            </p>
          </div>
        ) : null}
      </Card>
      <footer className="footer"><span>HEIMDALL SECURITY OPERATIONS</span><span>Data refreshes automatically every 15 seconds</span></footer>
      </main>
    </div>
  );
}
