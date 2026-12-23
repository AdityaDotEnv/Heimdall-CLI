// Reusable dashboard widgets (issue #159). Kept small and composable: a KPI
// tile, a horizontal bar list, a severity tag, and a hand-rolled SVG bar chart
// so the dashboard pulls in no charting dependency it cannot be built without.
import type { ReactNode } from "react";
import type { SeriesPoint } from "../lib/api";

export function Card({ title, children, full }: { title?: string; children: ReactNode; full?: boolean }) {
  return (
    <div className={full ? "card full" : "card"}>
      {title ? <h2>{title}</h2> : null}
      {children}
    </div>
  );
}

// The caption carries the tile's own context -- what the number is a share of,
// or which window it covers. Five tiles all captioned "SECURITY EVENTS" told an
// analyst nothing they could not read from the label.
export function Kpi({ value, label, severity, icon, tone, caption }: { value: number | string; label: string; severity?: string; icon?: string; tone?: string; caption?: string }) {
  const cls = severity ? `kpi sev-${severity}` : "kpi";
  return (
    <div className={`${cls} tone-${tone ?? "blue"}`}>
      <div className="kpi-top"><div className="label">{label}</div><span className="kpi-icon">{icon}</span></div>
      <div className="value">{typeof value === "number" ? value.toLocaleString() : value}</div>
      <div className="kpi-caption">{caption ?? "SECURITY EVENTS"}</div>
    </div>
  );
}

const SEVERITIES = ["critical", "high", "medium", "low", "info"];

export function SeverityTag({ severity }: { severity: string | null }) {
  const sev = (severity ?? "info").toLowerCase();
  const known = SEVERITIES.includes(sev) ? sev : "info";
  return <span className={`sev-tag ${known}`}>{severity ?? "—"}</span>;
}

// A labelled horizontal bar list, used for by-source and top-hosts. The widths
// are relative to the largest value so the longest bar fills the track.
export function BarList({
  items,
  colorFor,
}: {
  items: { name: string; count: number }[];
  colorFor?: (name: string) => string | undefined;
}) {
  const max = Math.max(1, ...items.map((i) => i.count));
  if (items.length === 0) return <p className="muted">No data.</p>;
  return (
    <div className="bar-list">
      {items.map((item) => (
        <div className="bar-row" key={item.name}>
          <span className="name" title={item.name}>{item.name}</span>
          <span className="track">
            <span
              className="fill"
              style={{
                width: `${(item.count / max) * 100}%`,
                background: colorFor?.(item.name),
              }}
            />
          </span>
          <span className="count">{item.count.toLocaleString()}</span>
        </div>
      ))}
    </div>
  );
}

// ATT&CK tactics, ordered by how many alerts mapped to each. Shown as a ranked
// list rather than a matrix: at eight rows a matrix is mostly empty cells, and
// the ranking is the thing an analyst acts on first.
export function AttackList({ items, total }: { items: { name: string; count: number }[]; total: number }) {
  if (items.length === 0) {
    return <p className="muted">No alerts carry ATT&CK mappings.</p>;
  }
  const max = Math.max(1, ...items.map((i) => i.count));
  return (
    <div className="attack-list">
      {items.map((item, i) => (
        <div className="attack-row" key={item.name}>
          <span className="attack-rank">{String(i + 1).padStart(2, "0")}</span>
          <span className="attack-body">
            <span className="attack-head">
              <span className="attack-name" title={item.name}>{item.name}</span>
              <span className="attack-count">
                {item.count.toLocaleString()}
                <span className="attack-share">{total > 0 ? ` · ${Math.round((item.count / total) * 100)}%` : ""}</span>
              </span>
            </span>
            <span className="attack-track"><span className="attack-fill" style={{ width: `${(item.count / max) * 100}%` }} /></span>
          </span>
        </div>
      ))}
    </div>
  );
}

// Alerts over time, drawn as an SVG bar chart. No chart library: the shape is
// simple, and a self-contained SVG is reviewable and has no build-time
// dependency that could break `npm run build`.
export function TimeChart({ points }: { points: SeriesPoint[] }) {
  if (points.length === 0) return <p className="muted">No alerts in this window.</p>;
  const width = 100;
  const height = 100;
  const max = Math.max(1, ...points.map((p) => p.count));
  const barWidth = width / points.length;
  return (
    <svg className="chart" viewBox={`0 0 ${width} ${height}`} preserveAspectRatio="none"
      role="img" aria-label="alerts over time">
      {[25, 50, 75].map((y) => <line key={y} className="grid-line" x1="0" y1={y} x2={width} y2={y} strokeWidth="0.4" />)}
      <line className="axis" x1="0" y1={height - 1} x2={width} y2={height - 1} strokeWidth="0.5" />
      {points.map((point, i) => {
        const h = (point.count / max) * (height - 4);
        return (
          <rect
            className="chart-bar"
            key={point.bucket}
            x={i * barWidth + barWidth * 0.1}
            y={height - 1 - h}
            width={barWidth * 0.8}
            height={Math.max(h, point.count > 0 ? 0.5 : 0)}
          >
            <title>{`${new Date(point.bucket).toLocaleString()}: ${point.count}`}</title>
          </rect>
        );
      })}
    </svg>
  );
}
