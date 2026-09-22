import type { RiskLevel } from '../../desktop/risk/types';
import type { CountBucket, TrendPoint } from '../../desktop/analytics/types';

/**
 * Shared presentational primitives for Analytics and Reports.
 *
 * Extracted verbatim from the Phase 9 Analytics tab so both surfaces render
 * the same shapes from the same code. Behaviour is unchanged — this was a
 * move, not a redesign; the visual overhaul is Phase 12.
 *
 * Everything here is presentation only. These components compute nothing,
 * decide nothing, and are handed values other layers already determined.
 * Labels originate from attacker-controlled data (file names, hostnames), so
 * they are rendered as ordinary escaped React text; nothing here uses
 * dangerouslySetInnerHTML.
 */

export function Metric({
  label,
  value,
  tone,
}: {
  label: string;
  value: number | string;
  tone?: 'danger' | 'warning' | null;
}) {
  return (
    <div className="card stat-card">
      <div className="label">{label}</div>
      <div className={`value${tone ? ` ${tone}` : ''}`}>{value}</div>
    </div>
  );
}

/** Horizontal bars. A pure-CSS chart keeps this dependency-free and printable. */
export function BarList({ buckets, emptyText }: { buckets: CountBucket[]; emptyText: string }) {
  if (buckets.length === 0) return <div className="empty small">{emptyText}</div>;
  const max = Math.max(...buckets.map((b) => b.count), 1);
  return (
    <ul className="bar-list">
      {buckets.map((b) => (
        <li key={b.key}>
          <span className="bar-label" title={b.label}>
            {b.label}
          </span>
          <span className="bar-track">
            <span className="bar-fill" style={{ width: `${Math.round((b.count / max) * 100)}%` }} />
          </span>
          <span className="bar-count">{b.count}</span>
        </li>
      ))}
    </ul>
  );
}

/** Risk distribution, coloured by level and proportional to the total. */
export function RiskBars({ buckets }: { buckets: (CountBucket & { level: RiskLevel | 'UNKNOWN' })[] }) {
  const total = buckets.reduce((n, b) => n + b.count, 0);
  if (total === 0) return <div className="empty small">No scans in this period.</div>;
  return (
    <ul className="bar-list">
      {buckets.map((b) => (
        <li key={b.key}>
          <span className="bar-label">{b.label}</span>
          <span className="bar-track">
            <span
              className={`bar-fill risk-${String(b.level).toLowerCase()}`}
              style={{ width: `${Math.round((b.count / total) * 100)}%` }}
            />
          </span>
          <span className="bar-count">{b.count}</span>
        </li>
      ))}
    </ul>
  );
}

/** Daily columns. Height is relative to the busiest day in the window. */
export function TrendChart({ points }: { points: TrendPoint[] }) {
  if (points.length === 0) return <div className="empty small">No activity recorded in this period.</div>;
  const max = Math.max(...points.map((p) => Math.max(p.scans, p.webEvents)), 1);
  return (
    <div className="trend-chart" role="img" aria-label="Daily security activity">
      {points.map((p) => (
        <div
          className="trend-day"
          key={p.date}
          title={`${p.date}: ${p.scans} scan(s), ${p.threats} threat(s), ${p.webEvents} web event(s)`}
        >
          <div className="trend-bars">
            <div className="trend-bar scans" style={{ height: `${Math.round((p.scans / max) * 100)}%` }} />
            {p.threats > 0 && (
              <div className="trend-bar threats" style={{ height: `${Math.round((p.threats / max) * 100)}%` }} />
            )}
          </div>
          <div className="trend-date">{p.date.slice(5)}</div>
        </div>
      ))}
    </div>
  );
}
