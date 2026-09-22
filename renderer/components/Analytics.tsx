import { useEffect, useState } from 'react';
import type { AnalyticsSnapshot, CountBucket, TrendPoint } from '../../desktop/analytics/types';

const RANGES: { key: string; label: string }[] = [
  { key: 'today', label: 'Today' },
  { key: 'last-7-days', label: 'Last 7 days' },
  { key: 'last-30-days', label: 'Last 30 days' },
  { key: 'all-time', label: 'All time' },
];

/**
 * Security Analytics.
 *
 * Presentation only. Every figure here was aggregated in the main process
 * from decisions other subsystems already made — this component performs no
 * analysis, applies no threshold, and decides nothing.
 *
 * All file names, extensions, hostnames and rule labels are rendered as
 * ordinary escaped React text. They originate from attacker-controlled data,
 * so nothing here uses dangerouslySetInnerHTML.
 */

function Metric({ label, value, tone }: { label: string; value: number | string; tone?: 'danger' | 'warning' }) {
  return (
    <div className="card stat-card">
      <div className="label">{label}</div>
      <div className={`value${tone ? ` ${tone}` : ''}`}>{value}</div>
    </div>
  );
}

/** Horizontal bars. A pure-CSS chart keeps this dependency-free and printable. */
function BarList({ buckets, emptyText }: { buckets: CountBucket[]; emptyText: string }) {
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
function RiskBars({ buckets }: { buckets: AnalyticsSnapshot['riskDistribution'] }) {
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
function TrendChart({ points }: { points: TrendPoint[] }) {
  if (points.length === 0) return <div className="empty small">No activity recorded in this period.</div>;
  const max = Math.max(...points.map((p) => Math.max(p.scans, p.webEvents)), 1);
  return (
    <div className="trend-chart" role="img" aria-label="Daily security activity">
      {points.map((p) => (
        <div className="trend-day" key={p.date} title={`${p.date}: ${p.scans} scan(s), ${p.threats} threat(s), ${p.webEvents} web event(s)`}>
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

export default function Analytics({ refreshToken }: { refreshToken: number }) {
  const [range, setRange] = useState('all-time');
  const [data, setData] = useState<AnalyticsSnapshot | null>(null);
  const [loading, setLoading] = useState(true);

  useEffect(() => {
    let cancelled = false;
    setLoading(true);
    window.athoes.getAnalytics(range).then((result) => {
      if (!cancelled) {
        setData(result as AnalyticsSnapshot);
        setLoading(false);
      }
    });
    return () => {
      cancelled = true;
    };
  }, [range, refreshToken]);

  if (loading && !data) return <div className="empty">Loading analytics…</div>;
  if (!data) return <div className="empty">Analytics are not available.</div>;

  const o = data.overview;
  const nothingYet = o.totalScans === 0 && o.totalWebEvents === 0;

  return (
    <div>
      <div className="filter-row" style={{ marginBottom: 20 }}>
        {RANGES.map((r) => (
          <button key={r.key} className={`chip${range === r.key ? ' active' : ''}`} onClick={() => setRange(r.key)}>
            {r.label}
          </button>
        ))}
      </div>

      {nothingYet ? (
        <div className="card">
          <div className="empty">
            No security activity recorded in this period. Scan a file or browse with the ATHOES extension
            enabled, and statistics will appear here.
          </div>
        </div>
      ) : (
        <>
          {/* Security overview */}
          <h3 className="section-title">Security overview</h3>
          <div className="grid" style={{ marginBottom: 24 }}>
            <Metric label="Files scanned" value={o.totalScans} />
            <Metric label="Malicious" value={o.malicious} tone={o.malicious > 0 ? 'danger' : undefined} />
            <Metric label="Currently quarantined" value={o.currentlyQuarantined} tone={o.currentlyQuarantined > 0 ? 'danger' : undefined} />
            <Metric label="Web events" value={o.totalWebEvents} />
          </div>

          <div className="card" style={{ marginBottom: 24 }}>
            <h3 className="section-title">Threat activity</h3>
            <TrendChart points={data.trends} />
            <p className="meta" style={{ marginTop: 10 }}>
              Taller bars are busier days. Red marks scans assessed above low risk.
            </p>
          </div>

          <div className="analytics-columns">
            <div className="card">
              <h3 className="section-title">Risk distribution</h3>
              <RiskBars buckets={data.riskDistribution} />
            </div>

            <div className="card">
              <h3 className="section-title">Quarantine</h3>
              <BarList buckets={data.quarantineDistribution} emptyText="Nothing has been quarantined." />
              <p className="meta" style={{ marginTop: 10 }}>
                {data.quarantine.historicalQuarantineEvents} file(s) have been quarantined at some point.
                {' '}
                {data.quarantine.currentlyQuarantined} remain in quarantine now.
              </p>
            </div>

            <div className="card">
              <h3 className="section-title">Detection insights</h3>
              <BarList buckets={data.detectionReasons} emptyText="No detections in this period." />
            </div>

            <div className="card">
              <h3 className="section-title">File types scanned</h3>
              <BarList buckets={data.fileSecurity.extensions} emptyText="No files scanned in this period." />
              <div className="meta" style={{ marginTop: 10 }}>
                Archives {data.fileSecurity.archiveDetections} · Scripts {data.fileSecurity.scriptDetections} ·
                Executables {data.fileSecurity.peDetections} · Hash matches {data.fileSecurity.hashMatches}
              </div>
            </div>

            <div className="card">
              <h3 className="section-title">Web protection</h3>
              <BarList buckets={data.webSecurity.byRule} emptyText="No web events in this period." />
              {data.webSecurity.topHostnames.length > 0 && (
                <>
                  <div className="field-label" style={{ marginTop: 14 }}>Most frequent sites</div>
                  <BarList buckets={data.webSecurity.topHostnames} emptyText="" />
                </>
              )}
            </div>

            <div className="card">
              <h3 className="section-title">Recorded actions</h3>
              <BarList
                buckets={data.actionActivity}
                emptyText="No actions recorded in this period. ATHOES began logging actions recently, so older restores and deletions are not listed."
              />
            </div>
          </div>

          <div className="card" style={{ marginTop: 24 }}>
            <h3 className="section-title">About these numbers</h3>
            <ul className="analytics-notes">
              {data.notes.map((note, i) => (
                <li key={i}>{note}</li>
              ))}
            </ul>
            <p className="meta">
              All statistics are calculated on this device from ATHOES's own records. Nothing is uploaded.
            </p>
          </div>
        </>
      )}
    </div>
  );
}
