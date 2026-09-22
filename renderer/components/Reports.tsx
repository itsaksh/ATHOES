import { useCallback, useEffect, useState } from 'react';
import type { ExportResult, Report, ReportSection } from '../../desktop/reports/types';
import { Metric, BarList, RiskBars, TrendChart } from './charts';

/**
 * Security Reports.
 *
 * Presentation only. Every figure shown here was assembled in the main
 * process from decisions other subsystems already made and recorded — this
 * component performs no analysis, applies no threshold, and decides nothing.
 *
 * Section kinds are a closed set, so this file has exactly one renderer per
 * kind and can never be handed an unknown shape to interpret. File names and
 * hostnames arrive already sanitized and are rendered as ordinary escaped
 * React text; nothing here uses dangerouslySetInnerHTML.
 */

const REPORTS: { key: string; label: string }[] = [
  { key: 'security-overview', label: 'Security Overview' },
  { key: 'threat-activity', label: 'Threat Activity' },
  { key: 'quarantine-activity', label: 'Quarantine Activity' },
  { key: 'web-protection', label: 'Web Protection' },
  { key: 'incident-summary', label: 'Incident Summary' },
];

const RANGES: { key: string; label: string }[] = [
  { key: 'today', label: 'Today' },
  { key: 'last-7-days', label: 'Last 7 days' },
  { key: 'last-30-days', label: 'Last 30 days' },
  { key: 'all-time', label: 'All time' },
];

/** Colours a finding by the Risk Engine's own level. Never a computed severity. */
function findingClass(level: string | null): string {
  if (level === 'MALICIOUS') return 'malicious';
  if (level === 'HIGH_RISK' || level === 'SUSPICIOUS') return 'suspicious';
  if (level === 'UNKNOWN') return 'unknown';
  return 'clean';
}

function Section({ section }: { section: ReportSection }) {
  return (
    <div className="card report-section">
      <h3 className="section-title">{section.heading}</h3>
      {section.note && <p className="meta report-note">{section.note}</p>}

      {section.kind === 'metrics' && (
        <div className="grid">
          {section.metrics.map((m) => (
            <Metric key={m.label} label={m.label} value={m.value} tone={m.tone} />
          ))}
        </div>
      )}

      {section.kind === 'bars' && <BarList buckets={section.buckets} emptyText={section.emptyText} />}

      {section.kind === 'risk-bars' && <RiskBars buckets={section.buckets} />}

      {section.kind === 'trend' && <TrendChart points={section.points} />}

      {section.kind === 'table' &&
        (section.rows.length === 0 ? (
          <div className="empty small">{section.emptyText}</div>
        ) : (
          <div className="report-table-wrap">
            <table className="report-table">
              <thead>
                <tr>
                  {section.columns.map((c) => (
                    <th key={c}>{c}</th>
                  ))}
                </tr>
              </thead>
              <tbody>
                {section.rows.map((row, i) => (
                  <tr key={i}>
                    {row.map((value, j) => (
                      <td key={j}>{value}</td>
                    ))}
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        ))}

      {section.kind === 'notes' && (
        <ul className="report-notes">
          {section.items.map((item, i) => (
            <li key={i}>{item}</li>
          ))}
        </ul>
      )}
    </div>
  );
}

export default function Reports({ refreshToken }: { refreshToken: number }) {
  const [type, setType] = useState('security-overview');
  const [range, setRange] = useState('last-7-days');
  const [report, setReport] = useState<Report | null>(null);
  const [state, setState] = useState<'loading' | 'ready' | 'error'>('loading');
  const [exporting, setExporting] = useState(false);
  const [notice, setNotice] = useState<string | null>(null);

  useEffect(() => {
    let cancelled = false;
    setState('loading');
    setNotice(null);
    window.athoes
      .getReport({ type, range })
      .then((result) => {
        if (cancelled) return;
        setReport(result as Report);
        setState('ready');
      })
      .catch(() => {
        if (!cancelled) setState('error');
      });
    return () => {
      cancelled = true;
    };
  }, [type, range, refreshToken]);

  const exportReport = useCallback(
    async (format: string) => {
      setExporting(true);
      setNotice(null);
      try {
        // Only the type, range and format travel. The main process rebuilds
        // the report itself and asks the user where to save it.
        const result = (await window.athoes.exportReport({ type, range, format })) as ExportResult;
        if (result.status === 'saved') setNotice(`Saved ${result.fileName} (${result.bytes} bytes).`);
        else if (result.status === 'error') setNotice(result.message);
      } catch {
        setNotice('The report could not be saved.');
      } finally {
        setExporting(false);
      }
    },
    [type, range],
  );

  return (
    <div className="reports">
      <div className="card" style={{ marginBottom: 20 }}>
        <h3 className="section-title">Security Reports</h3>
        <p className="meta">
          Reports describe what ATHOES already recorded. They perform no analysis of their own and change no
          security decision.
        </p>

        <div className="field-label" style={{ marginTop: 14 }}>
          Report
        </div>
        <div className="filter-row" style={{ marginBottom: 12 }}>
          {REPORTS.map((r) => (
            <button
              key={r.key}
              className={`chip${type === r.key ? ' active' : ''}`}
              disabled={state === 'loading'}
              onClick={() => setType(r.key)}
            >
              {r.label}
            </button>
          ))}
        </div>

        <div className="field-label">Time range</div>
        <div className="filter-row" style={{ marginBottom: 12 }}>
          {RANGES.map((r) => (
            <button
              key={r.key}
              className={`chip${range === r.key ? ' active' : ''}`}
              disabled={state === 'loading'}
              onClick={() => setRange(r.key)}
            >
              {r.label}
            </button>
          ))}
        </div>

        <div className="actions-row">
          <button className="action" disabled={exporting || state !== 'ready'} onClick={() => exportReport('markdown')}>
            {exporting ? 'Exporting…' : 'Export Markdown'}
          </button>
          <button className="action" disabled={exporting || state !== 'ready'} onClick={() => exportReport('json')}>
            Export JSON
          </button>
        </div>
        {notice && <p className="meta report-notice">{notice}</p>}
      </div>

      {state === 'loading' && <div className="empty">Building report…</div>}

      {state === 'error' && (
        <div className="card">
          <div className="empty">
            This report could not be built. ATHOES security functions are unaffected.
          </div>
        </div>
      )}

      {state === 'ready' && report && (
        <>
          <div className="card" style={{ marginBottom: 20 }}>
            <h3 className="section-title">{report.title}</h3>
            <p className="meta">{report.subtitle}</p>
            <p className="meta">Generated {new Date(report.generatedAt).toLocaleString()}.</p>

            <div className="grid" style={{ marginTop: 14 }}>
              {report.metrics.map((m) => (
                <Metric key={m.label} label={m.label} value={m.value} tone={m.tone} />
              ))}
            </div>
          </div>

          <div className="card" style={{ marginBottom: 20 }}>
            <h3 className="section-title">Findings</h3>
            {report.findings.length === 0 ? (
              <div className="empty small">Nothing of note was recorded in this period.</div>
            ) : (
              <ul className="report-findings">
                {report.findings.map((f, i) => (
                  <li key={i} className={findingClass(f.riskLevel)}>
                    <span className="analyst-text">{f.text}</span>
                    {f.riskLevel && <span className="report-level">{f.riskLevel}</span>}
                  </li>
                ))}
              </ul>
            )}
          </div>

          {report.sections.map((section) => (
            <Section key={section.id} section={section} />
          ))}

          <div className="card">
            <h3 className="section-title">Limitations</h3>
            <ul className="report-notes">
              {report.limitations.map((item, i) => (
                <li key={i}>{item}</li>
              ))}
            </ul>
            <p className="meta">
              All figures are calculated on this device from ATHOES&rsquo; own records. Nothing is uploaded.
            </p>
          </div>
        </>
      )}
    </div>
  );
}
