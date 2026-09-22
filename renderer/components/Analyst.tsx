import { useCallback, useEffect, useState } from 'react';
import type {
  AnalystEvidenceItem,
  AnalystRecommendation,
  AnalystResponse,
  AnalystResult,
  AnalystStatement,
  AnalystStatusInfo,
} from '../../desktop/analyst/types';

/**
 * AI Security Analyst.
 *
 * Presentation only, and deliberately not a chat client. Everything shown
 * here was assembled in the main process from records ATHOES already holds;
 * this component performs no analysis and stores no conversation.
 *
 * ── Model output is untrusted ────────────────────────────────────────────
 * Every string below is rendered as ordinary escaped React text. Nothing uses
 * dangerouslySetInnerHTML, nothing is passed to a URL, and no field is
 * interpreted as a command or an action — the result type has no field that
 * could carry one. The worst a hostile or malfunctioning model can do here is
 * display wrong sentences.
 */

interface Props {
  /** When set, the analyst explains that one incident instead of a period. */
  incidentId?: string;
  /** Re-runs availability checks when security data changes. */
  refreshToken?: number;
  /** Compact form, for embedding inside the Investigation view. */
  embedded?: boolean;
}

interface Starter {
  label: string;
  question: string;
  range: string;
}

const PERIOD_STARTERS: Starter[] = [
  { label: 'What happened today?', question: 'What happened today?', range: 'today' },
  { label: 'Explain my recent threats', question: 'Explain my recent threats.', range: 'last-7-days' },
  { label: 'Summarize my last 7 days', question: 'Summarize my last 7 days.', range: 'last-7-days' },
  { label: 'What evidence should I review?', question: 'What evidence should I review?', range: 'last-30-days' },
];

const INCIDENT_STARTERS: Starter[] = [
  { label: 'Explain this incident', question: 'Explain this incident.', range: 'all-time' },
  { label: 'Why was this detection triggered?', question: 'Why was this detection triggered?', range: 'all-time' },
  { label: 'What evidence should I review?', question: 'What evidence should I review?', range: 'all-time' },
];

const RANGES = [
  { key: 'today', label: 'Today' },
  { key: 'last-7-days', label: 'Last 7 days' },
  { key: 'last-30-days', label: 'Last 30 days' },
  { key: 'all-time', label: 'All time' },
];

const MAX_QUESTION = 500;

function StatementList({ items, kind }: { items: AnalystStatement[]; kind: string }) {
  if (items.length === 0) return null;
  return (
    <ul className={`analyst-statements ${kind}`}>
      {items.map((s, i) => (
        <li key={i}>
          <span className="analyst-text">{s.text}</span>
          {s.evidenceRefs.length > 0 && (
            <span className="analyst-refs">
              {s.evidenceRefs.map((ref) => (
                <span className="analyst-ref" key={ref}>
                  {ref}
                </span>
              ))}
            </span>
          )}
        </li>
      ))}
    </ul>
  );
}

function EvidenceList({ items }: { items: AnalystEvidenceItem[] }) {
  if (items.length === 0) return null;
  return (
    <ul className="analyst-evidence">
      {items.map((item) => (
        <li key={item.ref}>
          <span className="analyst-ref">{item.ref}</span>
          <span className="analyst-evidence-body">
            <span className="analyst-text">{item.description}</span>
            <span className="meta">
              {item.source} · {item.strength} · {item.ruleCode}
            </span>
          </span>
        </li>
      ))}
    </ul>
  );
}

function Recommendations({ items }: { items: AnalystRecommendation[] }) {
  if (items.length === 0) return null;
  return (
    <div className="field">
      <div className="field-label">Recommended for human review</div>
      <ul className="analyst-review">
        {items.map((r, i) => (
          <li key={i}>
            <span className="analyst-text">{r.title}</span>
            <span className="meta">{r.reason}</span>
          </li>
        ))}
      </ul>
      <p className="meta">
        These are suggestions to look at, not actions. ATHOES takes no action from this panel.
      </p>
    </div>
  );
}

function ResultView({ result }: { result: AnalystResult }) {
  return (
    <div className="analyst-result">
      <p className="analyst-summary">{result.summary}</p>

      {result.observations.length > 0 && (
        <div className="field">
          <div className="field-label">What ATHOES observed</div>
          <StatementList items={result.observations} kind="observed" />
        </div>
      )}

      {result.keyEvidence.length > 0 && (
        <div className="field">
          <div className="field-label">Key evidence</div>
          <EvidenceList items={result.keyEvidence} />
        </div>
      )}

      {result.timelineSummary.length > 0 && (
        <div className="field">
          <div className="field-label">Timeline</div>
          <ul className="analyst-statements">
            {result.timelineSummary.map((line, i) => (
              <li key={i}>
                <span className="analyst-text">{line}</span>
              </li>
            ))}
          </ul>
        </div>
      )}

      {result.interpretations.length > 0 && (
        <div className="field">
          <div className="field-label">Interpretation</div>
          <p className="meta">Reasoning about the evidence above, not additional findings.</p>
          <StatementList items={result.interpretations} kind="interpretation" />
        </div>
      )}

      {result.uncertainties.length > 0 && (
        <div className="field">
          <div className="field-label">Not available in ATHOES evidence</div>
          <StatementList items={result.uncertainties} kind="unknown" />
        </div>
      )}

      <Recommendations items={result.recommendedReview} />

      <p className="analyst-disclaimer">{result.disclaimer}</p>
      <p className="meta">Generated by {result.providerLabel}.</p>
    </div>
  );
}

export default function Analyst({ incidentId, refreshToken, embedded }: Props) {
  const starters = incidentId ? INCIDENT_STARTERS : PERIOD_STARTERS;

  const [info, setInfo] = useState<AnalystStatusInfo | null>(null);
  const [range, setRange] = useState('last-7-days');
  const [question, setQuestion] = useState('');
  const [state, setState] = useState<'idle' | 'loading' | 'done'>('idle');
  const [response, setResponse] = useState<AnalystResponse | null>(null);

  useEffect(() => {
    let cancelled = false;
    window.athoes
      .getAnalystStatus()
      .then((s) => {
        if (!cancelled) setInfo(s as AnalystStatusInfo);
      })
      // Availability is advisory. If even this fails, the panel still renders
      // and the analysis attempt reports the real outcome.
      .catch(() => undefined);
    return () => {
      cancelled = true;
    };
  }, [refreshToken]);

  const run = useCallback(
    async (asked: string, forRange: string) => {
      setState('loading');
      setResponse(null);
      try {
        const result = await window.athoes.runAnalysis({
          scope: incidentId ? 'incident' : 'period',
          range: forRange,
          incidentId: incidentId ?? null,
          question: asked.length > 0 ? asked : null,
        });
        setResponse(result as AnalystResponse);
      } catch {
        // The main process already converts failures into status values, so
        // this only catches the bridge itself going away. ATHOES continues.
        setResponse({
          status: 'provider-error',
          message: 'The analyst could not be reached. ATHOES security functions continue normally.',
        });
      } finally {
        setState('done');
      }
    },
    [incidentId],
  );

  const disabled = state === 'loading';

  return (
    <div className={embedded ? 'analyst embedded' : 'analyst'}>
      {!embedded && (
        <div className="card" style={{ marginBottom: 20 }}>
          <h3 className="section-title">AI Security Analyst</h3>
          <p className="meta">
            Understand ATHOES security activity. The analyst explains decisions ATHOES has already made — it
            does not scan, score, quarantine, or change any security decision.
          </p>
          {info && (
            <p className="meta">
              {info.providerLabel} · {info.description}
            </p>
          )}
        </div>
      )}

      <div className="card">
        {embedded && <h3 className="section-title">AI analysis</h3>}

        <div className="field-label">Starter questions</div>
        <div className="filter-row" style={{ marginBottom: 14 }}>
          {starters.map((s) => (
            <button
              key={s.label}
              className="chip"
              disabled={disabled}
              onClick={() => {
                setQuestion(s.question);
                if (!incidentId) setRange(s.range);
                run(s.question, incidentId ? 'all-time' : s.range);
              }}
            >
              {s.label}
            </button>
          ))}
        </div>

        {!incidentId && (
          <>
            <div className="field-label">Time range</div>
            <div className="filter-row" style={{ marginBottom: 14 }}>
              {RANGES.map((r) => (
                <button
                  key={r.key}
                  className={`chip${range === r.key ? ' active' : ''}`}
                  disabled={disabled}
                  onClick={() => setRange(r.key)}
                >
                  {r.label}
                </button>
              ))}
            </div>
          </>
        )}

        <div className="field-label">Ask a question</div>
        <div className="analyst-ask">
          <input
            className="analyst-input"
            type="text"
            value={question}
            maxLength={MAX_QUESTION}
            placeholder="Why was this file classified malicious?"
            disabled={disabled}
            onChange={(e) => setQuestion(e.target.value.slice(0, MAX_QUESTION))}
            onKeyDown={(e) => {
              if (e.key === 'Enter' && !disabled) run(question, incidentId ? 'all-time' : range);
            }}
          />
          <button
            className="action primary"
            disabled={disabled}
            onClick={() => run(question, incidentId ? 'all-time' : range)}
          >
            {state === 'loading' ? 'Analyzing…' : 'Analyze'}
          </button>
        </div>
        <p className="meta">
          Questions are answered from ATHOES' own records only. Nothing you type changes a security decision.
        </p>

        {state === 'loading' && <div className="empty">Analyzing ATHOES records…</div>}

        {state === 'done' && response && response.status === 'ok' && <ResultView result={response.result} />}

        {state === 'done' && response && response.status !== 'ok' && (
          <div className="analyst-notice">
            <strong>
              {response.status === 'unavailable' ? 'AI analysis unavailable' : 'The analyst could not answer'}
            </strong>
            <p className="analyst-text">{response.message}</p>
            <p className="meta">
              Scanning, quarantine, web protection, threat intelligence and analytics are unaffected.
            </p>
          </div>
        )}
      </div>
    </div>
  );
}
