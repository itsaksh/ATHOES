import { useEffect, useState } from 'react';
import type { IncidentDetail } from '../../desktop/incident/types';
import { riskLevelClass, riskLevelLabel } from '../riskDisplay';
import Analyst from './Analyst';

interface Props {
  incidentId: string;
  onBack: () => void;
}

const ACTION_LABEL: Record<string, string> = {
  ALLOW: 'No action needed',
  ALLOW_AND_RECORD: 'Allowed, recorded for reference',
  WARN: 'User was warned',
  WARN_STRONGLY: 'User was strongly warned',
  QUARANTINE: 'Quarantined',
};

const STRENGTH_LABEL: Record<string, string> = {
  DIRECT: 'direct',
  STRONG: 'strong',
  MODERATE: 'moderate',
  WEAK: 'weak',
};

function formatOffset(ms: number): string {
  const seconds = Math.round(Math.abs(ms) / 1000);
  const rendered = seconds < 60 ? `${seconds}s` : `${Math.round(seconds / 60)}m`;
  return ms < 0 ? `${rendered} before` : `${rendered} after`;
}

/**
 * Investigation view for a single incident.
 *
 * Presentation only. Everything shown here was derived in the main process
 * from records ATHOES already persisted; this component performs no analysis
 * and makes no claims the data does not support.
 *
 * All file names, paths, hostnames and evidence text are rendered as ordinary
 * escaped React text — they are attacker-controlled, and nothing here uses
 * dangerouslySetInnerHTML.
 */
export default function Investigation({ incidentId, onBack }: Props) {
  const [incident, setIncident] = useState<IncidentDetail | null>(null);
  const [loading, setLoading] = useState(true);

  useEffect(() => {
    let cancelled = false;
    setLoading(true);
    window.athoes.getIncident(incidentId).then((result) => {
      if (!cancelled) {
        setIncident(result as IncidentDetail | null);
        setLoading(false);
      }
    });
    return () => {
      cancelled = true;
    };
  }, [incidentId]);

  if (loading) return <div className="empty">Loading investigation…</div>;
  if (!incident) return <div className="empty">That record is no longer available.</div>;

  return (
    <div className="investigation">
      <div className="detail-header">
        <div>
          <div className="detail-filename">{incident.primary.title}</div>
          <div className="meta">{new Date(incident.occurredAt).toLocaleString()}</div>
        </div>
        <button className="action" onClick={onBack}>
          Back
        </button>
      </div>

      {/* Summary */}
      <div className="detail-grid">
        <div>
          <div className="field-label">Risk level</div>
          <span className={`risk-pill ${riskLevelClass(incident.riskLevel)}`}>
            {riskLevelLabel(incident.riskLevel)}
          </span>
        </div>
        <div>
          <div className="field-label">Score</div>
          <div>{incident.riskScore ?? '—'}</div>
        </div>
        <div>
          <div className="field-label">Confidence</div>
          <div>{incident.confidence ?? '—'}</div>
        </div>
        <div>
          <div className="field-label">Recommended action</div>
          <div>
            {incident.recommendedAction
              ? (ACTION_LABEL[incident.recommendedAction] ?? incident.recommendedAction)
              : '—'}
          </div>
        </div>
      </div>

      <div className="field">
        <div className="field-label">Current state</div>
        <div>{incident.stateDescription}</div>
      </div>

      {incident.primary.filePath && (
        <div className="field">
          <div className="field-label">Location</div>
          {/* Display only — ATHOES never opens or resolves this path. */}
          <code className="hash-value small">{incident.primary.filePath}</code>
        </div>
      )}
      {incident.primary.sha256 && (
        <div className="field">
          <div className="field-label">SHA-256</div>
          <code className="hash-value">{incident.primary.sha256}</code>
        </div>
      )}
      {incident.primary.hostname && (
        <div className="field">
          <div className="field-label">Hostname</div>
          <code className="hash-value">{incident.primary.hostname}</code>
        </div>
      )}

      {/* Timeline */}
      <div className="field">
        <div className="field-label">Timeline</div>
        <ol className="timeline">
          {incident.timeline.map((event) => (
            <li key={event.id}>
              <span className="timeline-time">{new Date(event.occurredAt).toLocaleString()}</span>
              <span className="timeline-text">
                {event.description}
                {!event.recorded && <span className="timeline-note"> (no recorded action)</span>}
              </span>
            </li>
          ))}
        </ol>
      </div>

      {/* Evidence */}
      <div className="field">
        <div className="field-label">Evidence</div>
        {incident.evidence.length === 0 ? (
          <div className="empty small">No findings — nothing about this matched ATHOES's checks.</div>
        ) : (
          <ul className="evidence-list">
            {incident.evidence.map((e, i) => (
              <li key={`${e.id}-${i}`}>
                <span className={`evidence-strength ${e.strength}`}>{e.strength}</span>
                <span className="evidence-message">{e.message}</span>
              </li>
            ))}
          </ul>
        )}
      </div>

      {/* Related — every entry states its basis */}
      <div className="field">
        <div className="field-label">Related events</div>
        {incident.related.length === 0 ? (
          <div className="empty small">Nothing else in ATHOES's records is explicitly related to this.</div>
        ) : (
          <ul className="related-list">
            {incident.related.map((rel) => (
              <li key={rel.relatedId}>
                <span className={`rel-strength ${rel.strength.toLowerCase()}`}>{STRENGTH_LABEL[rel.strength]}</span>
                <span className="rel-label">{rel.label}</span>
                <span className="rel-reason">{rel.reason}</span>
                <span className="rel-time">{new Date(rel.occurredAt).toLocaleString()}</span>
              </li>
            ))}
          </ul>
        )}
      </div>

      {/*
        Structurally separate from "Related events", and labelled so nobody
        reads a coincidence as a connection. These entries carry no
        relationship data at all — the type has no field for one.
      */}
      {incident.temporalContext.length > 0 && (
        <div className="field temporal-block">
          <div className="field-label">Around the same time</div>
          <p className="meta temporal-disclaimer">
            These events occurred around the same time. No connection is implied.
          </p>
          <ul className="related-list">
            {incident.temporalContext.map((ctx) => (
              <li key={ctx.relatedId}>
                <span className="rel-label">{ctx.label}</span>
                <span className="rel-reason">{formatOffset(ctx.offsetMs)}</span>
                <span className="rel-time">{new Date(ctx.occurredAt).toLocaleString()}</span>
              </li>
            ))}
          </ul>
        </div>
      )}

      {/*
        AI analysis of THIS incident. Read-only and user-triggered: nothing
        runs until the user asks, and nothing it returns alters the
        investigation above it.
      */}
      <Analyst incidentId={incident.id} embedded />

      {incident.hasMissingRecords && (
        <p className="meta">
          Some records referenced by this investigation no longer exist. ATHOES reports only what it still has.
        </p>
      )}
    </div>
  );
}
