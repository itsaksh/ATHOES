import { useState } from 'react';
import type { RiskAssessmentResult } from '../../desktop/risk/types';
import { copyToClipboard, riskLevelClass, riskLevelLabel } from '../riskDisplay';
import Investigation from './Investigation';

interface Props {
  fileName: string;
  sha256: string;
  timestamp: string;
  quarantined: boolean;
  risk: RiskAssessmentResult;
  onClose: () => void;
  /** Scan id, so the body can switch to the investigation view. */
  incidentId?: string;
}

const ACTION_LABEL: Record<string, string> = {
  ALLOW: 'No action needed',
  ALLOW_AND_RECORD: 'Allowed, recorded for reference',
  WARN: 'User was warned',
  WARN_STRONGLY: 'User was strongly warned',
  QUARANTINE: 'Quarantined',
};

export default function RiskDetail({ fileName, sha256, timestamp, quarantined, risk, onClose, incidentId }: Props) {
  const [copied, setCopied] = useState(false);
  const [investigating, setInvestigating] = useState(false);

  async function handleCopyHash() {
    try {
      await copyToClipboard(sha256);
      setCopied(true);
      setTimeout(() => setCopied(false), 2000);
    } catch {
      // Clipboard access can be denied by the OS; the hash is still shown as text.
    }
  }

  // Evidence the engine folded into an earlier identical indicator (counted:
  // false) is not a distinct reason to show the user — it was already said once.
  const distinctEvidence = risk.evidence.filter((e) => e.counted);

  return (
    <div className="detail-overlay" role="dialog" aria-modal="true" onClick={onClose}>
      <div className="detail-panel" onClick={(e) => e.stopPropagation()}>
        {investigating && incidentId ? (
          <Investigation incidentId={incidentId} onBack={() => setInvestigating(false)} />
        ) : (
        <>
        <div className="detail-header">
          <div>
            <div className="detail-filename">{fileName}</div>
            <div className="meta">{new Date(timestamp).toLocaleString()}</div>
          </div>
          <div className="actions-row">
            {incidentId && (
              <button className="action primary" onClick={() => setInvestigating(true)}>
                Investigate
              </button>
            )}
            <button className="action" onClick={onClose} aria-label="Close">
              Close
            </button>
          </div>
        </div>

        <div className="detail-grid">
          <div>
            <div className="field-label">Risk level</div>
            <span className={`risk-pill ${riskLevelClass(risk.riskLevel)}`}>{riskLevelLabel(risk.riskLevel)}</span>
          </div>
          <div>
            <div className="field-label">Score</div>
            <div>{risk.score}</div>
          </div>
          <div>
            <div className="field-label">Confidence</div>
            <div>{risk.confidence}</div>
          </div>
          <div>
            <div className="field-label">Recommended action</div>
            <div>{ACTION_LABEL[risk.recommendedAction] ?? risk.recommendedAction}</div>
          </div>
          <div>
            <div className="field-label">Quarantine status</div>
            <div>{quarantined ? 'Quarantined' : 'Not quarantined'}</div>
          </div>
        </div>

        <div className="field">
          <div className="field-label">SHA-256</div>
          <div className="hash-row">
            <code className="hash-value">{sha256}</code>
            <button className="action" onClick={handleCopyHash}>
              {copied ? 'Copied' : 'Copy'}
            </button>
          </div>
        </div>

        <div className="field">
          <div className="field-label">Evidence</div>
          {distinctEvidence.length === 0 ? (
            <div className="empty small">No findings — nothing about this file matched ATHOES's checks.</div>
          ) : (
            <ul className="evidence-list">
              {distinctEvidence.map((e, i) => (
                <li key={`${e.id}-${i}`}>
                  <span className={`evidence-strength ${e.strength}`}>{e.strength}</span>
                  <span className="evidence-message">{e.message}</span>
                </li>
              ))}
            </ul>
          )}
        </div>

        {risk.sources.length > 0 && (
          <div className="field">
            <div className="field-label">Detection sources</div>
            <div>{risk.sources.join(', ')}</div>
          </div>
        )}
        </>
        )}
      </div>
    </div>
  );
}
