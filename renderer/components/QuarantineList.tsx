import { useState } from 'react';
import type { QuarantineRecord } from '../../desktop/scanner/types';
import type { RiskAssessmentResult } from '../../desktop/risk/types';
import { copyToClipboard, riskLevelClass, riskLevelLabel } from '../riskDisplay';

export type QuarantineRecordWithRisk = QuarantineRecord & { risk?: RiskAssessmentResult };

interface Props {
  items: QuarantineRecordWithRisk[];
  onRestore: (id: string) => void;
  onDelete: (id: string) => void;
}

function HashCell({ sha256 }: { sha256: string }) {
  const [copied, setCopied] = useState(false);
  return (
    <div className="hash-row">
      <code className="hash-value small">{sha256}</code>
      <button
        className="action"
        onClick={async () => {
          try {
            await copyToClipboard(sha256);
            setCopied(true);
            setTimeout(() => setCopied(false), 2000);
          } catch {
            // Clipboard access denied — the hash remains visible as text.
          }
        }}
      >
        {copied ? 'Copied' : 'Copy hash'}
      </button>
    </div>
  );
}

export default function QuarantineList({ items, onRestore, onDelete }: Props) {
  if (items.length === 0) {
    return <div className="empty">Quarantine is empty. Threats ATHOES catches will show up here.</div>;
  }

  return (
    <div className="list">
      {items.map((item) => (
        <div className="row row-tall" key={item.id}>
          <div className="main">
            <div className="filename">{item.fileName}</div>
            <div className="meta">
              Quarantined {new Date(item.quarantinedAt).toLocaleString()}
              {item.originalPath ? ` · originally at ${item.originalPath}` : ''}
            </div>
            {item.risk && (
              <div className="meta">
                <span className={`risk-pill ${riskLevelClass(item.risk.riskLevel)}`}>
                  {riskLevelLabel(item.risk.riskLevel)}
                </span>{' '}
                score {item.risk.score} · {item.risk.confidence.toLowerCase()} confidence
              </div>
            )}
            {item.reasons.length > 0 && (
              <div className="reasons">{item.reasons.map((r) => r.message).join(' ')}</div>
            )}
            <HashCell sha256={item.sha256} />
          </div>
          <div className="actions-row">
            <button className="action" onClick={() => onRestore(item.id)}>
              Restore
            </button>
            <button
              className="action danger"
              onClick={() => {
                // Deleting erases the quarantined file from disk with no undo,
                // and it sat one misclick away from the Restore button.
                if (window.confirm(`Permanently delete "${item.fileName}"? This cannot be undone.`)) {
                  onDelete(item.id);
                }
              }}
            >
              Delete
            </button>
          </div>
        </div>
      ))}
    </div>
  );
}
