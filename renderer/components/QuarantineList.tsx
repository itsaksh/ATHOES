import type { QuarantineRecord } from '../../desktop/scanner/types';

interface Props {
  items: QuarantineRecord[];
  onRestore: (id: string) => void;
  onDelete: (id: string) => void;
}

export default function QuarantineList({ items, onRestore, onDelete }: Props) {
  if (items.length === 0) {
    return <div className="empty">Quarantine is empty. Threats ATHOES catches will show up here.</div>;
  }

  return (
    <div className="list">
      {items.map((item) => (
        <div className="row" key={item.id}>
          <div className="main">
            <div className="filename">{item.fileName}</div>
            <div className="meta">Quarantined {new Date(item.quarantinedAt).toLocaleString()}</div>
            {item.reasons.length > 0 && (
              <div className="reasons">{item.reasons.map((r) => r.message).join(' ')}</div>
            )}
          </div>
          <div className="actions-row">
            <button className="action" onClick={() => onRestore(item.id)}>
              Restore
            </button>
            <button className="action danger" onClick={() => onDelete(item.id)}>
              Delete
            </button>
          </div>
        </div>
      ))}
    </div>
  );
}
