import type { ScanResult } from '../../desktop/scanner/types';

function formatTime(iso: string): string {
  return new Date(iso).toLocaleString();
}

function formatSize(bytes: number): string {
  if (bytes < 1024) return `${bytes} B`;
  if (bytes < 1024 * 1024) return `${(bytes / 1024).toFixed(1)} KB`;
  return `${(bytes / (1024 * 1024)).toFixed(1)} MB`;
}

export default function ActivityList({ items, highlightedId }: { items: ScanResult[]; highlightedId?: string | null }) {
  if (items.length === 0) {
    return <div className="empty">No files scanned yet. Drop something into your Downloads folder to see it here.</div>;
  }

  return (
    <div className="list">
      {items.map((item) => (
        <div className={`row${item.id === highlightedId ? ' highlighted' : ''}`} key={item.id}>
          <div className="main">
            <div className="filename">{item.fileName}</div>
            <div className="meta">
              {formatSize(item.sizeBytes)} · {formatTime(item.scannedAt)}
              {item.quarantined ? ' · quarantined' : ''}
            </div>
            {item.reasons.length > 0 && (
              <div className="reasons">{item.reasons.map((r) => r.message).join(' ')}</div>
            )}
          </div>
          <span className={`badge ${item.verdict}`}>{item.verdict}</span>
        </div>
      ))}
    </div>
  );
}
