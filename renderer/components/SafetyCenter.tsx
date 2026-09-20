import { useEffect, useState } from 'react';
import type { ScanResult } from '../../desktop/scanner/types';
import type { ActivityRow } from '../../desktop/incident/state';
import type { RiskAssessmentResult, RiskLevel } from '../../desktop/risk/types';
import RiskDetail from './RiskDetail';
import { describeStatus, riskLevelClass, riskLevelLabel } from '../riskDisplay';

type FilterKey = 'ALL' | 'CLEAN' | 'SUSPICIOUS' | 'HIGH_RISK' | 'MALICIOUS' | 'QUARANTINED';
type SortKey = 'newest' | 'oldest' | 'risk';

const FILTERS: { key: FilterKey; label: string }[] = [
  { key: 'ALL', label: 'All' },
  { key: 'CLEAN', label: 'Clean' },
  { key: 'SUSPICIOUS', label: 'Suspicious' },
  { key: 'HIGH_RISK', label: 'High Risk' },
  { key: 'MALICIOUS', label: 'Malicious' },
  { key: 'QUARANTINED', label: 'Quarantined' },
];

function formatSize(bytes: number): string {
  if (bytes < 1024) return `${bytes} B`;
  if (bytes < 1024 * 1024) return `${(bytes / 1024).toFixed(1)} KB`;
  return `${(bytes / (1024 * 1024)).toFixed(1)} MB`;
}

interface Props {
  protection: {
    protectionEnabled: boolean;
    realTimeProtectionEnabled: boolean;
    downloadProtectionEnabled: boolean;
    quarantined: number;
    lastScan: string | null;
  } | null;
  scanning: boolean;
  onScanFile: () => void;
  refreshToken: number;
}

export default function SafetyCenter({ protection, scanning, onScanFile, refreshToken }: Props) {
  const [filter, setFilter] = useState<FilterKey>('ALL');
  const [sort, setSort] = useState<SortKey>('newest');
  const [search, setSearch] = useState('');
  const [items, setItems] = useState<ActivityRow[]>([]);
  const [hasAnyHistory, setHasAnyHistory] = useState(true);
  const [loading, setLoading] = useState(false);
  const [detail, setDetail] = useState<{ scan: ScanResult; risk: RiskAssessmentResult } | null>(null);
  const [detailLoading, setDetailLoading] = useState<string | null>(null);

  useEffect(() => {
    let cancelled = false;
    const timer = setTimeout(async () => {
      setLoading(true);
      const options: Record<string, unknown> = { limit: 50, sort };
      if (filter === 'QUARANTINED') options.quarantinedOnly = true;
      else if (filter !== 'ALL') options.riskLevel = filter as RiskLevel;
      if (search.trim()) options.search = search.trim();

      // A second, unfiltered probe so an empty result can be explained
      // accurately: "nothing scanned yet" and "nothing matched your filter"
      // are very different things to tell someone about their security tool.
      const [result, anyHistory] = (await Promise.all([
        window.athoes.queryActivity(options),
        window.athoes.queryActivity({ limit: 1 }),
      ])) as [ActivityRow[], ActivityRow[]];

      if (!cancelled) {
        setItems(result);
        setHasAnyHistory(anyHistory.length > 0);
        setLoading(false);
      }
    }, 200);

    return () => {
      cancelled = true;
      clearTimeout(timer);
    };
  }, [filter, sort, search, refreshToken]);

  async function openDetail(id: string) {
    setDetailLoading(id);
    try {
      const result = (await window.athoes.getScanDetail(id)) as { scan: ScanResult; risk: RiskAssessmentResult } | null;
      if (result) setDetail(result);
    } finally {
      setDetailLoading(null);
    }
  }

  const activeFilterLabel = FILTERS.find((f) => f.key === filter)?.label ?? 'matching';

  /**
   * Wording matters here. Saying "no threats detected" when a *search* simply
   * found nothing would be a false reassurance, and saying it when the user
   * filtered to "Clean" is nonsense. Each empty case gets the message that is
   * actually true of it, and none of them claim the machine is malware-free —
   * ATHOES can only speak for what it has scanned.
   */
  function emptyMessage(): string {
    if (!hasAnyHistory) return 'No files have been scanned yet.';
    if (search.trim().length > 0) {
      return `No scanned files match “${search.trim()}”.`;
    }
    if (filter === 'QUARANTINED') return 'Nothing is currently in quarantine.';
    if (filter === 'ALL') return 'No files have been scanned yet.';
    return `No ${activeFilterLabel.toLowerCase()} files in the available scan history.`;
  }

  return (
    <div>
      <div className="grid" style={{ marginBottom: 24 }}>
        <div className="card stat-card">
          <div className="label">Real-time protection</div>
          <div className={`value${protection?.protectionEnabled && protection?.realTimeProtectionEnabled ? '' : ' danger'}`}>
            {protection?.protectionEnabled && protection?.realTimeProtectionEnabled ? 'On' : 'Off'}
          </div>
        </div>
        <div className="card stat-card">
          <div className="label">Quarantine on malicious</div>
          <div className={`value${protection?.downloadProtectionEnabled ? '' : ' danger'}`}>
            {protection?.downloadProtectionEnabled ? 'On' : 'Off'}
          </div>
        </div>
        <div className="card stat-card">
          <div className="label">Currently quarantined</div>
          <div className={`value${(protection?.quarantined ?? 0) > 0 ? ' danger' : ''}`}>{protection?.quarantined ?? 0}</div>
        </div>
        <div className="card stat-card">
          <div className="label">Last scan</div>
          <div className="value">{protection?.lastScan ? new Date(protection.lastScan).toLocaleTimeString() : '—'}</div>
        </div>
      </div>

      <div className="card" style={{ marginBottom: 24 }}>
        <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center' }}>
          <div>
            <h3 className="section-title" style={{ margin: 0 }}>
              Manual file scan
            </h3>
            <p className="meta" style={{ margin: '4px 0 0' }}>
              Select a local file to scan read-only. ATHOES never opens or executes it.
            </p>
          </div>
          <button className="action primary" onClick={onScanFile} disabled={scanning}>
            {scanning ? 'Scanning…' : 'Scan a file'}
          </button>
        </div>
        {scanning && (
          <div className="progress-indeterminate" role="progressbar" aria-label="Scanning file">
            <div className="progress-bar" />
          </div>
        )}
      </div>

      <div className="card">
        <h3 className="section-title">Recent file activity</h3>

        <div className="filter-row">
          {FILTERS.map((f) => (
            <button
              key={f.key}
              className={`chip${filter === f.key ? ' active' : ''}`}
              onClick={() => setFilter(f.key)}
            >
              {f.label}
            </button>
          ))}
        </div>

        <div className="filter-row">
          <input
            className="search-input"
            type="text"
            placeholder="Search by filename or hash…"
            value={search}
            onChange={(e) => setSearch(e.target.value)}
          />
          <select className="sort-select" value={sort} onChange={(e) => setSort(e.target.value as SortKey)}>
            <option value="newest">Newest first</option>
            <option value="oldest">Oldest first</option>
            <option value="risk">Highest risk first</option>
          </select>
        </div>

        {loading ? (
          <div className="empty">Loading…</div>
        ) : items.length === 0 ? (
          <div className="empty">{emptyMessage()}</div>
        ) : (
          <div className="list">
            {items.map((item) => (
              <button className="row row-button" key={item.id} onClick={() => openDetail(item.id)}>
                <div className="main">
                  <div className="filename">{item.fileName}</div>
                  <div className="meta">
                    {formatSize(item.sizeBytes)} · {new Date(item.scannedAt).toLocaleString()}
                    {item.riskScore !== null ? ` · score ${item.riskScore}` : ''}
                    {item.confidence ? ` · ${item.confidence.toLowerCase()} confidence` : ''}
                  </div>
                  {/*
                    Rendered as ordinary escaped text. Paths and file names are
                    attacker-controlled — a file can legitimately be named
                    `<img onerror=...>` — so they never go near
                    dangerouslySetInnerHTML.
                  */}
                  <div className="meta path-line" title={item.filePath}>
                    {item.filePath}
                  </div>
                </div>
                <div className="row-end">
                  <span className={`risk-pill ${riskLevelClass(item.riskLevel)}`}>{riskLevelLabel(item.riskLevel)}</span>
                  <span className="status-text">
                    {detailLoading === item.id ? 'Loading…' : describeStatus(item.riskLevel, item.quarantineState)}
                  </span>
                </div>
              </button>
            ))}
          </div>
        )}
      </div>

      {detail && (
        <RiskDetail
          fileName={detail.scan.fileName}
          sha256={detail.scan.sha256}
          timestamp={detail.scan.scannedAt}
          quarantined={detail.scan.quarantined}
          risk={detail.risk}
          incidentId={detail.scan.id}
          onClose={() => setDetail(null)}
        />
      )}
    </div>
  );
}
