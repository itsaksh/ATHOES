import { useCallback, useEffect, useState } from 'react';
import StatCard from './components/StatCard';
import Toggle from './components/Toggle';
import ActivityList from './components/ActivityList';
import QuarantineList, { type QuarantineRecordWithRisk } from './components/QuarantineList';
import SafetyCenter from './components/SafetyCenter';
import Analytics from './components/Analytics';
import Analyst from './components/Analyst';
import Reports from './components/Reports';
import type { ScanResult } from '../desktop/scanner/types';

interface Status {
  protectionEnabled: boolean;
  realTimeProtectionEnabled: boolean;
  downloadProtectionEnabled: boolean;
  webProtectionEnabled: boolean;
  watchedFolder: string;
  startOnLogin: boolean;
  scanNotificationsEnabled: boolean;
  filesScanned: number;
  threatsDetected: number;
  quarantined: number;
  lastScan: string | null;
  disclaimer: string;
}

interface PairingInfo {
  token: string;
  apiPort: number;
  tokenFilePath: string;
}

type Tab = 'dashboard' | 'safety' | 'analytics' | 'reports' | 'analyst' | 'quarantine' | 'settings';

export default function App() {
  const [tab, setTab] = useState<Tab>('dashboard');
  const [status, setStatus] = useState<Status | null>(null);
  const [activity, setActivity] = useState<ScanResult[]>([]);
  const [quarantine, setQuarantine] = useState<QuarantineRecordWithRisk[]>([]);
  const [pairing, setPairing] = useState<PairingInfo | null>(null);
  const [toast, setToast] = useState<string | null>(null);
  const [scanning, setScanning] = useState(false);
  const [highlightedId, setHighlightedId] = useState<string | null>(null);
  const [safetyRefreshToken, setSafetyRefreshToken] = useState(0);

  const showToast = useCallback((message: string) => {
    setToast(message);
    setTimeout(() => setToast(null), 3000);
  }, []);

  const refreshAll = useCallback(async () => {
    const [s, a, q] = await Promise.all([
      window.athoes.getStatus(),
      window.athoes.getActivity(50),
      window.athoes.getQuarantine(),
    ]);
    setStatus(s as Status);
    setActivity(a as ScanResult[]);
    setQuarantine(q as QuarantineRecordWithRisk[]);
  }, []);

  useEffect(() => {
    refreshAll();
    window.athoes.getPairingInfo().then((p) => setPairing(p as PairingInfo));

    const unsubscribe = window.athoes.onEvent((event: any) => {
      if (event?.type === 'scan') {
        setActivity((prev) => [event.result, ...prev].slice(0, 50));
        if (event.result.verdict !== 'clean') showToast(`${event.result.verdict === 'malicious' ? 'Blocked' : 'Flagged'}: ${event.result.fileName}`);
      }
      if (event?.type === 'quarantine' || event?.type === 'scan') {
        window.athoes.getStatus().then((s) => setStatus(s as Status));
        window.athoes.getQuarantine().then((q) => setQuarantine(q as QuarantineRecordWithRisk[]));
        setSafetyRefreshToken((v) => v + 1);
      }
      if (event?.type === 'download-detected') {
        showToast(`Web download detected: ${event.info.filename || event.info.url}`);
      }
      if (event?.type === 'focus-scan') {
        setTab('dashboard');
        setHighlightedId(event.id);
        setTimeout(() => setHighlightedId((current) => (current === event.id ? null : current)), 4000);
      }
    });

    return unsubscribe;
  }, [refreshAll, showToast]);

  async function updateSetting(key: string, value: boolean) {
    const updated = (await window.athoes.updateSettings({ [key]: value })) as Partial<Status>;
    setStatus((prev) => (prev ? { ...prev, ...updated } : prev));
  }

  async function handleScanFile() {
    setScanning(true);
    try {
      const result = await window.athoes.pickAndScanFile();
      if (result) {
        showToast(`Scanned ${(result as ScanResult).fileName}: ${(result as ScanResult).verdict}`);
        refreshAll();
        setSafetyRefreshToken((v) => v + 1);
      }
    } finally {
      setScanning(false);
    }
  }

  async function handleRestore(id: string) {
    await window.athoes.restoreQuarantine(id);
    refreshAll();
    showToast('File restored');
  }

  async function handleDelete(id: string) {
    await window.athoes.deleteQuarantine(id);
    refreshAll();
    showToast('File permanently deleted');
  }

  async function handleRotateToken() {
    const p = await window.athoes.rotatePairingToken();
    setPairing(p as PairingInfo);
    showToast('Pairing token rotated — re-pair the extension');
  }

  async function copyToken() {
    if (!pairing) return;
    await navigator.clipboard.writeText(pairing.token);
    showToast('Token copied to clipboard');
  }

  const protectionState = !status?.protectionEnabled ? 'paused' : status.realTimeProtectionEnabled ? 'protected' : 'paused';

  return (
    <div className="app">
      <div className="topbar">
        <div className="brand">
          <span className="dot" />
          ATHOES
        </div>
        <span className={`pill ${protectionState}`}>
          {protectionState === 'protected' ? 'Protected' : 'Real-time protection off'}
        </span>
      </div>

      <div className="tabs">
        <button className={`tab${tab === 'dashboard' ? ' active' : ''}`} onClick={() => setTab('dashboard')}>
          Dashboard
        </button>
        <button className={`tab${tab === 'safety' ? ' active' : ''}`} onClick={() => setTab('safety')}>
          File Safety Center
        </button>
        <button className={`tab${tab === 'analytics' ? ' active' : ''}`} onClick={() => setTab('analytics')}>
          Analytics
        </button>
        <button className={`tab${tab === 'reports' ? ' active' : ''}`} onClick={() => setTab('reports')}>
          Reports
        </button>
        <button className={`tab${tab === 'analyst' ? ' active' : ''}`} onClick={() => setTab('analyst')}>
          AI Analyst
        </button>
        <button className={`tab${tab === 'quarantine' ? ' active' : ''}`} onClick={() => setTab('quarantine')}>
          Quarantine {quarantine.length > 0 ? `(${quarantine.length})` : ''}
        </button>
        <button className={`tab${tab === 'settings' ? ' active' : ''}`} onClick={() => setTab('settings')}>
          Settings
        </button>
      </div>

      <div className="content">
        {tab === 'dashboard' && status && (
          <>
            <div className="grid">
              <StatCard label="Files scanned" value={status.filesScanned} />
              <StatCard label="Threats detected" value={status.threatsDetected} danger={status.threatsDetected > 0} />
              <StatCard label="Quarantined" value={status.quarantined} danger={status.quarantined > 0} />
              <StatCard label="Last scan" value={status.lastScan ? new Date(status.lastScan).toLocaleTimeString() : '—'} />
            </div>

            <div className="card" style={{ marginBottom: 24 }}>
              <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', marginBottom: 12 }}>
                <h3 className="section-title" style={{ margin: 0 }}>
                  Recent activity
                </h3>
                <button className="action primary" onClick={handleScanFile} disabled={scanning}>
                  {scanning ? 'Scanning…' : 'Scan a file'}
                </button>
              </div>
              <ActivityList items={activity} highlightedId={highlightedId} />
            </div>

            <p style={{ color: 'var(--text-muted)', fontSize: 12 }}>{status.disclaimer}</p>
          </>
        )}

        {tab === 'safety' && status && (
          <SafetyCenter
            protection={{
              protectionEnabled: status.protectionEnabled,
              realTimeProtectionEnabled: status.realTimeProtectionEnabled,
              downloadProtectionEnabled: status.downloadProtectionEnabled,
              quarantined: status.quarantined,
              lastScan: status.lastScan,
            }}
            scanning={scanning}
            onScanFile={handleScanFile}
            refreshToken={safetyRefreshToken}
          />
        )}

        {tab === 'analytics' && <Analytics refreshToken={safetyRefreshToken} />}

        {tab === 'reports' && <Reports refreshToken={safetyRefreshToken} />}

        {tab === 'analyst' && <Analyst refreshToken={safetyRefreshToken} />}

        {tab === 'quarantine' && (
          <div className="card">
            <h3 className="section-title">Quarantined files</h3>
            <QuarantineList items={quarantine} onRestore={handleRestore} onDelete={handleDelete} />
          </div>
        )}

        {tab === 'settings' && status && (
          <>
            <div className="card" style={{ marginBottom: 24 }}>
              <h3 className="section-title">Protection</h3>
              <Toggle
                label="Protection enabled"
                description="Master switch for ATHOES scanning and quarantine."
                checked={status.protectionEnabled}
                onChange={(v) => updateSetting('protectionEnabled', v)}
              />
              <Toggle
                label="Real-time download scanning"
                description="Watch the Downloads folder and scan new files automatically."
                checked={status.realTimeProtectionEnabled}
                onChange={(v) => updateSetting('realTimeProtectionEnabled', v)}
                disabled={!status.protectionEnabled}
              />
              <Toggle
                label="Quarantine malicious downloads"
                description="Automatically isolate files ATHOES marks as malicious."
                checked={status.downloadProtectionEnabled}
                onChange={(v) => updateSetting('downloadProtectionEnabled', v)}
                disabled={!status.protectionEnabled}
              />
              <Toggle
                label="Web protection"
                description="Let the Chrome extension block known-malicious sites."
                checked={status.webProtectionEnabled}
                onChange={(v) => updateSetting('webProtectionEnabled', v)}
                disabled={!status.protectionEnabled}
              />
              <Toggle
                label="Scan result notifications"
                description="Show a Windows notification after each automatic scan finishes."
                checked={status.scanNotificationsEnabled}
                onChange={(v) => updateSetting('scanNotificationsEnabled', v)}
                disabled={!status.protectionEnabled}
              />
            </div>

            <div className="card" style={{ marginBottom: 24 }}>
              <div className="field">
                <label>Watched folder</label>
                <div className="field-value">{status.watchedFolder}</div>
              </div>
              <Toggle
                label="Start ATHOES when Windows starts"
                description="Only takes effect once ATHOES is installed from a packaged build."
                checked={status.startOnLogin}
                onChange={(v) => updateSetting('startOnLogin', v)}
              />
            </div>

            <div className="card">
              <h3 className="section-title">Chrome extension pairing</h3>
              {pairing ? (
                <>
                  <div className="field">
                    <label>Local API</label>
                    <div className="field-value">http://127.0.0.1:{pairing.apiPort}</div>
                  </div>
                  <div className="field">
                    <label>Pairing token — paste this into the ATHOES extension popup</label>
                    <div className="pairing-token">{pairing.token}</div>
                  </div>
                  <div className="actions-row">
                    <button className="action primary" onClick={copyToken}>
                      Copy token
                    </button>
                    <button className="action" onClick={handleRotateToken}>
                      Rotate token
                    </button>
                  </div>
                </>
              ) : (
                <p>Loading pairing info…</p>
              )}
            </div>
          </>
        )}
      </div>

      {toast && <div className="toast">{toast}</div>}
    </div>
  );
}
