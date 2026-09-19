import { describe, it, expect, beforeEach, afterEach } from 'vitest';
import { mkdtemp, rm, writeFile, mkdir } from 'fs/promises';
import { tmpdir } from 'os';
import * as path from 'path';
import type { Server } from 'http';
import { DatabaseSync } from 'node:sqlite';
import { openDatabase } from '../desktop/database/migrations';
import { Store } from '../desktop/database/store';
import { ThreatIntel } from '../desktop/intel/threatIntel';
import { seedThreatIntel, EICAR_SHA256 } from '../desktop/intel/seed';
import { IndicatorClassification, IndicatorSource, IndicatorType } from '../desktop/intel/types';
import { assessFile } from '../desktop/scanner/riskEngine';
import { checkUrl } from '../desktop/scanner/urlScanner';
import { DownloadsWatcher } from '../desktop/watcher/downloadsWatcher';
import { createApiServer, listen, API_HOST } from '../desktop/api/server';
import { PairingToken } from '../desktop/api/token';
import { RiskLevel, Confidence, EvidenceSource } from '../desktop/risk/types';
import type { ScanResult, QuarantineRecord } from '../desktop/scanner/types';

const EICAR = 'X5O!P%@AP[4\\PZX54(P^)7CC)7}$EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*';

let dir: string;
let watchDir: string;
let store: Store | undefined;
let intel: ThreatIntel;
let watcher: DownloadsWatcher | undefined;

beforeEach(async () => {
  dir = await mkdtemp(path.join(tmpdir(), 'athoes-ti-int-'));
  watchDir = path.join(dir, 'downloads');
  await mkdir(watchDir, { recursive: true });

  const s = new Store(dir, watchDir);
  await s.load();
  store = s;
  intel = new ThreatIntel(s.getDatabaseHandle());
});

afterEach(async () => {
  watcher?.stop();
  watcher = undefined;
  store?.close();
  store = undefined;
  await rm(dir, { recursive: true, force: true });
});

async function seedDefaults() {
  await seedThreatIntel(
    intel,
    path.join(dir, 'missing-hashes.json'),
    path.join(dir, 'missing-domains.json'),
  );
}

function waitFor(predicate: () => boolean, timeoutMs = 6000): Promise<void> {
  return new Promise((resolve, reject) => {
    const start = Date.now();
    const tick = () => {
      if (predicate()) return resolve();
      if (Date.now() - start > timeoutMs) return reject(new Error('timed out'));
      setTimeout(tick, 50);
    };
    tick();
  });
}

// ---------------------------------------------------------------------------
// Risk Engine integration
// ---------------------------------------------------------------------------

describe('threat intelligence feeding the Phase 3 Risk Engine', () => {
  it('turns a malicious hash match into confirmed evidence and MALICIOUS', async () => {
    await seedDefaults();
    const file = path.join(dir, 'eicar.txt');
    await writeFile(file, EICAR);

    const assessment = await assessFile(file, intel);

    expect(assessment.risk.riskLevel).toBe(RiskLevel.MALICIOUS);
    expect(assessment.risk.confidence).toBe(Confidence.HIGH);
    expect(assessment.risk.sources).toContain(EvidenceSource.HASH);
    expect(assessment.verdict).toBe('malicious');

    const hashEvidence = assessment.risk.evidence.filter((e) => e.id === 'known-malicious-hash');
    expect(hashEvidence).toHaveLength(1);
    expect(hashEvidence[0].strength).toBe('confirmed');
    expect(hashEvidence[0].message).toContain('EICAR');
  });

  it('gives an unknown hash NO threat-intelligence evidence and no added risk', async () => {
    await seedDefaults();
    const file = path.join(dir, 'harmless.txt');
    await writeFile(file, 'a perfectly ordinary file nobody has ever seen');

    const assessment = await assessFile(file, intel);

    expect(assessment.risk.evidence.filter((e) => e.source === EvidenceSource.HASH)).toHaveLength(0);
    expect(assessment.risk.riskLevel).toBe(RiskLevel.CLEAN);
    expect(assessment.risk.score).toBe(0);
    expect(assessment.verdict).toBe('clean');
  });

  it('scores an unknown hash identically to having no intelligence at all', async () => {
    const file = path.join(dir, 'harmless.txt');
    await writeFile(file, 'identical content');

    const withoutIntel = await assessFile(file, intel); // empty database
    await seedDefaults();
    const withIntel = await assessFile(file, intel); // seeded, but no match

    expect(withIntel.risk.score).toBe(withoutIntel.risk.score);
    expect(withIntel.risk.riskLevel).toBe(withoutIntel.risk.riskLevel);
  });

  it('classifies a suspicious-flagged hash as SUSPICIOUS, not MALICIOUS', async () => {
    const file = path.join(dir, 'greyware.dat');
    await writeFile(file, 'some grey-area content');
    const { hashFile } = await import('../desktop/scanner/hashScanner');
    const digest = await hashFile(file);

    intel.upsert({
      type: IndicatorType.SHA256,
      value: digest,
      classification: IndicatorClassification.SUSPICIOUS,
      source: IndicatorSource.USER,
      reason: 'bundled adware installer',
    });

    const assessment = await assessFile(file, intel);

    expect(assessment.risk.riskLevel).toBe(RiskLevel.SUSPICIOUS);
    expect(assessment.verdict).toBe('suspicious');
    const evidence = assessment.risk.evidence.find((e) => e.id === 'threat-intel-suspicious-hash');
    expect(evidence?.strength).toBe('medium');
    // Crucially it does NOT quarantine on its own.
    expect(assessment.risk.recommendedAction).not.toBe('QUARANTINE');
  });

  it('counts a hash match once even though several layers examine the file', async () => {
    await seedDefaults();
    const file = path.join(dir, 'eicar.com'); // .com also trips executable-extension
    await writeFile(file, EICAR);

    const assessment = await assessFile(file, intel);

    const counted = assessment.risk.evidence.filter((e) => e.id === 'known-malicious-hash' && e.counted);
    expect(counted).toHaveLength(1);
    // 100 (confirmed hash) + 20 (executable extension), not 200.
    expect(assessment.risk.score).toBe(120);
  });

  it('produces a deterministic result across repeated scans of the same file', async () => {
    await seedDefaults();
    const file = path.join(dir, 'eicar.com');
    await writeFile(file, EICAR);

    const runs = [];
    for (let i = 0; i < 5; i++) runs.push(await assessFile(file, intel));

    const first = runs[0];
    for (const run of runs) {
      expect(run.risk.score).toBe(first.risk.score);
      expect(run.risk.riskLevel).toBe(first.risk.riskLevel);
      expect(run.risk.confidence).toBe(first.risk.confidence);
      expect(run.verdict).toBe(first.verdict);
    }
  });

  it('leaves the existing Phase 3 levels intact for non-intelligence findings', async () => {
    await seedDefaults();

    const plainExe = path.join(dir, 'installer.exe');
    await writeFile(plainExe, 'not-a-pe');
    expect((await assessFile(plainExe, intel)).risk.riskLevel).toBe(RiskLevel.SUSPICIOUS);

    const masquerade = path.join(dir, 'invoice.pdf.exe');
    await writeFile(masquerade, 'MZ...');
    expect((await assessFile(masquerade, intel)).risk.riskLevel).toBe(RiskLevel.MALICIOUS);

    const clean = path.join(dir, 'notes.txt');
    await writeFile(clean, 'just notes');
    expect((await assessFile(clean, intel)).risk.riskLevel).toBe(RiskLevel.CLEAN);
  });
});

// ---------------------------------------------------------------------------
// Domain / web protection integration
// ---------------------------------------------------------------------------

describe('domain intelligence and web protection', () => {
  let server: Server;
  let port: number;
  let token: string;

  afterEach(async () => {
    if (server) await new Promise((resolve) => server.close(resolve));
  });

  async function startApi() {
    const pairingToken = new PairingToken(dir);
    token = await pairingToken.load();
    server = createApiServer({
      token: pairingToken,
      blocklist: intel,
      store: store!,
      intelStats: () => intel.stats(),
    });
    port = await listen(server, 0);
  }

  function get(p: string) {
    return fetch(`http://${API_HOST}:${port}${p}`, { headers: { 'X-Athoes-Token': token } });
  }

  it('still blocks the known malicious test domain', async () => {
    await seedDefaults();
    const result = checkUrl('https://malware.testing.google.test/page', intel);

    expect(result.blocked).toBe(true);
    expect(result.hostname).toBe('malware.testing.google.test');
    expect(result.reason).toContain('malicious-domain indicator');
  });

  it('blocks a subdomain of a known indicator and names what matched', async () => {
    intel.upsert({
      type: IndicatorType.DOMAIN,
      value: 'evil.example',
      classification: IndicatorClassification.MALICIOUS,
      source: IndicatorSource.USER,
      reason: 'test bad domain',
    });

    const result = checkUrl('https://login.evil.example/signin', intel);
    expect(result.blocked).toBe(true);
    expect(result.matchedIndicator).toBe('evil.example');
  });

  it('does NOT block an unknown domain', async () => {
    await seedDefaults();
    for (const url of ['https://github.com', 'https://example.com/x', 'https://news.ycombinator.com']) {
      expect(checkUrl(url, intel).blocked, `${url} must not be blocked`).toBe(false);
    }
  });

  it('does not block on a malformed URL', async () => {
    await seedDefaults();
    const result = checkUrl('not-a-url', intel);
    expect(result.blocked).toBe(false);
    expect(result.hostname).toBeNull();
  });

  it('serves seeded domains to the extension while web protection is on', async () => {
    await seedDefaults();
    await startApi();

    const body = await (await get('/api/blocklist/domains')).json();
    expect(body.domains).toContain('malware.testing.google.test');
    expect(body.webProtectionEnabled).toBe(true);
  });

  it('respects Web Protection OFF — serves nothing and reports not blocked', async () => {
    await seedDefaults();
    await startApi();
    store!.updateSettings({ webProtectionEnabled: false });

    const body = await (await get('/api/blocklist/domains')).json();
    expect(body.domains).toEqual([]);
    expect(body.webProtectionEnabled).toBe(false);

    const checked = await (
      await fetch(`http://${API_HOST}:${port}/api/check-url`, {
        method: 'POST',
        headers: { 'X-Athoes-Token': token, 'Content-Type': 'application/json' },
        body: JSON.stringify({ url: 'https://malware.testing.google.test' }),
      })
    ).json();
    expect(checked.blocked).toBe(false);
  });

  it('exposes indicator counts on an authenticated endpoint only', async () => {
    await seedDefaults();
    await startApi();

    const unauthorized = await fetch(`http://${API_HOST}:${port}/api/intel/stats`);
    expect(unauthorized.status).toBe(401);

    const body = await (await get('/api/intel/stats')).json();
    expect(body.total).toBe(3);
    expect(body.sha256).toBe(1);
    expect(body.domain).toBe(2);
  });

  it('never exposes indicator values through the stats endpoint', async () => {
    await seedDefaults();
    await startApi();
    const raw = await (await get('/api/intel/stats')).text();
    expect(raw).not.toContain(EICAR_SHA256);
    expect(raw).not.toContain('malware.testing.google.test');
  });
});

// ---------------------------------------------------------------------------
// End-to-end regression through the real watcher
// ---------------------------------------------------------------------------

describe('end-to-end regression with threat intelligence', () => {
  async function startWatcher() {
    const scans: ScanResult[] = [];
    const quarantines: QuarantineRecord[] = [];
    const w = new DownloadsWatcher(watchDir, path.join(dir, 'quarantine'), intel, store!, {
      onScan: (r) => scans.push(r),
      onQuarantine: (q) => quarantines.push(q),
    });
    watcher = w;
    await w.start();
    return { scans, quarantines };
  }

  it('detects and quarantines EICAR via a database-backed hash indicator', async () => {
    await seedDefaults();
    const { scans, quarantines } = await startWatcher();

    await writeFile(path.join(watchDir, 'eicar.com'), EICAR);
    await waitFor(() => scans.length === 1);

    expect(scans[0].verdict).toBe('malicious');
    expect(scans[0].riskLevel).toBe(RiskLevel.MALICIOUS);
    expect(scans[0].quarantined).toBe(true);
    expect(scans[0].reasons.some((r) => r.code === 'known-malicious-hash')).toBe(true);

    await waitFor(() => quarantines.length === 1);
    const { access } = await import('fs/promises');
    await expect(access(path.join(watchDir, 'eicar.com'))).rejects.toThrow();
  }, 12000);

  it('leaves a clean file alone when its hash is unknown', async () => {
    await seedDefaults();
    const { scans, quarantines } = await startWatcher();

    await writeFile(path.join(watchDir, 'readme.txt'), 'nothing interesting');
    await waitFor(() => scans.length === 1);

    expect(scans[0].verdict).toBe('clean');
    expect(scans[0].riskLevel).toBe(RiskLevel.CLEAN);
    expect(scans[0].quarantined).toBe(false);
    expect(quarantines).toHaveLength(0);

    const { access } = await import('fs/promises');
    await expect(access(path.join(watchDir, 'readme.txt'))).resolves.toBeUndefined();
  }, 12000);

  it('still ignores partial-download temp files', async () => {
    await seedDefaults();
    const { scans } = await startWatcher();

    await writeFile(path.join(watchDir, 'movie.mp4.crdownload'), 'partial');
    await new Promise((r) => setTimeout(r, 1200));
    expect(scans).toHaveLength(0);
  }, 12000);
});

// ---------------------------------------------------------------------------
// Migration v4
// ---------------------------------------------------------------------------

describe('migration v4', () => {
  /** A v3 database — what a user upgrading from ATHOES 1.3.0 actually has. */
  function seedV3Database(dbPath: string): void {
    const raw = new DatabaseSync(dbPath);
    raw.exec('PRAGMA journal_mode = WAL');
    raw.exec(`
      CREATE TABLE schema_migrations (version INTEGER PRIMARY KEY, name TEXT NOT NULL, appliedAt TEXT NOT NULL);
      CREATE TABLE settings (
        id INTEGER PRIMARY KEY CHECK (id = 1),
        protectionEnabled INTEGER NOT NULL DEFAULT 1,
        realTimeProtectionEnabled INTEGER NOT NULL DEFAULT 1,
        downloadProtectionEnabled INTEGER NOT NULL DEFAULT 1,
        webProtectionEnabled INTEGER NOT NULL DEFAULT 1,
        watchedFolder TEXT NOT NULL,
        startOnLogin INTEGER NOT NULL DEFAULT 0,
        scanNotificationsEnabled INTEGER NOT NULL DEFAULT 1
      );
      CREATE TABLE scans (
        id TEXT PRIMARY KEY, filePath TEXT NOT NULL, fileName TEXT NOT NULL,
        sizeBytes INTEGER NOT NULL, sha256 TEXT NOT NULL, verdict TEXT NOT NULL,
        reasons TEXT NOT NULL, scannedAt TEXT NOT NULL, quarantined INTEGER NOT NULL,
        quarantinePath TEXT, riskLevel TEXT, riskScore INTEGER, confidence TEXT
      );
      CREATE TABLE quarantine (
        id TEXT PRIMARY KEY, scanId TEXT NOT NULL, originalPath TEXT NOT NULL,
        quarantinePath TEXT NOT NULL, fileName TEXT NOT NULL, sha256 TEXT NOT NULL,
        verdict TEXT NOT NULL, reasons TEXT NOT NULL, quarantinedAt TEXT NOT NULL,
        restored INTEGER NOT NULL DEFAULT 0
      );
    `);
    for (const [v, name] of [
      [1, 'initial'],
      [2, 'notifications'],
      [3, 'risk columns'],
    ] as [number, string][]) {
      raw.prepare('INSERT INTO schema_migrations VALUES (?, ?, ?)').run(v, name, '2026-01-01T00:00:00.000Z');
    }
    raw.prepare('INSERT INTO settings (id, watchedFolder) VALUES (1, ?)').run('C:/Downloads');
    raw
      .prepare(
        `INSERT INTO scans (id, filePath, fileName, sizeBytes, sha256, verdict, reasons, scannedAt, quarantined, quarantinePath, riskLevel, riskScore, confidence)
         VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
      )
      .run(
        'v3-scan',
        'C:/Downloads/old.exe',
        'old.exe',
        10,
        'c'.repeat(64),
        'malicious',
        '[]',
        '2026-01-02T00:00:00.000Z',
        1,
        'C:/q/v3.athquar',
        'MALICIOUS',
        100,
        'HIGH',
      );
    raw
      .prepare(
        `INSERT INTO quarantine (id, scanId, originalPath, quarantinePath, fileName, sha256, verdict, reasons, quarantinedAt, restored)
         VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
      )
      .run('v3-q', 'v3-scan', 'C:/Downloads/old.exe', 'C:/q/v3.athquar', 'old.exe', 'c'.repeat(64), 'malicious', '[]', '2026-01-02T00:00:00.000Z', 0);
    raw.close();
  }

  it('upgrades a v3 database and preserves every existing row', async () => {
    const upgradeDir = await mkdtemp(path.join(tmpdir(), 'athoes-v3-'));
    try {
      seedV3Database(path.join(upgradeDir, 'athoes.db'));

      const s = new Store(upgradeDir, 'C:/Downloads');
      await s.load();
      try {
        const activity = s.getRecentActivity(10);
        expect(activity).toHaveLength(1);
        expect(activity[0].id).toBe('v3-scan');
        // Phase 3 risk data survives untouched.
        expect(activity[0].riskLevel).toBe('MALICIOUS');
        expect(activity[0].riskScore).toBe(100);
        expect(activity[0].confidence).toBe('HIGH');
        expect(s.getQuarantineList()).toHaveLength(1);
        expect(s.getSettings().watchedFolder).toBe('C:/Downloads');

        // ...and the new table exists and is usable.
        const upgraded = new ThreatIntel(s.getDatabaseHandle());
        expect(upgraded.count()).toBe(0);
        upgraded.upsert({
          type: IndicatorType.SHA256,
          value: 'd'.repeat(64),
          classification: IndicatorClassification.MALICIOUS,
          source: IndicatorSource.USER,
          reason: 'post-upgrade indicator',
        });
        expect(upgraded.count()).toBe(1);
      } finally {
        s.close();
      }
    } finally {
      await rm(upgradeDir, { recursive: true, force: true });
    }
  });

  it('is safe to reopen repeatedly without duplicating the migration', async () => {
    const reopenDir = await mkdtemp(path.join(tmpdir(), 'athoes-reopen-'));
    try {
      const dbPath = path.join(reopenDir, 'athoes.db');
      seedV3Database(dbPath);

      for (let i = 0; i < 3; i++) {
        const handle = openDatabase(dbPath);
        const rows = handle.prepare('SELECT COUNT(*) AS n FROM schema_migrations WHERE version = 4').get() as {
          n: number;
        };
        expect(rows.n).toBe(1);
        handle.close();
      }
    } finally {
      await rm(reopenDir, { recursive: true, force: true });
    }
  });

  it('keeps indicators across a full store close and reopen', async () => {
    intel.upsert({
      type: IndicatorType.DOMAIN,
      value: 'persistent.example',
      classification: IndicatorClassification.MALICIOUS,
      source: IndicatorSource.USER,
      reason: 'survives restart',
    });
    store!.close();

    const reopened = new Store(dir, watchDir);
    await reopened.load();
    store = reopened;

    const reopenedIntel = new ThreatIntel(reopened.getDatabaseHandle());
    expect(reopenedIntel.matchDomain('persistent.example')?.label).toBe('survives restart');
  });
});
