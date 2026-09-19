import { describe, it, expect, beforeEach, afterEach } from 'vitest';
import { mkdtemp, rm } from 'fs/promises';
import { tmpdir } from 'os';
import * as path from 'path';
import { DatabaseSync } from 'node:sqlite';
import { Store } from '../desktop/database/store';
import { openDatabase, ALL_SCHEMA_VERSIONS, LATEST_SCHEMA_VERSION } from '../desktop/database/migrations';
import { Confidence, RiskLevel } from '../desktop/risk/types';
import type { ScanResult } from '../desktop/scanner/types';

let dir: string;
let store: Store | undefined;

beforeEach(async () => {
  dir = await mkdtemp(path.join(tmpdir(), 'athoes-riskdb-'));
});

afterEach(async () => {
  store?.close();
  store = undefined;
  await rm(dir, { recursive: true, force: true });
});

function makeScan(overrides: Partial<ScanResult> = {}): ScanResult {
  return {
    id: 'scan-1',
    filePath: path.join(dir, 'sample.exe'),
    fileName: 'sample.exe',
    sizeBytes: 42,
    sha256: 'a'.repeat(64),
    verdict: 'suspicious',
    reasons: [{ code: 'executable-extension', message: 'runs code directly', severity: 'warning' }],
    scannedAt: new Date().toISOString(),
    quarantined: false,
    quarantinePath: null,
    riskLevel: RiskLevel.SUSPICIOUS,
    riskScore: 20,
    confidence: Confidence.LOW,
    ...overrides,
  };
}

describe('risk fields in the scan store', () => {
  it('round-trips riskLevel, riskScore and confidence through SQLite', async () => {
    store = new Store(dir, dir);
    await store.load();
    store.addScanResult(makeScan());

    const [row] = store.getRecentActivity(10);
    expect(row.riskLevel).toBe(RiskLevel.SUSPICIOUS);
    expect(row.riskScore).toBe(20);
    expect(row.confidence).toBe(Confidence.LOW);
    // Existing fields are untouched.
    expect(row.verdict).toBe('suspicious');
    expect(row.reasons).toHaveLength(1);
    expect(row.reasons[0].code).toBe('executable-extension');
  });

  it('stores a MALICIOUS assessment alongside the legacy verdict', async () => {
    store = new Store(dir, dir);
    await store.load();
    store.addScanResult(
      makeScan({
        id: 'scan-2',
        verdict: 'malicious',
        riskLevel: RiskLevel.MALICIOUS,
        riskScore: 100,
        confidence: Confidence.HIGH,
      }),
    );

    const [row] = store.getRecentActivity(10);
    expect(row.verdict).toBe('malicious');
    expect(row.riskLevel).toBe(RiskLevel.MALICIOUS);
    expect(row.riskScore).toBe(100);
    expect(row.confidence).toBe(Confidence.HIGH);
  });
});

describe('migration v3', () => {
  /**
   * Builds a database at schema v2 — the state a user upgrading into Phase 3
   * actually has on disk — with a row of real scan history in it.
   */
  function seedV2Database(dbPath: string): void {
    const db = new DatabaseSync(dbPath);
    db.exec('PRAGMA journal_mode = WAL');
    db.exec(`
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
        quarantinePath TEXT
      );
      CREATE TABLE quarantine (
        id TEXT PRIMARY KEY, scanId TEXT NOT NULL, originalPath TEXT NOT NULL,
        quarantinePath TEXT NOT NULL, fileName TEXT NOT NULL, sha256 TEXT NOT NULL,
        verdict TEXT NOT NULL, reasons TEXT NOT NULL, quarantinedAt TEXT NOT NULL,
        restored INTEGER NOT NULL DEFAULT 0
      );
    `);
    db.prepare('INSERT INTO schema_migrations VALUES (?, ?, ?)').run(1, 'initial schema', '2026-01-01T00:00:00.000Z');
    db.prepare('INSERT INTO schema_migrations VALUES (?, ?, ?)').run(2, 'notifications', '2026-01-01T00:00:00.000Z');
    db.prepare('INSERT INTO settings (id, watchedFolder) VALUES (1, ?)').run('C:/Downloads');
    db.prepare(
      `INSERT INTO scans (id, filePath, fileName, sizeBytes, sha256, verdict, reasons, scannedAt, quarantined, quarantinePath)
       VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
    ).run(
      'legacy-1',
      'C:/Downloads/old.exe',
      'old.exe',
      99,
      'b'.repeat(64),
      'malicious',
      JSON.stringify([{ code: 'known-malicious-hash', message: 'known threat', severity: 'critical' }]),
      '2026-01-02T00:00:00.000Z',
      1,
      'C:/quarantine/legacy-1.athquar',
    );
    db.close();
  }

  it('upgrades a v2 database in place without losing existing scan history', async () => {
    const dbPath = path.join(dir, 'athoes.db');
    seedV2Database(dbPath);

    store = new Store(dir, 'C:/Downloads');
    await store.load();

    const activity = store.getRecentActivity(10);
    expect(activity).toHaveLength(1);
    expect(activity[0].id).toBe('legacy-1');
    expect(activity[0].verdict).toBe('malicious');
    expect(activity[0].fileName).toBe('old.exe');
    expect(activity[0].reasons[0].code).toBe('known-malicious-hash');
  });

  it('leaves pre-Phase-3 rows with null risk fields rather than inventing a score', async () => {
    const dbPath = path.join(dir, 'athoes.db');
    seedV2Database(dbPath);

    store = new Store(dir, 'C:/Downloads');
    await store.load();

    const [legacyRow] = store.getRecentActivity(10);
    expect(legacyRow.riskLevel).toBeNull();
    expect(legacyRow.riskScore).toBeNull();
    expect(legacyRow.confidence).toBeNull();
  });

  it('records the new migration and preserves the earlier ones', async () => {
    const dbPath = path.join(dir, 'athoes.db');
    seedV2Database(dbPath);

    const db = openDatabase(dbPath);
    try {
      const versions = (db.prepare('SELECT version FROM schema_migrations ORDER BY version').all() as {
        version: number;
      }[]).map((r) => r.version);
      // Derived, not literal: adding a migration in a later phase should not
      // break this test, only a missing or out-of-order one should.
      expect(versions).toEqual(ALL_SCHEMA_VERSIONS);
      expect(versions).toContain(3); // the Phase 3 risk columns specifically
    } finally {
      db.close();
    }
  });

  it('is idempotent — re-opening an already-migrated database is a no-op', async () => {
    const dbPath = path.join(dir, 'athoes.db');
    seedV2Database(dbPath);

    const first = openDatabase(dbPath);
    first.close();
    const second = openDatabase(dbPath);
    try {
      const versions = (second.prepare('SELECT version FROM schema_migrations').all() as { version: number }[]).length;
      expect(versions).toBe(LATEST_SCHEMA_VERSION);
      const rows = second.prepare('SELECT COUNT(*) AS n FROM scans').get() as { n: number };
      expect(rows.n).toBe(1);
    } finally {
      second.close();
    }
  });

  it('accepts new risk-bearing scans into a freshly migrated database', async () => {
    const dbPath = path.join(dir, 'athoes.db');
    seedV2Database(dbPath);

    store = new Store(dir, 'C:/Downloads');
    await store.load();
    store.addScanResult(makeScan({ id: 'new-1' }));

    const activity = store.getRecentActivity(10);
    expect(activity).toHaveLength(2);
    const fresh = activity.find((a) => a.id === 'new-1');
    expect(fresh?.riskLevel).toBe(RiskLevel.SUSPICIOUS);
    const legacy = activity.find((a) => a.id === 'legacy-1');
    expect(legacy?.riskLevel).toBeNull();
  });
});
