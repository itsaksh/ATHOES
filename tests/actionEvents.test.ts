import { describe, it, expect, beforeEach, afterEach } from 'vitest';
import { mkdtemp, rm } from 'fs/promises';
import { tmpdir } from 'os';
import * as path from 'path';
import { DatabaseSync } from 'node:sqlite';
import { Store } from '../desktop/database/store';
import { openDatabase, ALL_SCHEMA_VERSIONS, LATEST_SCHEMA_VERSION } from '../desktop/database/migrations';
import { ActionEventType, ActionSubjectType } from '../desktop/incident/types';

let dir: string;
let store: Store | undefined;

beforeEach(async () => {
  dir = await mkdtemp(path.join(tmpdir(), 'athoes-actions-'));
});

afterEach(async () => {
  store?.close();
  store = undefined;
  await rm(dir, { recursive: true, force: true });
});

async function openStore(): Promise<Store> {
  const s = new Store(dir, dir);
  await s.load();
  store = s;
  return s;
}

/** A v5 database — what a user upgrading from Phase 6 actually has on disk. */
function seedV5Database(dbPath: string): void {
  const db = new DatabaseSync(dbPath);
  db.exec('PRAGMA journal_mode = WAL');
  db.exec(`
    CREATE TABLE schema_migrations (version INTEGER PRIMARY KEY, name TEXT NOT NULL, appliedAt TEXT NOT NULL);
    CREATE TABLE settings (
      id INTEGER PRIMARY KEY CHECK (id = 1), protectionEnabled INTEGER NOT NULL DEFAULT 1,
      realTimeProtectionEnabled INTEGER NOT NULL DEFAULT 1, downloadProtectionEnabled INTEGER NOT NULL DEFAULT 1,
      webProtectionEnabled INTEGER NOT NULL DEFAULT 1, watchedFolder TEXT NOT NULL,
      startOnLogin INTEGER NOT NULL DEFAULT 0, scanNotificationsEnabled INTEGER NOT NULL DEFAULT 1
    );
    CREATE TABLE scans (
      id TEXT PRIMARY KEY, filePath TEXT NOT NULL, fileName TEXT NOT NULL, sizeBytes INTEGER NOT NULL,
      sha256 TEXT NOT NULL, verdict TEXT NOT NULL, reasons TEXT NOT NULL, scannedAt TEXT NOT NULL,
      quarantined INTEGER NOT NULL, quarantinePath TEXT, riskLevel TEXT, riskScore INTEGER, confidence TEXT
    );
    CREATE TABLE quarantine (
      id TEXT PRIMARY KEY, scanId TEXT NOT NULL, originalPath TEXT NOT NULL, quarantinePath TEXT NOT NULL,
      fileName TEXT NOT NULL, sha256 TEXT NOT NULL, verdict TEXT NOT NULL, reasons TEXT NOT NULL,
      quarantinedAt TEXT NOT NULL, restored INTEGER NOT NULL DEFAULT 0
    );
    CREATE TABLE threat_indicators (
      id TEXT PRIMARY KEY, type TEXT NOT NULL, value TEXT NOT NULL, classification TEXT NOT NULL,
      source TEXT NOT NULL, reason TEXT NOT NULL, enabled INTEGER NOT NULL DEFAULT 1,
      createdAt TEXT NOT NULL, updatedAt TEXT NOT NULL
    );
    CREATE TABLE web_events (
      id TEXT PRIMARY KEY, occurredAt TEXT NOT NULL, hostname TEXT NOT NULL, scheme TEXT NOT NULL,
      riskLevel TEXT NOT NULL, riskScore INTEGER NOT NULL, confidence TEXT NOT NULL, action TEXT NOT NULL,
      intelMatched INTEGER NOT NULL DEFAULT 0, reasons TEXT NOT NULL
    );
  `);
  for (const [v, n] of [[1, 'initial'], [2, 'notif'], [3, 'risk'], [4, 'intel'], [5, 'web']] as [number, string][]) {
    db.prepare('INSERT INTO schema_migrations VALUES (?, ?, ?)').run(v, n, '2026-01-01T00:00:00.000Z');
  }
  db.prepare('INSERT INTO settings (id, watchedFolder) VALUES (1, ?)').run('C:/Downloads');
  db.prepare(
    `INSERT INTO scans (id, filePath, fileName, sizeBytes, sha256, verdict, reasons, scannedAt, quarantined, quarantinePath, riskLevel, riskScore, confidence)
     VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
  ).run('v5-scan', 'C:/D/old.exe', 'old.exe', 10, 'c'.repeat(64), 'malicious', '[]', '2026-01-02T00:00:00.000Z', 1, 'C:/q/v5.athquar', 'MALICIOUS', 100, 'HIGH');
  db.prepare(
    `INSERT INTO quarantine (id, scanId, originalPath, quarantinePath, fileName, sha256, verdict, reasons, quarantinedAt, restored)
     VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
  ).run('v5-q', 'v5-scan', 'C:/D/old.exe', 'C:/q/v5.athquar', 'old.exe', 'c'.repeat(64), 'malicious', '[]', '2026-01-02T00:00:00.000Z', 0);
  db.prepare(
    `INSERT INTO web_events (id, occurredAt, hostname, scheme, riskLevel, riskScore, confidence, action, intelMatched, reasons)
     VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
  ).run('v5-web', '2026-01-02T00:00:00.000Z', 'evil.example', 'https:', 'MALICIOUS', 100, 'HIGH', 'block', 1, '[]');
  db.close();
}

describe('migration v6', () => {
  it('creates action_events on a fresh database', async () => {
    const s = await openStore();
    expect(s.countActionEvents()).toBe(0);
    const cols = (s.getDatabaseHandle().prepare('PRAGMA table_info(action_events)').all() as { name: string }[]).map((c) => c.name);
    expect(cols).toEqual(['id', 'occurredAt', 'action', 'subjectType', 'subjectId', 'sha256', 'fileName', 'detail']);
  });

  it('upgrades a v5 database and preserves every existing row', async () => {
    seedV5Database(path.join(dir, 'athoes.db'));
    const s = await openStore();

    expect(s.queryActivity({})).toHaveLength(1);
    expect(s.getQuarantineList()).toHaveLength(1);
    expect(s.getRecentWebEvents(10)).toHaveLength(1);
    expect(s.getSettings().watchedFolder).toBe('C:/Downloads');
    // Phase 3 risk data survives untouched.
    expect(s.queryActivity({})[0].riskLevel).toBe('MALICIOUS');
    expect(s.countActionEvents()).toBe(0);
  });

  it('records migration 6 alongside the earlier ones', async () => {
    seedV5Database(path.join(dir, 'athoes.db'));
    const db = openDatabase(path.join(dir, 'athoes.db'));
    try {
      const versions = (db.prepare('SELECT version FROM schema_migrations ORDER BY version').all() as { version: number }[]).map((r) => r.version);
      expect(versions).toEqual(ALL_SCHEMA_VERSIONS);
      expect(versions).toContain(6);
      expect(LATEST_SCHEMA_VERSION).toBe(6);
    } finally {
      db.close();
    }
  });

  it('is idempotent across repeated opens', async () => {
    const dbPath = path.join(dir, 'athoes.db');
    seedV5Database(dbPath);
    for (let i = 0; i < 3; i++) {
      const db = openDatabase(dbPath);
      const { n } = db.prepare('SELECT COUNT(*) AS n FROM schema_migrations WHERE version = 6').get() as { n: number };
      expect(n).toBe(1);
      db.close();
    }
  });

  it('creates the relationship indexes', async () => {
    const s = await openStore();
    const idx = (s.getDatabaseHandle().prepare("SELECT name FROM sqlite_master WHERE type='index'").all() as { name: string }[]).map((i) => i.name);
    expect(idx).toContain('idx_scans_sha256');
    expect(idx).toContain('idx_quarantine_scanId');
    expect(idx).toContain('idx_action_events_subject');
    expect(idx).toContain('idx_action_events_sha256');
  });

  it('does NOT backfill history for actions taken before v6', async () => {
    seedV5Database(path.join(dir, 'athoes.db'));
    const s = await openStore();
    // A v5 database has a quarantined file but no action log. Nothing may be
    // invented for it.
    expect(s.countActionEvents()).toBe(0);
    expect(s.getActionEvents({ subjectId: 'v5-scan' })).toEqual([]);
  });
});

describe('action event log', () => {
  it('stores and returns an event', async () => {
    const s = await openStore();
    const created = s.addActionEvent({
      action: ActionEventType.QUARANTINE_RESTORED,
      subjectType: ActionSubjectType.QUARANTINE,
      subjectId: 'q1',
      sha256: 'a'.repeat(64),
      fileName: 'file.exe',
    });

    expect(created.id).toMatch(/^[0-9a-f-]{36}$/);
    const [fetched] = s.getActionEvents({ subjectId: 'q1' });
    expect(fetched.action).toBe(ActionEventType.QUARANTINE_RESTORED);
    expect(fetched.fileName).toBe('file.exe');
    expect(fetched.occurredAt).toBe(created.occurredAt);
  });

  it('finds events by sha256 even when the subject id differs', async () => {
    const s = await openStore();
    const hash = 'b'.repeat(64);
    s.addActionEvent({ action: ActionEventType.QUARANTINE_DELETED, subjectType: ActionSubjectType.QUARANTINE, subjectId: 'gone', sha256: hash, fileName: 'x.exe' });
    expect(s.getActionEvents({ sha256: hash })).toHaveLength(1);
    // Union, not intersection: a later scan of the same content still sees it.
    expect(s.getActionEvents({ subjectId: 'a-different-scan', sha256: hash })).toHaveLength(1);
  });

  it('round-trips a detail blob and survives a malformed one', async () => {
    const s = await openStore();
    s.addActionEvent({ action: ActionEventType.MANUAL_SCAN_REQUESTED, subjectType: ActionSubjectType.SCAN, subjectId: 's1', detail: { via: 'picker' } });
    expect(s.getActionEvents({ subjectId: 's1' })[0].detail).toEqual({ via: 'picker' });

    s.getDatabaseHandle().prepare('UPDATE action_events SET detail = ? WHERE subjectId = ?').run('{not json', 's1');
    expect(s.getActionEvents({ subjectId: 's1' })[0].detail).toBeNull();
  });

  it('is append-only — no code path updates or deletes except retention', async () => {
    const s = await openStore();
    const a = s.addActionEvent({ action: ActionEventType.QUARANTINE_RESTORED, subjectType: ActionSubjectType.QUARANTINE, subjectId: 'q1' });
    s.addActionEvent({ action: ActionEventType.QUARANTINE_DELETED, subjectType: ActionSubjectType.QUARANTINE, subjectId: 'q1' });

    const events = s.getActionEvents({ subjectId: 'q1' });
    expect(events).toHaveLength(2);
    // The first event is unchanged by the second.
    expect(events.find((e) => e.id === a.id)!.action).toBe(ActionEventType.QUARANTINE_RESTORED);
  });

  it('caps retention at 2000 rows, pruning oldest first', async () => {
    const s = await openStore();
    // 2005 events with strictly increasing timestamps.
    for (let i = 0; i < 2005; i++) {
      s.addActionEvent({
        action: ActionEventType.MANUAL_SCAN_REQUESTED,
        subjectType: ActionSubjectType.SCAN,
        subjectId: `s${i}`,
        occurredAt: new Date(Date.UTC(2026, 0, 1) + i * 1000).toISOString(),
      });
    }
    expect(s.countActionEvents()).toBe(2000);
    // The five oldest are gone; the newest survives.
    expect(s.getActionEvents({ subjectId: 's0' })).toEqual([]);
    expect(s.getActionEvents({ subjectId: 's4' })).toEqual([]);
    expect(s.getActionEvents({ subjectId: 's2004' })).toHaveLength(1);
  }, 30000);

  it('survives close and reopen', async () => {
    const s = await openStore();
    s.addActionEvent({ action: ActionEventType.QUARANTINE_DELETED, subjectType: ActionSubjectType.QUARANTINE, subjectId: 'persisted' });
    s.close();

    const reopened = new Store(dir, dir);
    await reopened.load();
    store = reopened;
    expect(reopened.getActionEvents({ subjectId: 'persisted' })).toHaveLength(1);
  });

  it('returns events newest first, deterministically', async () => {
    const s = await openStore();
    for (const [id, at] of [['a', '2026-01-01T00:00:01.000Z'], ['b', '2026-01-01T00:00:03.000Z'], ['c', '2026-01-01T00:00:02.000Z']]) {
      s.addActionEvent({ action: ActionEventType.MANUAL_SCAN_REQUESTED, subjectType: ActionSubjectType.SCAN, subjectId: id, occurredAt: at });
    }
    const order = s.getActionEvents({}).map((e) => e.subjectId);
    expect(order).toEqual(['b', 'c', 'a']);
  });
});
