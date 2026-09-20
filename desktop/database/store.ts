import type { DatabaseSync } from 'node:sqlite';
import { readFile, rename, mkdir, access } from 'fs/promises';
import * as path from 'path';
import { openDatabase } from './migrations';
import type { ScanResult, QuarantineRecord, Verdict } from '../scanner/types';
import type { Confidence, RiskLevel } from '../risk/types';
import type { ScanReason } from '../scanner/types';

export interface AthoesSettings {
  protectionEnabled: boolean;
  realTimeProtectionEnabled: boolean;
  downloadProtectionEnabled: boolean;
  webProtectionEnabled: boolean;
  watchedFolder: string;
  startOnLogin: boolean;
  scanNotificationsEnabled: boolean;
}

// Shape of the pre-SQLite state.json file, kept only so a still-existing one
// can be imported once when a user upgrades into this version.
interface LegacyStoreShape {
  settings: AthoesSettings;
  scans: ScanResult[];
  quarantine: QuarantineRecord[];
}

const MAX_SCAN_HISTORY = 500;
const MAX_WEB_EVENT_HISTORY = 500;

/**
 * One recorded web-protection decision.
 *
 * Note what is NOT here: no full URL, no path, no query string, no fragment,
 * no page content, no referrer. Hostname and scheme are the minimum needed to
 * explain to the user why ATHOES warned them, and nothing more is kept.
 */
export interface WebEvent {
  id: string;
  occurredAt: string;
  hostname: string;
  scheme: string;
  riskLevel: RiskLevel;
  riskScore: number;
  confidence: Confidence;
  action: string;
  intelMatched: boolean;
  reasons: ScanReason[];
}

interface WebEventRow {
  id: string;
  occurredAt: string;
  hostname: string;
  scheme: string;
  riskLevel: string;
  riskScore: number;
  confidence: string;
  action: string;
  intelMatched: number;
  reasons: string;
}

function rowToWebEvent(row: WebEventRow): WebEvent {
  return {
    id: row.id,
    occurredAt: row.occurredAt,
    hostname: row.hostname,
    scheme: row.scheme,
    riskLevel: row.riskLevel as RiskLevel,
    riskScore: row.riskScore,
    confidence: row.confidence as Confidence,
    action: row.action,
    intelMatched: !!row.intelMatched,
    reasons: JSON.parse(row.reasons),
  };
}

function defaultSettings(watchedFolder: string): AthoesSettings {
  return {
    protectionEnabled: true,
    realTimeProtectionEnabled: true,
    downloadProtectionEnabled: true,
    webProtectionEnabled: true,
    watchedFolder,
    startOnLogin: false,
    scanNotificationsEnabled: true,
  };
}

function toInt(v: boolean): number {
  return v ? 1 : 0;
}

async function fileExists(p: string): Promise<boolean> {
  try {
    await access(p);
    return true;
  } catch {
    return false;
  }
}

interface SettingsRow {
  protectionEnabled: number;
  realTimeProtectionEnabled: number;
  downloadProtectionEnabled: number;
  webProtectionEnabled: number;
  watchedFolder: string;
  startOnLogin: number;
  scanNotificationsEnabled: number;
}

interface ScanRow {
  id: string;
  filePath: string;
  fileName: string;
  sizeBytes: number;
  sha256: string;
  verdict: string;
  reasons: string;
  scannedAt: string;
  quarantined: number;
  quarantinePath: string | null;
  riskLevel: string | null;
  riskScore: number | null;
  confidence: string | null;
}

interface QuarantineRow {
  id: string;
  scanId: string;
  originalPath: string;
  quarantinePath: string;
  fileName: string;
  sha256: string;
  verdict: string;
  reasons: string;
  quarantinedAt: string;
  restored: number;
}

function rowToSettings(row: SettingsRow): AthoesSettings {
  return {
    protectionEnabled: !!row.protectionEnabled,
    realTimeProtectionEnabled: !!row.realTimeProtectionEnabled,
    downloadProtectionEnabled: !!row.downloadProtectionEnabled,
    webProtectionEnabled: !!row.webProtectionEnabled,
    watchedFolder: row.watchedFolder,
    startOnLogin: !!row.startOnLogin,
    scanNotificationsEnabled: !!row.scanNotificationsEnabled,
  };
}

function rowToScanResult(row: ScanRow): ScanResult {
  return {
    id: row.id,
    filePath: row.filePath,
    fileName: row.fileName,
    sizeBytes: row.sizeBytes,
    sha256: row.sha256,
    verdict: row.verdict as Verdict,
    reasons: JSON.parse(row.reasons),
    scannedAt: row.scannedAt,
    quarantined: !!row.quarantined,
    quarantinePath: row.quarantinePath,
    riskLevel: (row.riskLevel as RiskLevel | null) ?? null,
    riskScore: row.riskScore ?? null,
    confidence: (row.confidence as Confidence | null) ?? null,
  };
}

function rowToQuarantineRecord(row: QuarantineRow): QuarantineRecord {
  return {
    id: row.id,
    scanId: row.scanId,
    originalPath: row.originalPath,
    quarantinePath: row.quarantinePath,
    fileName: row.fileName,
    sha256: row.sha256,
    verdict: row.verdict as Verdict,
    reasons: JSON.parse(row.reasons),
    quarantinedAt: row.quarantinedAt,
    restored: !!row.restored,
  };
}

export class Store {
  private db!: DatabaseSync;
  private readonly dbPath: string;
  private readonly legacyStatePath: string;

  constructor(
    dataDir: string,
    private readonly defaultWatchedFolder: string,
  ) {
    this.dbPath = path.join(dataDir, 'athoes.db');
    this.legacyStatePath = path.join(dataDir, 'state.json');
  }

  async load(): Promise<void> {
    await mkdir(path.dirname(this.dbPath), { recursive: true });
    const isNewDatabase = !(await fileExists(this.dbPath));
    this.db = openDatabase(this.dbPath);

    const hasSettings = this.db.prepare('SELECT 1 FROM settings WHERE id = 1').get();
    if (!hasSettings) {
      const legacy = isNewDatabase ? await this.readLegacyState() : null;
      await this.seedSettings(legacy?.settings ?? defaultSettings(this.defaultWatchedFolder));
      if (legacy) {
        this.importLegacyHistory(legacy);
        // Never delete the user's old scan history file — rename it aside as
        // a dated backup once its contents are safely imported into SQLite.
        await rename(this.legacyStatePath, `${this.legacyStatePath}.migrated-${Date.now()}`).catch(() => {});
      }
    }
  }

  private async readLegacyState(): Promise<LegacyStoreShape | null> {
    try {
      const raw = await readFile(this.legacyStatePath, 'utf8');
      const parsed = JSON.parse(raw);
      return {
        settings: { ...defaultSettings(this.defaultWatchedFolder), ...parsed.settings },
        scans: Array.isArray(parsed.scans) ? parsed.scans : [],
        quarantine: Array.isArray(parsed.quarantine) ? parsed.quarantine : [],
      };
    } catch {
      return null;
    }
  }

  private async seedSettings(settings: AthoesSettings): Promise<void> {
    this.db
      .prepare(
        `INSERT INTO settings (id, protectionEnabled, realTimeProtectionEnabled, downloadProtectionEnabled, webProtectionEnabled, watchedFolder, startOnLogin, scanNotificationsEnabled)
         VALUES (1, ?, ?, ?, ?, ?, ?, ?)`,
      )
      .run(
        toInt(settings.protectionEnabled),
        toInt(settings.realTimeProtectionEnabled),
        toInt(settings.downloadProtectionEnabled),
        toInt(settings.webProtectionEnabled),
        settings.watchedFolder,
        toInt(settings.startOnLogin),
        toInt(settings.scanNotificationsEnabled),
      );
  }

  private importLegacyHistory(legacy: LegacyStoreShape): void {
    // Legacy rows predate the Risk Engine, so riskLevel/riskScore/confidence
    // are intentionally left NULL rather than back-filled with a guess.
    const insertScan = this.db.prepare(
      `INSERT OR IGNORE INTO scans (id, filePath, fileName, sizeBytes, sha256, verdict, reasons, scannedAt, quarantined, quarantinePath)
       VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
    );
    for (const s of legacy.scans) {
      insertScan.run(
        s.id,
        s.filePath,
        s.fileName,
        s.sizeBytes,
        s.sha256,
        s.verdict,
        JSON.stringify(s.reasons ?? []),
        s.scannedAt,
        toInt(s.quarantined),
        s.quarantinePath,
      );
    }

    const insertQuarantine = this.db.prepare(
      `INSERT OR IGNORE INTO quarantine (id, scanId, originalPath, quarantinePath, fileName, sha256, verdict, reasons, quarantinedAt, restored)
       VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
    );
    for (const q of legacy.quarantine) {
      insertQuarantine.run(
        q.id,
        q.scanId,
        q.originalPath,
        q.quarantinePath,
        q.fileName,
        q.sha256,
        q.verdict,
        JSON.stringify(q.reasons ?? []),
        q.quarantinedAt,
        toInt(q.restored),
      );
    }
  }

  getSettings(): AthoesSettings {
    const row = this.db.prepare('SELECT * FROM settings WHERE id = 1').get() as unknown as SettingsRow;
    return rowToSettings(row);
  }

  updateSettings(partial: Partial<AthoesSettings>): AthoesSettings {
    const current = this.getSettings();
    const next = { ...current, ...partial };
    this.db
      .prepare(
        `UPDATE settings SET protectionEnabled = ?, realTimeProtectionEnabled = ?, downloadProtectionEnabled = ?, webProtectionEnabled = ?, watchedFolder = ?, startOnLogin = ?, scanNotificationsEnabled = ? WHERE id = 1`,
      )
      .run(
        toInt(next.protectionEnabled),
        toInt(next.realTimeProtectionEnabled),
        toInt(next.downloadProtectionEnabled),
        toInt(next.webProtectionEnabled),
        next.watchedFolder,
        toInt(next.startOnLogin),
        toInt(next.scanNotificationsEnabled),
      );
    return next;
  }

  getStatus() {
    const { filesScanned, threatsDetected, lastScan } = this.db
      .prepare(
        `SELECT COUNT(*) AS filesScanned,
                SUM(CASE WHEN verdict != 'clean' THEN 1 ELSE 0 END) AS threatsDetected,
                MAX(scannedAt) AS lastScan
         FROM scans`,
      )
      .get() as { filesScanned: number; threatsDetected: number | null; lastScan: string | null };

    const { quarantined } = this.db
      .prepare('SELECT COUNT(*) AS quarantined FROM quarantine WHERE restored = 0')
      .get() as { quarantined: number };

    return {
      ...this.getSettings(),
      filesScanned,
      threatsDetected: threatsDetected ?? 0,
      quarantined,
      lastScan,
    };
  }

  addScanResult(result: ScanResult): void {
    this.db
      .prepare(
        `INSERT INTO scans (id, filePath, fileName, sizeBytes, sha256, verdict, reasons, scannedAt, quarantined, quarantinePath, riskLevel, riskScore, confidence)
         VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
      )
      .run(
        result.id,
        result.filePath,
        result.fileName,
        result.sizeBytes,
        result.sha256,
        result.verdict,
        JSON.stringify(result.reasons),
        result.scannedAt,
        toInt(result.quarantined),
        result.quarantinePath,
        result.riskLevel,
        result.riskScore,
        result.confidence,
      );

    // Bound history growth the same way the old JSON store did.
    this.db
      .prepare(
        `DELETE FROM scans WHERE id NOT IN (SELECT id FROM scans ORDER BY scannedAt DESC LIMIT ?)`,
      )
      .run(MAX_SCAN_HISTORY);
  }

  getRecentActivity(limit = 50): ScanResult[] {
    const rows = this.db
      .prepare('SELECT * FROM scans ORDER BY scannedAt DESC LIMIT ?')
      .all(limit) as unknown as ScanRow[];
    return rows.map(rowToScanResult);
  }

  addQuarantineRecord(record: QuarantineRecord): void {
    this.db
      .prepare(
        `INSERT INTO quarantine (id, scanId, originalPath, quarantinePath, fileName, sha256, verdict, reasons, quarantinedAt, restored)
         VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
      )
      .run(
        record.id,
        record.scanId,
        record.originalPath,
        record.quarantinePath,
        record.fileName,
        record.sha256,
        record.verdict,
        JSON.stringify(record.reasons),
        record.quarantinedAt,
        toInt(record.restored),
      );
  }

  getQuarantineList(): QuarantineRecord[] {
    const rows = this.db
      .prepare('SELECT * FROM quarantine WHERE restored = 0 ORDER BY quarantinedAt DESC')
      .all() as unknown as QuarantineRow[];
    return rows.map(rowToQuarantineRecord);
  }

  getQuarantineRecord(id: string): QuarantineRecord | null {
    const row = this.db.prepare('SELECT * FROM quarantine WHERE id = ?').get(id) as unknown as
      | QuarantineRow
      | undefined;
    return row ? rowToQuarantineRecord(row) : null;
  }

  markRestored(id: string): void {
    this.db.prepare('UPDATE quarantine SET restored = 1 WHERE id = ?').run(id);
  }

  removeQuarantineRecord(id: string): void {
    this.db.prepare('DELETE FROM quarantine WHERE id = ?').run(id);
  }

  // ------------------------------------------------- web protection history

  /** Records one web-protection decision. Hostname and scheme only — see WebEvent. */
  addWebEvent(event: WebEvent): void {
    this.db
      .prepare(
        `INSERT INTO web_events (id, occurredAt, hostname, scheme, riskLevel, riskScore, confidence, action, intelMatched, reasons)
         VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
      )
      .run(
        event.id,
        event.occurredAt,
        event.hostname,
        event.scheme,
        event.riskLevel,
        event.riskScore,
        event.confidence,
        event.action,
        toInt(event.intelMatched),
        JSON.stringify(event.reasons),
      );

    // Bounded the same way scan history is.
    this.db
      .prepare(
        `DELETE FROM web_events WHERE id NOT IN (SELECT id FROM web_events ORDER BY occurredAt DESC LIMIT ?)`,
      )
      .run(MAX_WEB_EVENT_HISTORY);
  }

  getRecentWebEvents(limit = 50): WebEvent[] {
    const rows = this.db
      .prepare('SELECT * FROM web_events ORDER BY occurredAt DESC LIMIT ?')
      .all(limit) as unknown as WebEventRow[];
    return rows.map(rowToWebEvent);
  }

  /** Counts of web decisions, for the dashboard and the extension popup. */
  getWebStats(): { assessed: number; blocked: number; warned: number } {
    const row = this.db
      .prepare(
        `SELECT COUNT(*) AS assessed,
                SUM(CASE WHEN action = 'block' THEN 1 ELSE 0 END) AS blocked,
                SUM(CASE WHEN action IN ('warn', 'warn-strongly') THEN 1 ELSE 0 END) AS warned
         FROM web_events`,
      )
      .get() as { assessed: number; blocked: number | null; warned: number | null };
    return { assessed: row.assessed, blocked: row.blocked ?? 0, warned: row.warned ?? 0 };
  }

  /**
   * The underlying SQLite handle, so main-process subsystems (the Phase 4
   * threat-intelligence store) can share one connection and one migration
   * history instead of opening a second one.
   *
   * Main process only. The renderer never receives this — it reaches data
   * exclusively through the allowlisted IPC channels in preload.ts.
   */
  getDatabaseHandle(): DatabaseSync {
    return this.db;
  }

  /** Releases the underlying SQLite file handle — call on app quit and in test teardown. */
  close(): void {
    this.db.close();
  }
}
