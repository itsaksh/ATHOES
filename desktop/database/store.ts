import type { DatabaseSync } from 'node:sqlite';
import { readFile, rename, mkdir, access } from 'fs/promises';
import * as path from 'path';
import { openDatabase } from './migrations';
import type { ScanResult, QuarantineRecord, Verdict } from '../scanner/types';
import type { Confidence, RiskLevel, RiskAssessmentResult } from '../risk/types';
import type { ScanReason } from '../scanner/types';
import { assessRisk, verdictFromRiskLevel } from '../risk/engine';
import { randomUUID } from 'crypto';
import type {
  ActionEvent,
  ActionEventInput,
  ActionEventType,
  ActionSubjectType,
} from '../incident/types';
import { deriveQuarantineState, isCurrentlyQuarantined, type ActivityRow } from '../incident/state';

export interface AthoesSettings {
  protectionEnabled: boolean;
  realTimeProtectionEnabled: boolean;
  downloadProtectionEnabled: boolean;
  webProtectionEnabled: boolean;
  watchedFolder: string;
  startOnLogin: boolean;
  scanNotificationsEnabled: boolean;
}

/** Filter/sort options for the File Safety Center's activity query. */
export interface ActivityQueryOptions {
  limit?: number;
  riskLevel?: RiskLevel;
  quarantinedOnly?: boolean;
  search?: string;
  sort?: 'newest' | 'oldest' | 'risk';
}

// Shape of the pre-SQLite state.json file, kept only so a still-existing one
// can be imported once when a user upgrades into this version.
interface LegacyStoreShape {
  settings: AthoesSettings;
  scans: ScanResult[];
  quarantine: QuarantineRecord[];
}

const MAX_SCAN_HISTORY = 500;
/** Upper bound on a renderer-requested activity page, so one call can't ask for everything. */
const MAX_ACTIVITY_QUERY_LIMIT = 500;

/** Escapes SQL LIKE wildcards so a searched `%` or `_` is matched literally. */
function escapeLikePattern(value: string): string {
  return value.replace(/[\\%_]/g, (char) => `\\${char}`);
}

/**
 * Fills in risk fields for scan history written before Phase 3 existed.
 *
 * Those rows have NULL riskLevel/riskScore/confidence — migration v3 added the
 * columns without back-filling, deliberately, because inventing a score would
 * have been a lie. But they DO still carry the `reasons` the scanners produced
 * and the `verdict` derived from them, and the Risk Engine is pure: replaying
 * `assessRisk` over the same evidence yields the same assessment it would have
 * produced at the time. That is not a second scoring system and not an
 * inference — it is the one engine, re-run on persisted evidence, exactly as
 * the risk-detail view and the quarantine list already do.
 *
 * Two rules keep this honest:
 *
 *  1. A persisted assessment always wins. This only ever fills a NULL.
 *  2. The replay is only trusted when it AGREES with the verdict recorded at
 *     scan time. If a row says `malicious` but its evidence now replays to
 *     CLEAN — a truncated or partially-written row — the row is left
 *     unassessed rather than downgraded. Showing "Safe" for something recorded
 *     as a threat is the one failure mode worth refusing outright.
 */
export function withDerivedRisk(result: ScanResult): ScanResult {
  if (result.riskLevel !== null) return result;

  const replayed = assessRisk(result.reasons, result.fileName);
  if (verdictFromRiskLevel(replayed.riskLevel) !== result.verdict) return result;

  return {
    ...result,
    riskLevel: replayed.riskLevel,
    riskScore: replayed.score,
    confidence: replayed.confidence,
  };
}

const MAX_WEB_EVENT_HISTORY = 500;
/**
 * Several actions can attach to a single scan, so the action log is allowed
 * to grow further than scan history before it prunes.
 */
const MAX_ACTION_EVENT_HISTORY = 2000;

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

interface ActionEventRow {
  id: string;
  occurredAt: string;
  action: string;
  subjectType: string;
  subjectId: string;
  sha256: string | null;
  fileName: string | null;
  detail: string | null;
}

function rowToActionEvent(row: ActionEventRow): ActionEvent {
  let detail: Record<string, unknown> | null = null;
  if (row.detail) {
    try {
      detail = JSON.parse(row.detail);
    } catch {
      // A malformed detail blob must not break an investigation.
      detail = null;
    }
  }
  return {
    id: row.id,
    occurredAt: row.occurredAt,
    action: row.action as ActionEventType,
    subjectType: row.subjectType as ActionSubjectType,
    subjectId: row.subjectId,
    sha256: row.sha256,
    fileName: row.fileName,
    detail,
  };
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

  /** The raw insert, shared by addScanResult and the transactional recordScan. */
  private insertScanRow(result: ScanResult): void {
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
  }

  /** Bound history growth the same way the old JSON store did. */
  private pruneScanHistory(): void {
    this.db
      .prepare(
        `DELETE FROM scans WHERE id NOT IN (SELECT id FROM scans ORDER BY scannedAt DESC LIMIT ?)`,
      )
      .run(MAX_SCAN_HISTORY);
  }

  addScanResult(result: ScanResult): void {
    this.insertScanRow(result);
    this.pruneScanHistory();
  }

  getRecentActivity(limit = 50): ScanResult[] {
    const rows = this.db
      .prepare('SELECT * FROM scans ORDER BY scannedAt DESC LIMIT ?')
      .all(limit) as unknown as ScanRow[];
    return rows.map(rowToScanResult);
  }

  /** Single scan lookup by id, for the Safety Center's risk-detail view. */
  getScanResult(id: string): ScanResult | null {
    const row = this.db.prepare('SELECT * FROM scans WHERE id = ?').get(id) as unknown as ScanRow | undefined;
    return row ? withDerivedRisk(rowToScanResult(row)) : null;
  }

  /**
   * Filtered, searched, sorted view over scan history for the File Safety
   * Center. Additive alongside getRecentActivity — the simple dashboard list
   * keeps using that unchanged; this is the richer query the new UI needs.
   *
   * `search` matches a case-insensitive substring of the file name or a
   * substring of the sha256 hash. Nothing here ever touches file contents.
   */
  queryActivity(options: ActivityQueryOptions = {}): ActivityRow[] {
    const { riskLevel, quarantinedOnly, search, sort = 'newest' } = options;

    // These options arrive from the renderer, so treat them as untrusted.
    // Values are always bound as parameters (never interpolated), and the
    // ORDER BY below is chosen from a fixed set rather than built from input,
    // so the remaining job is just to keep a nonsense limit from turning into
    // an unbounded or negative query.
    const requestedLimit = Number(options.limit);
    const limit = Number.isFinite(requestedLimit)
      ? Math.min(Math.max(Math.trunc(requestedLimit), 1), MAX_ACTIVITY_QUERY_LIMIT)
      : 50;

    const clauses: string[] = [];
    const params: string[] = [];

    // Only predicates that read real columns go to SQL. Risk filtering, risk
    // sorting and quarantine filtering deliberately do NOT.
    //
    // For risk: pre-Phase-3 rows have NULL riskLevel/riskScore and the real
    // values are derived on read (see withDerivedRisk), so a SQL filter would
    // make those rows visible unfiltered but vanish the moment a risk filter
    // was applied.
    //
    // For quarantine: `scans.quarantined` is historical and stays 1 after a
    // restore or delete, so `WHERE quarantined = 1` answers "was ever
    // quarantined", not "is quarantined now". Current state comes from the
    // quarantine table via deriveQuarantineState, below.
    if (search && search.trim().length > 0) {
      // Escape LIKE's own wildcards so a search for "%" or "_" means those
      // literal characters rather than "match everything".
      clauses.push("(LOWER(fileName) LIKE ? ESCAPE '\\' OR LOWER(sha256) LIKE ? ESCAPE '\\')");
      const needle = `%${escapeLikePattern(search.trim().toLowerCase())}%`;
      params.push(needle, needle);
    }

    const where = clauses.length > 0 ? `WHERE ${clauses.join(' AND ')}` : '';
    const orderBy = sort === 'oldest' ? 'scannedAt ASC' : 'scannedAt DESC';

    // Scan history is capped at MAX_SCAN_HISTORY rows, so reading the matching
    // set and finishing the risk-aware work in JS is bounded and cheap.
    const rows = this.db
      .prepare(`SELECT * FROM scans ${where} ORDER BY ${orderBy} LIMIT ?`)
      .all(...params, MAX_SCAN_HISTORY) as unknown as ScanRow[];

    let results: ActivityRow[] = rows
      .map(rowToScanResult)
      .map(withDerivedRisk)
      .map((scan) => ({ ...scan, quarantineState: this.currentQuarantineState(scan) }));

    if (riskLevel) {
      results = results.filter((r) => r.riskLevel === riskLevel);
    }

    if (quarantinedOnly) {
      results = results.filter((r) => isCurrentlyQuarantined(r.quarantineState));
    }

    if (sort === 'risk') {
      // A row that could not be assessed sorts below every assessed one
      // rather than pretending to be zero-risk.
      results.sort(
        (a, b) => (b.riskScore ?? -1) - (a.riskScore ?? -1) || b.scannedAt.localeCompare(a.scannedAt),
      );
    }

    return results.slice(0, limit);
  }

  /**
   * Current quarantine state for one scan, via the single shared derivation.
   *
   * Uses subject-scoped actions only: an action recorded against a different
   * scan of identical content is evidence, not this record's history.
   */
  private currentQuarantineState(scan: ScanResult) {
    const quarantine = this.getQuarantineByScanId(scan.id);
    const actions = this.getActionEvents({ subjectId: scan.id });
    return deriveQuarantineState(scan, quarantine, actions).state;
  }

  /**
   * Writes the scan row and, when the file was quarantined, its quarantine
   * record as ONE database transaction.
   *
   * Previously these were two independent inserts. A failure between them
   * committed a scan row saying `quarantined = 1` with no quarantine record
   * behind it — an orphan that no later code path could repair, and that the
   * UI would report as a quarantined file forever.
   *
   * IMPORTANT: this makes the DATABASE writes atomic and nothing else. The
   * file has already been moved and neutralized on disk by the time this is
   * called, and that move is deliberately NOT rolled back on failure. Undoing
   * it would mean writing a known-malicious file back to the user's Downloads
   * folder to satisfy bookkeeping, which is the wrong trade every time. A
   * failure here leaves the threat safely neutralized in quarantine with its
   * record missing; the caller logs that, and Phase 7 already reports such a
   * state honestly rather than guessing.
   */
  recordScan(scan: ScanResult, quarantine: QuarantineRecord | null): void {
    this.db.exec('BEGIN');
    try {
      this.insertScanRow(scan);
      this.pruneScanHistory();
      if (quarantine) this.insertQuarantineRow(quarantine);
      this.db.exec('COMMIT');
    } catch (err) {
      this.db.exec('ROLLBACK');
      throw err;
    }
  }

  /** The raw insert, shared by addQuarantineRecord and the transactional recordScan. */
  private insertQuarantineRow(record: QuarantineRecord): void {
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

  addQuarantineRecord(record: QuarantineRecord): void {
    this.insertQuarantineRow(record);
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

  /**
   * The quarantine list enriched with each item's full Risk Engine
   * breakdown (level, score, confidence, evidence, sources). Nothing new is
   * stored to produce this — `risk` is recomputed on read by replaying the
   * same deterministic `assessRisk` the Downloads watcher already called at
   * scan time, against the reasons and file name already persisted on the
   * record. This is the Safety Center's only source for quarantine risk
   * detail; the underlying `quarantine` table is unchanged.
   */
  getQuarantineListWithRisk(): (QuarantineRecord & { risk: RiskAssessmentResult })[] {
    return this.getQuarantineList().map((record) => ({
      ...record,
      risk: assessRisk(record.reasons, record.fileName),
    }));
  }

  /**
   * The quarantine record produced by a scan.
   *
   * Looked up by scanId rather than assuming the watcher's id-reuse, so this
   * keeps working if that ever changes. Includes restored records, which the
   * user-facing list hides but an investigation must still be able to see.
   */
  getQuarantineByScanId(scanId: string): QuarantineRecord | null {
    const row = this.db
      .prepare('SELECT * FROM quarantine WHERE scanId = ? ORDER BY quarantinedAt DESC LIMIT 1')
      .get(scanId) as unknown as QuarantineRow | undefined;
    return row ? rowToQuarantineRecord(row) : null;
  }

  /** Single web event by id, for web incident investigation. */
  getWebEvent(id: string): WebEvent | null {
    const row = this.db.prepare('SELECT * FROM web_events WHERE id = ?').get(id) as unknown as
      | WebEventRow
      | undefined;
    return row ? rowToWebEvent(row) : null;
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

  // ------------------------------------------------------ action event log

  /**
   * Appends one action to the log.
   *
   * Append-only by design: nothing in ATHOES updates or deletes a row here
   * except the retention prune below. That is what makes it usable as an
   * audit trail — history cannot be quietly rewritten.
   *
   * It records only what the application DID. No risk level, no score, no
   * confidence: risk remains owned entirely by the Risk Engine.
   */
  addActionEvent(input: ActionEventInput): ActionEvent {
    const event: ActionEvent = {
      id: randomUUID(),
      occurredAt: input.occurredAt ?? new Date().toISOString(),
      action: input.action,
      subjectType: input.subjectType,
      subjectId: input.subjectId,
      sha256: input.sha256 ?? null,
      fileName: input.fileName ?? null,
      detail: input.detail ?? null,
    };

    this.db
      .prepare(
        `INSERT INTO action_events (id, occurredAt, action, subjectType, subjectId, sha256, fileName, detail)
         VALUES (?, ?, ?, ?, ?, ?, ?, ?)`,
      )
      .run(
        event.id,
        event.occurredAt,
        event.action,
        event.subjectType,
        event.subjectId,
        event.sha256,
        event.fileName,
        event.detail === null ? null : JSON.stringify(event.detail),
      );

    this.db
      .prepare(
        `DELETE FROM action_events WHERE id NOT IN (SELECT id FROM action_events ORDER BY occurredAt DESC LIMIT ?)`,
      )
      .run(MAX_ACTION_EVENT_HISTORY);

    return event;
  }

  /**
   * Action events for a subject, and optionally for the same file content.
   *
   * The sha256 arm matters because `scans` is pruned: an action recorded
   * against a scan that has since aged out is still meaningful evidence
   * about that file.
   */
  getActionEvents(options: { subjectId?: string; sha256?: string; limit?: number } = {}): ActionEvent[] {
    const clauses: string[] = [];
    const params: string[] = [];

    if (options.subjectId) {
      clauses.push('subjectId = ?');
      params.push(options.subjectId);
    }
    if (options.sha256) {
      clauses.push('sha256 = ?');
      params.push(options.sha256.toLowerCase());
    }

    // Either identifier is sufficient on its own — this is a union, not an
    // intersection, so an action logged before a rescan still surfaces.
    const where = clauses.length > 0 ? `WHERE ${clauses.join(' OR ')}` : '';
    const limit = Math.min(Math.max(Math.trunc(Number(options.limit) || 200), 1), MAX_ACTION_EVENT_HISTORY);

    const rows = this.db
      .prepare(`SELECT * FROM action_events ${where} ORDER BY occurredAt DESC, id ASC LIMIT ?`)
      .all(...params, limit) as unknown as ActionEventRow[];
    return rows.map(rowToActionEvent);
  }

  /** Total rows in the action log, including pruned-eligible ones. */
  countActionEvents(): number {
    const { n } = this.db.prepare('SELECT COUNT(*) AS n FROM action_events').get() as { n: number };
    return n;
  }

  /**
   * Everything the analytics layer needs, in THREE queries.
   *
   * Analytics has to derive per-scan risk and per-scan quarantine state, and
   * both derivations need data from other tables. Walking them row by row —
   * as queryActivity does — would be two extra queries per scan. Here the
   * related rows are fetched once and handed to the caller to index in
   * memory, so the query count stays constant no matter how many scans there
   * are.
   *
   * Read-only, and bounded by the same retention caps the writers enforce:
   * scans 500, action events 2000. Quarantine is not capped but only grows on
   * a real detection.
   *
   * `withDerivedRisk` is applied here so analytics sees exactly the risk
   * values the Safety Center shows — including a NULL that the derivation
   * deliberately refused to fill.
   */
  getAnalyticsSource(): {
    scans: ScanResult[];
    quarantine: QuarantineRecord[];
    actions: ActionEvent[];
    webEvents: WebEvent[];
    indicatorCount: number;
  } {
    const scanRows = this.db
      .prepare('SELECT * FROM scans ORDER BY scannedAt DESC LIMIT ?')
      .all(MAX_SCAN_HISTORY) as unknown as ScanRow[];
    const quarantineRows = this.db
      .prepare('SELECT * FROM quarantine ORDER BY quarantinedAt DESC')
      .all() as unknown as QuarantineRow[];
    const actionRows = this.db
      .prepare('SELECT * FROM action_events ORDER BY occurredAt DESC LIMIT ?')
      .all(MAX_ACTION_EVENT_HISTORY) as unknown as ActionEventRow[];
    const webRows = this.db
      .prepare('SELECT * FROM web_events ORDER BY occurredAt DESC LIMIT ?')
      .all(MAX_WEB_EVENT_HISTORY) as unknown as WebEventRow[];
    const { n } = this.db
      .prepare('SELECT COUNT(*) AS n FROM threat_indicators WHERE enabled = 1')
      .get() as { n: number };

    return {
      scans: scanRows.map(rowToScanResult).map(withDerivedRisk),
      quarantine: quarantineRows.map(rowToQuarantineRecord),
      actions: actionRows.map(rowToActionEvent),
      webEvents: webRows.map(rowToWebEvent),
      indicatorCount: n,
    };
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
