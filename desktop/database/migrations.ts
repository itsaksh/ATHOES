import { DatabaseSync } from 'node:sqlite';

interface Migration {
  version: number;
  name: string;
  up: (db: DatabaseSync) => void;
}

// Each migration is additive-only (CREATE TABLE / CREATE INDEX). Never edit a
// migration once it has shipped — add a new one instead, so upgrading users'
// existing databases apply forward in order without ever being dropped/recreated.
const MIGRATIONS: Migration[] = [
  {
    version: 1,
    name: 'initial schema (settings, scans, quarantine)',
    up(db) {
      db.exec(`
        CREATE TABLE IF NOT EXISTS settings (
          id INTEGER PRIMARY KEY CHECK (id = 1),
          protectionEnabled INTEGER NOT NULL DEFAULT 1,
          realTimeProtectionEnabled INTEGER NOT NULL DEFAULT 1,
          downloadProtectionEnabled INTEGER NOT NULL DEFAULT 1,
          webProtectionEnabled INTEGER NOT NULL DEFAULT 1,
          watchedFolder TEXT NOT NULL,
          startOnLogin INTEGER NOT NULL DEFAULT 0
        );

        CREATE TABLE IF NOT EXISTS scans (
          id TEXT PRIMARY KEY,
          filePath TEXT NOT NULL,
          fileName TEXT NOT NULL,
          sizeBytes INTEGER NOT NULL,
          sha256 TEXT NOT NULL,
          verdict TEXT NOT NULL,
          reasons TEXT NOT NULL,
          scannedAt TEXT NOT NULL,
          quarantined INTEGER NOT NULL,
          quarantinePath TEXT
        );
        CREATE INDEX IF NOT EXISTS idx_scans_scannedAt ON scans(scannedAt DESC);

        CREATE TABLE IF NOT EXISTS quarantine (
          id TEXT PRIMARY KEY,
          scanId TEXT NOT NULL,
          originalPath TEXT NOT NULL,
          quarantinePath TEXT NOT NULL,
          fileName TEXT NOT NULL,
          sha256 TEXT NOT NULL,
          verdict TEXT NOT NULL,
          reasons TEXT NOT NULL,
          quarantinedAt TEXT NOT NULL,
          restored INTEGER NOT NULL DEFAULT 0
        );
        CREATE INDEX IF NOT EXISTS idx_quarantine_restored ON quarantine(restored);
        CREATE INDEX IF NOT EXISTS idx_quarantine_quarantinedAt ON quarantine(quarantinedAt DESC);
      `);
    },
  },
  {
    version: 2,
    name: 'add scanNotificationsEnabled setting',
    up(db) {
      db.exec(`ALTER TABLE settings ADD COLUMN scanNotificationsEnabled INTEGER NOT NULL DEFAULT 1`);
    },
  },
  {
    version: 3,
    name: 'add Phase 3 risk engine columns to scans',
    up(db) {
      // Nullable on purpose: scan history recorded before Phase 3 has no risk
      // assessment, and inventing a level/score for those rows would be a lie.
      // A null here means "scanned before the Risk Engine existed".
      db.exec(`ALTER TABLE scans ADD COLUMN riskLevel TEXT`);
      db.exec(`ALTER TABLE scans ADD COLUMN riskScore INTEGER`);
      db.exec(`ALTER TABLE scans ADD COLUMN confidence TEXT`);
      db.exec(`CREATE INDEX IF NOT EXISTS idx_scans_riskLevel ON scans(riskLevel)`);
    },
  },
  {
    version: 4,
    name: 'add Phase 4 local threat-intelligence indicators',
    up(db) {
      // Purely additive: a new table alongside settings/scans/quarantine.
      // Nothing existing is read, rewritten or dropped.
      db.exec(`
        CREATE TABLE IF NOT EXISTS threat_indicators (
          id TEXT PRIMARY KEY,
          type TEXT NOT NULL,
          value TEXT NOT NULL,
          classification TEXT NOT NULL,
          source TEXT NOT NULL,
          reason TEXT NOT NULL,
          enabled INTEGER NOT NULL DEFAULT 1,
          createdAt TEXT NOT NULL,
          updatedAt TEXT NOT NULL
        );

        -- The lookup path. Every hash and domain query is an indexed point
        -- lookup on (type, value); nothing ever scans the table.
        CREATE UNIQUE INDEX IF NOT EXISTS idx_threat_indicators_type_value
          ON threat_indicators(type, value);
        CREATE INDEX IF NOT EXISTS idx_threat_indicators_enabled
          ON threat_indicators(type, enabled);
      `);
    },
  },
  {
    version: 5,
    name: 'add Phase 5 web protection event history',
    up(db) {
      // Additive. Deliberately stores HOSTNAME AND SCHEME ONLY — never the
      // path, query string or fragment, which routinely carry session tokens,
      // search terms and other things a security tool has no business
      // retaining. This is a protection log, not browsing history.
      db.exec(`
        CREATE TABLE IF NOT EXISTS web_events (
          id TEXT PRIMARY KEY,
          occurredAt TEXT NOT NULL,
          hostname TEXT NOT NULL,
          scheme TEXT NOT NULL,
          riskLevel TEXT NOT NULL,
          riskScore INTEGER NOT NULL,
          confidence TEXT NOT NULL,
          action TEXT NOT NULL,
          intelMatched INTEGER NOT NULL DEFAULT 0,
          reasons TEXT NOT NULL
        );
        CREATE INDEX IF NOT EXISTS idx_web_events_occurredAt ON web_events(occurredAt DESC);
        CREATE INDEX IF NOT EXISTS idx_web_events_hostname ON web_events(hostname);
      `);
    },
  },
  {
    version: 6,
    name: 'add Phase 6 action event log and incident relationship indexes',
    up(db) {
      // An append-only record of what ATHOES DID — never of how risky
      // something is. Risk stays owned entirely by the Risk Engine.
      //
      // It exists because two lifecycle facts were previously unrecoverable:
      // a permanent delete removed the quarantine row outright, and a restore
      // set a flag with no timestamp. Neither could appear on a timeline, and
      // after a delete the scan row still claimed the file was quarantined.
      //
      // sha256 and fileName are denormalised on purpose: `scans` is pruned at
      // 500 rows while this log is not, so an event must stay meaningful
      // after the row it refers to is gone. That is also why there are no
      // foreign keys — a real FK would either block pruning or cascade-delete
      // audit history, and a dangling subjectId is a normal, expected state.
      db.exec(`
        CREATE TABLE IF NOT EXISTS action_events (
          id TEXT PRIMARY KEY,
          occurredAt TEXT NOT NULL,
          action TEXT NOT NULL,
          subjectType TEXT NOT NULL,
          subjectId TEXT NOT NULL,
          sha256 TEXT,
          fileName TEXT,
          detail TEXT
        );
        CREATE INDEX IF NOT EXISTS idx_action_events_occurredAt ON action_events(occurredAt DESC);
        CREATE INDEX IF NOT EXISTS idx_action_events_subject ON action_events(subjectType, subjectId);
        CREATE INDEX IF NOT EXISTS idx_action_events_sha256 ON action_events(sha256);

        -- Relationship lookups for incident investigation. Both were full
        -- table scans before; bounded at 500 rows that was survivable, but
        -- they are the only scans left on the investigation hot path.
        CREATE INDEX IF NOT EXISTS idx_scans_sha256 ON scans(sha256);
        CREATE INDEX IF NOT EXISTS idx_quarantine_scanId ON quarantine(scanId);
      `);
    },
  },
];

/**
 * Highest migration version this build ships. Exported so tests can assert
 * "the schema is fully migrated" without hard-coding a number that has to be
 * bumped by hand every phase.
 */
export const LATEST_SCHEMA_VERSION = MIGRATIONS.reduce((max, m) => Math.max(max, m.version), 0);

/** Every migration version this build ships, ascending. */
export const ALL_SCHEMA_VERSIONS = MIGRATIONS.map((m) => m.version).sort((a, b) => a - b);

function runMigrations(db: DatabaseSync): void {
  db.exec(
    `CREATE TABLE IF NOT EXISTS schema_migrations (
      version INTEGER PRIMARY KEY,
      name TEXT NOT NULL,
      appliedAt TEXT NOT NULL
    )`,
  );

  const applied = new Set(
    (db.prepare('SELECT version FROM schema_migrations').all() as { version: number }[]).map((r) => r.version),
  );

  const recordMigration = db.prepare('INSERT INTO schema_migrations (version, name, appliedAt) VALUES (?, ?, ?)');

  for (const migration of MIGRATIONS.sort((a, b) => a.version - b.version)) {
    if (applied.has(migration.version)) continue;
    db.exec('BEGIN');
    try {
      migration.up(db);
      recordMigration.run(migration.version, migration.name, new Date().toISOString());
      db.exec('COMMIT');
    } catch (err) {
      db.exec('ROLLBACK');
      throw err;
    }
  }
}

export function openDatabase(dbPath: string): DatabaseSync {
  const db = new DatabaseSync(dbPath);
  // WAL tolerates the app being killed mid-write far better than the default
  // rollback journal, and lets a read (e.g. the renderer's poll) proceed
  // without blocking on a concurrent write.
  db.exec('PRAGMA journal_mode = WAL');
  db.exec('PRAGMA foreign_keys = ON');
  runMigrations(db);
  return db;
}
