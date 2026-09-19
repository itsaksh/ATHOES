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
];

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
