import type { DatabaseSync } from 'node:sqlite';
import {
  IndicatorClassification,
  IndicatorType,
  type IndicatorMatch,
  type ThreatIndicator,
  type ThreatIndicatorInput,
  type ThreatIntelSource,
} from './types';
import { domainLookupCandidates, indicatorId, normalizeDomain, normalizeSha256 } from './normalize';

interface IndicatorRow {
  id: string;
  type: string;
  value: string;
  classification: string;
  source: string;
  reason: string;
  enabled: number;
  createdAt: string;
  updatedAt: string;
}

function rowToIndicator(row: IndicatorRow): ThreatIndicator {
  return {
    id: row.id,
    type: row.type as IndicatorType,
    value: row.value,
    classification: row.classification as IndicatorClassification,
    source: row.source as ThreatIndicator['source'],
    reason: row.reason,
    enabled: !!row.enabled,
    createdAt: row.createdAt,
    updatedAt: row.updatedAt,
  };
}

/**
 * The local threat-intelligence store.
 *
 * Backed by the same SQLite database as the rest of ATHOES, through the same
 * `node:sqlite` handle — no new native dependency, no second database file.
 *
 * Every lookup is an indexed point query on `(type, value)`. Nothing scans
 * the table and nothing loads the indicator set into memory, so the design
 * still holds if the seed list is replaced by a much larger local set later.
 *
 * It satisfies ThreatIntelSource, which is the only surface the scanners and
 * the API depend on.
 */
export class ThreatIntel implements ThreatIntelSource {
  constructor(private readonly db: DatabaseSync) {}

  // -------------------------------------------------------------- writes

  /**
   * Inserts or updates one indicator. Returns false when the value fails
   * normalization — a malformed indicator is rejected rather than stored in a
   * form that could never be matched.
   *
   * Upsert is keyed on the deterministic id, so importing the same indicator
   * repeatedly is idempotent and can never create a duplicate that would be
   * counted twice during scoring.
   */
  upsert(input: ThreatIndicatorInput): boolean {
    const value = this.normalizeFor(input.type, input.value);
    if (!value) return false;

    const now = new Date().toISOString();
    const id = indicatorId(input.type, value);

    this.db
      .prepare(
        `INSERT INTO threat_indicators (id, type, value, classification, source, reason, enabled, createdAt, updatedAt)
         VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
         ON CONFLICT(id) DO UPDATE SET
           classification = excluded.classification,
           source         = excluded.source,
           reason         = excluded.reason,
           enabled        = excluded.enabled,
           updatedAt      = excluded.updatedAt`,
      )
      .run(
        id,
        input.type,
        value,
        input.classification,
        input.source,
        input.reason,
        input.enabled === false ? 0 : 1,
        now,
        now,
      );

    return true;
  }

  /** Bulk insert that skips indicators already present. Returns how many were added. */
  insertMissing(inputs: readonly ThreatIndicatorInput[]): number {
    const statement = this.db.prepare(
      `INSERT OR IGNORE INTO threat_indicators (id, type, value, classification, source, reason, enabled, createdAt, updatedAt)
       VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)`,
    );

    let added = 0;
    const now = new Date().toISOString();
    for (const input of inputs) {
      const value = this.normalizeFor(input.type, input.value);
      if (!value) continue;
      const result = statement.run(
        indicatorId(input.type, value),
        input.type,
        value,
        input.classification,
        input.source,
        input.reason,
        input.enabled === false ? 0 : 1,
        now,
        now,
      );
      if (Number(result.changes) > 0) added++;
    }
    return added;
  }

  /** Removes an indicator. Returns false if the value was malformed or absent. */
  remove(type: IndicatorType, value: string): boolean {
    const normalized = this.normalizeFor(type, value);
    if (!normalized) return false;
    const result = this.db
      .prepare('DELETE FROM threat_indicators WHERE id = ?')
      .run(indicatorId(type, normalized));
    return Number(result.changes) > 0;
  }

  private normalizeFor(type: IndicatorType, value: string): string | null {
    return type === IndicatorType.SHA256 ? normalizeSha256(value) : normalizeDomain(value);
  }

  // ------------------------------------------------------------- lookups

  /**
   * Exact hash lookup. An unknown hash returns null — it is not evidence of
   * anything, and must never raise a file's risk on its own.
   */
  lookupHash(sha256: string): IndicatorMatch | null {
    const normalized = normalizeSha256(sha256);
    if (!normalized) return null;

    const row = this.db
      .prepare('SELECT * FROM threat_indicators WHERE type = ? AND value = ? AND enabled = 1')
      .get(IndicatorType.SHA256, normalized) as unknown as IndicatorRow | undefined;

    return row ? { indicator: rowToIndicator(row), matchedValue: normalized } : null;
  }

  /**
   * Domain lookup including parent domains, so an indicator for
   * `evil.example` also matches `login.evil.example`.
   *
   * Walks from most specific to least, stopping at the first hit, so the most
   * precise indicator wins. Bounded by the hostname's label count — a few
   * indexed queries, never a table scan.
   */
  lookupDomain(hostname: string): IndicatorMatch | null {
    const candidates = domainLookupCandidates(hostname);
    if (candidates.length === 0) return null;

    const statement = this.db.prepare(
      'SELECT * FROM threat_indicators WHERE type = ? AND value = ? AND enabled = 1',
    );

    for (const candidate of candidates) {
      const row = statement.get(IndicatorType.DOMAIN, candidate) as unknown as IndicatorRow | undefined;
      if (row) return { indicator: rowToIndicator(row), matchedValue: candidate };
    }
    return null;
  }

  // ------------------------------------------- ThreatIntelSource compatibility

  /**
   * The three methods below keep the exact shape the Phase 2/3 scanners and
   * the localhost API already consume, so swapping the JSON blocklist for
   * this database required no change to their logic.
   */

  hashLabel(sha256: string): string | null {
    return this.lookupHash(sha256)?.indicator.reason ?? null;
  }

  matchDomain(hostname: string): { domain: string; label: string } | null {
    const match = this.lookupDomain(hostname);
    return match ? { domain: match.matchedValue, label: match.indicator.reason } : null;
  }

  listDomains(): { domain: string; label: string; addedAt: string }[] {
    const rows = this.db
      .prepare('SELECT * FROM threat_indicators WHERE type = ? AND enabled = 1 ORDER BY value')
      .all(IndicatorType.DOMAIN) as unknown as IndicatorRow[];
    return rows.map((row) => ({ domain: row.value, label: row.reason, addedAt: row.createdAt }));
  }

  // --------------------------------------------------------------- stats

  /** Indicator counts by type — used by the authenticated status endpoint. */
  stats(): { sha256: number; domain: number; total: number } {
    const rows = this.db
      .prepare('SELECT type, COUNT(*) AS n FROM threat_indicators WHERE enabled = 1 GROUP BY type')
      .all() as unknown as { type: string; n: number }[];

    const byType = new Map(rows.map((r) => [r.type, r.n]));
    const sha256 = byType.get(IndicatorType.SHA256) ?? 0;
    const domain = byType.get(IndicatorType.DOMAIN) ?? 0;
    return { sha256, domain, total: sha256 + domain };
  }

  /** Total indicator count including disabled ones. */
  count(): number {
    const { n } = this.db.prepare('SELECT COUNT(*) AS n FROM threat_indicators').get() as { n: number };
    return n;
  }
}
