import { describe, it, expect, beforeEach, afterEach } from 'vitest';
import { mkdtemp, rm, writeFile } from 'fs/promises';
import { tmpdir } from 'os';
import * as path from 'path';
import { openDatabase } from '../desktop/database/migrations';
import { ThreatIntel } from '../desktop/intel/threatIntel';
import { seedThreatIntel, importLegacyBlocklists, BUILT_IN_INDICATORS, EICAR_SHA256 } from '../desktop/intel/seed';
import {
  domainLookupCandidates,
  indicatorId,
  normalizeDomain,
  normalizeSha256,
} from '../desktop/intel/normalize';
import { IndicatorClassification, IndicatorSource, IndicatorType } from '../desktop/intel/types';
import type { DatabaseSync } from 'node:sqlite';

let dir: string;
let db: DatabaseSync | undefined;
let intel: ThreatIntel;

const HASH_A = 'a'.repeat(64);
const HASH_B = 'b'.repeat(64);

beforeEach(async () => {
  dir = await mkdtemp(path.join(tmpdir(), 'athoes-intel-'));
  db = openDatabase(path.join(dir, 'athoes.db'));
  intel = new ThreatIntel(db);
});

afterEach(async () => {
  db?.close();
  db = undefined;
  await rm(dir, { recursive: true, force: true });
});

function addHash(value: string, reason = 'test indicator', classification = IndicatorClassification.MALICIOUS) {
  return intel.upsert({
    type: IndicatorType.SHA256,
    value,
    classification,
    source: IndicatorSource.USER,
    reason,
  });
}

function addDomain(value: string, reason = 'test domain', classification = IndicatorClassification.MALICIOUS) {
  return intel.upsert({
    type: IndicatorType.DOMAIN,
    value,
    classification,
    source: IndicatorSource.USER,
    reason,
  });
}

// ---------------------------------------------------------------------------
// Hash normalization
// ---------------------------------------------------------------------------

describe('SHA-256 normalization', () => {
  it('accepts a valid lowercase hash unchanged', () => {
    expect(normalizeSha256(HASH_A)).toBe(HASH_A);
  });

  it('lowercases an uppercase hash', () => {
    expect(normalizeSha256(HASH_A.toUpperCase())).toBe(HASH_A);
  });

  it('trims surrounding whitespace', () => {
    expect(normalizeSha256(`  \t${HASH_A}\n `)).toBe(HASH_A);
  });

  it('normalizes mixed case and whitespace together', () => {
    expect(normalizeSha256(`  ${EICAR_SHA256.toUpperCase()}  `)).toBe(EICAR_SHA256);
  });

  it('rejects malformed input safely rather than throwing', () => {
    const bad = [
      '',
      '   ',
      'not-a-hash',
      HASH_A.slice(0, 63), // too short
      `${HASH_A}a`, // too long
      `0x${HASH_A.slice(2)}`, // 0x prefix
      'g'.repeat(64), // non-hex
      'd41d8cd98f00b204e9800998ecf8427e', // MD5
      `${HASH_A.slice(0, 32)} ${HASH_A.slice(33)}`, // internal space
      null,
      undefined,
      12345,
      {},
    ];
    for (const value of bad) {
      expect(normalizeSha256(value as unknown), `should reject ${JSON.stringify(value)}`).toBeNull();
    }
  });

  it('is deterministic — same input always yields the same output', () => {
    const results = Array.from({ length: 20 }, () => normalizeSha256(`  ${HASH_A.toUpperCase()} `));
    expect(new Set(results).size).toBe(1);
  });
});

// ---------------------------------------------------------------------------
// Domain normalization
// ---------------------------------------------------------------------------

describe('domain normalization', () => {
  it('lowercases', () => {
    expect(normalizeDomain('EVIL.Example')).toBe('evil.example');
  });

  it('trims whitespace', () => {
    expect(normalizeDomain('  evil.example  ')).toBe('evil.example');
  });

  it('removes a single trailing dot so the DNS root form is not a separate indicator', () => {
    expect(normalizeDomain('evil.example.')).toBe('evil.example');
    expect(normalizeDomain('evil.example')).toBe(normalizeDomain('evil.example.'));
  });

  it('accepts hyphenated and multi-label hostnames', () => {
    expect(normalizeDomain('athoes-test-malware.invalid')).toBe('athoes-test-malware.invalid');
    expect(normalizeDomain('malware.testing.google.test')).toBe('malware.testing.google.test');
  });

  it('rejects anything carrying URL structure rather than salvaging it', () => {
    const bad = [
      'https://evil.example',
      'evil.example/path',
      'evil.example:8080',
      'user@evil.example',
      'evil.example?q=1',
      'evil.example#frag',
      'evil example',
      'evil.example\\path',
    ];
    for (const value of bad) {
      expect(normalizeDomain(value), `should reject ${value}`).toBeNull();
    }
  });

  it('rejects a bare single label, which would match far too much', () => {
    expect(normalizeDomain('localhost')).toBeNull();
    expect(normalizeDomain('com')).toBeNull();
  });

  it('rejects IP addresses — they are not domain indicators', () => {
    expect(normalizeDomain('192.168.1.1')).toBeNull();
    expect(normalizeDomain('10.0.0.1')).toBeNull();
  });

  it('rejects malformed label shapes and empty input', () => {
    const bad = ['', '   ', '.', '..', '.evil.example', 'evil..example', '-evil.example', 'evil-.example', null, 42];
    for (const value of bad) {
      expect(normalizeDomain(value as unknown), `should reject ${JSON.stringify(value)}`).toBeNull();
    }
  });

  it('rejects an over-long name', () => {
    expect(normalizeDomain(`${'a'.repeat(60)}.`.repeat(5) + 'example')).toBeNull();
  });

  it('is deterministic', () => {
    const results = Array.from({ length: 20 }, () => normalizeDomain('  EVIL.Example.  '));
    expect(new Set(results).size).toBe(1);
  });
});

describe('domain lookup candidates', () => {
  it('walks parent domains most-specific first, excluding the bare TLD', () => {
    expect(domainLookupCandidates('login.secure.evil.example')).toEqual([
      'login.secure.evil.example',
      'secure.evil.example',
      'evil.example',
    ]);
  });

  it('returns the domain itself for a two-label name', () => {
    expect(domainLookupCandidates('evil.example')).toEqual(['evil.example']);
  });

  it('returns nothing for malformed input', () => {
    expect(domainLookupCandidates('not a domain')).toEqual([]);
    expect(domainLookupCandidates('')).toEqual([]);
  });
});

describe('indicator ids', () => {
  it('are stable and derived from type plus normalized value', () => {
    expect(indicatorId('sha256', HASH_A)).toBe(`sha256:${HASH_A}`);
    expect(indicatorId('domain', 'evil.example')).toBe('domain:evil.example');
  });
});

// ---------------------------------------------------------------------------
// Hash indicators
// ---------------------------------------------------------------------------

describe('hash indicators', () => {
  it('stores and finds a hash', () => {
    expect(addHash(HASH_A, 'known bad')).toBe(true);
    const match = intel.lookupHash(HASH_A);
    expect(match?.indicator.reason).toBe('known bad');
    expect(match?.indicator.classification).toBe(IndicatorClassification.MALICIOUS);
  });

  it('finds a hash stored uppercase when queried lowercase, and vice versa', () => {
    addHash(HASH_A.toUpperCase(), 'case test');
    expect(intel.lookupHash(HASH_A)?.indicator.reason).toBe('case test');
    expect(intel.lookupHash(HASH_A.toUpperCase())?.indicator.reason).toBe('case test');
    expect(intel.lookupHash(`  ${HASH_A}  `)?.indicator.reason).toBe('case test');
  });

  it('returns null for an unknown hash — unknown is not malicious', () => {
    addHash(HASH_A);
    expect(intel.lookupHash(HASH_B)).toBeNull();
    expect(intel.hashLabel(HASH_B)).toBeNull();
  });

  it('returns null for a malformed hash instead of throwing', () => {
    expect(intel.lookupHash('nonsense')).toBeNull();
    expect(intel.lookupHash('')).toBeNull();
  });

  it('refuses to store a malformed hash', () => {
    expect(addHash('not-a-hash')).toBe(false);
    expect(addHash(HASH_A.slice(0, 40))).toBe(false);
    expect(intel.count()).toBe(0);
  });

  it('treats a duplicate as one indicator, updating rather than duplicating', () => {
    addHash(HASH_A, 'first reason');
    addHash(HASH_A, 'second reason');
    addHash(HASH_A.toUpperCase(), 'third reason');

    expect(intel.count()).toBe(1);
    expect(intel.lookupHash(HASH_A)?.indicator.reason).toBe('third reason');
  });

  it('is deterministic across repeated lookups', () => {
    addHash(HASH_A, 'stable');
    const results = Array.from({ length: 20 }, () => intel.hashLabel(HASH_A));
    expect(new Set(results)).toEqual(new Set(['stable']));
  });

  it('does not match a disabled indicator', () => {
    intel.upsert({
      type: IndicatorType.SHA256,
      value: HASH_A,
      classification: IndicatorClassification.MALICIOUS,
      source: IndicatorSource.USER,
      reason: 'disabled one',
      enabled: false,
    });
    expect(intel.lookupHash(HASH_A)).toBeNull();
    expect(intel.count()).toBe(1);
  });

  it('removes an indicator', () => {
    addHash(HASH_A);
    expect(intel.remove(IndicatorType.SHA256, HASH_A.toUpperCase())).toBe(true);
    expect(intel.lookupHash(HASH_A)).toBeNull();
    expect(intel.remove(IndicatorType.SHA256, HASH_A)).toBe(false);
  });
});

// ---------------------------------------------------------------------------
// Domain indicators
// ---------------------------------------------------------------------------

describe('domain indicators', () => {
  it('stores and finds a domain', () => {
    expect(addDomain('evil.example', 'bad site')).toBe(true);
    expect(intel.lookupDomain('evil.example')?.indicator.reason).toBe('bad site');
  });

  it('matches subdomains via the parent indicator', () => {
    addDomain('evil.example', 'bad site');
    const match = intel.lookupDomain('login.secure.evil.example');
    expect(match?.matchedValue).toBe('evil.example');
    expect(match?.indicator.reason).toBe('bad site');
  });

  it('prefers the most specific indicator when several could match', () => {
    addDomain('evil.example', 'parent rule');
    addDomain('login.evil.example', 'specific rule');
    expect(intel.lookupDomain('login.evil.example')?.indicator.reason).toBe('specific rule');
    expect(intel.lookupDomain('other.evil.example')?.indicator.reason).toBe('parent rule');
  });

  it('does not match a sibling that merely shares a suffix string', () => {
    addDomain('evil.example', 'bad site');
    // "notevil.example" ends with "evil.example" as a STRING but is a
    // different domain — a naive endsWith would wrongly block it.
    expect(intel.lookupDomain('notevil.example')).toBeNull();
  });

  it('returns null for an unknown domain — unknown is not blocked', () => {
    addDomain('evil.example');
    expect(intel.lookupDomain('example.com')).toBeNull();
    expect(intel.matchDomain('github.com')).toBeNull();
  });

  it('handles malformed input safely', () => {
    addDomain('evil.example');
    expect(intel.lookupDomain('https://evil.example/x')).toBeNull();
    expect(intel.lookupDomain('')).toBeNull();
    expect(intel.lookupDomain('not a domain')).toBeNull();
  });

  it('refuses to store a malformed domain', () => {
    expect(addDomain('https://evil.example')).toBe(false);
    expect(addDomain('localhost')).toBe(false);
    expect(intel.count()).toBe(0);
  });

  it('treats a trailing-dot duplicate as the same indicator', () => {
    addDomain('evil.example', 'first');
    addDomain('evil.example.', 'second');
    addDomain('EVIL.EXAMPLE', 'third');

    expect(intel.count()).toBe(1);
    expect(intel.lookupDomain('evil.example')?.indicator.reason).toBe('third');
  });

  it('lists domains for the extension in a stable order', () => {
    addDomain('zebra.example');
    addDomain('alpha.example');
    expect(intel.listDomains().map((d) => d.domain)).toEqual(['alpha.example', 'zebra.example']);
  });
});

// ---------------------------------------------------------------------------
// Seeding
// ---------------------------------------------------------------------------

describe('seed indicators', () => {
  async function writeLegacyFiles(hashes: unknown[], domains: unknown[]) {
    const hashPath = path.join(dir, 'hash-blocklist.json');
    const domainPath = path.join(dir, 'domain-blocklist.json');
    await writeFile(hashPath, JSON.stringify({ entries: hashes }));
    await writeFile(domainPath, JSON.stringify({ entries: domains }));
    return { hashPath, domainPath };
  }

  it('installs the built-in EICAR and test-domain indicators', async () => {
    const { hashPath, domainPath } = await writeLegacyFiles([], []);
    await seedThreatIntel(intel, hashPath, domainPath);

    expect(intel.lookupHash(EICAR_SHA256)?.indicator.reason).toContain('EICAR');
    expect(intel.lookupDomain('malware.testing.google.test')).not.toBeNull();
    expect(intel.lookupDomain('athoes-test-malware.invalid')).not.toBeNull();
    expect(intel.count()).toBe(BUILT_IN_INDICATORS.length);
  });

  it('preserves EICAR detection — the pre-Phase-4 protection still works', async () => {
    const { hashPath, domainPath } = await writeLegacyFiles([], []);
    await seedThreatIntel(intel, hashPath, domainPath);
    expect(intel.hashLabel(EICAR_SHA256)).toBe('EICAR standard antivirus test file');
  });

  it('imports indicators from the legacy JSON blocklists', async () => {
    const { hashPath, domainPath } = await writeLegacyFiles(
      [{ sha256: HASH_A, label: 'legacy hash' }],
      [{ domain: 'legacy.example', label: 'legacy domain' }],
    );
    await seedThreatIntel(intel, hashPath, domainPath);

    expect(intel.hashLabel(HASH_A)).toBe('legacy hash');
    expect(intel.matchDomain('legacy.example')?.label).toBe('legacy domain');
  });

  it('is idempotent — seeding repeatedly adds nothing new', async () => {
    const { hashPath, domainPath } = await writeLegacyFiles(
      [{ sha256: HASH_A, label: 'legacy hash' }],
      [{ domain: 'legacy.example', label: 'legacy domain' }],
    );

    const first = await seedThreatIntel(intel, hashPath, domainPath);
    const countAfterFirst = intel.count();
    const second = await seedThreatIntel(intel, hashPath, domainPath);

    expect(first.builtIn + first.imported).toBeGreaterThan(0);
    expect(second.builtIn).toBe(0);
    expect(second.imported).toBe(0);
    expect(intel.count()).toBe(countAfterFirst);
  });

  it('skips malformed legacy entries instead of failing the whole import', async () => {
    const { hashPath, domainPath } = await writeLegacyFiles(
      [{ sha256: 'garbage' }, { sha256: HASH_A, label: 'good one' }, { nothing: true }],
      [{ domain: 'https://bad' }, { domain: 'good.example', label: 'fine' }],
    );
    await importLegacyBlocklists(intel, hashPath, domainPath);

    expect(intel.hashLabel(HASH_A)).toBe('good one');
    expect(intel.matchDomain('good.example')).not.toBeNull();
    expect(intel.count()).toBe(2);
  });

  it('treats missing blocklist files as normal on a fresh install', async () => {
    const result = await seedThreatIntel(
      intel,
      path.join(dir, 'does-not-exist.json'),
      path.join(dir, 'also-missing.json'),
    );
    expect(result.imported).toBe(0);
    expect(intel.count()).toBe(BUILT_IN_INDICATORS.length);
  });
});

// ---------------------------------------------------------------------------
// Persistence
// ---------------------------------------------------------------------------

describe('indicator persistence', () => {
  it('survives closing and reopening the database', async () => {
    addHash(HASH_A, 'persisted hash');
    addDomain('persist.example', 'persisted domain');
    const dbPath = path.join(dir, 'athoes.db');

    db!.close();
    db = openDatabase(dbPath);
    const reopened = new ThreatIntel(db);

    expect(reopened.hashLabel(HASH_A)).toBe('persisted hash');
    expect(reopened.matchDomain('persist.example')?.label).toBe('persisted domain');
    expect(reopened.count()).toBe(2);
  });

  it('reports indicator counts by type', () => {
    addHash(HASH_A);
    addHash(HASH_B);
    addDomain('one.example');

    expect(intel.stats()).toEqual({ sha256: 2, domain: 1, total: 3 });
  });

  it('excludes disabled indicators from stats', () => {
    addHash(HASH_A);
    intel.upsert({
      type: IndicatorType.SHA256,
      value: HASH_B,
      classification: IndicatorClassification.MALICIOUS,
      source: IndicatorSource.USER,
      reason: 'off',
      enabled: false,
    });
    expect(intel.stats().sha256).toBe(1);
    expect(intel.count()).toBe(2);
  });

  it('starts empty on a brand-new database', () => {
    expect(intel.count()).toBe(0);
    expect(intel.stats()).toEqual({ sha256: 0, domain: 0, total: 0 });
  });
});
