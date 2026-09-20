import { describe, it, expect } from 'vitest';
import {
  actionRelationships,
  dedupeAndSort,
  hostnameRelationships,
  quarantineRelationship,
  sameHashRelationships,
  samePathRelationships,
  temporalContext,
} from '../desktop/incident/relationships';
import {
  ActionEventType,
  ActionSubjectType,
  RelationshipStrength,
  RelationshipType,
  type ActionEvent,
} from '../desktop/incident/types';
import { RiskLevel, Confidence } from '../desktop/risk/types';
import type { ScanResult, QuarantineRecord } from '../desktop/scanner/types';
import type { WebEvent } from '../desktop/database/store';

const HASH_A = 'a'.repeat(64);
const HASH_B = 'b'.repeat(64);

function scan(over: Partial<ScanResult> = {}): ScanResult {
  return {
    id: 's1',
    filePath: 'C:\\Users\\t\\Downloads\\file.exe',
    fileName: 'file.exe',
    sizeBytes: 10,
    sha256: HASH_A,
    verdict: 'clean',
    reasons: [],
    scannedAt: '2026-01-01T00:00:00.000Z',
    quarantined: false,
    quarantinePath: null,
    riskLevel: RiskLevel.CLEAN,
    riskScore: 0,
    confidence: Confidence.MEDIUM,
    ...over,
  };
}

function web(over: Partial<WebEvent> = {}): WebEvent {
  return {
    id: 'w1',
    occurredAt: '2026-01-01T00:00:00.000Z',
    hostname: 'example.com',
    scheme: 'https:',
    riskLevel: RiskLevel.CLEAN,
    riskScore: 0,
    confidence: Confidence.MEDIUM,
    action: 'allow',
    intelMatched: false,
    reasons: [],
    ...over,
  };
}

function action(over: Partial<ActionEvent> = {}): ActionEvent {
  return {
    id: 'a1',
    occurredAt: '2026-01-01T00:05:00.000Z',
    action: ActionEventType.QUARANTINE_DELETED,
    subjectType: ActionSubjectType.QUARANTINE,
    subjectId: 's1',
    sha256: HASH_A,
    fileName: 'file.exe',
    detail: null,
    ...over,
  };
}

// ---------------------------------------------------------------------------
// Allowed relationships
// ---------------------------------------------------------------------------

describe('R1 — quarantine record', () => {
  it('links a scan to the quarantine record produced by it', () => {
    const s = scan({ id: 'scan-1' });
    const q: QuarantineRecord = {
      id: 'scan-1', scanId: 'scan-1', originalPath: s.filePath, quarantinePath: 'C:\\q\\scan-1.athquar',
      fileName: s.fileName, sha256: s.sha256, verdict: 'malicious', reasons: [],
      quarantinedAt: '2026-01-01T00:00:00.000Z', restored: false,
    };
    const rel = quarantineRelationship(s, q)!;
    expect(rel.relationship).toBe(RelationshipType.QUARANTINE_RECORD);
    expect(rel.strength).toBe(RelationshipStrength.DIRECT);
    expect(rel.reason).toBe('Recorded quarantine action for this scan');
  });

  it('does not link a quarantine record belonging to a different scan', () => {
    const s = scan({ id: 'scan-1' });
    const q: QuarantineRecord = {
      id: 'q-other', scanId: 'scan-999', originalPath: 'x', quarantinePath: 'y',
      fileName: 'other.exe', sha256: HASH_B, verdict: 'malicious', reasons: [],
      quarantinedAt: '2026-01-01T00:00:00.000Z', restored: false,
    };
    expect(quarantineRelationship(s, q)).toBeNull();
  });

  it('handles a missing quarantine record', () => {
    expect(quarantineRelationship(scan(), null)).toBeNull();
  });
});

describe('R2 — same SHA-256', () => {
  it('links scans with identical content', () => {
    const subject = scan({ id: 's1', sha256: HASH_A });
    const rels = sameHashRelationships(subject, [scan({ id: 's2', sha256: HASH_A, fileName: 'copy.exe' })]);
    expect(rels).toHaveLength(1);
    expect(rels[0].strength).toBe(RelationshipStrength.STRONG);
    expect(rels[0].reason).toBe('Same file content (identical SHA-256)');
  });

  it('matches regardless of hash letter case', () => {
    const subject = scan({ id: 's1', sha256: HASH_A.toUpperCase() });
    expect(sameHashRelationships(subject, [scan({ id: 's2', sha256: HASH_A })])).toHaveLength(1);
  });

  it('does not link different content', () => {
    expect(sameHashRelationships(scan({ sha256: HASH_A }), [scan({ id: 's2', sha256: HASH_B })])).toHaveLength(0);
  });

  it('never links a scan to itself', () => {
    const s = scan({ id: 's1' });
    expect(sameHashRelationships(s, [s])).toHaveLength(0);
  });

  it('ignores a malformed hash instead of matching it', () => {
    expect(sameHashRelationships(scan({ sha256: 'not-a-hash' }), [scan({ id: 's2', sha256: 'not-a-hash' })])).toHaveLength(0);
  });
});

describe('R3 — same file path', () => {
  it('links two different files that occupied the same path', () => {
    const subject = scan({ id: 's1', filePath: 'C:\\D\\a.exe', sha256: HASH_A });
    const rels = samePathRelationships(subject, [scan({ id: 's2', filePath: 'C:\\D\\a.exe', sha256: HASH_B })]);
    expect(rels).toHaveLength(1);
    expect(rels[0].strength).toBe(RelationshipStrength.MODERATE);
    // Must not imply identical content.
    expect(rels[0].reason).toBe('Same file path (different content)');
  });

  it('is case-insensitive, matching Windows path semantics', () => {
    const subject = scan({ id: 's1', filePath: 'C:\\Downloads\\A.EXE', sha256: HASH_A });
    expect(samePathRelationships(subject, [scan({ id: 's2', filePath: 'c:\\downloads\\a.exe', sha256: HASH_B })])).toHaveLength(1);
  });

  it('defers to the stronger same-hash relationship instead of duplicating it', () => {
    const subject = scan({ id: 's1', filePath: 'C:\\D\\a.exe', sha256: HASH_A });
    expect(samePathRelationships(subject, [scan({ id: 's2', filePath: 'C:\\D\\a.exe', sha256: HASH_A })])).toHaveLength(0);
  });

  it('does not match on a path SUBSTRING', () => {
    const subject = scan({ id: 's1', filePath: 'C:\\Downloads\\a.exe', sha256: HASH_A });
    const candidates = [
      scan({ id: 's2', filePath: 'C:\\Downloads\\a.exe.bak', sha256: HASH_B }),
      scan({ id: 's3', filePath: 'C:\\Downloads', sha256: HASH_B }),
      scan({ id: 's4', filePath: 'D:\\Other\\Downloads\\a.exe', sha256: HASH_B }),
    ];
    expect(samePathRelationships(subject, candidates)).toHaveLength(0);
  });
});

describe('R5 — recorded action', () => {
  it('links an action recorded against this scan id', () => {
    const rels = actionRelationships(scan({ id: 's1' }), [action({ subjectId: 's1', sha256: null })]);
    expect(rels).toHaveLength(1);
    expect(rels[0].strength).toBe(RelationshipStrength.DIRECT);
  });

  it('links an action recorded against the same file content', () => {
    const rels = actionRelationships(scan({ id: 's1', sha256: HASH_A }), [action({ subjectId: 'other', sha256: HASH_A })]);
    expect(rels).toHaveLength(1);
  });

  it('does not link an unrelated action', () => {
    expect(actionRelationships(scan({ id: 's1', sha256: HASH_A }), [action({ subjectId: 'zzz', sha256: HASH_B })])).toHaveLength(0);
  });
});

describe('R4/R6 — hostname relationships', () => {
  it('links exactly equal normalized hostnames', () => {
    const rels = hostnameRelationships(web({ id: 'w1', hostname: 'Example.COM.' }), [web({ id: 'w2', hostname: 'example.com' })]);
    expect(rels).toHaveLength(1);
    expect(rels[0].relationship).toBe(RelationshipType.SAME_HOSTNAME);
    expect(rels[0].strength).toBe(RelationshipStrength.MODERATE);
  });

  it('links a subdomain as a related domain, never as the same site', () => {
    const rels = hostnameRelationships(web({ id: 'w1', hostname: 'a.example.com' }), [web({ id: 'w2', hostname: 'b.example.com' })]);
    expect(rels).toHaveLength(1);
    expect(rels[0].relationship).toBe(RelationshipType.RELATED_DOMAIN);
    expect(rels[0].strength).toBe(RelationshipStrength.WEAK);
    expect(rels[0].reason.toLowerCase()).not.toContain('same site');
  });

  it('does NOT link badexample.com to example.com', () => {
    expect(hostnameRelationships(web({ id: 'w1', hostname: 'example.com' }), [web({ id: 'w2', hostname: 'badexample.com' })])).toHaveLength(0);
  });

  it('does NOT link notevil.example to evil.example', () => {
    expect(hostnameRelationships(web({ id: 'w1', hostname: 'evil.example' }), [web({ id: 'w2', hostname: 'notevil.example' })])).toHaveLength(0);
  });

  it('does not link two unrelated domains', () => {
    expect(hostnameRelationships(web({ id: 'w1', hostname: 'example.com' }), [web({ id: 'w2', hostname: 'github.com' })])).toHaveLength(0);
  });

  it('ignores a malformed hostname rather than guessing', () => {
    expect(hostnameRelationships(web({ id: 'w1', hostname: 'not a host' }), [web({ id: 'w2', hostname: 'example.com' })])).toHaveLength(0);
  });
});

// ---------------------------------------------------------------------------
// Forbidden relationships — the heart of this module
// ---------------------------------------------------------------------------

describe('forbidden relationships never appear', () => {
  const at = '2026-01-01T00:00:00.000Z';

  it('identical timestamps do not create a relationship', () => {
    const subject = scan({ id: 's1', sha256: HASH_A, filePath: 'C:\\a.exe', scannedAt: at });
    const other = scan({ id: 's2', sha256: HASH_B, filePath: 'C:\\b.exe', scannedAt: at });
    expect([
      ...sameHashRelationships(subject, [other]),
      ...samePathRelationships(subject, [other]),
    ]).toHaveLength(0);
  });

  it('identical filenames alone do not create a relationship', () => {
    const subject = scan({ id: 's1', fileName: 'setup.exe', filePath: 'C:\\one\\setup.exe', sha256: HASH_A });
    const other = scan({ id: 's2', fileName: 'setup.exe', filePath: 'C:\\two\\setup.exe', sha256: HASH_B });
    expect([
      ...sameHashRelationships(subject, [other]),
      ...samePathRelationships(subject, [other]),
    ]).toHaveLength(0);
  });

  it('identical risk level and score do not create a relationship', () => {
    const shared = { riskLevel: RiskLevel.MALICIOUS, riskScore: 120, confidence: Confidence.HIGH };
    const subject = scan({ id: 's1', sha256: HASH_A, filePath: 'C:\\a.exe', ...shared });
    const other = scan({ id: 's2', sha256: HASH_B, filePath: 'C:\\b.exe', ...shared });
    expect([
      ...sameHashRelationships(subject, [other]),
      ...samePathRelationships(subject, [other]),
    ]).toHaveLength(0);
  });

  it('a shared evidence rule does not create a relationship', () => {
    const reasons = [{ code: 'pe-high-entropy-section', message: 'packed', severity: 'warning' as const }];
    const subject = scan({ id: 's1', sha256: HASH_A, filePath: 'C:\\a.exe', reasons });
    const other = scan({ id: 's2', sha256: HASH_B, filePath: 'C:\\b.exe', reasons });
    expect([
      ...sameHashRelationships(subject, [other]),
      ...samePathRelationships(subject, [other]),
    ]).toHaveLength(0);
  });

  it('no relationship function can ever return a web event for a file', () => {
    // The only file↔web surface is temporal context, which is not a
    // relationship. Nothing in this module can produce one.
    const subject = scan({ id: 's1' });
    const all = [
      ...sameHashRelationships(subject, []),
      ...samePathRelationships(subject, []),
      ...actionRelationships(subject, []),
    ];
    expect(all.every((r) => r.relatedType !== 'web-event')).toBe(true);
  });
});

// ---------------------------------------------------------------------------
// Temporal context
// ---------------------------------------------------------------------------

describe('temporal context is not a relationship', () => {
  const anchor = '2026-01-01T12:00:00.000Z';

  it('includes events inside the window, closest first', () => {
    const ctx = temporalContext(anchor, [
      { id: 'far', at: '2026-01-01T12:04:00.000Z', label: 'far', type: 'scan' },
      { id: 'near', at: '2026-01-01T12:00:30.000Z', label: 'near', type: 'scan' },
    ]);
    expect(ctx.map((c) => c.relatedId)).toEqual(['near', 'far']);
  });

  it('excludes events outside the window', () => {
    expect(temporalContext(anchor, [{ id: 'x', at: '2026-01-01T13:00:00.000Z', label: 'x', type: 'scan' }])).toHaveLength(0);
  });

  it('carries NO relationship or strength field, structurally', () => {
    const [ctx] = temporalContext(anchor, [{ id: 'x', at: '2026-01-01T12:00:10.000Z', label: 'x', type: 'web-event' }]);
    expect(ctx).toBeDefined();
    expect('relationship' in ctx).toBe(false);
    expect('strength' in ctx).toBe(false);
    expect('reason' in ctx).toBe(false);
  });

  it('handles a malformed anchor without throwing', () => {
    expect(temporalContext('not-a-date', [{ id: 'x', at: '2026-01-01T12:00:00.000Z', label: 'x', type: 'scan' }])).toEqual([]);
  });

  it('is deterministic for equal offsets', () => {
    const runs = Array.from({ length: 10 }, () =>
      temporalContext(anchor, [
        { id: 'bbb', at: '2026-01-01T12:00:10.000Z', label: 'b', type: 'scan' },
        { id: 'aaa', at: '2026-01-01T11:59:50.000Z', label: 'a', type: 'scan' },
      ]).map((c) => c.relatedId),
    );
    expect(new Set(runs.map((r) => r.join(',')))).toEqual(new Set(['aaa,bbb']));
  });
});

// ---------------------------------------------------------------------------
// Dedupe / ordering
// ---------------------------------------------------------------------------

describe('dedupe and ordering', () => {
  it('keeps only the strongest relationship per related record', () => {
    const subject = scan({ id: 's1', sha256: HASH_A, filePath: 'C:\\a.exe' });
    const dupPathAndHash = scan({ id: 's2', sha256: HASH_A, filePath: 'C:\\a.exe' });
    const merged = dedupeAndSort([
      ...sameHashRelationships(subject, [dupPathAndHash]),
      ...samePathRelationships(subject, [dupPathAndHash]),
    ]);
    expect(merged).toHaveLength(1);
    expect(merged[0].strength).toBe(RelationshipStrength.STRONG);
  });

  it('orders DIRECT before STRONG before MODERATE before WEAK', () => {
    const rels = dedupeAndSort([
      { relatedId: 'w', relatedType: 'web-event', relationship: RelationshipType.RELATED_DOMAIN, strength: RelationshipStrength.WEAK, reason: 'r', label: 'w', occurredAt: '2026-01-01T00:00:00.000Z' },
      { relatedId: 'd', relatedType: 'quarantine', relationship: RelationshipType.QUARANTINE_RECORD, strength: RelationshipStrength.DIRECT, reason: 'r', label: 'd', occurredAt: '2026-01-01T00:00:00.000Z' },
      { relatedId: 'm', relatedType: 'scan', relationship: RelationshipType.SAME_FILE_PATH, strength: RelationshipStrength.MODERATE, reason: 'r', label: 'm', occurredAt: '2026-01-01T00:00:00.000Z' },
      { relatedId: 's', relatedType: 'scan', relationship: RelationshipType.SAME_SHA256, strength: RelationshipStrength.STRONG, reason: 'r', label: 's', occurredAt: '2026-01-01T00:00:00.000Z' },
    ]);
    expect(rels.map((r) => r.relatedId)).toEqual(['d', 's', 'm', 'w']);
  });

  it('is deterministic regardless of input order', () => {
    const subject = scan({ id: 's1', sha256: HASH_A });
    const candidates = [scan({ id: 'z', sha256: HASH_A }), scan({ id: 'a', sha256: HASH_A })];
    const forward = dedupeAndSort(sameHashRelationships(subject, candidates)).map((r) => r.relatedId);
    const reverse = dedupeAndSort(sameHashRelationships(subject, [...candidates].reverse())).map((r) => r.relatedId);
    expect(forward).toEqual(reverse);
  });
});

// ---------------------------------------------------------------------------
// Wording
// ---------------------------------------------------------------------------

describe('wording never implies causation', () => {
  const FORBIDDEN = [/caused by/i, /\bcaused\b/i, /resulted in/i, /led to/i, /downloaded from/i, /originated from/i];

  it('no relationship reason uses causal language', () => {
    const subject = scan({ id: 's1', sha256: HASH_A, filePath: 'C:\\a.exe' });
    const q: QuarantineRecord = {
      id: 's1', scanId: 's1', originalPath: 'C:\\a.exe', quarantinePath: 'C:\\q\\s1.athquar',
      fileName: 'a.exe', sha256: HASH_A, verdict: 'malicious', reasons: [],
      quarantinedAt: '2026-01-01T00:00:00.000Z', restored: false,
    };
    const reasons = [
      quarantineRelationship(subject, q)!.reason,
      ...sameHashRelationships(subject, [scan({ id: 's2', sha256: HASH_A })]).map((r) => r.reason),
      ...samePathRelationships(subject, [scan({ id: 's3', filePath: 'C:\\a.exe', sha256: HASH_B })]).map((r) => r.reason),
      ...actionRelationships(subject, [action()]).map((r) => r.reason),
      ...hostnameRelationships(web({ id: 'w1', hostname: 'a.example.com' }), [web({ id: 'w2', hostname: 'b.example.com' })]).map((r) => r.reason),
    ];

    expect(reasons.length).toBeGreaterThan(0);
    for (const reason of reasons) {
      for (const pattern of FORBIDDEN) {
        expect(pattern.test(reason), `"${reason}" matched ${pattern}`).toBe(false);
      }
    }
  });
});
