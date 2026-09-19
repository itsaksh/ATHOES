import { describe, it, expect } from 'vitest';
import { mkdtemp, writeFile, rm } from 'fs/promises';
import { tmpdir } from 'os';
import * as path from 'path';
import {
  assessRisk,
  deriveConfidence,
  normalizeEvidence,
  recommendedActionFor,
  verdictFromRiskLevel,
} from '../desktop/risk/engine';
import {
  Confidence,
  EvidenceSource,
  EvidenceStrength,
  RecommendedAction,
  RiskLevel,
} from '../desktop/risk/types';
import { SCORE_BOUNDARIES, levelForScore } from '../desktop/risk/weights';
import { assessFile, legacyVerdictFromReasons } from '../desktop/scanner/riskEngine';
import { Blocklist } from '../desktop/scanner/blocklist';
import type { ScanReason } from '../desktop/scanner/types';

const EICAR = 'X5O!P%@AP[4\\PZX54(P^)7CC)7}$EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*';
const EICAR_SHA256 = '275a021bbfb6489e54d471899f7db9d1663fc695ec2fe2a2c4538aabf651fd0f';

const SUBJECT = 'sample.bin';

function reason(code: string, severity: ScanReason['severity'], message = `${code} fired`): ScanReason {
  return { code, message, severity };
}

// ---------------------------------------------------------------------------
// The five required classifications
// ---------------------------------------------------------------------------

describe('risk levels', () => {
  it('Test 1 — no evidence classifies as CLEAN', () => {
    const result = assessRisk([], SUBJECT);
    expect(result.riskLevel).toBe(RiskLevel.CLEAN);
    expect(result.score).toBe(0);
    expect(result.evidence).toHaveLength(0);
    expect(result.sources).toEqual([]);
  });

  it('Test 2 — informational-only findings classify as LOW_RISK', () => {
    // NOTE: this deviates from the literal wording of the Phase 3 brief
    // ("one weak indicator -> LOW_RISK"). Under the agreed "preserve exactly"
    // model a lone weak indicator must stay SUSPICIOUS, because a bare `.exe`
    // was `suspicious` before Phase 3 and quarantine behavior must not change.
    // LOW_RISK is therefore the band for informational-only evidence.
    const result = assessRisk(
      [reason('pe-unsigned', 'info'), reason('pe-overlay-data', 'info'), reason('pe-timestamp-anomaly', 'info')],
      SUBJECT,
    );
    expect(result.riskLevel).toBe(RiskLevel.LOW_RISK);
    expect(result.score).toBe(15);
    expect(verdictFromRiskLevel(result.riskLevel)).toBe('clean');
  });

  it('Test 2b — a single weak indicator classifies as SUSPICIOUS (pre-Phase-3 parity)', () => {
    const result = assessRisk([reason('executable-extension', 'warning')], SUBJECT);
    expect(result.riskLevel).toBe(RiskLevel.SUSPICIOUS);
    expect(result.score).toBe(20);
    expect(verdictFromRiskLevel(result.riskLevel)).toBe('suspicious');
  });

  it('Test 3 — two medium indicators classify as SUSPICIOUS, not HIGH_RISK', () => {
    const result = assessRisk(
      [reason('pe-suspicious-imports', 'warning'), reason('macro-enabled-document', 'warning')],
      SUBJECT,
    );
    expect(result.score).toBe(60);
    expect(result.riskLevel).toBe(RiskLevel.SUSPICIOUS);
  });

  it('Test 4 — three independent warnings accumulate to HIGH_RISK', () => {
    const result = assessRisk(
      [
        reason('pe-suspicious-imports', 'warning'),
        reason('pe-high-entropy-section', 'warning'),
        reason('pe-possible-packing', 'warning'),
        reason('executable-extension', 'warning'),
      ],
      SUBJECT,
    );
    expect(result.score).toBe(90);
    expect(result.riskLevel).toBe(RiskLevel.HIGH_RISK);
    expect(result.recommendedAction).toBe(RecommendedAction.WARN_STRONGLY);
    // Still `suspicious` for the legacy pipeline — HIGH_RISK does not quarantine.
    expect(verdictFromRiskLevel(result.riskLevel)).toBe('suspicious');
  });

  it('Test 5 — a known malicious hash classifies as MALICIOUS on its own', () => {
    const result = assessRisk([reason('known-malicious-hash', 'critical')], SUBJECT);
    expect(result.riskLevel).toBe(RiskLevel.MALICIOUS);
    expect(result.score).toBe(100);
    expect(result.confidence).toBe(Confidence.HIGH);
    expect(result.recommendedAction).toBe(RecommendedAction.QUARANTINE);
    expect(verdictFromRiskLevel(result.riskLevel)).toBe('malicious');
  });

  it('every other confirmed rule also reaches MALICIOUS unaided', () => {
    const confirmedRules = [
      'double-extension-masquerade',
      'content-type-mismatch',
      'suspicious-script-pattern',
      'pe-injection-api-combo',
      'archive-too-many-entries',
      'archive-too-large',
      'archive-suspicious-compression-ratio',
    ];
    for (const code of confirmedRules) {
      const result = assessRisk([reason(code, 'critical')], SUBJECT);
      expect(result.riskLevel, `${code} should reach MALICIOUS alone`).toBe(RiskLevel.MALICIOUS);
    }
  });
});

// ---------------------------------------------------------------------------
// Score boundaries
// ---------------------------------------------------------------------------

describe('score boundaries', () => {
  it('maps every boundary edge to exactly one level', () => {
    expect(levelForScore(0)).toBe(RiskLevel.CLEAN);
    expect(levelForScore(SCORE_BOUNDARIES.LOW_RISK)).toBe(RiskLevel.LOW_RISK);
    expect(levelForScore(SCORE_BOUNDARIES.SUSPICIOUS - 1)).toBe(RiskLevel.LOW_RISK);
    expect(levelForScore(SCORE_BOUNDARIES.SUSPICIOUS)).toBe(RiskLevel.SUSPICIOUS);
    expect(levelForScore(SCORE_BOUNDARIES.HIGH_RISK - 1)).toBe(RiskLevel.SUSPICIOUS);
    expect(levelForScore(SCORE_BOUNDARIES.HIGH_RISK)).toBe(RiskLevel.HIGH_RISK);
    expect(levelForScore(SCORE_BOUNDARIES.MALICIOUS - 1)).toBe(RiskLevel.HIGH_RISK);
    expect(levelForScore(SCORE_BOUNDARIES.MALICIOUS)).toBe(RiskLevel.MALICIOUS);
    expect(levelForScore(10_000)).toBe(RiskLevel.MALICIOUS);
  });

  it('never produces a negative score', () => {
    expect(assessRisk([], SUBJECT).score).toBeGreaterThanOrEqual(0);
  });
});

// ---------------------------------------------------------------------------
// Determinism
// ---------------------------------------------------------------------------

describe('determinism', () => {
  const mixed: ScanReason[] = [
    reason('pe-high-entropy-section', 'warning'),
    reason('pe-unsigned', 'info'),
    reason('executable-extension', 'warning'),
    reason('pe-suspicious-imports', 'warning'),
  ];

  it('produces an identical score, level and confidence across repeated runs', () => {
    const runs = Array.from({ length: 25 }, () => assessRisk(mixed, SUBJECT));
    const first = runs[0];
    for (const run of runs) {
      expect(run.score).toBe(first.score);
      expect(run.riskLevel).toBe(first.riskLevel);
      expect(run.confidence).toBe(first.confidence);
      expect(run.recommendedAction).toBe(first.recommendedAction);
      expect(run.sources).toEqual(first.sources);
    }
  });

  it('returns sources in a stable sorted order regardless of evidence ordering', () => {
    const forward = assessRisk(mixed, SUBJECT);
    const reversed = assessRisk([...mixed].reverse(), SUBJECT);
    expect(forward.sources).toEqual(reversed.sources);
    expect(forward.sources).toEqual([...forward.sources].sort());
  });

  it('scores the same regardless of the order evidence arrives in', () => {
    const forward = assessRisk(mixed, SUBJECT);
    const reversed = assessRisk([...mixed].reverse(), SUBJECT);
    expect(reversed.score).toBe(forward.score);
    expect(reversed.riskLevel).toBe(forward.riskLevel);
  });
});

// ---------------------------------------------------------------------------
// Deduplication / no double counting
// ---------------------------------------------------------------------------

describe('evidence deduplication', () => {
  it('counts an identical (rule, subject) pair only once', () => {
    const once = assessRisk([reason('executable-extension', 'warning')], SUBJECT);
    const twice = assessRisk(
      [reason('executable-extension', 'warning'), reason('executable-extension', 'warning')],
      SUBJECT,
    );
    expect(twice.score).toBe(once.score);
    expect(twice.riskLevel).toBe(once.riskLevel);
  });

  it('does not inflate a script that matches several downloader patterns', () => {
    // checkScriptContent emits one reason per matching regex, all with the
    // same code and the same subject — one underlying characteristic.
    const many = Array.from({ length: 4 }, (_, i) =>
      reason('suspicious-script-pattern', 'critical', `Script contains pattern ${i}.`),
    );
    const result = assessRisk(many, SUBJECT);
    expect(result.score).toBe(100);
    expect(result.evidence).toHaveLength(4);
    expect(result.evidence.filter((e) => e.counted)).toHaveLength(1);
  });

  it('preserves every original message even when an item is not counted', () => {
    const many = Array.from({ length: 3 }, (_, i) =>
      reason('suspicious-script-pattern', 'critical', `distinct message ${i}`),
    );
    const result = assessRisk(many, SUBJECT);
    expect(result.evidence.map((e) => e.message)).toEqual([
      'distinct message 0',
      'distinct message 1',
      'distinct message 2',
    ]);
  });

  it('applies diminishing returns when one rule fires against different archive entries', () => {
    const entries = ['a.pdf.exe', 'b.pdf.exe', 'c.pdf.exe', 'd.pdf.exe'].map((name) =>
      reason('double-extension-masquerade', 'critical', `"${name}": File name disguises an executable.`),
    );
    const result = assessRisk(entries, 'bundle.zip');

    // Four distinct subjects are all preserved and all counted...
    expect(result.evidence).toHaveLength(4);
    expect(result.evidence.map((e) => e.subject)).toEqual(['a.pdf.exe', 'b.pdf.exe', 'c.pdf.exe', 'd.pdf.exe']);
    // ...but the rule total is capped at twice its base weight (100 -> 200),
    // not 4 x 100, so one archive cannot inflate the score without bound.
    expect(result.score).toBe(200);
  });

  it('treats the same rule on different subjects as separate evidence', () => {
    const result = assessRisk(
      [
        reason('executable-extension', 'warning', '"one.exe": runs code directly.'),
        reason('executable-extension', 'warning', '"two.exe": runs code directly.'),
      ],
      'bundle.zip',
    );
    expect(result.evidence.filter((e) => e.counted)).toHaveLength(2);
    // First at full weight (20), second at half (10).
    expect(result.score).toBe(30);
  });
});

// ---------------------------------------------------------------------------
// Confidence
// ---------------------------------------------------------------------------

describe('confidence', () => {
  it('is HIGH whenever a confirmed indicator fired', () => {
    expect(assessRisk([reason('known-malicious-hash', 'critical')], SUBJECT).confidence).toBe(Confidence.HIGH);
  });

  it('is HIGH when three independent sources agree', () => {
    const result = assessRisk(
      [
        reason('executable-extension', 'warning'), // filename
        reason('pe-high-entropy-section', 'warning'), // pe
        reason('macro-enabled-document', 'warning'), // heuristic
      ],
      SUBJECT,
    );
    expect(result.sources).toHaveLength(3);
    expect(result.confidence).toBe(Confidence.HIGH);
  });

  it('is MEDIUM when two independent sources agree', () => {
    const result = assessRisk(
      [reason('executable-extension', 'warning'), reason('pe-high-entropy-section', 'warning')],
      SUBJECT,
    );
    expect(result.confidence).toBe(Confidence.MEDIUM);
  });

  it('is MEDIUM for a lone medium-strength indicator', () => {
    expect(assessRisk([reason('pe-suspicious-imports', 'warning')], SUBJECT).confidence).toBe(Confidence.MEDIUM);
  });

  it('is LOW for a lone weak indicator', () => {
    expect(assessRisk([reason('executable-extension', 'warning')], SUBJECT).confidence).toBe(Confidence.LOW);
  });

  it('is LOW when only informational findings are present', () => {
    expect(assessRisk([reason('pe-unsigned', 'info'), reason('pe-overlay-data', 'info')], SUBJECT).confidence).toBe(
      Confidence.LOW,
    );
  });

  it('is MEDIUM when nothing at all was found, never HIGH', () => {
    // A clean result reflects what ATHOES checked, not a guarantee.
    expect(deriveConfidence([])).toBe(Confidence.MEDIUM);
  });

  it('is deterministic across repeated evaluation', () => {
    const input = [reason('executable-extension', 'warning'), reason('pe-high-entropy-section', 'warning')];
    const results = Array.from({ length: 10 }, () => assessRisk(input, SUBJECT).confidence);
    expect(new Set(results).size).toBe(1);
  });
});

// ---------------------------------------------------------------------------
// Normalized evidence model
// ---------------------------------------------------------------------------

describe('normalized evidence', () => {
  it('attaches source, strength, weight and the preserved message', () => {
    const [item] = normalizeEvidence([reason('known-malicious-hash', 'critical', 'matches EICAR')], SUBJECT);
    expect(item.id).toBe('known-malicious-hash');
    expect(item.source).toBe(EvidenceSource.HASH);
    expect(item.strength).toBe(EvidenceStrength.CONFIRMED);
    expect(item.weight).toBe(100);
    expect(item.message).toBe('matches EICAR');
    expect(item.subject).toBe(SUBJECT);
    expect(item.metadata).toEqual({ severity: 'critical' });
  });

  it('attributes an archive finding to its entry rather than the archive', () => {
    const [item] = normalizeEvidence(
      [reason('content-type-mismatch', 'critical', '"inner/payload.pdf": content is a Windows executable.')],
      'bundle.zip',
    );
    expect(item.subject).toBe('inner/payload.pdf');
  });

  it('maps each detection layer to its own source', () => {
    const result = assessRisk(
      [
        reason('known-malicious-hash', 'critical'),
        reason('double-extension-masquerade', 'critical'),
        reason('suspicious-script-pattern', 'critical'),
        reason('pe-injection-api-combo', 'critical'),
        reason('archive-too-large', 'critical'),
        reason('macro-enabled-document', 'warning'),
      ],
      SUBJECT,
    );
    expect(result.sources).toEqual(['archive', 'filename', 'hash', 'heuristic', 'pe', 'script']);
  });

  it('scores an unregistered rule id from its severity instead of ignoring it', () => {
    const unknownCritical = assessRisk([reason('some-future-rule', 'critical')], SUBJECT);
    expect(unknownCritical.riskLevel).toBe(RiskLevel.MALICIOUS);

    const unknownWarning = assessRisk([reason('another-future-rule', 'warning')], SUBJECT);
    expect(unknownWarning.riskLevel).toBe(RiskLevel.SUSPICIOUS);

    const unknownInfo = assessRisk([reason('a-third-future-rule', 'info')], SUBJECT);
    expect(unknownInfo.riskLevel).toBe(RiskLevel.LOW_RISK);
  });
});

// ---------------------------------------------------------------------------
// Recommended action
// ---------------------------------------------------------------------------

describe('recommended action', () => {
  it('maps each level to its advisory response', () => {
    expect(recommendedActionFor(RiskLevel.CLEAN)).toBe(RecommendedAction.ALLOW);
    expect(recommendedActionFor(RiskLevel.LOW_RISK)).toBe(RecommendedAction.ALLOW_AND_RECORD);
    expect(recommendedActionFor(RiskLevel.SUSPICIOUS)).toBe(RecommendedAction.WARN);
    expect(recommendedActionFor(RiskLevel.HIGH_RISK)).toBe(RecommendedAction.WARN_STRONGLY);
    expect(recommendedActionFor(RiskLevel.MALICIOUS)).toBe(RecommendedAction.QUARANTINE);
  });

  it('only ever recommends QUARANTINE at MALICIOUS', () => {
    const levels = [RiskLevel.CLEAN, RiskLevel.LOW_RISK, RiskLevel.SUSPICIOUS, RiskLevel.HIGH_RISK];
    for (const level of levels) {
      expect(recommendedActionFor(level)).not.toBe(RecommendedAction.QUARANTINE);
    }
  });
});

// ---------------------------------------------------------------------------
// Backwards compatibility with the pre-Phase-3 verdict rule
// ---------------------------------------------------------------------------

describe('legacy verdict equivalence', () => {
  it('reproduces the pre-Phase-3 verdict for every combination of severities', () => {
    const severities: ScanReason['severity'][] = ['info', 'warning', 'critical'];
    const pool: ScanReason[][] = [[]];

    // All subsets of one, two and three reasons drawn from the severity set,
    // using distinct rule ids so dedup does not interfere.
    for (const a of severities) {
      pool.push([reason(`rule-a`, a)]);
      for (const b of severities) {
        pool.push([reason(`rule-a`, a), reason(`rule-b`, b)]);
        for (const c of severities) {
          pool.push([reason(`rule-a`, a), reason(`rule-b`, b), reason(`rule-c`, c)]);
        }
      }
    }

    for (const reasons of pool) {
      const engineVerdict = verdictFromRiskLevel(assessRisk(reasons, SUBJECT).riskLevel);
      expect(engineVerdict, `mismatch for ${JSON.stringify(reasons.map((r) => r.severity))}`).toBe(
        legacyVerdictFromReasons(reasons),
      );
    }
  });

  it('reproduces the legacy verdict for the real registered rule catalogue', () => {
    const realCombos: ScanReason[][] = [
      [],
      [reason('pe-unsigned', 'info')],
      [reason('executable-extension', 'warning')],
      [reason('macro-enabled-document', 'warning'), reason('pe-suspicious-imports', 'warning')],
      [reason('pe-high-entropy-section', 'warning'), reason('pe-possible-packing', 'warning'), reason('executable-extension', 'warning')],
      [reason('known-malicious-hash', 'critical')],
      [reason('double-extension-masquerade', 'critical'), reason('executable-extension', 'warning')],
      [reason('archive-unreadable', 'info'), reason('archive-too-large', 'critical')],
    ];

    for (const reasons of realCombos) {
      expect(verdictFromRiskLevel(assessRisk(reasons, SUBJECT).riskLevel)).toBe(legacyVerdictFromReasons(reasons));
    }
  });
});

// ---------------------------------------------------------------------------
// End-to-end integration with the real scanners
// ---------------------------------------------------------------------------

describe('integration with the scanning pipeline', () => {
  async function withTempDir<T>(fn: (dir: string) => Promise<T>): Promise<T> {
    const dir = await mkdtemp(path.join(tmpdir(), 'athoes-risk-'));
    try {
      return await fn(dir);
    } finally {
      await rm(dir, { recursive: true, force: true });
    }
  }

  async function makeBlocklist(dir: string): Promise<Blocklist> {
    const blocklist = new Blocklist(path.join(dir, 'hashes.json'), path.join(dir, 'domains.json'));
    await blocklist.load();
    return blocklist;
  }

  it('classifies the EICAR test file as MALICIOUS with HIGH confidence', async () => {
    await withTempDir(async (dir) => {
      const blocklist = await makeBlocklist(dir);
      await blocklist.addHash(EICAR_SHA256, 'EICAR standard antivirus test file');
      const file = path.join(dir, 'eicar.com');
      await writeFile(file, EICAR);

      const assessment = await assessFile(file, blocklist);

      expect(assessment.risk.riskLevel).toBe(RiskLevel.MALICIOUS);
      expect(assessment.risk.confidence).toBe(Confidence.HIGH);
      expect(assessment.risk.recommendedAction).toBe(RecommendedAction.QUARANTINE);
      expect(assessment.risk.sources).toContain(EvidenceSource.HASH);
      expect(assessment.verdict).toBe('malicious');
      // The Phase 2 human-readable reason must survive into the evidence model.
      expect(assessment.risk.evidence.some((e) => e.message.includes('EICAR'))).toBe(true);
    });
  });

  it('classifies an ordinary text file as CLEAN with no evidence', async () => {
    await withTempDir(async (dir) => {
      const blocklist = await makeBlocklist(dir);
      const file = path.join(dir, 'notes.txt');
      await writeFile(file, 'just some notes');

      const assessment = await assessFile(file, blocklist);

      expect(assessment.risk.riskLevel).toBe(RiskLevel.CLEAN);
      expect(assessment.risk.score).toBe(0);
      expect(assessment.risk.evidence).toHaveLength(0);
      expect(assessment.risk.recommendedAction).toBe(RecommendedAction.ALLOW);
      expect(assessment.verdict).toBe('clean');
    });
  });

  it('classifies a double-extension masquerade as MALICIOUS, preserving quarantine behavior', async () => {
    await withTempDir(async (dir) => {
      const blocklist = await makeBlocklist(dir);
      const file = path.join(dir, 'invoice.pdf.exe');
      await writeFile(file, 'MZ-not-a-real-pe-but-fine-for-name-check');

      const assessment = await assessFile(file, blocklist);

      expect(assessment.risk.riskLevel).toBe(RiskLevel.MALICIOUS);
      expect(assessment.verdict).toBe('malicious');
      expect(assessment.risk.recommendedAction).toBe(RecommendedAction.QUARANTINE);
    });
  });

  it('classifies a plain executable as SUSPICIOUS, not MALICIOUS', async () => {
    await withTempDir(async (dir) => {
      const blocklist = await makeBlocklist(dir);
      const file = path.join(dir, 'installer.exe');
      await writeFile(file, 'not-actually-a-pe-header');

      const assessment = await assessFile(file, blocklist);

      expect(assessment.risk.riskLevel).toBe(RiskLevel.SUSPICIOUS);
      expect(assessment.verdict).toBe('suspicious');
      expect(assessment.risk.recommendedAction).toBe(RecommendedAction.WARN);
    });
  });

  it('agrees with the legacy verdict rule on every real scanned file', async () => {
    await withTempDir(async (dir) => {
      const blocklist = await makeBlocklist(dir);
      await blocklist.addHash(EICAR_SHA256, 'EICAR standard antivirus test file');

      const fixtures: [string, string][] = [
        ['notes.txt', 'just some notes'],
        ['installer.exe', 'not-a-pe'],
        ['invoice.pdf.exe', 'MZ...'],
        ['eicar.com', EICAR],
        ['macro.docm', 'fake macro document'],
      ];

      for (const [name, contents] of fixtures) {
        const file = path.join(dir, name);
        await writeFile(file, contents);
        const assessment = await assessFile(file, blocklist);
        expect(assessment.verdict, `verdict drift for ${name}`).toBe(legacyVerdictFromReasons(assessment.reasons));
      }
    });
  });
});
