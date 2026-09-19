import { describe, it, expect } from 'vitest';
import {
  buildScanNotification,
  ScanNotificationDeduper,
  shouldShowScanNotification,
} from '../desktop/notifications/scanNotification';
import type { ScanResult } from '../desktop/scanner/types';
import { Confidence, RiskLevel } from '../desktop/risk/types';

function makeResult(overrides: Partial<ScanResult> = {}): ScanResult {
  return {
    id: 'r1',
    filePath: 'C:/Downloads/file.exe',
    fileName: 'file.exe',
    sizeBytes: 123,
    sha256: 'abc123',
    verdict: 'clean',
    reasons: [],
    scannedAt: new Date().toISOString(),
    quarantined: false,
    quarantinePath: null,
    riskLevel: RiskLevel.CLEAN,
    riskScore: 0,
    confidence: Confidence.MEDIUM,
    ...overrides,
  };
}

describe('buildScanNotification', () => {
  it('builds a "file is safe" notification for a clean verdict', () => {
    const content = buildScanNotification(makeResult({ verdict: 'clean', fileName: 'notes.txt' }));
    expect(content.title).toBe('ATHOES — File is safe');
    expect(content.body).toBe('notes.txt');
    expect(content.urgency).toBe('normal');
  });

  it('builds a "potentially unsafe" notification for a suspicious verdict, including the top reason', () => {
    const content = buildScanNotification(
      makeResult({
        verdict: 'suspicious',
        fileName: 'installer.exe',
        reasons: [{ code: 'executable-extension', message: 'runs code directly when opened', severity: 'warning' }],
      }),
    );
    expect(content.title).toBe('ATHOES — Potentially unsafe file detected');
    expect(content.body).toBe('installer.exe — runs code directly when opened');
    expect(content.urgency).toBe('normal');
  });

  it('builds a "threat detected and quarantined" notification for a quarantined malicious verdict', () => {
    const content = buildScanNotification(
      makeResult({
        verdict: 'malicious',
        fileName: 'invoice.pdf.exe',
        quarantined: true,
        reasons: [{ code: 'double-extension-masquerade', message: 'disguised executable', severity: 'critical' }],
      }),
    );
    expect(content.title).toBe('ATHOES — Threat detected');
    expect(content.body).toBe('Threat detected and quarantined.');
    expect(content.urgency).toBe('critical');
  });

  it('builds a "threat detected" notification with the reason when a malicious file was not quarantined', () => {
    const content = buildScanNotification(
      makeResult({
        verdict: 'malicious',
        fileName: 'eicar.com',
        quarantined: false,
        reasons: [{ code: 'known-malicious-hash', message: 'matches a known threat', severity: 'critical' }],
      }),
    );
    expect(content.title).toBe('ATHOES — Threat detected');
    expect(content.body).toBe('eicar.com — matches a known threat');
  });
});

describe('ScanNotificationDeduper', () => {
  it('suppresses a duplicate filesystem event for the same file within the TTL window', () => {
    const deduper = new ScanNotificationDeduper(5000);
    const result = makeResult();
    const key = ScanNotificationDeduper.keyFor(result);

    expect(deduper.shouldNotify(key, 1000)).toBe(true);
    // A second 'add' event for the exact same file fires moments later.
    expect(deduper.shouldNotify(key, 1500)).toBe(false);
  });

  it('allows a notification again once the TTL has elapsed', () => {
    const deduper = new ScanNotificationDeduper(5000);
    const result = makeResult();
    const key = ScanNotificationDeduper.keyFor(result);

    expect(deduper.shouldNotify(key, 1000)).toBe(true);
    expect(deduper.shouldNotify(key, 7000)).toBe(true);
  });

  it('treats a different file (different path/hash/verdict) as a distinct key', () => {
    const deduper = new ScanNotificationDeduper(5000);
    const a = ScanNotificationDeduper.keyFor(makeResult({ filePath: 'C:/Downloads/a.exe', sha256: 'a' }));
    const b = ScanNotificationDeduper.keyFor(makeResult({ filePath: 'C:/Downloads/b.exe', sha256: 'b' }));

    expect(deduper.shouldNotify(a, 1000)).toBe(true);
    expect(deduper.shouldNotify(b, 1000)).toBe(true);
  });
});

describe('shouldShowScanNotification', () => {
  it('shows nothing when scan notifications are disabled in settings', () => {
    const deduper = new ScanNotificationDeduper();
    const result = makeResult();

    expect(shouldShowScanNotification(deduper, false, result, 1000)).toBe(false);
  });

  it('does not consume the dedup slot while disabled, so a later enable still notifies', () => {
    const deduper = new ScanNotificationDeduper(5000);
    const result = makeResult();

    expect(shouldShowScanNotification(deduper, false, result, 1000)).toBe(false);
    expect(shouldShowScanNotification(deduper, true, result, 1200)).toBe(true);
  });

  it('shows once when enabled, then suppresses the duplicate event', () => {
    const deduper = new ScanNotificationDeduper(5000);
    const result = makeResult();

    expect(shouldShowScanNotification(deduper, true, result, 1000)).toBe(true);
    expect(shouldShowScanNotification(deduper, true, result, 1200)).toBe(false);
  });
});
