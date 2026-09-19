import type { ScanResult } from '../scanner/types';

export interface NotificationContent {
  title: string;
  body: string;
  urgency: 'normal' | 'critical';
}

/** Composes the desktop notification copy for a finished scan, per verdict. No Electron dependency — kept pure so it's unit-testable outside the Electron runtime. */
export function buildScanNotification(result: ScanResult): NotificationContent {
  const topReason = result.reasons[0]?.message;

  if (result.verdict === 'clean') {
    return { title: 'ATHOES — File is safe', body: result.fileName, urgency: 'normal' };
  }

  if (result.verdict === 'suspicious') {
    return {
      title: 'ATHOES — Potentially unsafe file detected',
      body: topReason ? `${result.fileName} — ${topReason}` : result.fileName,
      urgency: 'normal',
    };
  }

  // malicious
  return {
    title: 'ATHOES — Threat detected',
    body: result.quarantined
      ? 'Threat detected and quarantined.'
      : topReason
        ? `${result.fileName} — ${topReason}`
        : result.fileName,
    urgency: 'critical',
  };
}

/**
 * Suppresses a repeat notification for the same physical file scanned twice
 * in quick succession — chokidar or a flaky filesystem can occasionally fire
 * more than one 'add' event for a single download.
 */
export class ScanNotificationDeduper {
  private lastShown = new Map<string, number>();

  constructor(private readonly ttlMs = 5000) {}

  static keyFor(result: ScanResult): string {
    return `${result.filePath}:${result.sha256}:${result.verdict}`;
  }

  /**
   * Drops entries that are already past their suppression window. ATHOES runs
   * in the tray for days at a time, and without this the map grew by one
   * permanent entry per distinct file ever scanned.
   */
  private prune(now: number): void {
    for (const [key, shownAt] of this.lastShown) {
      if (now - shownAt >= this.ttlMs) this.lastShown.delete(key);
    }
  }

  shouldNotify(key: string, now: number = Date.now()): boolean {
    this.prune(now);
    const last = this.lastShown.get(key);
    if (last !== undefined && now - last < this.ttlMs) return false;
    this.lastShown.set(key, now);
    return true;
  }

  /** Number of live suppression entries — exposed so tests can assert pruning. */
  get size(): number {
    return this.lastShown.size;
  }
}

/**
 * Single gate a caller checks before showing a real OS notification: honors
 * the user's setting first, then dedupes. Kept pure/testable — the disabled
 * check intentionally does not touch the deduper, so toggling notifications
 * back on doesn't inherit a stale suppression window.
 */
export function shouldShowScanNotification(
  deduper: ScanNotificationDeduper,
  enabled: boolean,
  result: ScanResult,
  now: number = Date.now(),
): boolean {
  if (!enabled) return false;
  return deduper.shouldNotify(ScanNotificationDeduper.keyFor(result), now);
}
