import type { FSWatcher } from 'chokidar' with { 'resolution-mode': 'import' };
import { randomUUID } from 'crypto';
import * as path from 'path';
import { assessFile } from '../scanner/riskEngine';
import { moveToQuarantine } from '../scanner/quarantine';
import type { ThreatIntelSource } from '../intel/types';
import type { Store } from '../database/store';
import type { ScanResult, QuarantineRecord } from '../scanner/types';

const IGNORED_SUFFIXES = /\.(crdownload|tmp|part|partial|download|athquar)$/i;
const IGNORED_NAMES = /^(desktop\.ini|thumbs\.db)$/i;

export interface WatcherCallbacks {
  onScan: (result: ScanResult) => void;
  onQuarantine: (record: QuarantineRecord) => void;
}

export class DownloadsWatcher {
  private watcher: FSWatcher | null = null;
  private suppressedPaths = new Set<string>();

  constructor(
    private watchDir: string,
    private readonly quarantineDir: string,
    private readonly intel: ThreatIntelSource,
    private readonly store: Store,
    private readonly callbacks: WatcherCallbacks,
  ) {}

  /**
   * Resolves once chokidar's initial directory scan is complete. A file
   * written before that point can be folded into the initial snapshot
   * (suppressed by ignoreInitial) instead of firing a real 'add' event, so
   * callers that need to guarantee detection of a specific write should
   * await this before writing.
   */
  async start(): Promise<void> {
    // Await the previous watcher's teardown before building a new one, so a
    // rapid stop/start (toggling real-time protection, changing the watched
    // folder) can't leave two chokidar instances briefly watching at once.
    await this.closeWatcher();
    // chokidar ships ESM-only; a dynamic import keeps this file CommonJS
    // (required for the Electron main process) while still consuming it.
    const { watch } = await import('chokidar');
    const watcher = watch(this.watchDir, {
      ignoreInitial: true,
      depth: 0,
      awaitWriteFinish: { stabilityThreshold: 800, pollInterval: 100 },
      ignored: (filePath: string) => {
        const name = path.basename(filePath);
        return IGNORED_SUFFIXES.test(name) || IGNORED_NAMES.test(name);
      },
    });
    this.watcher = watcher;

    watcher.on('add', (filePath) => {
      if (this.suppressedPaths.delete(path.resolve(filePath))) return;
      this.handleNewFile(filePath).catch((err) => {
        console.error('[ATHOES watcher] scan failed for', filePath, err);
      });
    });

    watcher.on('error', (err) => {
      console.error('[ATHOES watcher] error', err);
    });

    return new Promise((resolve) => watcher.once('ready', () => resolve()));
  }

  stop(): void {
    void this.closeWatcher();
  }

  private async closeWatcher(): Promise<void> {
    const existing = this.watcher;
    this.watcher = null;
    if (existing) await existing.close();
  }

  /** True while a chokidar watcher is actually attached to the watched folder. */
  isRunning(): boolean {
    return this.watcher !== null;
  }

  getWatchDir(): string {
    return this.watchDir;
  }

  /**
   * Call before writing a file back into the watched folder (e.g. restoring
   * from quarantine) so the next 'add' for that exact path is treated as
   * already-handled instead of being re-scanned and re-quarantined.
   */
  suppressNextScan(filePath: string): void {
    this.suppressedPaths.add(path.resolve(filePath));
  }

  setWatchDir(dir: string): void {
    this.watchDir = dir;
    if (this.watcher) {
      this.start().catch((err) => console.error('[ATHOES watcher] failed to restart on new folder', err));
    }
  }

  /** Exposed so a manual "scan now" and the watcher share one code path. */
  async handleNewFile(filePath: string): Promise<ScanResult> {
    const settings = this.store.getSettings();
    const assessment = await assessFile(filePath, this.intel);
    const id = randomUUID();
    const scannedAt = new Date().toISOString();

    let quarantined = false;
    let quarantinePath: string | null = null;

    const shouldQuarantine =
      settings.protectionEnabled &&
      settings.downloadProtectionEnabled &&
      assessment.verdict === 'malicious';

    if (shouldQuarantine) {
      try {
        quarantinePath = await moveToQuarantine(filePath, this.quarantineDir, id);
        quarantined = true;
      } catch (err) {
        console.error('[ATHOES watcher] quarantine failed for', filePath, err);
      }
    }

    const result: ScanResult = {
      id,
      filePath,
      fileName: assessment.fileName,
      sizeBytes: assessment.sizeBytes,
      sha256: assessment.sha256,
      verdict: assessment.verdict,
      reasons: assessment.reasons,
      scannedAt,
      quarantined,
      quarantinePath,
      riskLevel: assessment.risk.riskLevel,
      riskScore: assessment.risk.score,
      confidence: assessment.risk.confidence,
    };

    const record: QuarantineRecord | null =
      quarantined && quarantinePath
        ? {
            id,
            scanId: id,
            originalPath: filePath,
            quarantinePath,
            fileName: assessment.fileName,
            sha256: assessment.sha256,
            verdict: assessment.verdict,
            reasons: assessment.reasons,
            quarantinedAt: scannedAt,
            restored: false,
          }
        : null;

    // One transaction for both rows. Writing them separately could commit a
    // scan saying `quarantined = 1` and then fail before its quarantine
    // record existed, leaving an orphan the UI would report as quarantined
    // forever and no later code path could repair.
    //
    // The file move above is a separate concern and is NOT undone if this
    // throws: putting a known-malicious file back in Downloads to tidy up
    // bookkeeping would be the wrong trade. The threat stays neutralized in
    // quarantine, and the incident view already reports a missing record
    // honestly rather than guessing.
    try {
      this.store.recordScan(result, record);
    } catch (err) {
      console.error(
        '[ATHOES watcher] failed to record scan for',
        filePath,
        record ? '- the file IS quarantined on disk but has no database record' : '',
        err,
      );
      throw err;
    }

    this.callbacks.onScan(result);
    if (record) this.callbacks.onQuarantine(record);

    return result;
  }
}
