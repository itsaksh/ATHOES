import { describe, it, expect, beforeEach, afterEach } from 'vitest';
import { mkdtemp, writeFile, rm } from 'fs/promises';
import { tmpdir } from 'os';
import * as path from 'path';
import { DownloadsWatcher } from '../desktop/watcher/downloadsWatcher';
import { Blocklist } from '../desktop/scanner/blocklist';
import { Store } from '../desktop/database/store';
import { restoreFromQuarantine } from '../desktop/scanner/quarantine';
import type { ScanResult, QuarantineRecord } from '../desktop/scanner/types';

const EICAR = 'X5O!P%@AP[4\\PZX54(P^)7CC)7}$EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*';
const EICAR_SHA256 = '275a021bbfb6489e54d471899f7db9d1663fc695ec2fe2a2c4538aabf651fd0f';

let dir: string;
let watchDir: string;
let watcher: DownloadsWatcher;
let currentStore: Store | undefined;

beforeEach(async () => {
  dir = await mkdtemp(path.join(tmpdir(), 'athoes-watch-'));
  watchDir = path.join(dir, 'downloads');
  const { mkdir } = await import('fs/promises');
  await mkdir(watchDir, { recursive: true });
});

afterEach(async () => {
  watcher?.stop();
  currentStore?.close();
  currentStore = undefined;
  await rm(dir, { recursive: true, force: true });
});

async function setup() {
  const blocklist = new Blocklist(path.join(dir, 'hashes.json'), path.join(dir, 'domains.json'));
  await blocklist.load();
  await blocklist.addHash(EICAR_SHA256, 'EICAR standard antivirus test file');

  const store = new Store(dir, watchDir);
  await store.load();
  currentStore = store;

  const scans: ScanResult[] = [];
  const quarantines: QuarantineRecord[] = [];

  watcher = new DownloadsWatcher(watchDir, path.join(dir, 'quarantine'), blocklist, store, {
    onScan: (r) => scans.push(r),
    onQuarantine: (q) => quarantines.push(q),
  });

  return { blocklist, store, scans, quarantines };
}

function waitFor(predicate: () => boolean, timeoutMs = 4000): Promise<void> {
  return new Promise((resolve, reject) => {
    const start = Date.now();
    const tick = () => {
      if (predicate()) return resolve();
      if (Date.now() - start > timeoutMs) return reject(new Error('timed out waiting for condition'));
      setTimeout(tick, 50);
    };
    tick();
  });
}

describe('DownloadsWatcher', () => {
  it('detects, scans, and quarantines a malicious file dropped into the watched folder', async () => {
    const { scans, quarantines, store } = await setup();
    await watcher.start();

    await writeFile(path.join(watchDir, 'eicar.com'), EICAR);

    await waitFor(() => scans.length === 1);
    expect(scans[0].verdict).toBe('malicious');
    expect(scans[0].quarantined).toBe(true);

    await waitFor(() => quarantines.length === 1);
    expect(quarantines[0].fileName).toBe('eicar.com');

    // Original file should be gone from Downloads once quarantined.
    const { access } = await import('fs/promises');
    await expect(access(path.join(watchDir, 'eicar.com'))).rejects.toThrow();

    expect(store.getStatus().threatsDetected).toBe(1);
    expect(store.getQuarantineList()).toHaveLength(1);
  }, 8000);

  it('does not re-quarantine a file restored back into the watched folder', async () => {
    // Regression test: restoring writes the file back into Downloads, which
    // the watcher would otherwise see as a brand-new download and re-flag.
    const { scans, quarantines } = await setup();
    await watcher.start();

    await writeFile(path.join(watchDir, 'eicar2.com'), EICAR);
    await waitFor(() => quarantines.length === 1);

    const record = quarantines[0];
    watcher.suppressNextScan(record.originalPath);
    await restoreFromQuarantine(record.quarantinePath, record.originalPath, path.join(dir, 'quarantine'));

    // Give the watcher a real chance to (wrongly) pick this up if the fix regresses.
    await new Promise((r) => setTimeout(r, 1500));

    expect(scans).toHaveLength(1);
    expect(quarantines).toHaveLength(1);

    const { readFile } = await import('fs/promises');
    await expect(readFile(path.join(watchDir, 'eicar2.com'), 'utf8')).resolves.toBe(EICAR);
  }, 8000);

  it('leaves a clean file in place and does not quarantine it', async () => {
    const { scans, store } = await setup();
    await watcher.start();

    await writeFile(path.join(watchDir, 'notes.txt'), 'hello world');

    await waitFor(() => scans.length === 1);
    expect(scans[0].verdict).toBe('clean');
    expect(scans[0].quarantined).toBe(false);

    const { access } = await import('fs/promises');
    await expect(access(path.join(watchDir, 'notes.txt'))).resolves.toBeUndefined();
    expect(store.getStatus().quarantined).toBe(0);
  }, 8000);

  it('attaches the risk assessment to a quarantined scan result and its history row', async () => {
    const { scans, quarantines, store } = await setup();
    await watcher.start();

    await writeFile(path.join(watchDir, 'eicar3.com'), EICAR);

    await waitFor(() => scans.length === 1);
    expect(scans[0].riskLevel).toBe('MALICIOUS');
    expect(scans[0].riskScore).toBeGreaterThanOrEqual(100);
    expect(scans[0].confidence).toBe('HIGH');

    // Quarantine still happens, driven by the legacy verdict as before.
    expect(scans[0].verdict).toBe('malicious');
    await waitFor(() => quarantines.length === 1);

    // And the assessment is persisted, not just broadcast.
    const [row] = store.getRecentActivity(1);
    expect(row.riskLevel).toBe('MALICIOUS');
    expect(row.confidence).toBe('HIGH');
  }, 8000);

  it('records a clean file as CLEAN with a zero score', async () => {
    const { scans, store } = await setup();
    await watcher.start();

    await writeFile(path.join(watchDir, 'readme.txt'), 'nothing to see here');

    await waitFor(() => scans.length === 1);
    expect(scans[0].riskLevel).toBe('CLEAN');
    expect(scans[0].riskScore).toBe(0);
    expect(scans[0].quarantined).toBe(false);

    const [row] = store.getRecentActivity(1);
    expect(row.riskLevel).toBe('CLEAN');
    expect(row.riskScore).toBe(0);
  }, 8000);

  it('ignores partial-download temp files', async () => {
    const { scans } = await setup();
    await watcher.start();

    await writeFile(path.join(watchDir, 'movie.mp4.crdownload'), 'partial-bytes');
    // Give the watcher a moment — it should not fire for the .crdownload file.
    await new Promise((r) => setTimeout(r, 1200));
    expect(scans).toHaveLength(0);
  }, 8000);
});
