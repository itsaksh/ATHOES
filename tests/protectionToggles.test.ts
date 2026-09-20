import { describe, it, expect, beforeEach, afterEach } from 'vitest';
import { mkdtemp, writeFile, rm, mkdir, stat } from 'fs/promises';
import { tmpdir } from 'os';
import * as path from 'path';
import type { Server } from 'http';
import { createApiServer, listen, webProtectionActive, API_HOST } from '../desktop/api/server';
import { PairingToken } from '../desktop/api/token';
import { Blocklist } from '../desktop/scanner/blocklist';
import { Store } from '../desktop/database/store';
import { DownloadsWatcher } from '../desktop/watcher/downloadsWatcher';
import { reconcileWatcher } from '../desktop/ipc/settingsHandlers';
import { moveToQuarantine, restoreFromQuarantine } from '../desktop/scanner/quarantine';
import { ScanNotificationDeduper } from '../desktop/notifications/scanNotification';

let dir: string;
let watchDir: string;
let store: Store | undefined;
let watcher: DownloadsWatcher | undefined;

beforeEach(async () => {
  dir = await mkdtemp(path.join(tmpdir(), 'athoes-toggles-'));
  watchDir = path.join(dir, 'downloads');
  await mkdir(watchDir, { recursive: true });
});

afterEach(async () => {
  watcher?.stop();
  watcher = undefined;
  store?.close();
  store = undefined;
  await rm(dir, { recursive: true, force: true });
});

async function setup() {
  const blocklist = new Blocklist(path.join(dir, 'hashes.json'), path.join(dir, 'domains.json'));
  await blocklist.load();
  await blocklist.addDomain('evil.example', 'test entry');

  const s = new Store(dir, watchDir);
  await s.load();
  store = s;

  const w = new DownloadsWatcher(watchDir, path.join(dir, 'quarantine'), blocklist, s, {
    onScan: () => {},
    onQuarantine: () => {},
  });
  watcher = w;

  return { blocklist, store: s, watcher: w };
}

// ---------------------------------------------------------------------------
// Real-time protection toggle
// ---------------------------------------------------------------------------

describe('real-time protection toggle', () => {
  it('starts the watcher when protection and real-time scanning are both on', async () => {
    const { store: s, watcher: w } = await setup();
    expect(w.isRunning()).toBe(false);

    await reconcileWatcher(s, w);
    expect(w.isRunning()).toBe(true);
  });

  it('stops the watcher when real-time scanning is switched off', async () => {
    const { store: s, watcher: w } = await setup();
    await reconcileWatcher(s, w);
    expect(w.isRunning()).toBe(true);

    s.updateSettings({ realTimeProtectionEnabled: false });
    await reconcileWatcher(s, w);
    expect(w.isRunning()).toBe(false);
  });

  it('stops the watcher when the master protection switch is turned off', async () => {
    const { store: s, watcher: w } = await setup();
    await reconcileWatcher(s, w);
    expect(w.isRunning()).toBe(true);

    s.updateSettings({ protectionEnabled: false });
    await reconcileWatcher(s, w);
    expect(w.isRunning()).toBe(false);
  });

  it('does not restart the watcher while the master switch stays off', async () => {
    const { store: s, watcher: w } = await setup();
    s.updateSettings({ protectionEnabled: false });
    await reconcileWatcher(s, w);
    expect(w.isRunning()).toBe(false);

    // Real-time on, but master still off — must remain stopped.
    s.updateSettings({ realTimeProtectionEnabled: true });
    await reconcileWatcher(s, w);
    expect(w.isRunning()).toBe(false);
  });

  it('actually stops scanning files once switched off', async () => {
    const blocklist = new Blocklist(path.join(dir, 'hashes.json'), path.join(dir, 'domains.json'));
    await blocklist.load();
    const s = new Store(dir, watchDir);
    await s.load();
    store = s;

    const scans: string[] = [];
    const w = new DownloadsWatcher(watchDir, path.join(dir, 'quarantine'), blocklist, s, {
      onScan: (r) => scans.push(r.fileName),
      onQuarantine: () => {},
    });
    watcher = w;

    await reconcileWatcher(s, w);
    await writeFile(path.join(watchDir, 'first.txt'), 'hello');
    await new Promise((r) => setTimeout(r, 1500));
    expect(scans).toEqual(['first.txt']);

    s.updateSettings({ realTimeProtectionEnabled: false });
    await reconcileWatcher(s, w);

    await writeFile(path.join(watchDir, 'second.txt'), 'hello again');
    await new Promise((r) => setTimeout(r, 1500));
    // Nothing new — the toggle genuinely took effect.
    expect(scans).toEqual(['first.txt']);
  }, 15000);

  it('is idempotent — reconciling twice does not double-start', async () => {
    const { store: s, watcher: w } = await setup();
    await reconcileWatcher(s, w);
    await reconcileWatcher(s, w);
    expect(w.isRunning()).toBe(true);
  });
});

// ---------------------------------------------------------------------------
// Web protection toggle
// ---------------------------------------------------------------------------

describe('web protection toggle', () => {
  let server: Server;
  let port: number;
  let token: string;

  async function startApi() {
    const { blocklist, store: s } = await setup();
    const pairingToken = new PairingToken(dir);
    token = await pairingToken.load();
    server = createApiServer({ token: pairingToken, blocklist, store: s });
    port = await listen(server, 0);
    return s;
  }

  afterEach(async () => {
    if (server) await new Promise((resolve) => server.close(resolve));
  });

  function get(p: string) {
    return fetch(`http://${API_HOST}:${port}${p}`, { headers: { 'X-Athoes-Token': token } });
  }

  it('reports web protection as active by default', async () => {
    const s = await startApi();
    expect(webProtectionActive(s)).toBe(true);
  });

  it('serves the domain blocklist while web protection is on', async () => {
    await startApi();
    const body = await (await get('/api/blocklist/domains')).json();
    expect(body.domains).toContain('evil.example');
    expect(body.webProtectionEnabled).toBe(true);
  });

  it('serves an EMPTY blocklist once web protection is switched off', async () => {
    const s = await startApi();
    s.updateSettings({ webProtectionEnabled: false });

    const body = await (await get('/api/blocklist/domains')).json();
    // Empty rather than merely flagged, so even a stale extension stops blocking.
    expect(body.domains).toEqual([]);
    expect(body.webProtectionEnabled).toBe(false);
  });

  it('serves an empty blocklist when the master switch is off', async () => {
    const s = await startApi();
    s.updateSettings({ protectionEnabled: false });

    const body = await (await get('/api/blocklist/domains')).json();
    expect(body.domains).toEqual([]);
    expect(body.webProtectionEnabled).toBe(false);
  });

  it('stops reporting URLs as blocked once web protection is off', async () => {
    const s = await startApi();

    const before = await (
      await fetch(`http://${API_HOST}:${port}/api/check-url`, {
        method: 'POST',
        headers: { 'X-Athoes-Token': token, 'Content-Type': 'application/json' },
        body: JSON.stringify({ url: 'https://evil.example/malware' }),
      })
    ).json();
    expect(before.blocked).toBe(true);

    s.updateSettings({ webProtectionEnabled: false });

    const after = await (
      await fetch(`http://${API_HOST}:${port}/api/check-url`, {
        method: 'POST',
        headers: { 'X-Athoes-Token': token, 'Content-Type': 'application/json' },
        body: JSON.stringify({ url: 'https://evil.example/malware' }),
      })
    ).json();
    expect(after.blocked).toBe(false);
  });

  it('restores blocking when web protection is switched back on', async () => {
    const s = await startApi();
    s.updateSettings({ webProtectionEnabled: false });
    s.updateSettings({ webProtectionEnabled: true });

    const body = await (await get('/api/blocklist/domains')).json();
    expect(body.domains).toContain('evil.example');
    expect(body.webProtectionEnabled).toBe(true);
  });
});

// ---------------------------------------------------------------------------
// Streaming quarantine
// ---------------------------------------------------------------------------

describe('quarantine streaming', () => {
  it('round-trips a file larger than a single stream chunk byte-for-byte', async () => {
    const quarantineDir = path.join(dir, 'quarantine');
    const original = path.join(dir, 'big.bin');

    // 5MB of non-uniform bytes — comfortably more than one 64KB chunk, so the
    // transform is exercised across many chunk boundaries.
    const payload = Buffer.alloc(5 * 1024 * 1024);
    for (let i = 0; i < payload.length; i++) payload[i] = (i * 31) % 251;
    await writeFile(original, payload);

    const quarantinePath = await moveToQuarantine(original, quarantineDir, 'big-1');
    await expect(stat(original)).rejects.toThrow();

    // The quarantined copy must not be the original bytes.
    const { readFile } = await import('fs/promises');
    const scrambled = await readFile(quarantinePath);
    expect(scrambled.equals(payload)).toBe(false);
    expect(scrambled.length).toBe(payload.length);

    await restoreFromQuarantine(quarantinePath, original, quarantineDir);
    const restored = await readFile(original);
    expect(restored.equals(payload)).toBe(true);
  }, 20000);

  it('handles an empty file without producing a corrupt artifact', async () => {
    const quarantineDir = path.join(dir, 'quarantine');
    const original = path.join(dir, 'empty.bin');
    await writeFile(original, '');

    const quarantinePath = await moveToQuarantine(original, quarantineDir, 'empty-1');
    await restoreFromQuarantine(quarantinePath, original, quarantineDir);

    const { readFile } = await import('fs/promises');
    expect((await readFile(original)).length).toBe(0);
  });

  it('leaves the original in place if the quarantine write fails', async () => {
    const original = path.join(dir, 'keepme.bin');
    await writeFile(original, 'important');

    // A quarantine "directory" that is actually an existing file makes the
    // write fail; the original must survive rather than being deleted anyway.
    const badDir = path.join(dir, 'not-a-dir');
    await writeFile(badDir, 'x');

    await expect(moveToQuarantine(original, badDir, 'fail-1')).rejects.toThrow();
    const { readFile } = await import('fs/promises');
    expect(await readFile(original, 'utf8')).toBe('important');
  });
});

// ---------------------------------------------------------------------------
// Notification deduper memory
// ---------------------------------------------------------------------------

describe('notification deduper pruning', () => {
  it('does not grow without bound as distinct files are scanned', () => {
    const deduper = new ScanNotificationDeduper(5000);

    // 500 distinct files, each 10 seconds apart — every entry is stale by the
    // time the next arrives, so nothing should accumulate.
    for (let i = 0; i < 500; i++) {
      deduper.shouldNotify(`file-${i}`, i * 10_000);
    }
    expect(deduper.size).toBe(1);
  });

  it('still suppresses a duplicate inside the window after pruning was added', () => {
    const deduper = new ScanNotificationDeduper(5000);
    expect(deduper.shouldNotify('same', 1000)).toBe(true);
    expect(deduper.shouldNotify('same', 2000)).toBe(false);
    expect(deduper.shouldNotify('same', 9000)).toBe(true);
  });

  it('keeps entries that are still inside their suppression window', () => {
    const deduper = new ScanNotificationDeduper(5000);
    deduper.shouldNotify('a', 1000);
    deduper.shouldNotify('b', 1100);
    deduper.shouldNotify('c', 1200);
    expect(deduper.size).toBe(3);
  });
});
