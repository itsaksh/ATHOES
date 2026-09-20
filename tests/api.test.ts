import { describe, it, expect, beforeAll, afterAll } from 'vitest';
import { mkdtemp, writeFile, rm } from 'fs/promises';
import { tmpdir } from 'os';
import * as path from 'path';
import type { Server } from 'http';
import { createApiServer, listen, API_HOST } from '../desktop/api/server';
import { PairingToken } from '../desktop/api/token';
import { Blocklist } from '../desktop/scanner/blocklist';
import { Store } from '../desktop/database/store';

let dir: string;
let server: Server;
let port: number;
let token: string;
let store: Store;
let downloadEvents: { url: string; filename: string }[] = [];

function url(p: string): string {
  return `http://${API_HOST}:${port}${p}`;
}

function headers(): Record<string, string> {
  return { 'X-Athoes-Token': token, 'Content-Type': 'application/json' };
}

beforeAll(async () => {
  dir = await mkdtemp(path.join(tmpdir(), 'athoes-api-'));

  const pairingToken = new PairingToken(dir);
  token = await pairingToken.load();

  const blocklist = new Blocklist(path.join(dir, 'hashes.json'), path.join(dir, 'domains.json'));
  await blocklist.load();
  await blocklist.addDomain('evil.example', 'test entry');

  store = new Store(dir, dir);
  await store.load();

  // Seed a quarantined file so restore/delete routes have something to act on.
  const quarantineDir = path.join(dir, 'quarantine');
  const quarantinePath = path.join(quarantineDir, 'seed.athquar');
  await writeFile(path.join(dir, 'placeholder'), 'x'); // ensure dir exists via sibling write below
  const { mkdir } = await import('fs/promises');
  await mkdir(quarantineDir, { recursive: true });
  await writeFile(quarantinePath, Buffer.from([0x11 ^ 0xae]));
  store.addQuarantineRecord({
    id: 'seed-1',
    scanId: 'seed-1',
    originalPath: path.join(dir, 'restored-seed.exe'),
    quarantinePath,
    fileName: 'seed.exe',
    sha256: 'deadbeef',
    verdict: 'malicious',
    reasons: [],
    quarantinedAt: new Date().toISOString(),
    restored: false,
  });

  server = createApiServer({
    token: pairingToken,
    blocklist,
    store,
    quarantineDir,
    onDownloadDetected: (info) => downloadEvents.push(info),
  });
  port = await listen(server, 0);
});

afterAll(async () => {
  await new Promise((resolve) => server.close(resolve));
  store.close();
  await rm(dir, { recursive: true, force: true });
});

describe('ATHOES localhost API', () => {
  it('answers the unauthenticated health check', async () => {
    const res = await fetch(url('/api/health'));
    expect(res.status).toBe(200);
    expect(await res.json()).toEqual({ ok: true });
  });

  it('rejects requests without a valid token', async () => {
    const res = await fetch(url('/api/status'));
    expect(res.status).toBe(401);

    const badToken = await fetch(url('/api/status'), { headers: { 'X-Athoes-Token': 'wrong' } });
    expect(badToken.status).toBe(401);
  });

  it('returns status with a valid token', async () => {
    const res = await fetch(url('/api/status'), { headers: headers() });
    expect(res.status).toBe(200);
    const body = await res.json();
    expect(body.protectionEnabled).toBe(true);
    expect(typeof body.filesScanned).toBe('number');
  });

  it('returns the domain blocklist', async () => {
    const res = await fetch(url('/api/blocklist/domains'), { headers: headers() });
    const body = await res.json();
    expect(body.domains).toContain('evil.example');
  });

  it('checks a url against the blocklist', async () => {
    const blocked = await fetch(url('/api/check-url'), {
      method: 'POST',
      headers: headers(),
      body: JSON.stringify({ url: 'https://evil.example/malware' }),
    }).then((r) => r.json());
    expect(blocked.blocked).toBe(true);

    const clean = await fetch(url('/api/check-url'), {
      method: 'POST',
      headers: headers(),
      body: JSON.stringify({ url: 'https://example.com' }),
    }).then((r) => r.json());
    expect(clean.blocked).toBe(false);
  });

  it('records a download-detected notification from the extension', async () => {
    const res = await fetch(url('/api/download-detected'), {
      method: 'POST',
      headers: headers(),
      body: JSON.stringify({ url: 'https://example.com/file.exe', filename: 'file.exe' }),
    });
    expect(res.status).toBe(202);
    expect(downloadEvents).toContainEqual({ url: 'https://example.com/file.exe', filename: 'file.exe' });
  });

  it('lists, restores, and deletes quarantine records', async () => {
    const list = await fetch(url('/api/quarantine'), { headers: headers() }).then((r) => r.json());
    expect(list.quarantine).toHaveLength(1);
    expect(list.quarantine[0].id).toBe('seed-1');

    const restore = await fetch(url('/api/quarantine/seed-1/restore'), { method: 'POST', headers: headers() });
    expect(restore.status).toBe(200);

    const afterRestore = await fetch(url('/api/quarantine'), { headers: headers() }).then((r) => r.json());
    expect(afterRestore.quarantine).toHaveLength(0);

    const missing = await fetch(url('/api/quarantine/does-not-exist/delete'), { method: 'POST', headers: headers() });
    expect(missing.status).toBe(404);
  });

  it('sets CORS headers only for chrome-extension origins', async () => {
    const fromExtension = await fetch(url('/api/health'), { headers: { Origin: 'chrome-extension://abc123' } });
    expect(fromExtension.headers.get('access-control-allow-origin')).toBe('chrome-extension://abc123');

    const fromWebpage = await fetch(url('/api/health'), { headers: { Origin: 'https://attacker.example' } });
    expect(fromWebpage.headers.get('access-control-allow-origin')).toBeNull();
  });
});
