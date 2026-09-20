import { describe, it, expect, beforeEach, afterEach } from 'vitest';
import { mkdtemp, writeFile, mkdir, rm, readFile, access, chmod } from 'fs/promises';
import { readFileSync, readdirSync } from 'fs';
import { tmpdir } from 'os';
import * as path from 'path';
import { DownloadsWatcher } from '../desktop/watcher/downloadsWatcher';
import { Blocklist } from '../desktop/scanner/blocklist';
import { Store } from '../desktop/database/store';
import { moveToQuarantine, restoreFromQuarantine, deleteQuarantined } from '../desktop/scanner/quarantine';

/**
 * Filenames and paths are attacker-controlled: whoever sends you a download
 * chooses the name. These tests cover the hostile shapes from the Phase 6
 * spec — traversal sequences, Unicode, quotes, HTML, absurd lengths and
 * collisions — and assert that none of them escape the quarantine directory,
 * corrupt stored data, or reach the renderer as anything but inert text.
 */

let dir: string;
let scanDir: string;
let quarantineDir: string;
let store: Store | undefined;
let watcher: DownloadsWatcher | undefined;

beforeEach(async () => {
  dir = await mkdtemp(path.join(tmpdir(), 'athoes-hostile-'));
  scanDir = path.join(dir, 'downloads');
  quarantineDir = path.join(dir, 'quarantine');
  await mkdir(scanDir, { recursive: true });
  await mkdir(quarantineDir, { recursive: true });
});

afterEach(async () => {
  watcher?.stop();
  watcher = undefined;
  store?.close();
  store = undefined;
  await rm(dir, { recursive: true, force: true }).catch(() => {});
});

async function setup() {
  const blocklist = new Blocklist(path.join(dir, 'h.json'), path.join(dir, 'd.json'));
  await blocklist.load();
  const s = new Store(dir, scanDir);
  await s.load();
  store = s;
  const w = new DownloadsWatcher(scanDir, quarantineDir, blocklist, s, {
    onScan: () => {},
    onQuarantine: () => {},
  });
  watcher = w;
  return { store: s, watcher: w };
}

// Windows forbids most of these in real filenames; these are the ones that
// are actually creatable and still worth proving safe.
const HOSTILE_NAMES = [
  'file with spaces.txt',
  'файл-кириллица.txt',
  '日本語のファイル.txt',
  'emoji-🔥-name.txt',
  "single'quote.txt",
  'name(with)parens.txt',
  'name;semicolon.txt',
  'name&ampersand.txt',
  'name$dollar.txt',
  'name`backtick.txt',
  'img src=x onerror=alert(1).txt',
  '..dotdot-prefix.txt',
  'trailing.dots...txt',
  '%2e%2e%2fencoded.txt',
];

describe('hostile filenames are scanned and stored safely', () => {
  it('scans each hostile name without error and records it verbatim', async () => {
    const { store: s, watcher: w } = await setup();

    for (const name of HOSTILE_NAMES) {
      const filePath = path.join(scanDir, name);
      await writeFile(filePath, 'harmless content');
      const result = await w.handleNewFile(filePath);

      // The name survives unmangled into the record the UI will render.
      expect(result.fileName, `fileName for ${name}`).toBe(name);
      expect(result.riskLevel).toBe('CLEAN');
    }

    const stored = s.queryActivity({ limit: 100 });
    for (const name of HOSTILE_NAMES) {
      expect(stored.some((r) => r.fileName === name), `${name} should be in history`).toBe(true);
    }
  });

  it('round-trips an HTML-shaped name through the database unchanged', async () => {
    // Windows forbids < > " | ? * : in filenames, so this name cannot be
    // created on disk here — but it can still reach the database from a
    // crafted archive entry or a record written on another platform, and the
    // UI must handle it. Exercise the storage layer directly.
    const { store: s } = await setup();
    const name = '<script>alert("xss")</script>.txt';
    s.addScanResult({
      id: 'html-name-1',
      filePath: `C:/downloads/${name}`,
      fileName: name,
      sizeBytes: 1,
      sha256: 'a'.repeat(64),
      verdict: 'clean',
      reasons: [],
      scannedAt: new Date().toISOString(),
      quarantined: false,
      quarantinePath: null,
      riskLevel: 'CLEAN',
      riskScore: 0,
      confidence: 'MEDIUM',
    });

    // Stored and returned as literal text — no escaping, no stripping, no
    // interpretation. React renders it as text; nothing here builds HTML.
    expect(s.getScanResult('html-name-1')?.fileName).toBe(name);
    expect(s.queryActivity({ search: '<script>' }).map((r) => r.fileName)).toEqual([name]);
  });

  it('finds a hostile name by search without the query being interpreted', async () => {
    const { store: s, watcher: w } = await setup();
    for (const name of ["single'quote.txt", 'ordinary.txt']) {
      const p = path.join(scanDir, name);
      await writeFile(p, 'x');
      await w.handleNewFile(p);
    }

    expect(s.queryActivity({ search: "single'quote" }).map((r) => r.fileName)).toEqual(["single'quote.txt"]);
    expect(s.queryActivity({ search: 'ordinary' }).map((r) => r.fileName)).toEqual(['ordinary.txt']);
  });

  it('treats SQL LIKE wildcards in a search as literal characters', async () => {
    const { store: s, watcher: w } = await setup();
    for (const name of ['100%-real.txt', 'ordinary.txt', 'under_score.txt']) {
      const p = path.join(scanDir, name);
      await writeFile(p, 'x');
      await w.handleNewFile(p);
    }

    // A bare '%' must not behave as "match everything".
    expect(s.queryActivity({ search: '%' }).map((r) => r.fileName)).toEqual(['100%-real.txt']);
    // '_' is LIKE's single-character wildcard; it must match a literal underscore.
    expect(s.queryActivity({ search: 'under_score' }).map((r) => r.fileName)).toEqual(['under_score.txt']);
    expect(s.queryActivity({ search: 'r_al' })).toHaveLength(0);
  });

  it('handles an extremely long filename without truncating the record', async () => {
    const { store: s, watcher: w } = await setup();
    // 200 chars keeps the full path under the Windows MAX_PATH limit while
    // still being far longer than anything a UI expects.
    const longName = `${'a'.repeat(200)}.txt`;
    const filePath = path.join(scanDir, longName);
    await writeFile(filePath, 'x');

    const result = await w.handleNewFile(filePath);
    expect(result.fileName).toBe(longName);
    expect(s.getScanResult(result.id)?.fileName).toHaveLength(longName.length);
  });

  it('keeps duplicate filenames from different folders as distinct records', async () => {
    const { store: s, watcher: w } = await setup();
    const a = path.join(scanDir, 'report.txt');
    const subdir = path.join(scanDir, 'nested');
    await mkdir(subdir, { recursive: true });
    const b = path.join(subdir, 'report.txt');
    await writeFile(a, 'first');
    await writeFile(b, 'second');

    const ra = await w.handleNewFile(a);
    const rb = await w.handleNewFile(b);

    expect(ra.id).not.toBe(rb.id);
    expect(ra.filePath).not.toBe(rb.filePath);
    expect(s.queryActivity({ search: 'report.txt' })).toHaveLength(2);
  });
});

describe('hostile names cannot escape the quarantine directory', () => {
  it('quarantines a traversal-shaped filename inside the quarantine dir only', async () => {
    const outsideMarker = path.join(dir, 'MUST-NOT-EXIST.txt');

    // The quarantine filename is derived from a generated id, never from the
    // original name — but prove it, using a name full of traversal sequences.
    const nasty = '..__..__evil.exe';
    const filePath = path.join(scanDir, nasty);
    await writeFile(filePath, 'payload');

    const quarantinePath = await moveToQuarantine(filePath, quarantineDir, 'gen-id-1');

    expect(path.dirname(path.resolve(quarantinePath))).toBe(path.resolve(quarantineDir));
    expect(path.basename(quarantinePath)).toBe('gen-id-1.athquar');
    await expect(access(outsideMarker)).rejects.toThrow();

    // Everything written landed in the quarantine dir, nothing beside it.
    expect(readdirSync(quarantineDir)).toEqual(['gen-id-1.athquar']);
  });

  it('restores a hostile-named file back to its own folder and nowhere else', async () => {
    const nasty = "quote'and (paren).txt";
    const original = path.join(scanDir, nasty);
    await writeFile(original, 'original bytes');

    const quarantinePath = await moveToQuarantine(original, quarantineDir, 'gen-id-2');
    await restoreFromQuarantine(quarantinePath, original, quarantineDir);

    expect(await readFile(original, 'utf8')).toBe('original bytes');
    expect(readdirSync(quarantineDir)).toEqual([]);
  });

  it('recreates a missing original directory on restore instead of failing', async () => {
    const nestedDir = path.join(scanDir, 'deleted-folder');
    await mkdir(nestedDir, { recursive: true });
    const original = path.join(nestedDir, 'file.txt');
    await writeFile(original, 'contents');

    const quarantinePath = await moveToQuarantine(original, quarantineDir, 'gen-id-3');
    // The user deletes the whole original folder while the file is quarantined.
    await rm(nestedDir, { recursive: true, force: true });

    await restoreFromQuarantine(quarantinePath, original, quarantineDir);
    expect(await readFile(original, 'utf8')).toBe('contents');
  });

  it('deletes only the quarantined copy, never the restored original', async () => {
    const original = path.join(scanDir, 'keep-me.txt');
    await writeFile(original, 'still here');
    const quarantinePath = await moveToQuarantine(original, quarantineDir, 'gen-id-4');
    await restoreFromQuarantine(quarantinePath, original, quarantineDir);

    // The quarantine copy is gone after a restore; deleting it again must not
    // reach for the restored file.
    await expect(deleteQuarantined(quarantinePath, quarantineDir)).rejects.toThrow();
    expect(await readFile(original, 'utf8')).toBe('still here');
  });
});

describe('renderer never builds HTML from scanner data', () => {
  it('contains no dangerouslySetInnerHTML anywhere in the renderer', () => {
    // A filename like `<img onerror=...>` is rendered as text by React. This
    // guards the one construct that would change that.
    const files: string[] = [];
    const walk = (d: string) => {
      for (const entry of readdirSync(d, { withFileTypes: true })) {
        const full = path.join(d, entry.name);
        if (entry.isDirectory()) walk(full);
        else if (/\.(tsx?|jsx?)$/.test(entry.name)) files.push(full);
      }
    };
    walk(path.join(process.cwd(), 'renderer'));

    expect(files.length).toBeGreaterThan(0);
    // Match actual JSX usage (`dangerouslySetInnerHTML={`), not the bare
    // identifier, which legitimately appears in comments explaining why it is
    // not used.
    const usage = /dangerouslySetInnerHTML\s*=\s*\{/;
    const offenders = files.filter((f) => usage.test(readFileSync(f, 'utf8')));
    expect(offenders).toEqual([]);
  });

  it('contains no innerHTML assignment in the Chrome extension either', () => {
    const extDir = path.join(process.cwd(), 'extension');
    const offenders = readdirSync(extDir)
      .filter((f) => f.endsWith('.js'))
      .filter((f) => /\.innerHTML\s*=/.test(readFileSync(path.join(extDir, f), 'utf8')))
      // popup.js clears a list with innerHTML = '' which writes no markup.
      .filter((f) => !/\.innerHTML\s*=\s*''/.test(readFileSync(path.join(extDir, f), 'utf8')));
    expect(offenders).toEqual([]);
  });
});

describe('manual scan edge cases', () => {
  it('rejects a file that does not exist rather than inventing a result', async () => {
    const { watcher: w } = await setup();
    await expect(w.handleNewFile(path.join(scanDir, 'no-such-file.txt'))).rejects.toThrow();
  });

  it('rejects a directory passed where a file was expected', async () => {
    const { watcher: w } = await setup();
    const subdir = path.join(scanDir, 'a-directory');
    await mkdir(subdir, { recursive: true });
    await expect(w.handleNewFile(subdir)).rejects.toThrow();
  });

  it('scans a zero-byte file cleanly', async () => {
    const { watcher: w } = await setup();
    const empty = path.join(scanDir, 'empty.txt');
    await writeFile(empty, '');
    const result = await w.handleNewFile(empty);
    expect(result.riskLevel).toBe('CLEAN');
    expect(result.sizeBytes).toBe(0);
  });

  it('leaves a scanned clean file completely untouched', async () => {
    const { watcher: w } = await setup();
    const target = path.join(scanDir, 'document.txt');
    await writeFile(target, 'exact contents');

    await w.handleNewFile(target);

    expect(await readFile(target, 'utf8')).toBe('exact contents');
    await expect(access(target)).resolves.toBeUndefined();
  });

  it('surfaces an unreadable file as an error rather than a clean verdict', async () => {
    const { watcher: w } = await setup();
    const locked = path.join(scanDir, 'locked.bin');
    await writeFile(locked, 'secret');

    // chmod is largely a no-op on Windows, so only assert when it took effect.
    await chmod(locked, 0o000).catch(() => {});
    let readable = true;
    try {
      await readFile(locked);
    } catch {
      readable = false;
    }

    if (readable) {
      // Windows: permissions did not apply — assert the scan still succeeds
      // rather than pretending we exercised the failure path.
      const result = await w.handleNewFile(locked);
      expect(result.riskLevel).toBe('CLEAN');
    } else {
      await expect(w.handleNewFile(locked)).rejects.toThrow();
    }
    await chmod(locked, 0o600).catch(() => {});
  });
});
