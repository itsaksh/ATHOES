import { describe, it, expect, beforeEach, afterEach } from 'vitest';
import { mkdtemp, writeFile, mkdir, rm, readFile } from 'fs/promises';
import { tmpdir } from 'os';
import * as path from 'path';
import {
  moveToQuarantine,
  restoreFromQuarantine,
  deleteQuarantined,
  QuarantinePathError,
} from '../desktop/scanner/quarantine';

let dir: string;
let quarantineDir: string;

beforeEach(async () => {
  dir = await mkdtemp(path.join(tmpdir(), 'athoes-qsafety-'));
  quarantineDir = path.join(dir, 'quarantine');
  await mkdir(quarantineDir, { recursive: true });
});

afterEach(async () => {
  await rm(dir, { recursive: true, force: true });
});

describe('quarantine path containment', () => {
  it('restores a legitimately quarantined file without complaint', async () => {
    const original = path.join(dir, 'legit.exe');
    await writeFile(original, 'hello');
    const quarantinePath = await moveToQuarantine(original, quarantineDir, 'legit-1');

    await restoreFromQuarantine(quarantinePath, original, quarantineDir);
    expect((await readFile(original, 'utf8'))).toBe('hello');
  });

  it('deletes a legitimately quarantined file without complaint', async () => {
    const original = path.join(dir, 'legit2.exe');
    await writeFile(original, 'hello');
    const quarantinePath = await moveToQuarantine(original, quarantineDir, 'legit-2');

    await deleteQuarantined(quarantinePath, quarantineDir);
    await expect(readFile(quarantinePath)).rejects.toThrow();
  });

  it('rejects a restore whose quarantinePath escapes the quarantine directory via ..', async () => {
    const outside = path.join(dir, 'outside.exe');
    await writeFile(outside, 'sensitive');
    const traversal = path.join(quarantineDir, '..', 'outside.exe');

    await expect(restoreFromQuarantine(traversal, path.join(dir, 'restored.exe'), quarantineDir)).rejects.toThrow(
      QuarantinePathError,
    );
    // The targeted file must survive untouched.
    expect(await readFile(outside, 'utf8')).toBe('sensitive');
  });

  it('rejects a delete whose quarantinePath escapes the quarantine directory via ..', async () => {
    const outside = path.join(dir, 'outside2.exe');
    await writeFile(outside, 'sensitive');
    const traversal = path.join(quarantineDir, '..', 'outside2.exe');

    await expect(deleteQuarantined(traversal, quarantineDir)).rejects.toThrow(QuarantinePathError);
    expect(await readFile(outside, 'utf8')).toBe('sensitive');
  });

  it('rejects an absolute path outside the quarantine directory entirely', async () => {
    const outside = path.join(dir, 'sibling', 'evil.exe');
    await mkdir(path.dirname(outside), { recursive: true });
    await writeFile(outside, 'sensitive');

    await expect(deleteQuarantined(outside, quarantineDir)).rejects.toThrow(QuarantinePathError);
    expect(await readFile(outside, 'utf8')).toBe('sensitive');
  });

  it('rejects a path that merely shares the quarantine directory as a string prefix', async () => {
    // e.g. quarantineDir = ".../quarantine" and candidate = ".../quarantine-evil/x"
    // must NOT be treated as "inside" just because the string starts the same.
    const siblingLookalike = quarantineDir + '-evil';
    await mkdir(siblingLookalike, { recursive: true });
    const candidate = path.join(siblingLookalike, 'evil.exe');
    await writeFile(candidate, 'sensitive');

    await expect(deleteQuarantined(candidate, quarantineDir)).rejects.toThrow(QuarantinePathError);
    expect(await readFile(candidate, 'utf8')).toBe('sensitive');
  });
});
