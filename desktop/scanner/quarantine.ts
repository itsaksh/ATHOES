import { createReadStream, createWriteStream } from 'fs';
import { unlink, mkdir } from 'fs/promises';
import { pipeline } from 'stream/promises';
import { Transform } from 'stream';
import * as path from 'path';

const XOR_KEY = 0xae;

/** Thrown when a quarantine operation is asked to touch a path outside the quarantine directory. */
export class QuarantinePathError extends Error {
  constructor(message: string) {
    super(message);
    this.name = 'QuarantinePathError';
  }
}

/**
 * Every restore/delete call trusts a `quarantinePath` read back out of the
 * database. In normal operation that path was always written by
 * `moveToQuarantine` below, so it is always inside `quarantineDir` — but a
 * corrupted row, a manually edited database, or a future bug elsewhere
 * should never be able to turn a restore/delete call into a read or write
 * of an arbitrary file. This is the one place that invariant is enforced.
 */
function assertInsideQuarantineDir(candidatePath: string, quarantineDir: string): void {
  const resolvedDir = path.resolve(quarantineDir) + path.sep;
  const resolvedCandidate = path.resolve(candidatePath);
  if (!(resolvedCandidate + path.sep).startsWith(resolvedDir)) {
    throw new QuarantinePathError(`Refusing to operate outside the quarantine directory: ${candidatePath}`);
  }
}

/**
 * Single-byte XOR neutralizes the file so Explorer/antivirus/double-click can't
 * execute it while quarantined, without needing real crypto for a reversible
 * move. This is obfuscation, not protection — it exists to stop accidental
 * execution, not a determined attacker.
 *
 * Applied as a stream transform rather than over a whole-file buffer: ATHOES
 * watches the Downloads folder, where multi-gigabyte files are routine, and
 * reading one entirely into memory to quarantine it risked exhausting the
 * main process exactly when it most needed to succeed.
 */
function xorTransform(): Transform {
  return new Transform({
    transform(chunk: Buffer, _encoding, callback) {
      const out = Buffer.allocUnsafe(chunk.length);
      for (let i = 0; i < chunk.length; i++) out[i] = chunk[i] ^ XOR_KEY;
      callback(null, out);
    },
  });
}

export async function moveToQuarantine(originalPath: string, quarantineDir: string, id: string): Promise<string> {
  await mkdir(quarantineDir, { recursive: true });
  const quarantinePath = path.join(quarantineDir, `${id}.athquar`);

  await pipeline(createReadStream(originalPath), xorTransform(), createWriteStream(quarantinePath));
  // Only remove the original once the neutralized copy is fully written, so a
  // failure mid-transfer can never lose the file outright.
  await unlink(originalPath);

  return quarantinePath;
}

export async function restoreFromQuarantine(
  quarantinePath: string,
  destinationPath: string,
  quarantineDir: string,
): Promise<void> {
  assertInsideQuarantineDir(quarantinePath, quarantineDir);
  await mkdir(path.dirname(destinationPath), { recursive: true });
  await pipeline(createReadStream(quarantinePath), xorTransform(), createWriteStream(destinationPath));
  await unlink(quarantinePath);
}

export async function deleteQuarantined(quarantinePath: string, quarantineDir: string): Promise<void> {
  assertInsideQuarantineDir(quarantinePath, quarantineDir);
  await unlink(quarantinePath);
}
