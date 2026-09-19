import { createReadStream, createWriteStream } from 'fs';
import { unlink, mkdir } from 'fs/promises';
import { pipeline } from 'stream/promises';
import { Transform } from 'stream';
import * as path from 'path';

const XOR_KEY = 0xae;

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

export async function restoreFromQuarantine(quarantinePath: string, destinationPath: string): Promise<void> {
  await mkdir(path.dirname(destinationPath), { recursive: true });
  await pipeline(createReadStream(quarantinePath), xorTransform(), createWriteStream(destinationPath));
  await unlink(quarantinePath);
}

export async function deleteQuarantined(quarantinePath: string): Promise<void> {
  await unlink(quarantinePath);
}
