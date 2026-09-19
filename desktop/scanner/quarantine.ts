import { readFile, writeFile, unlink, mkdir } from 'fs/promises';
import * as path from 'path';

const XOR_KEY = 0xae;

// Single-byte XOR neutralizes the file so Explorer/antivirus/double-click can't
// execute it while quarantined, without needing real crypto for a reversible move.
function xorTransform(buf: Buffer): Buffer {
  const out = Buffer.alloc(buf.length);
  for (let i = 0; i < buf.length; i++) out[i] = buf[i] ^ XOR_KEY;
  return out;
}

export async function moveToQuarantine(originalPath: string, quarantineDir: string, id: string): Promise<string> {
  await mkdir(quarantineDir, { recursive: true });
  const quarantinePath = path.join(quarantineDir, `${id}.athquar`);

  const original = await readFile(originalPath);
  await writeFile(quarantinePath, xorTransform(original));
  await unlink(originalPath);

  return quarantinePath;
}

export async function restoreFromQuarantine(quarantinePath: string, destinationPath: string): Promise<void> {
  const scrambled = await readFile(quarantinePath);
  await mkdir(path.dirname(destinationPath), { recursive: true });
  await writeFile(destinationPath, xorTransform(scrambled));
  await unlink(quarantinePath);
}

export async function deleteQuarantined(quarantinePath: string): Promise<void> {
  await unlink(quarantinePath);
}
