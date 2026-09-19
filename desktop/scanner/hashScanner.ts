import { createHash } from 'crypto';
import { createReadStream } from 'fs';

/** Streams the file through SHA-256 rather than reading it fully into memory. */
export function hashFile(filePath: string): Promise<string> {
  return new Promise((resolve, reject) => {
    const hash = createHash('sha256');
    const stream = createReadStream(filePath);
    stream.on('data', (chunk) => hash.update(chunk));
    stream.on('end', () => resolve(hash.digest('hex')));
    stream.on('error', reject);
  });
}

export function hashBuffer(buf: Buffer): string {
  return createHash('sha256').update(buf).digest('hex');
}

export interface HashBlocklist {
  has(sha256: string): boolean;
}

export function checkHash(sha256: string, blocklist: HashBlocklist): boolean {
  return blocklist.has(sha256.toLowerCase());
}
