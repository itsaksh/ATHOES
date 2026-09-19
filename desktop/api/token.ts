import { readFile, writeFile, mkdir } from 'fs/promises';
import { randomBytes } from 'crypto';
import * as path from 'path';

/**
 * Pairing token the Chrome extension must present on every request. It lives
 * in a plain file on disk (not returned by any API route) — the user copies
 * it into the extension once, which is the only "out of band" channel we
 * have for proving the extension is running on the same machine as ATHOES.
 */
export class PairingToken {
  private token = '';
  private readonly filePath: string;

  constructor(dataDir: string) {
    this.filePath = path.join(dataDir, 'pairing-token.txt');
  }

  async load(): Promise<string> {
    await mkdir(path.dirname(this.filePath), { recursive: true });
    try {
      const existing = (await readFile(this.filePath, 'utf8')).trim();
      if (existing) {
        this.token = existing;
        return this.token;
      }
    } catch {
      // fall through to generate
    }
    return this.rotate();
  }

  async rotate(): Promise<string> {
    this.token = randomBytes(24).toString('hex');
    await writeFile(this.filePath, this.token, 'utf8');
    return this.token;
  }

  get(): string {
    return this.token;
  }

  get path(): string {
    return this.filePath;
  }
}
