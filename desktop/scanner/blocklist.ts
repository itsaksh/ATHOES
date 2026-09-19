import { readFile, writeFile, mkdir } from 'fs/promises';
import * as path from 'path';
import type { HashBlocklist } from './hashScanner';

export interface HashEntry {
  sha256: string;
  label: string;
  addedAt: string;
}

export interface DomainEntry {
  domain: string;
  label: string;
  addedAt: string;
}

interface HashBlocklistFile {
  entries: HashEntry[];
}

interface DomainBlocklistFile {
  entries: DomainEntry[];
}

export class Blocklist implements HashBlocklist {
  private hashes = new Map<string, HashEntry>();
  private domains = new Map<string, DomainEntry>();

  constructor(
    private readonly hashFilePath: string,
    private readonly domainFilePath: string,
  ) {}

  async load(): Promise<void> {
    await mkdir(path.dirname(this.hashFilePath), { recursive: true });

    const hashData = await this.readJson<HashBlocklistFile>(this.hashFilePath, { entries: [] });
    this.hashes = new Map(hashData.entries.map((e) => [e.sha256.toLowerCase(), e]));

    const domainData = await this.readJson<DomainBlocklistFile>(this.domainFilePath, { entries: [] });
    this.domains = new Map(domainData.entries.map((e) => [e.domain.toLowerCase(), e]));
  }

  private async readJson<T>(filePath: string, fallback: T): Promise<T> {
    try {
      const raw = await readFile(filePath, 'utf8');
      return JSON.parse(raw) as T;
    } catch {
      return fallback;
    }
  }

  has(sha256: string): boolean {
    return this.hashes.has(sha256.toLowerCase());
  }

  hashLabel(sha256: string): string | null {
    return this.hashes.get(sha256.toLowerCase())?.label ?? null;
  }

  listHashes(): HashEntry[] {
    return [...this.hashes.values()];
  }

  listDomains(): DomainEntry[] {
    return [...this.domains.values()];
  }

  /** True if `hostname` equals, or is a subdomain of, any blocked domain. */
  matchDomain(hostname: string): DomainEntry | null {
    const h = hostname.toLowerCase();
    for (const [domain, entry] of this.domains) {
      if (h === domain || h.endsWith(`.${domain}`)) return entry;
    }
    return null;
  }

  async addHash(sha256: string, label: string): Promise<void> {
    this.hashes.set(sha256.toLowerCase(), { sha256: sha256.toLowerCase(), label, addedAt: new Date().toISOString() });
    await this.persistHashes();
  }

  async removeHash(sha256: string): Promise<void> {
    this.hashes.delete(sha256.toLowerCase());
    await this.persistHashes();
  }

  async addDomain(domain: string, label: string): Promise<void> {
    this.domains.set(domain.toLowerCase(), { domain: domain.toLowerCase(), label, addedAt: new Date().toISOString() });
    await this.persistDomains();
  }

  async removeDomain(domain: string): Promise<void> {
    this.domains.delete(domain.toLowerCase());
    await this.persistDomains();
  }

  private async persistHashes(): Promise<void> {
    const data: HashBlocklistFile = { entries: [...this.hashes.values()] };
    await writeFile(this.hashFilePath, JSON.stringify(data, null, 2), 'utf8');
  }

  private async persistDomains(): Promise<void> {
    const data: DomainBlocklistFile = { entries: [...this.domains.values()] };
    await writeFile(this.domainFilePath, JSON.stringify(data, null, 2), 'utf8');
  }
}
