import { readFile, writeFile, mkdir } from 'fs/promises';
import * as path from 'path';
import type { ScanResult, QuarantineRecord } from '../scanner/types';

export interface AthoesSettings {
  protectionEnabled: boolean;
  realTimeProtectionEnabled: boolean;
  downloadProtectionEnabled: boolean;
  webProtectionEnabled: boolean;
  watchedFolder: string;
  startOnLogin: boolean;
}

interface StoreShape {
  settings: AthoesSettings;
  scans: ScanResult[];
  quarantine: QuarantineRecord[];
  counters: {
    filesScanned: number;
    threatsDetected: number;
    quarantined: number;
  };
  lastScan: string | null;
}

const MAX_SCAN_HISTORY = 500;

function defaultState(watchedFolder: string): StoreShape {
  return {
    settings: {
      protectionEnabled: true,
      realTimeProtectionEnabled: true,
      downloadProtectionEnabled: true,
      webProtectionEnabled: true,
      watchedFolder,
      startOnLogin: false,
    },
    scans: [],
    quarantine: [],
    counters: { filesScanned: 0, threatsDetected: 0, quarantined: 0 },
    lastScan: null,
  };
}

export class Store {
  private state: StoreShape;
  private readonly filePath: string;
  private writeQueue: Promise<void> = Promise.resolve();

  constructor(dataDir: string, defaultWatchedFolder: string) {
    this.filePath = path.join(dataDir, 'state.json');
    this.state = defaultState(defaultWatchedFolder);
  }

  async load(): Promise<void> {
    await mkdir(path.dirname(this.filePath), { recursive: true });
    try {
      const raw = await readFile(this.filePath, 'utf8');
      const parsed = JSON.parse(raw) as StoreShape;
      const defaults = defaultState(this.state.settings.watchedFolder);
      this.state = { ...defaults, ...parsed, settings: { ...defaults.settings, ...parsed.settings } };
    } catch {
      // No state file yet — keep defaults.
    }
  }

  private persist(): void {
    const snapshot = JSON.stringify(this.state, null, 2);
    this.writeQueue = this.writeQueue.then(() => writeFile(this.filePath, snapshot, 'utf8'));
  }

  getSettings(): AthoesSettings {
    return { ...this.state.settings };
  }

  updateSettings(partial: Partial<AthoesSettings>): AthoesSettings {
    this.state.settings = { ...this.state.settings, ...partial };
    this.persist();
    return this.getSettings();
  }

  getStatus() {
    return {
      ...this.state.settings,
      filesScanned: this.state.counters.filesScanned,
      threatsDetected: this.state.counters.threatsDetected,
      quarantined: this.state.counters.quarantined,
      lastScan: this.state.lastScan,
    };
  }

  addScanResult(result: ScanResult): void {
    this.state.scans.unshift(result);
    if (this.state.scans.length > MAX_SCAN_HISTORY) {
      this.state.scans.length = MAX_SCAN_HISTORY;
    }
    this.state.counters.filesScanned += 1;
    if (result.verdict !== 'clean') this.state.counters.threatsDetected += 1;
    this.state.lastScan = result.scannedAt;
    this.persist();
  }

  getRecentActivity(limit = 50): ScanResult[] {
    return this.state.scans.slice(0, limit);
  }

  addQuarantineRecord(record: QuarantineRecord): void {
    this.state.quarantine.unshift(record);
    this.state.counters.quarantined += 1;
    this.persist();
  }

  getQuarantineList(): QuarantineRecord[] {
    return this.state.quarantine.filter((q) => !q.restored);
  }

  getQuarantineRecord(id: string): QuarantineRecord | null {
    return this.state.quarantine.find((q) => q.id === id) ?? null;
  }

  markRestored(id: string): void {
    const record = this.state.quarantine.find((q) => q.id === id);
    if (record) {
      record.restored = true;
      this.state.counters.quarantined = Math.max(0, this.state.counters.quarantined - 1);
      this.persist();
    }
  }

  removeQuarantineRecord(id: string): void {
    const record = this.state.quarantine.find((q) => q.id === id);
    this.state.quarantine = this.state.quarantine.filter((q) => q.id !== id);
    if (record && !record.restored) {
      this.state.counters.quarantined = Math.max(0, this.state.counters.quarantined - 1);
    }
    this.persist();
  }
}
