import type { IpcMain } from 'electron';
import type { Store } from '../database/store';
import type { DownloadsWatcher } from '../watcher/downloadsWatcher';
import { restoreFromQuarantine, deleteQuarantined } from '../scanner/quarantine';

export function registerQuarantineHandlers(
  ipcMain: IpcMain,
  store: Store,
  watcher: DownloadsWatcher,
  quarantineDir: string,
): void {
  ipcMain.handle('athoes:get-quarantine', async () => store.getQuarantineListWithRisk());

  ipcMain.handle('athoes:restore-quarantine', async (_event, id: string) => {
    const record = store.getQuarantineRecord(id);
    if (!record || record.restored) throw new Error('Quarantine record not found');
    watcher.suppressNextScan(record.originalPath);
    await restoreFromQuarantine(record.quarantinePath, record.originalPath, quarantineDir);
    store.markRestored(id);
    return store.getQuarantineListWithRisk();
  });

  ipcMain.handle('athoes:delete-quarantine', async (_event, id: string) => {
    const record = store.getQuarantineRecord(id);
    if (!record) throw new Error('Quarantine record not found');
    if (!record.restored) await deleteQuarantined(record.quarantinePath, quarantineDir);
    store.removeQuarantineRecord(id);
    return store.getQuarantineListWithRisk();
  });
}
