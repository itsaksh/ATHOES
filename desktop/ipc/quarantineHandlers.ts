import type { IpcMain } from 'electron';
import type { Store } from '../database/store';
import type { DownloadsWatcher } from '../watcher/downloadsWatcher';
import { restoreFromQuarantine, deleteQuarantined } from '../scanner/quarantine';

export function registerQuarantineHandlers(ipcMain: IpcMain, store: Store, watcher: DownloadsWatcher): void {
  ipcMain.handle('athoes:get-quarantine', async () => store.getQuarantineList());

  ipcMain.handle('athoes:restore-quarantine', async (_event, id: string) => {
    const record = store.getQuarantineRecord(id);
    if (!record || record.restored) throw new Error('Quarantine record not found');
    watcher.suppressNextScan(record.originalPath);
    await restoreFromQuarantine(record.quarantinePath, record.originalPath);
    store.markRestored(id);
    return store.getQuarantineList();
  });

  ipcMain.handle('athoes:delete-quarantine', async (_event, id: string) => {
    const record = store.getQuarantineRecord(id);
    if (!record) throw new Error('Quarantine record not found');
    if (!record.restored) await deleteQuarantined(record.quarantinePath);
    store.removeQuarantineRecord(id);
    return store.getQuarantineList();
  });
}
