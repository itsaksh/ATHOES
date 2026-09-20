import type { IpcMain } from 'electron';
import type { Store } from '../database/store';
import type { DownloadsWatcher } from '../watcher/downloadsWatcher';
import { restoreFromQuarantine, deleteQuarantined } from '../scanner/quarantine';
import { ActionEventType, ActionSubjectType } from '../incident/types';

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
    // Recorded only after the restore actually succeeded, so the log never
    // claims an action that failed. quarantinePath is deliberately not part
    // of the event.
    store.addActionEvent({
      action: ActionEventType.QUARANTINE_RESTORED,
      subjectType: ActionSubjectType.QUARANTINE,
      subjectId: record.id,
      sha256: record.sha256,
      fileName: record.fileName,
    });
    return store.getQuarantineListWithRisk();
  });

  ipcMain.handle('athoes:delete-quarantine', async (_event, id: string) => {
    const record = store.getQuarantineRecord(id);
    if (!record) throw new Error('Quarantine record not found');
    if (!record.restored) await deleteQuarantined(record.quarantinePath, quarantineDir);
    store.removeQuarantineRecord(id);
    // The quarantine row is now gone, so this event is the ONLY surviving
    // evidence the deletion happened. Without it an investigation would keep
    // reporting the file as quarantined, because the scan row still says so.
    store.addActionEvent({
      action: ActionEventType.QUARANTINE_DELETED,
      subjectType: ActionSubjectType.QUARANTINE,
      subjectId: record.id,
      sha256: record.sha256,
      fileName: record.fileName,
    });
    return store.getQuarantineListWithRisk();
  });
}
