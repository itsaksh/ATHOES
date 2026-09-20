import type { IpcMain, BrowserWindow } from 'electron';
import { dialog } from 'electron';
import type { DownloadsWatcher } from '../watcher/downloadsWatcher';
import type { Store } from '../database/store';
import { ActionEventType, ActionSubjectType } from '../incident/types';

export function registerScanHandlers(
  ipcMain: IpcMain,
  watcher: DownloadsWatcher,
  getWindow: () => BrowserWindow | null,
  store: Store,
): void {
  ipcMain.handle('athoes:scan-file-picker', async () => {
    const win = getWindow();
    const result = win
      ? await dialog.showOpenDialog(win, { properties: ['openFile'] })
      : await dialog.showOpenDialog({ properties: ['openFile'] });

    if (result.canceled || result.filePaths.length === 0) return null;

    const scan = await watcher.handleNewFile(result.filePaths[0]);
    // A real, user-initiated fact: this file was scanned because someone
    // picked it, not because the watcher saw it appear. Recorded after the
    // scan so the event can reference the resulting scan id.
    store.addActionEvent({
      action: ActionEventType.MANUAL_SCAN_REQUESTED,
      subjectType: ActionSubjectType.SCAN,
      subjectId: scan.id,
      sha256: scan.sha256,
      fileName: scan.fileName,
      occurredAt: scan.scannedAt,
    });
    return scan;
  });
}
