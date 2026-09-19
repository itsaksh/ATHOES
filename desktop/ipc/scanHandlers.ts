import type { IpcMain, BrowserWindow } from 'electron';
import { dialog } from 'electron';
import type { DownloadsWatcher } from '../watcher/downloadsWatcher';

export function registerScanHandlers(ipcMain: IpcMain, watcher: DownloadsWatcher, getWindow: () => BrowserWindow | null): void {
  ipcMain.handle('athoes:scan-file-picker', async () => {
    const win = getWindow();
    const result = win
      ? await dialog.showOpenDialog(win, { properties: ['openFile'] })
      : await dialog.showOpenDialog({ properties: ['openFile'] });

    if (result.canceled || result.filePaths.length === 0) return null;
    return watcher.handleNewFile(result.filePaths[0]);
  });
}
