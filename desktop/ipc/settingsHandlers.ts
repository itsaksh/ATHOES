import { app, type IpcMain } from 'electron';
import type { Store, AthoesSettings } from '../database/store';
import type { DownloadsWatcher } from '../watcher/downloadsWatcher';

export function registerSettingsHandlers(ipcMain: IpcMain, store: Store, watcher: DownloadsWatcher): void {
  ipcMain.handle('athoes:get-settings', async () => store.getSettings());

  ipcMain.handle('athoes:update-settings', async (_event, partial: Partial<AthoesSettings>) => {
    const updated = store.updateSettings(partial);
    if (partial.watchedFolder && partial.watchedFolder !== watcher.getWatchDir()) {
      watcher.setWatchDir(partial.watchedFolder);
    }
    if (typeof partial.startOnLogin === 'boolean' && app.isPackaged) {
      app.setLoginItemSettings({ openAtLogin: partial.startOnLogin });
    }
    return updated;
  });
}
