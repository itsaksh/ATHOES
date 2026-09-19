import { app, type IpcMain } from 'electron';
import type { Store, AthoesSettings } from '../database/store';
import type { DownloadsWatcher } from '../watcher/downloadsWatcher';

/**
 * Brings the Downloads watcher in line with the current settings.
 *
 * Real-time protection is the combination of the master switch and the
 * real-time toggle. Before this existed, both were only ever read once at
 * startup, so switching real-time protection off in Settings left the
 * watcher running and still scanning — the UI said protection was off while
 * it demonstrably was not.
 */
export async function reconcileWatcher(store: Store, watcher: DownloadsWatcher): Promise<void> {
  const settings = store.getSettings();
  const shouldWatch = settings.protectionEnabled && settings.realTimeProtectionEnabled;

  if (shouldWatch && !watcher.isRunning()) {
    await watcher.start();
  } else if (!shouldWatch && watcher.isRunning()) {
    watcher.stop();
  }
}

export function registerSettingsHandlers(ipcMain: IpcMain, store: Store, watcher: DownloadsWatcher): void {
  ipcMain.handle('athoes:get-settings', async () => store.getSettings());

  ipcMain.handle('athoes:update-settings', async (_event, partial: Partial<AthoesSettings>) => {
    const updated = store.updateSettings(partial);

    if (partial.watchedFolder && partial.watchedFolder !== watcher.getWatchDir()) {
      watcher.setWatchDir(partial.watchedFolder);
    }

    // Start or stop real-time scanning to match what the user just chose.
    if (partial.protectionEnabled !== undefined || partial.realTimeProtectionEnabled !== undefined) {
      await reconcileWatcher(store, watcher);
    }

    if (typeof partial.startOnLogin === 'boolean' && app.isPackaged) {
      app.setLoginItemSettings({ openAtLogin: partial.startOnLogin });
    }

    return updated;
  });
}
