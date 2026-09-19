import type { IpcMain } from 'electron';
import type { Store } from '../database/store';

const DISCLAIMER =
  'ATHOES is a lightweight, local-only security helper. It is not a replacement for Windows Defender.';

export function registerStatusHandlers(ipcMain: IpcMain, store: Store): void {
  ipcMain.handle('athoes:get-status', async () => ({ ...store.getStatus(), disclaimer: DISCLAIMER }));

  ipcMain.handle('athoes:get-activity', async (_event, limit?: number) => store.getRecentActivity(limit ?? 50));
}
