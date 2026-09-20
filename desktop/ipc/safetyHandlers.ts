import type { IpcMain } from 'electron';
import type { Store, ActivityQueryOptions } from '../database/store';
import { assessRisk } from '../risk/engine';

/**
 * IPC surface for the File Safety Center: filtered/searched/sorted activity,
 * and on-demand risk detail (evidence, sources, recommended action) for a
 * single scan or quarantine record.
 *
 * Nothing here is a second scoring system — every risk detail is produced by
 * calling the existing, pure `assessRisk` against the `reasons` and
 * `fileName` already persisted by the Risk Engine at scan time. The Risk
 * Engine itself is untouched.
 */
export function registerSafetyHandlers(ipcMain: IpcMain, store: Store): void {
  ipcMain.handle('athoes:query-activity', async (_event, options?: ActivityQueryOptions) =>
    store.queryActivity(options ?? {}),
  );

  ipcMain.handle('athoes:get-scan-detail', async (_event, id: string) => {
    const scan = store.getScanResult(id);
    if (!scan) return null;
    return { scan, risk: assessRisk(scan.reasons, scan.fileName) };
  });

  ipcMain.handle('athoes:get-quarantine-detail', async (_event, id: string) => {
    const record = store.getQuarantineRecord(id);
    if (!record) return null;
    return { record, risk: assessRisk(record.reasons, record.fileName) };
  });
}
