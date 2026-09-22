import type { IpcMain } from 'electron';
import type { Store } from '../database/store';
import { buildAnalytics } from '../analytics/aggregate';
import { TimeRange } from '../analytics/types';

/**
 * IPC surface for Security Analytics. ONE read-only channel.
 *
 * The renderer receives a finished, bounded summary — never raw security
 * records, never a query it composed itself, never database access. There is
 * deliberately no filter, search or SQL parameter here: the only input is a
 * time range drawn from a closed set, so there is nothing a caller could
 * inject into.
 *
 * Nothing is added to the localhost HTTP API. That exists for the Chrome
 * extension, which has no business reading the user's security statistics.
 */

const VALID_RANGES = new Set<string>(Object.values(TimeRange));

export function registerAnalyticsHandlers(ipcMain: IpcMain, store: Store): void {
  ipcMain.handle('athoes:get-analytics', async (_event, rawRange?: unknown) => {
    // An unrecognised range falls back to all-time rather than throwing.
    // Nothing here reaches the filesystem or builds a query string.
    const range =
      typeof rawRange === 'string' && VALID_RANGES.has(rawRange)
        ? (rawRange as TimeRange)
        : TimeRange.ALL_TIME;

    return buildAnalytics(store.getAnalyticsSource(), range);
  });
}
