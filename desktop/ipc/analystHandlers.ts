import type { IpcMain } from 'electron';
import type { Store } from '../database/store';
import { AnalystService, validateRequest, type AnalystDataSource } from '../analyst/service';
import { AnalystStatus } from '../analyst/types';
import { LocalAnalystProvider } from '../analyst/providers/local';
import type { AnalystProvider } from '../analyst/providers/types';
import { listIncidents, loadIncident } from '../incident/builder';
import { buildAnalytics } from '../analytics/aggregate';
import type { TimeRange } from '../analytics/types';

/**
 * IPC surface for the AI Security Analyst. Two channels, both read-only.
 *
 * The renderer gets `getAnalystStatus` and `runAnalysis`. It cannot choose a
 * provider, supply a prompt, supply a model name, supply a URL, define a tool,
 * or reach any provider functionality directly — the only thing it sends is a
 * scope, a range, an optional record id and an optional question, all
 * validated before they travel any further.
 *
 * Nothing is added to the localhost HTTP API. That server exists for the
 * Chrome extension, which has no business running security analyses.
 */

/**
 * The read-only view handed to the analyst.
 *
 * Note what this adapter does NOT expose: the Store itself, the SQLite
 * handle, and every write method on both. It composes existing Phase 7 and
 * Phase 9 read paths, so quarantine state and risk come from the one shared
 * derivation rather than anything recomputed for the analyst.
 */
export function createAnalystDataSource(store: Store): AnalystDataSource {
  return {
    analytics: (range: TimeRange) => buildAnalytics(store.getAnalyticsSource(), range),
    listIncidents: () => listIncidents(store, { limit: 200 }),
    loadIncident: (id: string) => loadIncident(store, id),
  };
}

/**
 * The Phase 10 provider.
 *
 * There is exactly one, it runs entirely on this device, and it is not
 * configurable. No API key, no environment switch, no endpoint — the analyst
 * has no way to reach a network, so no security data can leave the machine.
 *
 * A future cloud-backed analyst, if one is ever wanted, belongs in its own
 * phase with explicit user consent and privacy controls. It is deliberately
 * NOT a flag that could be flipped on here.
 */
export function createProvider(): AnalystProvider {
  return new LocalAnalystProvider();
}

export function registerAnalystHandlers(ipcMain: IpcMain, store: Store, provider?: AnalystProvider): void {
  const service = new AnalystService(createAnalystDataSource(store), provider ?? createProvider());

  ipcMain.handle('athoes:analyst-status', async () => service.status());

  ipcMain.handle('athoes:analyst-analyze', async (_event, raw?: unknown) => {
    const request = validateRequest(raw);
    if (request === null) {
      return {
        status: AnalystStatus.INVALID_INPUT,
        message: 'That request was not understood. Pick a question or time range and try again.',
      };
    }
    // analyze() never throws, so a handler failure cannot reach the renderer
    // as an unhandled rejection or take anything else down with it.
    return service.analyze(request);
  });
}
