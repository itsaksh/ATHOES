import { contextBridge, ipcRenderer } from 'electron';

/**
 * Strict allowlist of IPC channels the renderer is permitted to invoke.
 * The renderer never gets raw ipcRenderer / Node access (contextIsolation
 * + nodeIntegration:false), and any channel not listed here is rejected
 * before it reaches ipcRenderer.invoke.
 */
const ALLOWED_INVOKE_CHANNELS = [
  'athoes:get-status',
  'athoes:get-activity',
  'athoes:get-quarantine',
  'athoes:restore-quarantine',
  'athoes:delete-quarantine',
  'athoes:get-settings',
  'athoes:update-settings',
  'athoes:get-pairing-info',
  'athoes:rotate-pairing-token',
  'athoes:scan-file-picker',
  'athoes:query-activity',
  'athoes:get-scan-detail',
  'athoes:get-quarantine-detail',
  'athoes:list-incidents',
  'athoes:get-incident',
  'athoes:get-analytics',
  'athoes:analyst-status',
  'athoes:analyst-analyze',
  'athoes:get-report',
  'athoes:export-report',
] as const;
type AllowedInvokeChannel = (typeof ALLOWED_INVOKE_CHANNELS)[number];

function safeInvoke(channel: AllowedInvokeChannel, ...args: unknown[]): Promise<unknown> {
  if (!ALLOWED_INVOKE_CHANNELS.includes(channel)) {
    return Promise.reject(new Error(`ATHOES: blocked IPC channel "${channel}"`));
  }
  return ipcRenderer.invoke(channel, ...args);
}

const EVENT_CHANNEL = 'athoes:event';

const athoesApi = {
  getStatus: () => safeInvoke('athoes:get-status'),
  getActivity: (limit?: number) => safeInvoke('athoes:get-activity', limit),
  getQuarantine: () => safeInvoke('athoes:get-quarantine'),
  restoreQuarantine: (id: string) => safeInvoke('athoes:restore-quarantine', id),
  deleteQuarantine: (id: string) => safeInvoke('athoes:delete-quarantine', id),
  getSettings: () => safeInvoke('athoes:get-settings'),
  updateSettings: (partial: Record<string, unknown>) => safeInvoke('athoes:update-settings', partial),
  getPairingInfo: () => safeInvoke('athoes:get-pairing-info'),
  rotatePairingToken: () => safeInvoke('athoes:rotate-pairing-token'),
  pickAndScanFile: () => safeInvoke('athoes:scan-file-picker'),
  queryActivity: (options?: Record<string, unknown>) => safeInvoke('athoes:query-activity', options),
  getScanDetail: (id: string) => safeInvoke('athoes:get-scan-detail', id),
  getQuarantineDetail: (id: string) => safeInvoke('athoes:get-quarantine-detail', id),
  listIncidents: (options?: Record<string, unknown>) => safeInvoke('athoes:list-incidents', options),
  getIncident: (id: string) => safeInvoke('athoes:get-incident', id),
  getAnalytics: (range?: string) => safeInvoke('athoes:get-analytics', range),
  getAnalystStatus: () => safeInvoke('athoes:analyst-status'),
  runAnalysis: (request: Record<string, unknown>) => safeInvoke('athoes:analyst-analyze', request),
  getReport: (options: Record<string, unknown>) => safeInvoke('athoes:get-report', options),
  exportReport: (options: Record<string, unknown>) => safeInvoke('athoes:export-report', options),
  onEvent: (callback: (event: unknown) => void) => {
    const listener = (_electronEvent: unknown, payload: unknown) => callback(payload);
    ipcRenderer.on(EVENT_CHANNEL, listener);
    return (): void => {
      ipcRenderer.removeListener(EVENT_CHANNEL, listener);
    };
  },
};

export type AthoesApi = typeof athoesApi;

contextBridge.exposeInMainWorld('athoes', athoesApi);
