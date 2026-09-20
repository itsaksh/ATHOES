import type { IpcMain } from 'electron';
import type { Store } from '../database/store';
import { listIncidents, loadIncident } from '../incident/builder';
import { IncidentObjectType, type IncidentListOptions } from '../incident/types';
import { RiskLevel } from '../risk/types';

/**
 * IPC surface for incident investigation. Two read-only channels.
 *
 * Nothing here is added to the localhost HTTP API: that exists for the
 * Chrome extension, which has no business reading investigations, so
 * exposing them there would widen the attack surface for no benefit.
 *
 * Neither handler touches the filesystem. Ids and search terms reach SQLite
 * only as bind parameters, so a traversal-shaped or injection-shaped input
 * is just a key that matches nothing.
 */

const VALID_RISK_LEVELS = new Set<string>(Object.values(RiskLevel));
const VALID_TYPES = new Set<string>(Object.values(IncidentObjectType));

/**
 * Validates renderer-supplied options.
 *
 * An unrecognised risk level or type is treated as "matches nothing" rather
 * than being dropped, because silently ignoring a filter would show MORE
 * than the caller asked for — the wrong direction to fail in.
 */
function sanitizeOptions(raw: unknown): { options: IncidentListOptions; impossible: boolean } {
  if (typeof raw !== 'object' || raw === null) return { options: {}, impossible: false };
  const input = raw as Record<string, unknown>;
  const options: IncidentListOptions = {};
  let impossible = false;

  if (input.limit !== undefined) options.limit = Number(input.limit);

  if (input.riskLevel !== undefined) {
    if (typeof input.riskLevel === 'string' && VALID_RISK_LEVELS.has(input.riskLevel)) {
      options.riskLevel = input.riskLevel as RiskLevel;
    } else {
      impossible = true;
    }
  }

  if (input.type !== undefined) {
    if (typeof input.type === 'string' && VALID_TYPES.has(input.type)) {
      options.type = input.type as IncidentObjectType;
    } else {
      impossible = true;
    }
  }

  if (typeof input.search === 'string') {
    // Bounded so an enormous term cannot be pushed into a LIKE pattern.
    options.search = input.search.slice(0, 200);
  }

  return { options, impossible };
}

export function registerIncidentHandlers(ipcMain: IpcMain, store: Store): void {
  ipcMain.handle('athoes:list-incidents', async (_event, raw?: unknown) => {
    const { options, impossible } = sanitizeOptions(raw);
    if (impossible) return [];
    return listIncidents(store, options);
  });

  ipcMain.handle('athoes:get-incident', async (_event, id?: unknown) => {
    // loadIncident does its own type and length validation and returns null
    // for anything it cannot resolve — no throw, so nothing leaks through an
    // error message about which ids exist.
    return loadIncident(store, id);
  });
}
