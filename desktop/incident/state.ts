import { ActionEventType, IncidentState, type ActionEvent } from './types';
import type { ScanResult, QuarantineRecord } from '../scanner/types';

/**
 * The single implementation of "is this file currently in quarantine?".
 *
 * This lives on its own because two very different callers need the same
 * answer and must never disagree about it: the incident builder, and the
 * activity query behind the File Safety Center. They previously did disagree
 * — the Safety Center read `scans.quarantined` directly and so labelled
 * restored and deleted files as "Quarantined" while the Quarantine tab, which
 * reads the quarantine table, correctly showed them as gone.
 *
 * ── Why `scans.quarantined` cannot answer this ───────────────────────────
 * That column is written once, at scan time, and no code anywhere updates it
 * afterwards. It records a historical fact — "this scan resulted in
 * quarantine" — and remains 1 forever, including after the item is restored
 * or permanently deleted. It is correct history and is deliberately left
 * alone; it is simply not a statement about the present.
 *
 * Current state lives in the quarantine table and the action log:
 *   row present, restored = 0   -> currently quarantined
 *   row present, restored = 1   -> restored
 *   row gone + recorded delete  -> deleted from quarantine
 *   row gone, nothing recorded  -> unknown, but definitely not quarantined
 */

/**
 * Derives current quarantine state for one scan.
 *
 * `actions` MUST already be scoped to this scan's own subject. An action
 * recorded against a different scan of byte-identical content is meaningful
 * evidence, but it is not this record's history: deleting one copy must never
 * make a second, untouched scan report itself as deleted.
 */
export function deriveQuarantineState(
  scan: ScanResult,
  quarantine: QuarantineRecord | null,
  actions: readonly ActionEvent[],
): { state: IncidentState; description: string } {
  const deleted = actions.find((a) => a.action === ActionEventType.QUARANTINE_DELETED);
  const restored = actions.find((a) => a.action === ActionEventType.QUARANTINE_RESTORED);

  if (quarantine && !quarantine.restored) {
    return { state: IncidentState.QUARANTINED, description: 'Currently in quarantine.' };
  }

  if (quarantine && quarantine.restored) {
    return {
      state: IncidentState.RESTORED,
      description: restored
        ? 'Restored from quarantine to its original location.'
        : 'Restored from quarantine. No recorded action — this happened before ATHOES began logging actions, so the time is unknown.',
    };
  }

  if (deleted) {
    return {
      state: IncidentState.DELETED_FROM_QUARANTINE,
      description: 'The quarantined copy was permanently deleted. It is no longer in quarantine.',
    };
  }

  if (scan.quarantined) {
    // Quarantined at some point, but the record is gone and nothing was
    // logged — a delete performed before the action log existed. Reported as
    // exactly that rather than guessed either way.
    return {
      state: IncidentState.QUARANTINE_RECORD_MISSING,
      description:
        'This file was quarantined, but its quarantine record no longer exists and no action was recorded. It is not currently in quarantine.',
    };
  }

  return { state: IncidentState.NO_ACTION_TAKEN, description: 'Left in place. No action was taken.' };
}

/** True only for the one state that means the file is in quarantine right now. */
export function isCurrentlyQuarantined(state: IncidentState): boolean {
  return state === IncidentState.QUARANTINED;
}

/**
 * A scan row plus its derived current quarantine state.
 *
 * `quarantineState` is computed on read and never persisted — the quarantine
 * table remains the only source of truth for it.
 */
export interface ActivityRow extends ScanResult {
  quarantineState: IncidentState;
}
