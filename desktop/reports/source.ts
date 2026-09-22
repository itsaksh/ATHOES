import type { Store } from '../database/store';
import type { ReportDataSource } from './build';
import { buildAnalytics } from '../analytics/aggregate';
import { listIncidents } from '../incident/builder';
import type { TimeRange } from '../analytics/types';

/**
 * The read-only view a report is built from.
 *
 * Deliberately an interface satisfied here rather than the Store itself: the
 * reports layer cannot reach recordScan, addQuarantineRecord, markRestored,
 * removeQuarantineRecord, addWebEvent, addActionEvent, updateSettings or
 * getDatabaseHandle, because the type it receives has no such members.
 *
 * It composes existing Phase 7 and Phase 9 read paths, so per-item risk comes
 * from the Risk Engine's persisted verdicts and quarantine state comes from
 * the single shared derivation — nothing is recomputed for reports.
 *
 * Lives here, apart from the IPC handler, so it carries no dependency on
 * Electron and can be exercised directly in tests.
 */
export function createReportDataSource(store: Store): ReportDataSource {
  return {
    analytics: (range: TimeRange, now?: Date) => buildAnalytics(store.getAnalyticsSource(), range, now),
    listIncidents: () => listIncidents(store, { limit: 200 }),
    actionEvents: (limit: number) => store.getActionEvents({ limit }),
  };
}
