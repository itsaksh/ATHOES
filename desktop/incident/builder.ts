import { assessRisk } from '../risk/engine';
import {
  ActionEventType,
  IncidentObjectType,
  IncidentState,
  INCIDENT_LIMITS,
  TimelineEventKind,
  type ActionEvent,
  type IncidentDetail,
  type IncidentListOptions,
  type IncidentSummary,
  type IncidentTimelineEvent,
} from './types';
import {
  actionRelationships,
  dedupeAndSort,
  hostnameRelationships,
  quarantineRelationship,
  sameHashRelationships,
  samePathRelationships,
  temporalContext,
} from './relationships';
import type { ScanResult, QuarantineRecord } from '../scanner/types';
import type { Store, WebEvent } from '../database/store';

/**
 * Incident construction.
 *
 * An incident is a READ-TIME PROJECTION. Nothing here writes to the
 * database, touches the filesystem, or scores anything: risk comes from
 * `assessRisk` replayed over evidence the scanners already persisted, which
 * is exactly what Phase 6's detail view and quarantine list do.
 *
 * `filePath` is carried through for display and nothing else — it is never
 * opened, stat-ed, resolved or read. `quarantinePath` is deliberately never
 * included in the output at all.
 *
 * The build functions are pure: they take loaded records and return data.
 * The loaders below are the only part that talks to the store, and they call
 * read methods exclusively.
 */

/** Everything a file incident is built from. */
export interface FileIncidentInput {
  scan: ScanResult;
  quarantine: QuarantineRecord | null;
  actions: readonly ActionEvent[];
  /** Other scans considered for relationships. */
  candidateScans: readonly ScanResult[];
  /** Web events considered for temporal context only — never related. */
  candidateWebEvents: readonly WebEvent[];
}

export interface WebIncidentInput {
  event: WebEvent;
  candidateWebEvents: readonly WebEvent[];
  candidateScans: readonly ScanResult[];
}

/** Deterministic tie-break for events sharing a timestamp. */
const KIND_ORDER: Record<string, number> = {
  [TimelineEventKind.MANUAL_SCAN_REQUESTED]: 0,
  [TimelineEventKind.SCAN_COMPLETED]: 1,
  [TimelineEventKind.WEB_ASSESSED]: 1,
  [TimelineEventKind.QUARANTINED]: 2,
  [TimelineEventKind.RESTORED]: 3,
  [TimelineEventKind.DELETED]: 4,
};

function sortTimeline(events: IncidentTimelineEvent[]): IncidentTimelineEvent[] {
  return events.sort(
    (a, b) =>
      a.occurredAt.localeCompare(b.occurredAt) ||
      (KIND_ORDER[a.kind] ?? 99) - (KIND_ORDER[b.kind] ?? 99) ||
      a.id.localeCompare(b.id),
  );
}

/**
 * Current state of the file, and a sentence explaining it.
 *
 * The awkward case is a file quarantined and later permanently deleted. The
 * quarantine row is gone, but the scan row still says `quarantined = 1`
 * because that IS what happened at scan time. Reporting the scan flag alone
 * would tell the user the file is still safely quarantined when it is not.
 *
 * So the action log decides: a recorded deletion means deleted. A missing
 * quarantine row with no recorded deletion — a delete performed before the
 * log existed — is reported as exactly that, rather than guessing.
 */
function deriveState(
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
    return {
      state: IncidentState.QUARANTINE_RECORD_MISSING,
      description:
        'This file was quarantined, but its quarantine record no longer exists and no action was recorded. It is not currently in quarantine.',
    };
  }

  return { state: IncidentState.NO_ACTION_TAKEN, description: 'Left in place. No action was taken.' };
}

function describeAction(action: ActionEventType): { kind: TimelineEventKind; description: string } {
  switch (action) {
    case ActionEventType.QUARANTINE_RESTORED:
      return { kind: TimelineEventKind.RESTORED, description: 'Restored from quarantine.' };
    case ActionEventType.QUARANTINE_DELETED:
      return { kind: TimelineEventKind.DELETED, description: 'Quarantined copy permanently deleted.' };
    case ActionEventType.MANUAL_SCAN_REQUESTED:
      return { kind: TimelineEventKind.MANUAL_SCAN_REQUESTED, description: 'Scan requested manually by the user.' };
  }
}

/** Builds a file incident. Pure. */
export function buildFileIncident(input: FileIncidentInput): IncidentDetail {
  const { scan, quarantine, actions, candidateScans, candidateWebEvents } = input;

  // The one engine, replayed over persisted evidence. Never a second scorer.
  const risk = assessRisk(scan.reasons, scan.fileName);

  // Actions arrive matched by subject id OR by sha256, because an action
  // recorded against the same file content is genuinely relevant EVIDENCE.
  // It is not, however, this record's history: deleting the quarantined copy
  // from one scan must never make a second, untouched scan of the same file
  // report itself as deleted. So only actions recorded against THIS subject
  // decide state and appear on the timeline; the wider set feeds
  // relationships, where "same content" is exactly the claim being made.
  const subjectActions = actions.filter((a) => a.subjectId === scan.id);
  const { state, description } = deriveState(scan, quarantine, subjectActions);

  // Timeline ids are composite because the watcher assigns ONE generated id
  // to both the scan and its quarantine record — keying on the raw id would
  // make two genuinely distinct events look like one duplicate.
  const timeline: IncidentTimelineEvent[] = [
    {
      id: `${TimelineEventKind.SCAN_COMPLETED}:${scan.id}`,
      kind: TimelineEventKind.SCAN_COMPLETED,
      occurredAt: scan.scannedAt,
      description:
        scan.riskLevel === null
          ? 'Scanned. Risk could not be assessed from the stored evidence.'
          : `Scanned. Risk assessed as ${scan.riskLevel}.`,
      recorded: true,
    },
  ];

  if (quarantine) {
    timeline.push({
      id: `${TimelineEventKind.QUARANTINED}:${quarantine.id}`,
      kind: TimelineEventKind.QUARANTINED,
      occurredAt: quarantine.quarantinedAt,
      description: 'Moved to quarantine and neutralized.',
      recorded: true,
    });
  } else if (scan.quarantined) {
    // The quarantine row is gone but the scan records that it happened. The
    // scan timestamp is the only time available; flagged as not separately
    // recorded so the UI can say so rather than implying a logged action.
    timeline.push({
      id: `${TimelineEventKind.QUARANTINED}:${scan.id}`,
      kind: TimelineEventKind.QUARANTINED,
      occurredAt: scan.scannedAt,
      description: 'Moved to quarantine. The quarantine record no longer exists.',
      recorded: false,
    });
  }

  for (const action of subjectActions) {
    const { kind, description: text } = describeAction(action.action);
    timeline.push({ id: `${kind}:${action.id}`, kind, occurredAt: action.occurredAt, description: text, recorded: true });
  }

  // A restore with no recorded action has no timestamp, so it cannot be
  // placed on a timeline. It is reported through the state instead of being
  // given an invented time.

  const related = dedupeAndSort([
    ...(quarantineRelationship(scan, quarantine) ? [quarantineRelationship(scan, quarantine)!] : []),
    ...sameHashRelationships(scan, candidateScans),
    ...samePathRelationships(scan, candidateScans),
    ...actionRelationships(scan, actions),
  ]).slice(0, INCIDENT_LIMITS.related);

  // Temporal context spans both scans and web events. It is NOT a
  // relationship and carries no claim of connection — in particular this is
  // the ONLY place a web event may appear on a file incident, because
  // ATHOES persists nothing that could legitimately link the two.
  const relatedIds = new Set(related.map((r) => r.relatedId));
  const context = temporalContext(scan.scannedAt, [
    ...candidateScans
      .filter((s) => s.id !== scan.id && !relatedIds.has(s.id))
      .map((s) => ({ id: s.id, at: s.scannedAt, label: s.fileName, type: 'scan' as const })),
    ...candidateWebEvents.map((w) => ({
      id: w.id,
      at: w.occurredAt,
      label: w.hostname,
      type: 'web-event' as const,
    })),
  ]).slice(0, INCIDENT_LIMITS.temporalContext);

  return {
    id: scan.id,
    objectType: IncidentObjectType.FILE,
    occurredAt: scan.scannedAt,
    primary: {
      title: scan.fileName,
      filePath: scan.filePath,
      sha256: scan.sha256,
      sizeBytes: scan.sizeBytes,
    },
    // Taken verbatim from the scan, never re-derived here.
    //
    // By the time a scan reaches this function the store has already applied
    // withDerivedRisk, which fills a NULL from persisted evidence but
    // REFUSES to when the replay contradicts the recorded verdict. A null
    // arriving here therefore means "deliberately not assessed" — falling
    // back to a raw assessRisk would silently undo that refusal and could
    // show CLEAN for a file recorded as malicious with lost evidence.
    riskLevel: scan.riskLevel,
    riskScore: scan.riskScore,
    confidence: scan.confidence,
    // No assessment, no recommendation.
    recommendedAction: scan.riskLevel === null ? null : risk.recommendedAction,
    state,
    stateDescription: description,
    evidence: risk.evidence.filter((e) => e.counted).slice(0, INCIDENT_LIMITS.evidence),
    reasons: scan.reasons,
    sources: risk.sources,
    timeline: sortTimeline(timeline).slice(0, INCIDENT_LIMITS.timeline),
    related,
    temporalContext: context,
    hasMissingRecords: scan.quarantined && !quarantine,
  };
}

/** Builds a web incident. Pure. No file relationships — see the Phase 7 scope decision. */
export function buildWebIncident(input: WebIncidentInput): IncidentDetail {
  const { event, candidateWebEvents, candidateScans } = input;
  const risk = assessRisk(event.reasons, event.hostname);

  const related = dedupeAndSort(hostnameRelationships(event, candidateWebEvents)).slice(
    0,
    INCIDENT_LIMITS.related,
  );

  const relatedIds = new Set(related.map((r) => r.relatedId));
  const context = temporalContext(event.occurredAt, [
    ...candidateWebEvents
      .filter((w) => w.id !== event.id && !relatedIds.has(w.id))
      .map((w) => ({ id: w.id, at: w.occurredAt, label: w.hostname, type: 'web-event' as const })),
    ...candidateScans.map((s) => ({ id: s.id, at: s.scannedAt, label: s.fileName, type: 'scan' as const })),
  ]).slice(0, INCIDENT_LIMITS.temporalContext);

  return {
    id: event.id,
    objectType: IncidentObjectType.WEB,
    occurredAt: event.occurredAt,
    primary: { title: event.hostname, hostname: event.hostname, scheme: event.scheme },
    riskLevel: event.riskLevel,
    riskScore: event.riskScore,
    confidence: event.confidence,
    recommendedAction: risk.recommendedAction,
    state: IncidentState.NO_ACTION_TAKEN,
    stateDescription:
      event.action === 'block'
        ? 'Navigation was blocked and the ATHOES warning page was shown.'
        : event.action === 'warn' || event.action === 'warn-strongly'
          ? 'A warning was shown. Navigation was not blocked.'
          : 'Recorded. No action was taken.',
    evidence: risk.evidence.filter((e) => e.counted).slice(0, INCIDENT_LIMITS.evidence),
    reasons: event.reasons,
    sources: risk.sources,
    timeline: [
      {
        id: event.id,
        kind: TimelineEventKind.WEB_ASSESSED,
        occurredAt: event.occurredAt,
        description: `Address assessed as ${event.riskLevel}.`,
        recorded: true,
      },
    ],
    related,
    temporalContext: context,
    hasMissingRecords: false,
  };
}

// ---------------------------------------------------------------------------
// Loaders — the only part that reads the store. Read methods only.
// ---------------------------------------------------------------------------

/** Loads and builds one incident by id, or null when nothing matches. */
export function loadIncident(store: Store, id: unknown): IncidentDetail | null {
  // The id is used only as an exact SQL bind parameter for a primary-key
  // lookup. It is never concatenated into SQL and never reaches the
  // filesystem, so a traversal-shaped or injection-shaped value is simply a
  // key that does not exist.
  if (typeof id !== 'string' || id.length === 0 || id.length > 200) return null;

  const scan = store.getScanResult(id);
  if (scan) {
    return buildFileIncident({
      scan,
      quarantine: store.getQuarantineByScanId(scan.id),
      actions: store.getActionEvents({ subjectId: scan.id, sha256: scan.sha256 }),
      candidateScans: store.queryActivity({ limit: INCIDENT_LIMITS.listMax }),
      candidateWebEvents: store.getRecentWebEvents(INCIDENT_LIMITS.listMax),
    });
  }

  const event = store.getWebEvent(id);
  if (event) {
    return buildWebIncident({
      event,
      candidateWebEvents: store.getRecentWebEvents(INCIDENT_LIMITS.listMax),
      candidateScans: store.queryActivity({ limit: INCIDENT_LIMITS.listMax }),
    });
  }

  return null;
}

/**
 * Lists incidents — one per scan and one per recorded web event.
 *
 * Summaries are intentionally cheap: no relationship work, no timeline. Only
 * opening an incident does that.
 */
export function listIncidents(store: Store, options: IncidentListOptions = {}): IncidentSummary[] {
  const requested = Number(options.limit);
  const limit = Number.isFinite(requested)
    ? Math.min(Math.max(Math.trunc(requested), 1), INCIDENT_LIMITS.listMax)
    : INCIDENT_LIMITS.listDefault;

  const wantFiles = options.type !== IncidentObjectType.WEB;
  const wantWeb = options.type !== IncidentObjectType.FILE;
  const search = typeof options.search === 'string' ? options.search.trim().toLowerCase() : '';

  const summaries: IncidentSummary[] = [];

  if (wantFiles) {
    // queryActivity already applies withDerivedRisk, the limit clamp and
    // LIKE-escaped search, so legacy rows behave here exactly as they do in
    // the Safety Center list.
    for (const scan of store.queryActivity({
      limit: INCIDENT_LIMITS.listMax,
      riskLevel: options.riskLevel,
      search: options.search,
    })) {
      const quarantine = store.getQuarantineByScanId(scan.id);
      // Subject-scoped only — see the note in buildFileIncident. An action on
      // another scan of the same content must not change this row's state.
      const actions = store.getActionEvents({ subjectId: scan.id });
      summaries.push({
        id: scan.id,
        objectType: IncidentObjectType.FILE,
        title: scan.fileName,
        occurredAt: scan.scannedAt,
        riskLevel: scan.riskLevel,
        riskScore: scan.riskScore,
        confidence: scan.confidence,
        state: deriveState(scan, quarantine, actions).state,
        sha256: scan.sha256,
      });
    }
  }

  if (wantWeb) {
    for (const event of store.getRecentWebEvents(INCIDENT_LIMITS.listMax)) {
      if (options.riskLevel && event.riskLevel !== options.riskLevel) continue;
      if (search && !event.hostname.toLowerCase().includes(search)) continue;
      summaries.push({
        id: event.id,
        objectType: IncidentObjectType.WEB,
        title: event.hostname,
        occurredAt: event.occurredAt,
        riskLevel: event.riskLevel,
        riskScore: event.riskScore,
        confidence: event.confidence,
        state: null,
      });
    }
  }

  return summaries
    .sort((a, b) => b.occurredAt.localeCompare(a.occurredAt) || a.id.localeCompare(b.id))
    .slice(0, limit);
}
