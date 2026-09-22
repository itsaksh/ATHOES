import { sanitizeText, shortHash } from '../shared/sanitize';
import {
  FindingKind,
  RANGE_LABELS,
  REPORT_LIMITS,
  REPORT_TITLES,
  ReportType,
  TimeRange,
  type Report,
  type ReportFinding,
  type ReportMetric,
  type ReportSection,
} from './types';
import { RiskLevel } from '../risk/types';
import { IncidentObjectType, IncidentState, type ActionEvent, type IncidentSummary } from '../incident/types';
import type { AnalyticsSnapshot } from '../analytics/types';

/**
 * Report construction.
 *
 * PURE. Takes already-loaded, already-classified records and arranges them.
 * No database, no filesystem, no network, no clock beyond the `now` passed
 * in — so every report is deterministic and testable in isolation.
 *
 * ── Where every number comes from ────────────────────────────────────────
 *   counts, distributions, trends  the Phase 9 analytics snapshot
 *   per-item risk level            the Risk Engine, persisted at scan time
 *   per-item quarantine state      deriveQuarantineState, via Phase 7's
 *                                  listIncidents — never recomputed here
 *   recorded actions               the Phase 7 append-only action log
 *
 * Nothing in this file scores, classifies or ranks by an invented measure.
 * The only ordering applied to findings is the Risk Engine's own level
 * ordering, which is its ordering and not a new one.
 *
 * ── Privacy ──────────────────────────────────────────────────────────────
 * Full SHA-256 digests, file paths and quarantine paths never appear in a
 * report. Web rows carry hostname and scheme only, which is all Phase 5 ever
 * persisted — there are no URL paths, query strings or fragments to leak.
 * Every string passes through the shared sanitizer before it reaches the
 * renderer or an exported file.
 */

/** The read-only view a report is built from. No Store, no db handle, no writes. */
export interface ReportDataSource {
  /**
   * `now` is threaded through rather than left to the snapshot's own clock.
   * Without it a report's window could be computed from a different instant
   * than its own `generatedAt` — "today" would drift from the timestamp
   * printed at the top of the report.
   */
  analytics(range: TimeRange, now?: Date): AnalyticsSnapshot;
  listIncidents(): IncidentSummary[];
  actionEvents(limit: number): ActionEvent[];
}

const cell = (value: unknown): string => sanitizeText(value, REPORT_LIMITS.cellText);

/** The Risk Engine's own ordering, most serious first. Not a new scale. */
const LEVEL_ORDER: Record<string, number> = {
  [RiskLevel.MALICIOUS]: 0,
  [RiskLevel.HIGH_RISK]: 1,
  [RiskLevel.SUSPICIOUS]: 2,
  UNKNOWN: 3,
  [RiskLevel.LOW_RISK]: 4,
  [RiskLevel.CLEAN]: 5,
};

const LEVEL_LABEL: Record<string, string> = {
  [RiskLevel.CLEAN]: 'Clean',
  [RiskLevel.LOW_RISK]: 'Low risk',
  [RiskLevel.SUSPICIOUS]: 'Suspicious',
  [RiskLevel.HIGH_RISK]: 'High risk',
  [RiskLevel.MALICIOUS]: 'Malicious',
  UNKNOWN: 'Unknown',
};

const STATE_LABEL: Record<string, string> = {
  [IncidentState.QUARANTINED]: 'Currently quarantined',
  [IncidentState.RESTORED]: 'Restored',
  [IncidentState.DELETED_FROM_QUARANTINE]: 'Deleted from quarantine',
  [IncidentState.QUARANTINE_RECORD_MISSING]: 'No longer quarantined',
  [IncidentState.NO_ACTION_TAKEN]: 'No action taken',
};

const ACTION_LABEL: Record<string, string> = {
  'quarantine-restored': 'Restored from quarantine',
  'quarantine-deleted': 'Deleted from quarantine',
  'manual-scan-requested': 'Manual scan requested',
};

function when(iso: string): string {
  const d = new Date(iso);
  return Number.isNaN(d.getTime()) ? 'unknown' : d.toLocaleString();
}

function metric(label: string, value: number | string, tone: ReportMetric['tone'] = null): ReportMetric {
  return { label, value, tone };
}

function finding(
  kind: FindingKind,
  text: string,
  riskLevel: ReportFinding['riskLevel'] = null,
  count: number | null = null,
): ReportFinding {
  return { kind, text, riskLevel, count };
}

/** Most serious first, using the engine's ordering; stable for equal levels. */
function orderFindings(findings: ReportFinding[]): ReportFinding[] {
  return findings
    .map((f, i) => ({ f, i }))
    .sort((a, b) => {
      const ra = a.f.riskLevel === null ? 6 : LEVEL_ORDER[a.f.riskLevel] ?? 6;
      const rb = b.f.riskLevel === null ? 6 : LEVEL_ORDER[b.f.riskLevel] ?? 6;
      return ra - rb || a.i - b.i;
    })
    .map((x) => x.f)
    .slice(0, REPORT_LIMITS.findings);
}

function withinRange(iso: string, since: string | null): boolean {
  if (since === null) return true;
  const t = Date.parse(iso);
  // An unparseable timestamp is excluded from a bounded window rather than
  // silently treated as belonging to it.
  return !Number.isNaN(t) && t >= Date.parse(since);
}

const plural = (n: number, one: string, many = `${one}s`) => (n === 1 ? one : many);

// ---------------------------------------------------------------------------
// Shared pieces
// ---------------------------------------------------------------------------

/** Findings common to every report, drawn straight from the snapshot. */
function coreFindings(s: AnalyticsSnapshot): ReportFinding[] {
  const o = s.overview;
  const out: ReportFinding[] = [];

  if (o.malicious > 0) {
    out.push(
      finding(
        FindingKind.MALICIOUS_PRESENT,
        `${o.malicious} ${plural(o.malicious, 'scan was', 'scans were')} assessed MALICIOUS by the ATHOES Risk Engine.`,
        RiskLevel.MALICIOUS,
        o.malicious,
      ),
    );
  }
  if (o.highRisk > 0) {
    out.push(
      finding(
        FindingKind.HIGH_RISK_PRESENT,
        `${o.highRisk} ${plural(o.highRisk, 'scan was', 'scans were')} assessed HIGH RISK.`,
        RiskLevel.HIGH_RISK,
        o.highRisk,
      ),
    );
  }
  if (o.suspicious > 0) {
    out.push(
      finding(
        FindingKind.SUSPICIOUS_PRESENT,
        `${o.suspicious} ${plural(o.suspicious, 'scan was', 'scans were')} assessed SUSPICIOUS.`,
        RiskLevel.SUSPICIOUS,
        o.suspicious,
      ),
    );
  }
  if (o.unknownRisk > 0) {
    out.push(
      finding(
        FindingKind.UNKNOWN_RISK,
        `${o.unknownRisk} ${plural(o.unknownRisk, 'scan', 'scans')} could not be classified: the stored evidence contradicts the recorded verdict, so ATHOES declined to assess ${plural(o.unknownRisk, 'it', 'them')} rather than guess.`,
        'UNKNOWN',
        o.unknownRisk,
      ),
    );
  }
  return out;
}

/** The limitations block. Phase 9's own caveats plus report-specific ones. */
function limitations(s: AnalyticsSnapshot, extra: string[]): string[] {
  return [...s.notes.map((n) => sanitizeText(n, 400)), ...extra];
}

const NEVER_COLLECTED =
  'ATHOES never executes scanned files, so no report can describe what a file would have done when run.';

// ---------------------------------------------------------------------------
// Report builders
// ---------------------------------------------------------------------------

function securityOverview(s: AnalyticsSnapshot): Pick<Report, 'metrics' | 'findings' | 'sections' | 'limitations'> {
  const o = s.overview;
  const findings = coreFindings(s);

  if (o.currentlyQuarantined > 0) {
    findings.push(
      finding(
        FindingKind.CURRENTLY_QUARANTINED,
        `${o.currentlyQuarantined} ${plural(o.currentlyQuarantined, 'file is', 'files are')} in quarantine right now.`,
        RiskLevel.MALICIOUS,
        o.currentlyQuarantined,
      ),
    );
  }
  if (o.threatIntelFileMatches > 0) {
    findings.push(
      finding(
        FindingKind.INTEL_FILE_MATCH,
        `Local threat intelligence matched ${o.threatIntelFileMatches} ${plural(o.threatIntelFileMatches, 'file')} by hash.`,
        RiskLevel.MALICIOUS,
        o.threatIntelFileMatches,
      ),
    );
  }
  if (o.totalScans === 0 && o.totalWebEvents === 0) {
    findings.push(
      finding(
        FindingKind.NOTHING_RECORDED,
        'No scans and no web events were recorded in this period. That means no activity was recorded, not that activity was checked and found clean.',
      ),
    );
  } else if (o.malicious + o.highRisk + o.suspicious === 0) {
    findings.push(
      finding(
        FindingKind.NOTHING_ABOVE_LOW_RISK,
        'Nothing in this period was assessed above low risk.',
        RiskLevel.CLEAN,
      ),
    );
  }

  return {
    metrics: [
      metric('Files scanned', o.totalScans),
      metric('Malicious', o.malicious, o.malicious > 0 ? 'danger' : null),
      metric('Currently quarantined', o.currentlyQuarantined, o.currentlyQuarantined > 0 ? 'danger' : null),
      metric('Web events', o.totalWebEvents),
    ],
    findings: orderFindings(findings),
    sections: [
      {
        id: 'risk-distribution',
        kind: 'risk-bars',
        heading: 'Risk distribution',
        note: 'Each scan counted once, at the level the Risk Engine recorded for it.',
        buckets: s.riskDistribution,
      },
      {
        id: 'trend',
        kind: 'trend',
        heading: 'Daily activity',
        note: 'Red marks scans assessed above low risk.',
        points: s.trends,
      },
      {
        id: 'detections',
        kind: 'bars',
        heading: 'Most frequent detections',
        note: null,
        buckets: s.detectionReasons,
        emptyText: 'No detections in this period.',
      },
      {
        id: 'quarantine-states',
        kind: 'bars',
        heading: 'Quarantine states',
        note: 'Current state, derived from the quarantine table and the action log.',
        buckets: s.quarantineDistribution,
        emptyText: 'Nothing has been quarantined.',
      },
    ],
    limitations: limitations(s, [NEVER_COLLECTED]),
  };
}

function threatActivity(
  s: AnalyticsSnapshot,
  incidents: IncidentSummary[],
): Pick<Report, 'metrics' | 'findings' | 'sections' | 'limitations'> {
  const o = s.overview;

  // Items the engine assessed above low risk, plus rows it refused to assess.
  const threats = incidents
    .filter((i) => {
      const level = i.riskLevel ?? 'UNKNOWN';
      return (
        level === RiskLevel.MALICIOUS ||
        level === RiskLevel.HIGH_RISK ||
        level === RiskLevel.SUSPICIOUS ||
        level === 'UNKNOWN'
      );
    })
    .sort(
      (a, b) =>
        (LEVEL_ORDER[a.riskLevel ?? 'UNKNOWN'] ?? 9) - (LEVEL_ORDER[b.riskLevel ?? 'UNKNOWN'] ?? 9) ||
        b.occurredAt.localeCompare(a.occurredAt),
    );

  const findings = coreFindings(s);
  if (o.threatIntelFileMatches > 0) {
    findings.push(
      finding(
        FindingKind.INTEL_FILE_MATCH,
        `${o.threatIntelFileMatches} ${plural(o.threatIntelFileMatches, 'file')} matched a known-malicious hash in the local threat-intelligence database.`,
        RiskLevel.MALICIOUS,
        o.threatIntelFileMatches,
      ),
    );
  }
  if (threats.length === 0) {
    findings.push(
      finding(FindingKind.NOTHING_ABOVE_LOW_RISK, 'No items were assessed above low risk in this period.', RiskLevel.CLEAN),
    );
  }

  return {
    metrics: [
      metric('Malicious', o.malicious, o.malicious > 0 ? 'danger' : null),
      metric('High risk', o.highRisk, o.highRisk > 0 ? 'danger' : null),
      metric('Suspicious', o.suspicious, o.suspicious > 0 ? 'warning' : null),
      metric('Unclassified', o.unknownRisk, o.unknownRisk > 0 ? 'warning' : null),
    ],
    findings: orderFindings(findings),
    sections: [
      {
        id: 'threat-items',
        kind: 'table',
        heading: 'Items above low risk',
        // The digest is truncated on purpose: enough to identify a record
        // without publishing the full hash of a file on this machine.
        note: 'Risk level, score and confidence are the Risk Engine’s own values. Digests are shortened.',
        columns: ['Item', 'Type', 'Risk level', 'Score', 'Confidence', 'State', 'SHA-256 (first 12)', 'When'],
        rows: threats.slice(0, REPORT_LIMITS.tableRows).map((i) => [
          cell(i.title),
          i.objectType === IncidentObjectType.WEB ? 'Site' : 'File',
          LEVEL_LABEL[i.riskLevel ?? 'UNKNOWN'] ?? 'Unknown',
          i.riskScore === null ? '—' : String(i.riskScore),
          i.confidence ?? '—',
          i.state === null ? '—' : STATE_LABEL[i.state] ?? '—',
          shortHash(i.sha256) ?? '—',
          when(i.occurredAt),
        ]),
        emptyText: 'Nothing was assessed above low risk in this period.',
      },
      {
        id: 'detections',
        kind: 'bars',
        heading: 'Detection reasons',
        note: 'The rules that fired, counted once per scan they fired against.',
        buckets: s.detectionReasons,
        emptyText: 'No detections in this period.',
      },
      {
        id: 'file-types',
        kind: 'bars',
        heading: 'File types scanned',
        note: 'Extensions only. Paths are never recorded in a report.',
        buckets: s.fileSecurity.extensions,
        emptyText: 'No files scanned in this period.',
      },
      {
        id: 'trend',
        kind: 'trend',
        heading: 'Daily threat activity',
        note: null,
        points: s.trends,
      },
    ],
    limitations: limitations(s, [
      NEVER_COLLECTED,
      'ATHOES does not assign malware family names. A risk level describes what ATHOES checked, not what a file is.',
      `At most ${REPORT_LIMITS.tableRows} items are listed; counts above cover the whole period.`,
    ]),
  };
}

function quarantineActivity(
  s: AnalyticsSnapshot,
  incidents: IncidentSummary[],
  actions: ActionEvent[],
): Pick<Report, 'metrics' | 'findings' | 'sections' | 'limitations'> {
  const q = s.quarantine;
  const touched = incidents.filter((i) => i.state !== null && i.state !== IncidentState.NO_ACTION_TAKEN);

  const findings: ReportFinding[] = [];
  if (q.currentlyQuarantined > 0) {
    findings.push(
      finding(
        FindingKind.CURRENTLY_QUARANTINED,
        `${q.currentlyQuarantined} ${plural(q.currentlyQuarantined, 'file is', 'files are')} in quarantine right now.`,
        RiskLevel.MALICIOUS,
        q.currentlyQuarantined,
      ),
    );
  }
  if (q.restored > 0) {
    findings.push(
      finding(
        FindingKind.RESTORED_THREAT,
        `${q.restored} ${plural(q.restored, 'file was', 'files were')} restored out of quarantine and ${plural(q.restored, 'is', 'are')} back in place.`,
        RiskLevel.HIGH_RISK,
        q.restored,
      ),
    );
  }
  if (q.deletedFromQuarantine > 0) {
    findings.push(
      finding(
        FindingKind.DELETED_FROM_QUARANTINE,
        `${q.deletedFromQuarantine} quarantined ${plural(q.deletedFromQuarantine, 'copy was', 'copies were')} permanently deleted.`,
        null,
        q.deletedFromQuarantine,
      ),
    );
  }
  if (q.recordMissing > 0) {
    findings.push(
      finding(
        FindingKind.QUARANTINE_RECORD_MISSING,
        `${q.recordMissing} ${plural(q.recordMissing, 'file')} was quarantined at some point but ${plural(q.recordMissing, 'its record is', 'their records are')} gone with no recorded action. ${plural(q.recordMissing, 'It is', 'They are')} not in quarantine now.`,
        'UNKNOWN',
        q.recordMissing,
      ),
    );
  }
  if (q.historicalQuarantineEvents === 0) {
    findings.push(finding(FindingKind.NOTHING_RECORDED, 'Nothing has ever been quarantined in this period.'));
  }

  return {
    metrics: [
      metric('In quarantine now', q.currentlyQuarantined, q.currentlyQuarantined > 0 ? 'danger' : null),
      metric('Restored', q.restored, q.restored > 0 ? 'warning' : null),
      metric('Deleted', q.deletedFromQuarantine),
      metric('Quarantined at some point', q.historicalQuarantineEvents),
    ],
    findings: orderFindings(findings),
    sections: [
      {
        id: 'states',
        kind: 'bars',
        heading: 'Current quarantine states',
        note: 'Derived from the quarantine table and the action log, never from a scan’s historical flag.',
        buckets: s.quarantineDistribution,
        emptyText: 'Nothing has been quarantined.',
      },
      {
        id: 'items',
        kind: 'table',
        heading: 'Files with a quarantine history',
        note: 'Quarantine storage locations are internal and are never included in a report.',
        columns: ['File', 'Risk level', 'Current state', 'When scanned'],
        rows: touched.slice(0, REPORT_LIMITS.tableRows).map((i) => [
          cell(i.title),
          LEVEL_LABEL[i.riskLevel ?? 'UNKNOWN'] ?? 'Unknown',
          i.state === null ? '—' : STATE_LABEL[i.state] ?? '—',
          when(i.occurredAt),
        ]),
        emptyText: 'No file in this period has a quarantine history.',
      },
      {
        id: 'actions',
        kind: 'table',
        heading: 'Recorded actions',
        note: 'The append-only action log. Actions taken before logging began are not listed.',
        columns: ['Action', 'Item', 'When'],
        rows: actions
          .filter((a) => a.action !== 'manual-scan-requested')
          .slice(0, REPORT_LIMITS.actions)
          .map((a) => [ACTION_LABEL[a.action] ?? cell(a.action), cell(a.fileName ?? '—'), when(a.occurredAt)]),
        emptyText: 'No quarantine actions were recorded in this period.',
      },
    ],
    limitations: limitations(s, [
      'Restores and deletions performed before ATHOES began logging actions have no recorded time and cannot appear in the action list.',
      'Quarantine file locations are internal to ATHOES and are deliberately excluded from every report.',
    ]),
  };
}

function webProtection(s: AnalyticsSnapshot): Pick<Report, 'metrics' | 'findings' | 'sections' | 'limitations'> {
  const o = s.overview;
  const findings: ReportFinding[] = [];

  if (o.maliciousWebEvents > 0) {
    findings.push(
      finding(
        FindingKind.WEB_BLOCKED,
        `${o.maliciousWebEvents} ${plural(o.maliciousWebEvents, 'navigation was', 'navigations were')} assessed MALICIOUS.`,
        RiskLevel.MALICIOUS,
        o.maliciousWebEvents,
      ),
    );
  }
  if (o.suspiciousWebEvents > 0) {
    findings.push(
      finding(
        FindingKind.WEB_WARNED,
        `${o.suspiciousWebEvents} ${plural(o.suspiciousWebEvents, 'navigation was', 'navigations were')} assessed SUSPICIOUS.`,
        RiskLevel.SUSPICIOUS,
        o.suspiciousWebEvents,
      ),
    );
  }
  if (o.threatIntelWebMatches > 0) {
    findings.push(
      finding(
        FindingKind.INTEL_WEB_MATCH,
        `${o.threatIntelWebMatches} web ${plural(o.threatIntelWebMatches, 'event')} matched a local domain indicator.`,
        RiskLevel.MALICIOUS,
        o.threatIntelWebMatches,
      ),
    );
  }
  if (o.totalWebEvents === 0) {
    findings.push(
      finding(
        FindingKind.NOTHING_RECORDED,
        'No web events were recorded in this period. ATHOES records only navigations that triggered a warning or a block, so an empty list is the normal case.',
      ),
    );
  }

  return {
    metrics: [
      metric('Recorded events', o.totalWebEvents),
      metric('Malicious', o.maliciousWebEvents, o.maliciousWebEvents > 0 ? 'danger' : null),
      metric('Suspicious', o.suspiciousWebEvents, o.suspiciousWebEvents > 0 ? 'warning' : null),
      metric('Intelligence matches', o.threatIntelWebMatches),
    ],
    findings: orderFindings(findings),
    sections: [
      {
        id: 'by-action',
        kind: 'bars',
        heading: 'What ATHOES did',
        note: null,
        buckets: s.webSecurity.byAction,
        emptyText: 'No web events in this period.',
      },
      {
        id: 'by-rule',
        kind: 'bars',
        heading: 'Why a site was flagged',
        note: null,
        buckets: s.webSecurity.byRule,
        emptyText: 'No web detections in this period.',
      },
      {
        id: 'hostnames',
        kind: 'bars',
        heading: 'Most frequent sites',
        note: 'Hostnames only. ATHOES stores no URL paths, query strings or fragments.',
        buckets: s.webSecurity.topHostnames,
        emptyText: 'No sites recorded in this period.',
      },
    ],
    limitations: limitations(s, [
      'Only navigations that triggered a warning or a block are recorded. This is not browsing history and cannot be used as one.',
      'ATHOES stores a hostname and a scheme for each web event. Full URLs, paths, query strings and fragments are never recorded.',
      'Web protection depends on the ATHOES browser extension being installed, paired and enabled.',
    ]),
  };
}

function incidentSummary(
  s: AnalyticsSnapshot,
  incidents: IncidentSummary[],
  actions: ActionEvent[],
): Pick<Report, 'metrics' | 'findings' | 'sections' | 'limitations'> {
  const files = incidents.filter((i) => i.objectType === IncidentObjectType.FILE);
  const web = incidents.filter((i) => i.objectType === IncidentObjectType.WEB);

  const findings = coreFindings(s);
  if (actions.length > 0) {
    findings.push(
      finding(
        FindingKind.RECORDED_ACTIONS,
        `${actions.length} ${plural(actions.length, 'action was', 'actions were')} recorded in the append-only log.`,
        null,
        actions.length,
      ),
    );
  }
  if (incidents.length === 0) {
    findings.push(finding(FindingKind.NOTHING_RECORDED, 'No incidents were recorded in this period.'));
  }

  return {
    metrics: [
      metric('Incidents', incidents.length),
      metric('File incidents', files.length),
      metric('Web incidents', web.length),
      metric('Recorded actions', actions.length),
    ],
    findings: orderFindings(findings),
    sections: [
      {
        id: 'incidents',
        kind: 'table',
        heading: 'Incidents',
        note: 'One row per scan or recorded web assessment. Open the Investigation view for the full evidence.',
        columns: ['Item', 'Type', 'Risk level', 'State', 'When'],
        rows: incidents.slice(0, REPORT_LIMITS.incidents).map((i) => [
          cell(i.title),
          i.objectType === IncidentObjectType.WEB ? 'Site' : 'File',
          LEVEL_LABEL[i.riskLevel ?? 'UNKNOWN'] ?? 'Unknown',
          i.state === null ? '—' : STATE_LABEL[i.state] ?? '—',
          when(i.occurredAt),
        ]),
        emptyText: 'No incidents in this period.',
      },
      {
        id: 'actions',
        kind: 'table',
        heading: 'Action history',
        note: 'What ATHOES did, at the moment it did it. Never inferred after the fact.',
        columns: ['Action', 'Item', 'When'],
        rows: actions
          .slice(0, REPORT_LIMITS.actions)
          .map((a) => [ACTION_LABEL[a.action] ?? cell(a.action), cell(a.fileName ?? '—'), when(a.occurredAt)]),
        emptyText: 'No actions were recorded in this period.',
      },
      {
        id: 'activity',
        kind: 'bars',
        heading: 'Actions by type',
        note: null,
        buckets: s.actionActivity,
        emptyText: 'No actions recorded in this period.',
      },
    ],
    limitations: limitations(s, [
      NEVER_COLLECTED,
      'ATHOES relates records only by exact matches it actually persisted — same file, same location, same hostname. Events that merely happened close together are not treated as connected.',
      `At most ${REPORT_LIMITS.incidents} incidents and ${REPORT_LIMITS.actions} actions are listed.`,
    ]),
  };
}

// ---------------------------------------------------------------------------

const SUBTITLES: Record<ReportType, string> = {
  [ReportType.SECURITY_OVERVIEW]: 'Everything ATHOES recorded in this period, at a glance.',
  [ReportType.THREAT_ACTIVITY]: 'Items the ATHOES Risk Engine assessed above low risk.',
  [ReportType.QUARANTINE_ACTIVITY]: 'What was isolated, what was restored, and what is isolated now.',
  [ReportType.WEB_PROTECTION]: 'Navigations the browser extension asked ATHOES about and ATHOES flagged.',
  [ReportType.INCIDENT_SUMMARY]: 'Recorded incidents and the actions taken on them.',
};

/**
 * Builds one report. Pure — `now` is injected so tests can pin it.
 *
 * The data source is queried for a range; everything after that is
 * rearrangement of values those queries already classified.
 */
export function buildReport(
  source: ReportDataSource,
  type: ReportType,
  range: TimeRange,
  now: Date = new Date(),
): Report {
  const snapshot = source.analytics(range, now);

  // Phase 7's listing already applies the shared quarantine derivation and
  // takes risk verbatim; the range filter is a timestamp comparison, not a
  // reclassification.
  const incidents = source
    .listIncidents()
    .filter((i) => withinRange(i.occurredAt, snapshot.since))
    .sort((a, b) => b.occurredAt.localeCompare(a.occurredAt) || a.id.localeCompare(b.id));

  const actions = source
    .actionEvents(REPORT_LIMITS.actions * 4)
    .filter((a) => withinRange(a.occurredAt, snapshot.since))
    .sort((a, b) => b.occurredAt.localeCompare(a.occurredAt) || a.id.localeCompare(b.id));

  const body =
    type === ReportType.THREAT_ACTIVITY
      ? threatActivity(snapshot, incidents)
      : type === ReportType.QUARANTINE_ACTIVITY
        ? quarantineActivity(snapshot, incidents, actions)
        : type === ReportType.WEB_PROTECTION
          ? webProtection(snapshot)
          : type === ReportType.INCIDENT_SUMMARY
            ? incidentSummary(snapshot, incidents, actions)
            : securityOverview(snapshot);

  return {
    type,
    range,
    generatedAt: now.toISOString(),
    since: snapshot.since,
    title: REPORT_TITLES[type],
    subtitle: `${SUBTITLES[type]} Period: ${RANGE_LABELS[range]}.`,
    ...body,
  };
}
