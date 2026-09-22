import { buildIncidentContext, buildPeriodContext, contextSize, sanitizeText } from './context';
import type { AnalystProvider } from './providers/types';
import {
  ANALYST_LIMITS,
  AnalystScope,
  AnalystStatus,
  type AnalystContext,
  type AnalystRequest,
  type AnalystResponse,
  type AnalystStatusInfo,
} from './types';
import { RiskLevel } from '../risk/types';
import { IncidentObjectType, type IncidentDetail, type IncidentSummary } from '../incident/types';
import { TimeRange, type AnalyticsSnapshot } from '../analytics/types';

/**
 * The Analyst service.
 *
 * Sits between the IPC layer and a provider, and owns three guarantees:
 *
 *  1. THE ANALYST NEVER BREAKS ATHOES. Every failure — an unconfigured
 *     provider, a network error, a malformed reply, a thrown exception — is
 *     caught here and returned as a status value. Nothing propagates into
 *     scanning, quarantine, web protection, threat intelligence or analytics,
 *     and nothing rejects.
 *
 *  2. THE PROVIDER NEVER SEES ATHOES. It is handed an AnalystContext and
 *     nothing else: no store, no database handle, no settings, no filesystem.
 *
 *  3. THE ANALYST IS READ-ONLY. The data source below is an interface with
 *     three read methods. There is no write method to call — not one that is
 *     discouraged, one that does not exist.
 */

/**
 * The narrow read-only view the analyst has of ATHOES.
 *
 * Deliberately an interface rather than the Store: this layer literally
 * cannot reach addScanResult, recordScan, markRestored, removeQuarantineRecord,
 * addWebEvent, addActionEvent, updateSettings or getDatabaseHandle, because
 * the type it is given has no such members.
 */
export interface AnalystDataSource {
  analytics(range: TimeRange): AnalyticsSnapshot;
  listIncidents(): IncidentSummary[];
  loadIncident(id: string): IncidentDetail | null;
}

/** How many subjects get full evidence loaded. Bounded on purpose — see PERFORMANCE. */
const DETAILED_SUBJECTS = 3;

const RISK_RANK: Record<string, number> = {
  [RiskLevel.MALICIOUS]: 0,
  [RiskLevel.HIGH_RISK]: 1,
  [RiskLevel.SUSPICIOUS]: 2,
  UNKNOWN: 3,
  [RiskLevel.LOW_RISK]: 4,
  [RiskLevel.CLEAN]: 5,
};

function withinPeriod(iso: string, since: string | null): boolean {
  if (since === null) return true;
  const t = Date.parse(iso);
  return !Number.isNaN(t) && t >= Date.parse(since);
}

/** Most serious first, then most recent. Ordering only — nothing is scored. */
function byInterest(a: IncidentSummary, b: IncidentSummary): number {
  const ra = RISK_RANK[a.riskLevel ?? 'UNKNOWN'] ?? 9;
  const rb = RISK_RANK[b.riskLevel ?? 'UNKNOWN'] ?? 9;
  return ra - rb || b.occurredAt.localeCompare(a.occurredAt) || a.id.localeCompare(b.id);
}

export class AnalystService {
  constructor(
    private readonly source: AnalystDataSource,
    private readonly provider: AnalystProvider,
  ) {}

  /** What the renderer is told about the provider. */
  status(): AnalystStatusInfo {
    return {
      providerId: this.provider.id,
      providerLabel: this.provider.label,
      available: this.provider.isAvailable(),
      description: this.provider.description,
    };
  }

  /**
   * Runs one analysis. Never throws and never rejects.
   *
   * The return type is a discriminated union rather than a nullable result so
   * the UI can distinguish "no provider" from "provider broke" from "that
   * incident is gone" — three situations that deserve three different things
   * said to the user.
   */
  async analyze(request: AnalystRequest): Promise<AnalystResponse> {
    try {
      if (!this.provider.isAvailable()) {
        return {
          status: AnalystStatus.UNAVAILABLE,
          message: 'AI analysis is unavailable. ATHOES security functions continue normally.',
        };
      }

      const context = this.buildContext(request);
      if (context === null) {
        return {
          status: AnalystStatus.NOT_FOUND,
          message: 'That record is no longer available, so it cannot be explained.',
        };
      }

      // Enforced before the provider is called, so one analysis stays bounded
      // however much history the database holds.
      if (contextSize(context) > ANALYST_LIMITS.contextBytes) {
        return {
          status: AnalystStatus.INVALID_INPUT,
          message: 'There is too much activity in this window to analyse at once. Try a shorter time range.',
        };
      }

      const result = request.question
        ? await this.provider.answerQuestion(context, request.question)
        : await this.provider.generateAnalysis(context);

      return { status: AnalystStatus.OK, result };
    } catch (error) {
      // The provider's own message is deliberately not forwarded to the
      // renderer — an internal failure is not a user-facing explanation. It
      // is logged locally instead.
      console.error('[ATHOES] analyst request failed', error);
      return {
        status: AnalystStatus.PROVIDER_ERROR,
        message: 'The analyst could not complete this request. ATHOES security functions are unaffected.',
      };
    }
  }

  /** Assembles the context for a request. Read-only throughout. */
  private buildContext(request: AnalystRequest): AnalystContext | null {
    if (request.scope === AnalystScope.INCIDENT) {
      if (!request.incidentId) return null;
      const detail = this.source.loadIncident(request.incidentId);
      return detail === null ? null : buildIncidentContext(detail);
    }

    const snapshot = this.source.analytics(request.range);

    // Summaries come from Phase 7's own listing, so quarantine state is the
    // one shared derivation rather than anything recomputed here.
    const inPeriod = this.source
      .listIncidents()
      .filter((s) => withinPeriod(s.occurredAt, snapshot.since))
      .sort(byInterest);

    // Full evidence for the few most serious items only. Everything else is
    // named without loading its evidence, which keeps one analysis to a small
    // constant number of queries regardless of how much history exists.
    const detailed: IncidentDetail[] = [];
    for (const summary of inPeriod) {
      if (detailed.length >= DETAILED_SUBJECTS) break;
      if (summary.riskLevel === RiskLevel.CLEAN) break;
      if (summary.objectType === IncidentObjectType.FILE || summary.objectType === IncidentObjectType.WEB) {
        const detail = this.source.loadIncident(summary.id);
        if (detail) detailed.push(detail);
      }
    }

    return buildPeriodContext(snapshot, detailed, inPeriod);
  }
}

/**
 * Validates a raw renderer request.
 *
 * Everything is closed-set or bounded. A question is capped, stripped of
 * control characters, and is only ever used as text — it is never a path,
 * never a URL, never a query, and never reaches the filesystem or SQLite.
 * Unrecognised values fall back to a safe default rather than throwing, so a
 * malformed call cannot be used to probe what exists.
 */
export function validateRequest(raw: unknown): AnalystRequest | null {
  if (typeof raw !== 'object' || raw === null) return null;
  const input = raw as Record<string, unknown>;

  const scope =
    input.scope === AnalystScope.INCIDENT ? AnalystScope.INCIDENT : AnalystScope.PERIOD;

  const validRanges = new Set<string>(Object.values(TimeRange));
  const range =
    typeof input.range === 'string' && validRanges.has(input.range)
      ? (input.range as TimeRange)
      : TimeRange.ALL_TIME;

  let incidentId: string | null = null;
  if (typeof input.incidentId === 'string' && input.incidentId.length > 0 && input.incidentId.length <= 200) {
    incidentId = input.incidentId;
  }
  // An incident analysis without a usable id is a malformed request, not a
  // silent fallback to summarising everything.
  if (scope === AnalystScope.INCIDENT && incidentId === null) return null;

  let question: string | null = null;
  if (input.question !== undefined && input.question !== null) {
    if (typeof input.question !== 'string') return null;
    if (input.question.length > ANALYST_LIMITS.question * 4) return null;
    const cleaned = sanitizeText(input.question, ANALYST_LIMITS.question);
    question = cleaned.length > 0 ? cleaned : null;
  }

  return { scope, range, incidentId, question };
}
