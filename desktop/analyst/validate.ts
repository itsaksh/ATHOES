import { sanitizeText } from './context';
import { ANALYST_DISCLAIMER } from './providers/types';
import {
  ANALYST_LIMITS,
  StatementKind,
  type AnalystContext,
  type AnalystEvidenceItem,
  type AnalystRecommendation,
  type AnalystResult,
  type AnalystStatement,
} from './types';

/**
 * Validation of untrusted analyst output.
 *
 * MODEL OUTPUT IS UNTRUSTED TEXT. It is not a command, not code, not SQL, not
 * a security decision. This module is the gate that makes that structural
 * rather than aspirational.
 *
 * ── How it is built ──────────────────────────────────────────────────────
 * By CONSTRUCTION, not by inspection. Nothing from the model is copied
 * through: a fresh AnalystResult is assembled field by field from values that
 * were individually type-checked, sanitized and bounded. A property the model
 * invented — `executeAction`, `changeRisk`, `sql`, anything at all — is not
 * rejected so much as never read, because no code here looks for it.
 *
 * ── Evidence references ──────────────────────────────────────────────────
 * A citation is kept only if it names a ref that genuinely exists in the
 * context that was sent. A model that cites E9 when three evidence items were
 * supplied has its citation dropped, so the UI can never render a traceable
 * link to a record that does not exist. This is the concrete enforcement of
 * "do not invent evidence IDs".
 *
 * ── What cannot be overridden ────────────────────────────────────────────
 * providerId, providerLabel, scope, range, question, generatedAt and the
 * disclaimer are supplied by ATHOES, never by the model. A model cannot
 * relabel itself, widen its own scope, or suppress the disclaimer.
 */

function asRecord(value: unknown): Record<string, unknown> {
  return typeof value === 'object' && value !== null && !Array.isArray(value)
    ? (value as Record<string, unknown>)
    : {};
}

function asArray(value: unknown): unknown[] {
  return Array.isArray(value) ? value : [];
}

/** Every ref the context actually contains, for citation checking. */
function knownRefs(context: AnalystContext): Set<string> {
  const refs = new Set<string>();
  const collect = (items: readonly AnalystEvidenceItem[]) => {
    for (const item of items) refs.add(item.ref);
  };
  if (context.focus) {
    refs.add(context.focus.ref);
    collect(context.focus.evidence);
  }
  for (const subject of context.subjects) {
    refs.add(subject.ref);
    collect(subject.evidence);
  }
  return refs;
}

function parseStatements(raw: unknown, kind: StatementKind, refs: Set<string>): AnalystStatement[] {
  const out: AnalystStatement[] = [];
  for (const entry of asArray(raw)) {
    if (out.length >= ANALYST_LIMITS.statements) break;
    // A bare string is accepted as a statement with no citations; an object
    // may additionally cite evidence.
    const text = typeof entry === 'string' ? sanitizeText(entry, 600) : sanitizeText(asRecord(entry).text, 600);
    if (!text) continue;
    const cited = typeof entry === 'string' ? [] : asArray(asRecord(entry).evidenceRefs);
    out.push({
      kind,
      text,
      evidenceRefs: cited
        .map((r) => sanitizeText(r, 16))
        // Invented references are dropped, not rendered.
        .filter((r) => refs.has(r))
        .slice(0, ANALYST_LIMITS.statements),
    });
  }
  return out;
}

function parseRecommendations(raw: unknown, refs: Set<string>): AnalystRecommendation[] {
  const out: AnalystRecommendation[] = [];
  for (const entry of asArray(raw)) {
    if (out.length >= ANALYST_LIMITS.recommendations) break;
    const record = asRecord(entry);
    const title = typeof entry === 'string' ? sanitizeText(entry, 200) : sanitizeText(record.title, 200);
    if (!title) continue;
    const subjectRef = sanitizeText(record.subjectRef, 16);
    out.push({
      title,
      reason: sanitizeText(record.reason, 600),
      // Only a ref the context really contains; otherwise nothing to link to.
      subjectRef: refs.has(subjectRef) ? subjectRef : null,
    });
  }
  return out;
}

/**
 * Builds a trustworthy AnalystResult from untrusted model output.
 *
 * Returns null only when the model produced nothing usable at all — no
 * summary and no statements — which the service reports as an invalid
 * response rather than rendering an empty panel.
 *
 * `keyEvidence` is taken from the CONTEXT, filtered by what the model cited.
 * The model never supplies evidence text: it may only point at evidence
 * ATHOES already holds, so a fabricated finding has nowhere to live.
 */
export function parseProviderResult(
  raw: unknown,
  context: AnalystContext,
  trusted: { providerId: string; providerLabel: string; question: string | null },
): AnalystResult | null {
  const record = asRecord(raw);
  const refs = knownRefs(context);

  const summary = sanitizeText(record.summary, 1200);
  const observations = parseStatements(record.observations, StatementKind.OBSERVED, refs);
  const interpretations = parseStatements(record.interpretations, StatementKind.INTERPRETATION, refs);
  const uncertainties = parseStatements(record.uncertainties, StatementKind.UNKNOWN, refs);

  if (!summary && observations.length === 0 && interpretations.length === 0) return null;

  const cited = new Set<string>([
    ...observations.flatMap((s) => s.evidenceRefs),
    ...interpretations.flatMap((s) => s.evidenceRefs),
    ...asArray(record.keyEvidence)
      .map((r) => sanitizeText(r, 16))
      .filter((r) => refs.has(r)),
  ]);

  const allEvidence: AnalystEvidenceItem[] = [
    ...(context.focus ? context.focus.evidence : []),
    ...context.subjects.flatMap((s) => s.evidence),
  ];
  const keyEvidence = allEvidence.filter((item) => cited.has(item.ref)).slice(0, ANALYST_LIMITS.evidencePerSubject);

  return {
    // ATHOES-supplied. The model has no say in any of these.
    providerId: trusted.providerId,
    providerLabel: trusted.providerLabel,
    generatedAt: context.generatedAt,
    scope: context.scope,
    range: context.range,
    question: trusted.question,

    summary: summary || 'The analyst returned no summary for this request.',
    observations,
    keyEvidence,
    timelineSummary: asArray(record.timelineSummary)
      .map((t) => sanitizeText(t, 300))
      .filter((t) => t.length > 0)
      .slice(0, ANALYST_LIMITS.statements),
    interpretations,
    uncertainties,
    recommendedReview: parseRecommendations(record.recommendedReview, refs),
    disclaimer: ANALYST_DISCLAIMER,
  };
}
