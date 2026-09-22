import { ANALYST_DISCLAIMER, type AnalystProvider } from './types';
import {
  ANALYST_LIMITS,
  AnalystScope,
  StatementKind,
  type AnalystContext,
  type AnalystEvidenceItem,
  type AnalystRecommendation,
  type AnalystResult,
  type AnalystStatement,
  type AnalystSubject,
} from '../types';
import { IncidentState } from '../../incident/types';
import { RiskLevel } from '../../risk/types';

/**
 * The built-in offline analyst.
 *
 * ATHOES' default, and the reason the Analyst tab works on a machine with no
 * network, no API key and no account. It narrates the context it is given:
 * every sentence it produces is assembled from values that are already in
 * that context, so it cannot state anything ATHOES did not record.
 *
 * ── Why this is not "AI" and is not pretending to be ─────────────────────
 * It is deterministic template narration. It is labelled as such in the UI.
 * The honest framing matters: a user reading an explanation deserves to know
 * whether a language model wrote it. It exists because the alternative —
 * an empty tab whenever a model is unreachable — would be worse, and because
 * it gives the whole analyst pipeline something to verify against that never
 * hallucinates.
 *
 * ── Why it still respects the fact/interpretation/unknown split ──────────
 * Because the split is a property of the DATA, not of the model. A hash match
 * is observed whoever describes it; the file's runtime behaviour is unknown
 * whoever is asked. Building that into the offline path keeps the contract
 * identical across providers.
 */

const STRENGTH_ORDER: Record<string, number> = {
  confirmed: 0,
  medium: 1,
  weak: 2,
  informational: 3,
};

const RISK_PHRASE: Record<string, string> = {
  [RiskLevel.CLEAN]: 'clean',
  [RiskLevel.LOW_RISK]: 'low risk',
  [RiskLevel.SUSPICIOUS]: 'suspicious',
  [RiskLevel.HIGH_RISK]: 'high risk',
  [RiskLevel.MALICIOUS]: 'malicious',
  UNKNOWN: 'not assessable from the stored evidence',
};

const STATE_PHRASE: Record<string, string> = {
  [IncidentState.QUARANTINED]: 'It is currently in quarantine.',
  [IncidentState.RESTORED]: 'It was restored from quarantine and is no longer isolated.',
  [IncidentState.DELETED_FROM_QUARANTINE]: 'The quarantined copy was permanently deleted.',
  [IncidentState.QUARANTINE_RECORD_MISSING]:
    'It was quarantined at some point, but the quarantine record no longer exists and no action was logged.',
  [IncidentState.NO_ACTION_TAKEN]: 'It was left in place and no action was taken.',
};

/**
 * Subjects a question touches on that ATHOES simply does not collect.
 *
 * Asked about any of these, the analyst says so explicitly. This is the
 * anti-invention path: the honest answer to "what did it do to my system" is
 * that ATHOES cannot know, and that answer is produced deliberately rather
 * than left to chance.
 */
const UNKNOWN_TOPICS: { pattern: RegExp; answer: string }[] = [
  {
    pattern: /\b(passwords?|credentials?|logins?|cookies?|session tokens?)\b/i,
    answer: 'ATHOES does not read or store passwords, credentials or cookies, so this cannot be answered from ATHOES evidence.',
  },
  {
    pattern: /\b(browser|browsing)\s+history\b|\bwhat sites did i\b/i,
    answer: 'ATHOES does not collect browsing history. Only sites that triggered a warning or block are recorded, by hostname alone.',
  },
  {
    pattern: /\b(run|ran|execut\w*|behaviou?r\w*|what did it do|infect\w*|damage)\b/i,
    answer: 'ATHOES never executes scanned files, so there is no behavioural or runtime evidence. What a file would have done cannot be determined from ATHOES evidence.',
  },
  {
    pattern: /\b(where did it come from|downloaded from|origins?|which (?:site|website|url)|who sent)\b/i,
    answer: 'ATHOES does not record which site a file came from, so its origin is not available in ATHOES evidence.',
  },
  {
    pattern: /\b(virus names?|malware famil(?:y|ies)|which (?:virus|malware|trojan)|variants?)\b/i,
    answer: 'ATHOES classifies risk from its own indicators and does not assign malware family names, so this is not available in ATHOES evidence.',
  },
  {
    pattern: /\b(am i (?:safe|infected|hacked)|is my (?:pc|computer|system) (?:safe|clean|infected))\b/i,
    answer: 'ATHOES can only report what it checked. A clean result means nothing ATHOES scans for was found in the files it examined — it is not a whole-system health verdict.',
  },
  {
    pattern: /\b(full urls?|query strings?|url paths?|links?)\b/i,
    answer: 'ATHOES stores only the hostname and scheme for web events. Full URLs, paths, query strings and fragments are never recorded.',
  },
];

function statement(kind: StatementKind, text: string, evidenceRefs: string[] = []): AnalystStatement {
  return { kind, text, evidenceRefs };
}

/**
 * Collapses recommendations that would read identically.
 *
 * One file routinely produces several scan records — a re-download, or a
 * restore followed by a fresh scan — and each record yields the same advice
 * about the same item. Telling the user twice adds no information and makes
 * a short list look like a bigger problem than it is.
 *
 * Keyed on the rendered text rather than on the subject ref, because the ref
 * is exactly what differs between those records while the sentence the user
 * reads is identical. Order is preserved, so the first (most serious, most
 * recent) record is the one that survives and keeps its ref.
 *
 * This is presentation only. Nothing is merged in the underlying data: the
 * subjects, their evidence and their separate quarantine states are all still
 * reported individually above.
 */
function dedupeRecommendations(items: readonly AnalystRecommendation[]): AnalystRecommendation[] {
  const seen = new Set<string>();
  const out: AnalystRecommendation[] = [];
  for (const item of items) {
    const key = JSON.stringify([item.title, item.reason]);
    if (seen.has(key)) continue;
    seen.add(key);
    out.push(item);
  }
  return out;
}

function rankEvidence(items: readonly AnalystEvidenceItem[]): AnalystEvidenceItem[] {
  return [...items].sort(
    (a, b) => (STRENGTH_ORDER[a.strength] ?? 9) - (STRENGTH_ORDER[b.strength] ?? 9) || a.ref.localeCompare(b.ref),
  );
}

function formatDay(iso: string): string {
  const d = new Date(iso);
  return Number.isNaN(d.getTime()) ? 'an unknown date' : d.toLocaleString();
}

function isThreat(level: string): boolean {
  return level === RiskLevel.SUSPICIOUS || level === RiskLevel.HIGH_RISK || level === RiskLevel.MALICIOUS;
}

// ---------------------------------------------------------------------------
// Incident narration
// ---------------------------------------------------------------------------

function describeIncident(subject: AnalystSubject): {
  summary: string;
  observations: AnalystStatement[];
  interpretations: AnalystStatement[];
  timeline: string[];
  recommendations: AnalystRecommendation[];
} {
  const ranked = rankEvidence(subject.evidence);
  const noun = subject.type === 'web' ? 'The site' : 'The file';
  const phrase = RISK_PHRASE[subject.riskLevel] ?? 'unclassified';

  const summary =
    subject.riskLevel === 'UNKNOWN'
      ? `${noun} "${subject.name}" was recorded on ${formatDay(subject.occurredAt)}, but its risk could not be established from the evidence ATHOES still holds.`
      : `${noun} "${subject.name}" was assessed as ${phrase} on ${formatDay(subject.occurredAt)}` +
        (subject.riskScore !== null ? `, scoring ${subject.riskScore}` : '') +
        `. ${subject.quarantineState ? STATE_PHRASE[subject.quarantineState] ?? '' : ''}`.trimEnd();

  const observations: AnalystStatement[] = [];

  if (ranked.length === 0) {
    observations.push(
      statement(
        StatementKind.OBSERVED,
        'No detection rules fired against this item. ATHOES recorded it without finding any of the indicators it checks for.',
      ),
    );
  } else {
    for (const item of ranked.slice(0, ANALYST_LIMITS.statements)) {
      observations.push(statement(StatementKind.OBSERVED, item.description, [item.ref]));
    }
  }

  if (subject.sha256Prefix) {
    observations.push(
      statement(StatementKind.OBSERVED, `The file's SHA-256 digest begins ${subject.sha256Prefix}.`),
    );
  }

  const interpretations: AnalystStatement[] = [];
  const confirmed = ranked.filter((e) => e.strength === 'confirmed');
  const distinctSources = new Set(ranked.map((e) => e.source));

  if (confirmed.length > 0) {
    interpretations.push(
      statement(
        StatementKind.INTERPRETATION,
        `${confirmed.length === 1 ? 'This indicator is' : 'These indicators are'} strong enough on their own to reach the recorded classification — corroboration from other checks was not required.`,
        confirmed.map((e) => e.ref),
      ),
    );
  } else if (distinctSources.size >= 2) {
    interpretations.push(
      statement(
        StatementKind.INTERPRETATION,
        `${distinctSources.size} independent detection layers (${[...distinctSources].sort().join(', ')}) agreed here. No single one was decisive; the classification rests on their combination.`,
        ranked.map((e) => e.ref),
      ),
    );
  } else if (ranked.length > 0) {
    interpretations.push(
      statement(
        StatementKind.INTERPRETATION,
        'The classification rests on a single detection layer, which is why the recorded confidence is not higher.',
        ranked.map((e) => e.ref),
      ),
    );
  }

  if (subject.quarantineState === IncidentState.RESTORED) {
    interpretations.push(
      statement(
        StatementKind.INTERPRETATION,
        'Because this item was restored, it is back at its original location. The original assessment still stands — restoring a file does not reassess it.',
      ),
    );
  }

  const timeline = subject.timeline.map(
    (t) => `${formatDay(t.at)} — ${t.description}${t.recorded ? '' : ' (reconstructed; not separately logged)'}`,
  );

  const recommendations: AnalystRecommendation[] = [];
  if (subject.quarantineState === IncidentState.RESTORED && isThreat(subject.riskLevel)) {
    recommendations.push({
      title: 'Recommended for human review: a flagged file was restored',
      reason: `"${subject.name}" was assessed as ${phrase} and later restored out of quarantine. Confirm that this was intentional.`,
      subjectRef: subject.ref,
    });
  }
  if (subject.riskLevel === 'UNKNOWN') {
    recommendations.push({
      title: 'Recommended for human review: risk could not be established',
      reason: 'The stored evidence does not support the recorded verdict, so ATHOES declined to assess it. Re-scanning the file, if you still have it, would give a current answer.',
      subjectRef: subject.ref,
    });
  }

  return { summary, observations, interpretations, timeline, recommendations };
}

// ---------------------------------------------------------------------------
// Period narration
// ---------------------------------------------------------------------------

function describePeriod(context: AnalystContext): {
  summary: string;
  observations: AnalystStatement[];
  interpretations: AnalystStatement[];
  timeline: string[];
  recommendations: AnalystRecommendation[];
} {
  const p = context.period;
  const observations: AnalystStatement[] = [];
  const interpretations: AnalystStatement[] = [];
  const recommendations: AnalystRecommendation[] = [];

  if (!p || (p.totalScans === 0 && p.totalWebEvents === 0)) {
    return {
      summary: 'ATHOES recorded no scans and no web events in this period.',
      observations: [
        statement(
          StatementKind.OBSERVED,
          'There is nothing to explain for this window. This means no activity was recorded, not that activity was checked and found clean.',
        ),
      ],
      interpretations: [],
      timeline: [],
      recommendations: [],
    };
  }

  const threats = p.suspicious + p.highRisk + p.malicious;
  const summary =
    `ATHOES scanned ${p.totalScans} file${p.totalScans === 1 ? '' : 's'} and recorded ${p.totalWebEvents} web event${p.totalWebEvents === 1 ? '' : 's'} in this period. ` +
    (threats === 0
      ? 'Nothing was assessed above low risk.'
      : `${threats} scan${threats === 1 ? '' : 's'} ${threats === 1 ? 'was' : 'were'} assessed above low risk, of which ${p.malicious} ${p.malicious === 1 ? 'was' : 'were'} malicious.`) +
    (p.currentlyQuarantined > 0
      ? ` ${p.currentlyQuarantined} file${p.currentlyQuarantined === 1 ? ' is' : 's are'} in quarantine right now.`
      : ' Nothing is in quarantine right now.');

  observations.push(
    statement(
      StatementKind.OBSERVED,
      `Risk breakdown: ${p.clean} clean, ${p.lowRisk} low risk, ${p.suspicious} suspicious, ${p.highRisk} high risk, ${p.malicious} malicious.`,
    ),
  );

  if (p.unknownRisk > 0) {
    observations.push(
      statement(
        StatementKind.OBSERVED,
        `${p.unknownRisk} scan${p.unknownRisk === 1 ? '' : 's'} could not be classified, because the stored evidence contradicts the recorded verdict. ATHOES reports these separately rather than counting them as clean.`,
      ),
    );
  }

  if (p.restored > 0 || p.deletedFromQuarantine > 0 || p.quarantineRecordMissing > 0) {
    observations.push(
      statement(
        StatementKind.OBSERVED,
        `Quarantine history: ${p.restored} restored, ${p.deletedFromQuarantine} permanently deleted, ${p.quarantineRecordMissing} with no surviving quarantine record.`,
      ),
    );
  }

  if (p.topDetections.length > 0) {
    observations.push(
      statement(
        StatementKind.OBSERVED,
        `Most frequent detections: ${p.topDetections.map((d) => `${d.label} (${d.count})`).join(', ')}.`,
      ),
    );
  }

  if (p.totalWebEvents > 0) {
    observations.push(
      statement(
        StatementKind.OBSERVED,
        `Web protection recorded ${p.suspiciousWebEvents} suspicious and ${p.maliciousWebEvents} malicious assessment${p.maliciousWebEvents === 1 ? '' : 's'}. Only sites that triggered a warning are recorded, by hostname.`,
      ),
    );
  }

  if (p.threatIntelFileMatches > 0 || p.threatIntelWebMatches > 0) {
    observations.push(
      statement(
        StatementKind.OBSERVED,
        `Local threat intelligence matched ${p.threatIntelFileMatches} file${p.threatIntelFileMatches === 1 ? '' : 's'} and ${p.threatIntelWebMatches} web event${p.threatIntelWebMatches === 1 ? '' : 's'}.`,
      ),
    );
  }

  if (threats === 0 && p.totalScans > 0) {
    interpretations.push(
      statement(
        StatementKind.INTERPRETATION,
        'A quiet period. This says the files ATHOES examined did not match its indicators — it is not a statement about files ATHOES never saw.',
      ),
    );
  }

  if (p.malicious > 0) {
    interpretations.push(
      statement(
        StatementKind.INTERPRETATION,
        'Malicious classifications are the ones worth your attention first: they are the only level that triggers automatic quarantine.',
      ),
    );
  }

  if (p.restored > 0) {
    recommendations.push({
      title: 'Recommended for human review: restored files',
      reason: `${p.restored} file${p.restored === 1 ? ' was' : 's were'} taken back out of quarantine in this period. Confirm each was intentional.`,
      subjectRef: null,
    });
  }

  for (const subject of context.subjects) {
    if (recommendations.length >= ANALYST_LIMITS.recommendations) break;
    if (subject.riskLevel === RiskLevel.MALICIOUS && subject.quarantineState !== IncidentState.QUARANTINED) {
      recommendations.push({
        title: 'Recommended for human review: malicious item not in quarantine',
        reason: `"${subject.name}" was assessed as malicious but is not currently in quarantine.`,
        subjectRef: subject.ref,
      });
    }
  }

  const timeline = p.busiestDays.map(
    (d) => `${d.date} — ${d.scans} scan${d.scans === 1 ? '' : 's'}, ${d.threats} above low risk`,
  );

  return { summary, observations, interpretations, timeline, recommendations };
}

// ---------------------------------------------------------------------------

export class LocalAnalystProvider implements AnalystProvider {
  readonly id = 'local-offline';
  readonly label = 'Built-in analyst (offline)';
  readonly description =
    'Deterministic, rule-based explanation generated entirely on this device. No language model, no network, nothing leaves the machine.';

  /** Always. It has no dependency that could be missing. */
  isAvailable(): boolean {
    return true;
  }

  async generateAnalysis(context: AnalystContext): Promise<AnalystResult> {
    return this.build(context, null);
  }

  async answerQuestion(context: AnalystContext, question: string): Promise<AnalystResult> {
    return this.build(context, question);
  }

  private build(context: AnalystContext, question: string | null): AnalystResult {
    const narration =
      context.scope === AnalystScope.INCIDENT && context.focus
        ? describeIncident(context.focus)
        : describePeriod(context);

    const uncertainties: AnalystStatement[] = [];

    // A question about something ATHOES does not collect is answered as
    // UNKNOWN, explicitly and first. This is the whole point of the layer.
    if (question) {
      for (const topic of UNKNOWN_TOPICS) {
        if (topic.pattern.test(question)) {
          uncertainties.push(statement(StatementKind.UNKNOWN, topic.answer));
        }
      }
      uncertainties.push(
        statement(
          StatementKind.UNKNOWN,
          'The built-in offline analyst summarizes recorded evidence rather than interpreting free-form questions. Anything above that your question does not cover is not available in ATHOES evidence.',
        ),
      );
    }

    for (const limitation of context.limitations) {
      if (uncertainties.length >= ANALYST_LIMITS.statements) break;
      uncertainties.push(statement(StatementKind.UNKNOWN, limitation));
    }

    for (const note of context.notes) {
      if (uncertainties.length >= ANALYST_LIMITS.statements) break;
      uncertainties.push(statement(StatementKind.UNKNOWN, note));
    }

    const keyEvidence = context.focus
      ? rankEvidence(context.focus.evidence).slice(0, ANALYST_LIMITS.evidencePerSubject)
      : rankEvidence(context.subjects.flatMap((s) => s.evidence)).slice(0, ANALYST_LIMITS.evidencePerSubject);

    return {
      providerId: this.id,
      providerLabel: this.label,
      generatedAt: context.generatedAt,
      scope: context.scope,
      range: context.range,
      question,
      summary: narration.summary,
      observations: narration.observations.slice(0, ANALYST_LIMITS.statements),
      keyEvidence,
      timelineSummary: narration.timeline.slice(0, ANALYST_LIMITS.statements),
      interpretations: narration.interpretations.slice(0, ANALYST_LIMITS.statements),
      uncertainties: uncertainties.slice(0, ANALYST_LIMITS.statements),
      // Deduped before the cap, so identical entries cannot consume slots
      // that a genuinely different recommendation should have had.
      recommendedReview: dedupeRecommendations(narration.recommendations).slice(0, ANALYST_LIMITS.recommendations),
      disclaimer: ANALYST_DISCLAIMER,
    };
  }
}
