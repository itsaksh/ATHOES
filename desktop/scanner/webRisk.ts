import { assessRisk, recommendedActionFor } from '../risk/engine';
import { EvidenceStrength, RecommendedAction, RiskLevel, type RiskAssessmentResult } from '../risk/types';
import { SCORE_BOUNDARIES, levelForScore } from '../risk/weights';
import { IndicatorClassification, type ThreatIntelSource } from '../intel/types';
import { analyzeUrl, type UrlAnalysis } from './urlAnalysis';
import { runWebHeuristics } from './webHeuristics';
import type { ScanReason } from './types';

/**
 * Web risk assessment: local threat intelligence plus structural URL
 * heuristics, scored by the SAME Phase 3 Risk Engine that scores files.
 *
 * There is deliberately no second scoring system here. This module gathers
 * evidence and hands it to `assessRisk`; the risk level, score, confidence and
 * recommended action all come back from the existing engine.
 *
 * Nothing in this path fetches the URL, resolves it, inspects page content, or
 * sends it anywhere. It reads a string and consults a local database.
 */

/** What the browser extension should do about a navigation. */
export const WebAction = {
  ALLOW: 'allow',
  /** Allowed, but recorded in local web history. */
  RECORD: 'record',
  /** Show the interstitial as a caution. */
  WARN: 'warn',
  /** Show the interstitial with stronger language. */
  WARN_STRONGLY: 'warn-strongly',
  /** Show the interstitial as a block. */
  BLOCK: 'block',
} as const;
export type WebAction = (typeof WebAction)[keyof typeof WebAction];

export interface WebRiskAssessment {
  /** Canonical URL form. Used for display only — never persisted in full. */
  normalizedUrl: string;
  hostname: string;
  scheme: string;
  riskLevel: RiskLevel;
  score: number;
  confidence: RiskAssessmentResult['confidence'];
  /** Full normalized evidence from the Risk Engine. */
  evidence: RiskAssessmentResult['evidence'];
  sources: RiskAssessmentResult['sources'];
  recommendedAction: RiskAssessmentResult['recommendedAction'];
  action: WebAction;
  /** Convenience flags for the extension. */
  blocked: boolean;
  warn: boolean;
  /** True when a local threat-intelligence indicator matched the hostname. */
  intelMatched: boolean;
  /** The indicator that matched, which may be a parent domain. */
  matchedIndicator: string | null;
  /** Short human-readable reasons, for the interstitial. */
  reasons: ScanReason[];
  assessedAt: string;
}

/**
 * The action the extension takes, derived from the engine's own recommendation
 * so there is one mapping rather than two.
 *
 * Only MALICIOUS blocks. HIGH_RISK and SUSPICIOUS warn — never silently block,
 * because a structural heuristic being wrong must not cost the user access to
 * a legitimate site.
 */
export function webActionFor(level: RiskLevel): WebAction {
  switch (level) {
    case RiskLevel.MALICIOUS:
      return WebAction.BLOCK;
    case RiskLevel.HIGH_RISK:
      return WebAction.WARN_STRONGLY;
    case RiskLevel.SUSPICIOUS:
      return WebAction.WARN;
    case RiskLevel.LOW_RISK:
      return WebAction.RECORD;
    case RiskLevel.CLEAN:
      return WebAction.ALLOW;
  }
}

/**
 * Local threat-intelligence evidence for a hostname.
 *
 * An unknown domain produces nothing at all. The local indicator set is small,
 * so almost every real site is unknown; treating unknown as suspicious would
 * warn on essentially the whole web.
 */
function intelReasons(
  hostname: string,
  intel: ThreatIntelSource,
): { reasons: ScanReason[]; matchedIndicator: string | null } {
  const detailed = intel.lookupDomain?.(hostname) ?? null;

  if (detailed) {
    const suspicious = detailed.indicator.classification === IndicatorClassification.SUSPICIOUS;
    return {
      matchedIndicator: detailed.matchedValue,
      reasons: [
        {
          code: suspicious ? 'web-known-suspicious-domain' : 'web-known-malicious-domain',
          message: `Domain matched a local ${detailed.indicator.classification}-domain indicator: ${detailed.indicator.reason}.`,
          severity: suspicious ? 'warning' : 'critical',
        },
      ],
    };
  }

  // Sources without classification support (the legacy JSON blocklist) still
  // work through the label-only path, which has always implied malicious.
  const basic = intel.matchDomain(hostname);
  if (basic) {
    return {
      matchedIndicator: basic.domain,
      reasons: [
        {
          code: 'web-known-malicious-domain',
          message: `Domain matched a local malicious-domain indicator: ${basic.label}.`,
          severity: 'critical',
        },
      ],
    };
  }

  return { reasons: [], matchedIndicator: null };
}

/** Result for input that is not a usable web URL — always allowed, never acted on. */
function inertAssessment(normalizedUrl: string, hostname: string, scheme: string, at: string): WebRiskAssessment {
  const empty = assessRisk([], hostname || normalizedUrl);
  return {
    normalizedUrl,
    hostname,
    scheme,
    riskLevel: empty.riskLevel,
    score: empty.score,
    confidence: empty.confidence,
    evidence: empty.evidence,
    sources: empty.sources,
    recommendedAction: empty.recommendedAction,
    action: WebAction.ALLOW,
    blocked: false,
    warn: false,
    intelMatched: false,
    matchedIndicator: null,
    reasons: [],
    assessedAt: at,
  };
}

/**
 * Assesses a URL.
 *
 * `assessedAt` is injectable so tests can pin it; every other part of the
 * result is a pure function of the URL and the indicator database.
 */
export function assessUrl(
  rawUrl: string,
  intel: ThreatIntelSource,
  assessedAt: string = new Date().toISOString(),
): WebRiskAssessment {
  const analysis: UrlAnalysis | null = analyzeUrl(rawUrl);

  // Unparseable input is not a threat, it is just not a URL.
  if (!analysis) return inertAssessment(typeof rawUrl === 'string' ? rawUrl : '', '', '', assessedAt);

  // A parseable non-web scheme (file:, data:, javascript:, chrome:) is
  // reported but never evaluated or followed — ATHOES protects browsing, and
  // scoring these would produce noise without protecting anything.
  if (!analysis.isWebScheme) {
    return inertAssessment(analysis.normalizedUrl, analysis.hostname, analysis.scheme, assessedAt);
  }

  const { reasons: intelFindings, matchedIndicator } = intelReasons(analysis.hostname, intel);
  const reasons: ScanReason[] = [...intelFindings, ...runWebHeuristics(analysis)];

  // The hostname is the evidence subject, so repeated findings about the same
  // host dedupe exactly as file evidence does.
  const risk = assessRisk(reasons, analysis.hostname);

  // INVARIANT: structural heuristics alone must never block a site.
  //
  // Enough structural signals can otherwise sum past the MALICIOUS threshold
  // on their own — a long hyphenated hostname on an odd port serving a .exe
  // over HTTP reaches 100+ without any threat intelligence at all. Blocking
  // on that would cut users off from legitimate sites over a pile of
  // circumstantial evidence.
  //
  // So when nothing confirmed fired, the score saturates just below the
  // blocking threshold. Level and score stay consistent, the assessment still
  // reports everything it found, and the user gets a strong warning they can
  // read and overrule rather than a wall.
  const hasConfirmedEvidence = risk.evidence.some(
    (item) => item.counted && item.strength === EvidenceStrength.CONFIRMED,
  );
  const score = hasConfirmedEvidence
    ? risk.score
    : Math.min(risk.score, SCORE_BOUNDARIES.MALICIOUS - 1);
  const riskLevel = levelForScore(score);
  const action = webActionFor(riskLevel);

  return {
    normalizedUrl: analysis.normalizedUrl,
    hostname: analysis.hostname,
    scheme: analysis.scheme,
    riskLevel,
    score,
    confidence: risk.confidence,
    evidence: risk.evidence,
    sources: risk.sources,
    recommendedAction: recommendedActionFor(riskLevel),
    action,
    blocked: action === WebAction.BLOCK,
    warn: action === WebAction.WARN || action === WebAction.WARN_STRONGLY,
    intelMatched: intelFindings.length > 0,
    matchedIndicator,
    reasons,
    assessedAt,
  };
}

export { RecommendedAction };
