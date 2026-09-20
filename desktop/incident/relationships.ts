import { normalizeDomain, domainLookupCandidates, normalizeSha256 } from '../intel/normalize';
import {
  RelationshipStrength,
  RelationshipType,
  TEMPORAL_CONTEXT_WINDOW_MS,
  type IncidentRelationship,
  type TemporalContextEvent,
} from './types';
import type { ScanResult, QuarantineRecord } from '../scanner/types';
import type { WebEvent } from '../database/store';
import type { ActionEvent } from './types';

/**
 * Relationship rules for incident investigation.
 *
 * PURE. No filesystem, no database, no network, no clock, no side effects —
 * every function takes records and returns plain data. That is what makes
 * the rules below testable in isolation, which matters more here than
 * anywhere else in ATHOES: a wrong relationship is a false accusation.
 *
 * ── What is allowed ──────────────────────────────────────────────────────
 * Only EXACT matches on persisted identifiers. Nothing fuzzy, nothing
 * inferred, nothing derived from timing.
 *
 * ── What is forbidden, and why ───────────────────────────────────────────
 * There is no rule here for temporal proximity, similar or identical
 * filenames, shared risk level, shared risk score, shared evidence rule, or
 * shared detection source. Those are properties two entirely unrelated files
 * can both happen to have — `setup.exe` is not evidence of anything, and two
 * unrelated packed binaries both trip `pe-high-entropy-section`. Presenting
 * such coincidences as connections would manufacture a story the data does
 * not support.
 *
 * Substring and suffix matching are likewise absent by construction:
 * hostnames are compared only after normalization and only for exact
 * equality or a proper parent-domain walk, so `evil.example` never matches
 * `notevil.example`, and paths are compared as whole strings.
 */

/** Case-insensitive on Windows; paths there are not case-sensitive. */
function samePath(a: string, b: string): boolean {
  if (!a || !b) return false;
  return a.toLowerCase() === b.toLowerCase();
}

function sameHash(a: string | null | undefined, b: string | null | undefined): boolean {
  const left = normalizeSha256(a);
  const right = normalizeSha256(b);
  return left !== null && right !== null && left === right;
}

/**
 * R1 — the quarantine record produced by this scan.
 *
 * Not a heuristic: the watcher assigns one generated id to both the scan and
 * its quarantine record, so this is an identity match.
 */
export function quarantineRelationship(
  scan: ScanResult,
  quarantine: QuarantineRecord | null,
): IncidentRelationship | null {
  if (!quarantine || quarantine.scanId !== scan.id) return null;
  return {
    relatedId: quarantine.id,
    relatedType: 'quarantine',
    relationship: RelationshipType.QUARANTINE_RECORD,
    strength: RelationshipStrength.DIRECT,
    reason: 'Recorded quarantine action for this scan',
    label: quarantine.fileName,
    occurredAt: quarantine.quarantinedAt,
  };
}

/**
 * R2 — byte-identical content, regardless of name or location.
 *
 * The strongest available relationship short of identity, and the only one
 * that justifies the words "same file".
 */
export function sameHashRelationships(scan: ScanResult, candidates: readonly ScanResult[]): IncidentRelationship[] {
  return candidates
    .filter((other) => other.id !== scan.id && sameHash(other.sha256, scan.sha256))
    .map((other) => ({
      relatedId: other.id,
      relatedType: 'scan' as const,
      relationship: RelationshipType.SAME_SHA256,
      strength: RelationshipStrength.STRONG,
      reason: 'Same file content (identical SHA-256)',
      label: other.fileName,
      occurredAt: other.scannedAt,
    }));
}

/**
 * R3 — the same location on disk.
 *
 * Says nothing whatsoever about content: a path can be overwritten by a
 * completely different file. Worded accordingly, and never merged with R2.
 */
export function samePathRelationships(scan: ScanResult, candidates: readonly ScanResult[]): IncidentRelationship[] {
  return candidates
    .filter(
      (other) =>
        other.id !== scan.id &&
        samePath(other.filePath, scan.filePath) &&
        // A same-hash match already says something stronger about this pair.
        !sameHash(other.sha256, scan.sha256),
    )
    .map((other) => ({
      relatedId: other.id,
      relatedType: 'scan' as const,
      relationship: RelationshipType.SAME_FILE_PATH,
      strength: RelationshipStrength.MODERATE,
      reason: 'Same file path (different content)',
      label: other.fileName,
      occurredAt: other.scannedAt,
    }));
}

/** R5 — actions ATHOES recorded against this scan or its content. */
export function actionRelationships(scan: ScanResult, actions: readonly ActionEvent[]): IncidentRelationship[] {
  return actions
    .filter((a) => a.subjectId === scan.id || sameHash(a.sha256, scan.sha256))
    .map((a) => ({
      relatedId: a.id,
      relatedType: 'action' as const,
      relationship: RelationshipType.RECORDED_ACTION,
      strength: RelationshipStrength.DIRECT,
      reason: 'Recorded action on this item',
      label: a.action,
      occurredAt: a.occurredAt,
    }));
}

/**
 * R4/R6 — hostname relationships between web events.
 *
 * Exact normalized equality is R4. A proper parent-domain match, using the
 * same candidate walk the Phase 4 threat-intelligence lookup uses, is R6 and
 * is labelled "related domain" — never "same site", because sharing a
 * registrable domain does not make two hosts the same service.
 *
 * Both paths normalize first and compare whole labels, so a shared string
 * suffix can never produce a match.
 */
export function hostnameRelationships(
  event: WebEvent,
  candidates: readonly WebEvent[],
): IncidentRelationship[] {
  const subject = normalizeDomain(event.hostname);
  if (!subject) return [];
  const subjectParents = new Set(domainLookupCandidates(subject));
  const relationships: IncidentRelationship[] = [];

  for (const other of candidates) {
    if (other.id === event.id) continue;
    const otherHost = normalizeDomain(other.hostname);
    if (!otherHost) continue;

    if (otherHost === subject) {
      relationships.push({
        relatedId: other.id,
        relatedType: 'web-event',
        relationship: RelationshipType.SAME_HOSTNAME,
        strength: RelationshipStrength.MODERATE,
        reason: 'Same normalized hostname',
        label: other.hostname,
        occurredAt: other.occurredAt,
      });
      continue;
    }

    // A shared ancestor, in either direction, established by whole-label
    // walks rather than string containment.
    const otherParents = new Set(domainLookupCandidates(otherHost));
    const shared = [...subjectParents].some((p) => otherParents.has(p));
    if (shared) {
      relationships.push({
        relatedId: other.id,
        relatedType: 'web-event',
        relationship: RelationshipType.RELATED_DOMAIN,
        strength: RelationshipStrength.WEAK,
        reason: 'Related domain (shares a parent domain)',
        label: other.hostname,
        occurredAt: other.occurredAt,
      });
    }
  }

  return relationships;
}

/**
 * Events that merely happened nearby in time.
 *
 * This is NOT a relationship and the return type cannot express one — there
 * is no `relationship` or `strength` field to set. Two things happening
 * within five minutes of each other is a coincidence until persisted data
 * says otherwise, and ATHOES does not persist anything that would say so.
 */
export function temporalContext(
  anchorIso: string,
  candidates: readonly { id: string; at: string; label: string; type: 'scan' | 'web-event' }[],
  windowMs: number = TEMPORAL_CONTEXT_WINDOW_MS,
): TemporalContextEvent[] {
  const anchor = Date.parse(anchorIso);
  if (Number.isNaN(anchor)) return [];

  const out: TemporalContextEvent[] = [];
  for (const c of candidates) {
    const at = Date.parse(c.at);
    if (Number.isNaN(at)) continue;
    const offsetMs = at - anchor;
    if (offsetMs === 0 || Math.abs(offsetMs) > windowMs) continue;
    out.push({ relatedId: c.id, relatedType: c.type, label: c.label, occurredAt: c.at, offsetMs });
  }

  // Closest first, then by id so the order never depends on input order.
  return out.sort((a, b) => Math.abs(a.offsetMs) - Math.abs(b.offsetMs) || a.relatedId.localeCompare(b.relatedId));
}

/** Most meaningful relationships first; ties broken deterministically. */
const STRENGTH_ORDER: Record<string, number> = {
  [RelationshipStrength.DIRECT]: 0,
  [RelationshipStrength.STRONG]: 1,
  [RelationshipStrength.MODERATE]: 2,
  [RelationshipStrength.WEAK]: 3,
};

/**
 * Collapses duplicates and orders the result.
 *
 * A pair can satisfy more than one rule; only the strongest is kept, so the
 * same record never appears twice saying two different things about itself.
 */
export function dedupeAndSort(relationships: readonly IncidentRelationship[]): IncidentRelationship[] {
  const strongest = new Map<string, IncidentRelationship>();

  for (const rel of relationships) {
    const existing = strongest.get(rel.relatedId);
    if (!existing || STRENGTH_ORDER[rel.strength] < STRENGTH_ORDER[existing.strength]) {
      strongest.set(rel.relatedId, rel);
    }
  }

  return [...strongest.values()].sort(
    (a, b) =>
      STRENGTH_ORDER[a.strength] - STRENGTH_ORDER[b.strength] ||
      b.occurredAt.localeCompare(a.occurredAt) ||
      a.relatedId.localeCompare(b.relatedId),
  );
}
