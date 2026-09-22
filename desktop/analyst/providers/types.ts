import type { AnalystContext, AnalystResult } from '../types';

/**
 * The provider abstraction.
 *
 * ATHOES talks to this interface rather than to a concrete implementation, so
 * the service, context builder, IPC layer and renderer are all independent of
 * how an analysis is actually produced.
 *
 * ── Phase 10 ships exactly one implementation, and it is local ───────────
 * LocalAnalystProvider runs entirely on this device. There is no network
 * provider, no API key and no configuration switch: ATHOES is a local-first
 * security application, and the analyst does not change that. A cloud-backed
 * analyst would need its own phase, with explicit consent and privacy
 * controls — it is not something this interface quietly permits today.
 *
 * ── What a provider is given ─────────────────────────────────────────────
 * An AnalystContext and, optionally, a question. That is all. A provider has
 * no Store, no database handle, no incident loader, no settings object and no
 * filesystem access — not by convention, but because nothing else is ever
 * passed to it and the interface has no other parameter.
 *
 * ── What a provider may return ───────────────────────────────────────────
 * An AnalystResult, whose shape cannot express a risk level, a verdict or an
 * action. A provider that malfunctions, hallucinates, or is actively hostile
 * can produce wrong *text*; it cannot produce a security decision, because
 * there is no field for one.
 *
 * A provider may throw. The service catches everything and converts it into
 * a status value, so no provider failure can propagate into ATHOES.
 */
export interface AnalystProvider {
  /** Stable identifier, shown in the UI so the user knows what produced a result. */
  readonly id: string;
  readonly label: string;
  readonly description: string;

  /** False when the provider is not configured or otherwise cannot run. */
  isAvailable(): boolean;

  /** Summarize / explain the context with no specific question asked. */
  generateAnalysis(context: AnalystContext): Promise<AnalystResult>;

  /** Answer a question about the context. The question is already sanitized and bounded. */
  answerQuestion(context: AnalystContext, question: string): Promise<AnalystResult>;
}

/** Shown on every result. The analyst explains; it never decides. */
export const ANALYST_DISCLAIMER =
  'This explanation does not change any ATHOES security decision. Risk levels, quarantine and web protection are determined by the deterministic ATHOES Risk Engine.';
