/**
 * Shared sanitization for untrusted display strings.
 *
 * ── Scope, deliberately narrow ───────────────────────────────────────────
 * This module does ONE job: neutralize a string that came from
 * attacker-controlled data before ATHOES shows it to a person or writes it
 * into a file. It is not a general utility module and nothing unrelated
 * belongs here.
 *
 * ── Why it is shared ─────────────────────────────────────────────────────
 * Two features need identical treatment of the same hostile inputs — a
 * downloaded file's name, an archive entry, a hostname — and they must not
 * drift apart: the Phase 10 AI Analyst, which serializes these strings into
 * an analyst context, and the Phase 11 Reports layer, which renders them in
 * the UI and writes them into exported Markdown and JSON.
 *
 * ── What it removes, and why each one matters ────────────────────────────
 *   control characters  A newline or a carriage return lets a filename forge
 *                       structure — a fake heading in an exported Markdown
 *                       report, or a fake line in a serialized context.
 *   bidi overrides      Invisible, and they reorder the text a person
 *                       actually sees. "safe‮txt.exe" can be made to
 *                       display as though it ended in .txt. In an exported
 *                       report this is a straightforward spoofing vector.
 *   path-shaped runs    ATHOES never intends to show a filesystem path. If
 *                       one is ever embedded in a scanner message, this is
 *                       the backstop that keeps it out of the UI and out of
 *                       exported files.
 *
 * This is defence in depth, not the primary defence. The renderer escapes
 * text on its own and nothing here is ever executed; the point is that these
 * strings travel into contexts — prompts, Markdown, JSON — where a raw
 * newline or an invisible override is the whole exploit.
 */

/** C0 and C1 control characters. */
// eslint-disable-next-line no-control-regex
const CONTROL_CHARS = /[\u0000-\u001F\u007F-\u009F]/g;

/** Bidirectional overrides and isolates: invisible, and able to reorder displayed text. */
const BIDI_CHARS = /[\u202A-\u202E\u2066-\u2069]/g;

/** Windows absolute paths and UNC shares, in case any message ever embeds one. */
const PATH_LIKE = /(?:[A-Za-z]:[\\/]|\\\\)[^\s"']*/g;

/** Default cap. Callers pass their own where a tighter bound applies. */
export const DEFAULT_MAX_TEXT = 300;

/**
 * Normalizes one untrusted string.
 *
 * Strips control and bidi characters, replaces any path-shaped substring,
 * collapses runs of whitespace to single spaces, trims, and truncates to
 * `max`. A non-string returns an empty string rather than throwing, so a
 * malformed record can never break a report or a context.
 */
export function sanitizeText(value: unknown, max: number = DEFAULT_MAX_TEXT): string {
  if (typeof value !== 'string') return '';
  const cleaned = value
    .replace(CONTROL_CHARS, ' ')
    .replace(BIDI_CHARS, '')
    .replace(PATH_LIKE, '[path removed]')
    .replace(/\s+/g, ' ')
    .trim();
  return cleaned.length > max ? `${cleaned.slice(0, max - 1)}…` : cleaned;
}

/**
 * A short, stable handle for a digest — never the full value.
 *
 * Enough to identify a record in a report or an investigation without
 * publishing the complete hash of a file on the user's machine.
 */
export function shortHash(sha256: unknown, length = 12): string | null {
  if (typeof sha256 !== 'string' || sha256.length < length) return null;
  return sha256.slice(0, length);
}
