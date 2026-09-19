import type { Blocklist } from './blocklist';

export interface UrlCheckResult {
  blocked: boolean;
  hostname: string | null;
  label: string | null;
}

export function checkUrl(rawUrl: string, blocklist: Blocklist): UrlCheckResult {
  let hostname: string;
  try {
    hostname = new URL(rawUrl).hostname;
  } catch {
    return { blocked: false, hostname: null, label: null };
  }

  const match = blocklist.matchDomain(hostname);
  return {
    blocked: match !== null,
    hostname,
    label: match?.label ?? null,
  };
}
