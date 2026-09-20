import { describe, it, expect, beforeEach, afterEach } from 'vitest';
import { mkdtemp, rm, mkdir } from 'fs/promises';
import { tmpdir } from 'os';
import * as path from 'path';
import type { Server } from 'http';
import { Store } from '../desktop/database/store';
import { ThreatIntel } from '../desktop/intel/threatIntel';
import { seedThreatIntel } from '../desktop/intel/seed';
import { IndicatorClassification, IndicatorSource, IndicatorType } from '../desktop/intel/types';
import { assessUrl, webActionFor, WebAction } from '../desktop/scanner/webRisk';
import { runWebHeuristics, WEB_THRESHOLDS } from '../desktop/scanner/webHeuristics';
import { analyzeUrl } from '../desktop/scanner/urlAnalysis';
import { RiskLevel, EvidenceSource } from '../desktop/risk/types';
import { createApiServer, listen, API_HOST } from '../desktop/api/server';
import { PairingToken } from '../desktop/api/token';

const AT = '2026-01-01T00:00:00.000Z';

let dir: string;
let store: Store | undefined;
let intel: ThreatIntel;

beforeEach(async () => {
  dir = await mkdtemp(path.join(tmpdir(), 'athoes-web-'));
  await mkdir(path.join(dir, 'downloads'), { recursive: true });
  const s = new Store(dir, path.join(dir, 'downloads'));
  await s.load();
  store = s;
  intel = new ThreatIntel(s.getDatabaseHandle());
});

afterEach(async () => {
  store?.close();
  store = undefined;
  await rm(dir, { recursive: true, force: true });
});

async function seed() {
  await seedThreatIntel(intel, path.join(dir, 'none.json'), path.join(dir, 'none2.json'));
}

function addDomain(
  value: string,
  classification: IndicatorClassification = IndicatorClassification.MALICIOUS,
  reason = 'test indicator',
) {
  intel.upsert({ type: IndicatorType.DOMAIN, value, classification, source: IndicatorSource.USER, reason });
}

/** Rule ids produced for a URL, for concise assertions. */
function ruleIds(url: string): string[] {
  return assessUrl(url, intel, AT).reasons.map((r) => r.code);
}

// ---------------------------------------------------------------------------
// Threat intelligence
// ---------------------------------------------------------------------------

describe('domain intelligence in web assessment', () => {
  it('classifies a known malicious domain as MALICIOUS and blocks', async () => {
    await seed();
    const result = assessUrl('https://malware.testing.google.test/page', intel, AT);

    expect(result.riskLevel).toBe(RiskLevel.MALICIOUS);
    expect(result.action).toBe(WebAction.BLOCK);
    expect(result.blocked).toBe(true);
    expect(result.intelMatched).toBe(true);
    expect(result.reasons[0].code).toBe('web-known-malicious-domain');
  });

  it('blocks a subdomain of a malicious indicator and names the match', () => {
    addDomain('evil.example');
    const result = assessUrl('https://login.secure.evil.example/', intel, AT);

    expect(result.riskLevel).toBe(RiskLevel.MALICIOUS);
    expect(result.matchedIndicator).toBe('evil.example');
  });

  it('warns rather than blocks for a suspicious-classified domain', () => {
    addDomain('greyware.example', IndicatorClassification.SUSPICIOUS, 'bundles adware');
    const result = assessUrl('https://greyware.example/', intel, AT);

    expect(result.riskLevel).toBe(RiskLevel.SUSPICIOUS);
    expect(result.action).toBe(WebAction.WARN);
    expect(result.blocked).toBe(false);
    expect(result.warn).toBe(true);
    expect(result.reasons[0].code).toBe('web-known-suspicious-domain');
  });

  it('leaves a clean domain alone', async () => {
    await seed();
    const result = assessUrl('https://example.com/', intel, AT);

    expect(result.riskLevel).toBe(RiskLevel.CLEAN);
    expect(result.action).toBe(WebAction.ALLOW);
    expect(result.blocked).toBe(false);
    expect(result.warn).toBe(false);
    expect(result.intelMatched).toBe(false);
    expect(result.reasons).toHaveLength(0);
  });

  it('does NOT match badexample.com against an indicator for example.com', () => {
    addDomain('example.com');

    expect(assessUrl('https://example.com/', intel, AT).blocked).toBe(true);
    expect(assessUrl('https://sub.example.com/', intel, AT).blocked).toBe(true);
    // The boundary case: shares a suffix string but is a different domain.
    const sibling = assessUrl('https://badexample.com/', intel, AT);
    expect(sibling.blocked).toBe(false);
    expect(sibling.intelMatched).toBe(false);
  });
});

// ---------------------------------------------------------------------------
// Structural heuristics in isolation
// ---------------------------------------------------------------------------

describe('structural heuristics', () => {
  it('finds nothing in an ordinary HTTPS URL', () => {
    expect(runWebHeuristics(analyzeUrl('https://example.com/about')!)).toHaveLength(0);
  });

  it('flags embedded credentials', () => {
    expect(ruleIds('https://paypal.com@evil-host.test/')).toContain('web-userinfo-credentials');
  });

  it('flags a hostname whose subdomain imitates a domain name', () => {
    expect(ruleIds('https://www.paypal.com.attacker.test/login')).toContain('web-embedded-domain-in-subdomain');
    expect(ruleIds('https://paypal-com.attacker.test/login')).toContain('web-embedded-domain-in-subdomain');
  });

  it('does not flag an ordinary three-label hostname', () => {
    expect(ruleIds('https://mail.google.test/')).not.toContain('web-embedded-domain-in-subdomain');
  });

  it('flags a direct executable download path', () => {
    expect(ruleIds('https://files.example.test/setup.exe')).toContain('web-suspicious-executable-path');
    expect(ruleIds('https://files.example.test/report.pdf')).not.toContain('web-suspicious-executable-path');
  });

  it('flags excessive subdomain depth only past the threshold', () => {
    const under = 'https://' + Array(WEB_THRESHOLDS.maxSubdomainLabels - 1).fill('a').join('.') + '.test/';
    const over = 'https://' + Array(WEB_THRESHOLDS.maxSubdomainLabels + 2).fill('a').join('.') + '.test/';
    expect(ruleIds(under)).not.toContain('web-excessive-subdomains');
    expect(ruleIds(over)).toContain('web-excessive-subdomains');
  });

  it('flags a very long hostname', () => {
    expect(ruleIds(`https://${'a'.repeat(70)}.test/`)).toContain('web-long-hostname');
  });

  it('flags a very long URL', () => {
    expect(ruleIds(`https://example.com/${'a'.repeat(250)}`)).toContain('web-excessive-url-length');
  });

  it('flags heavy hyphenation', () => {
    expect(ruleIds('https://a-b-c-d-e-f.test/')).toContain('web-excessive-hyphens');
    expect(ruleIds('https://my-site.test/')).not.toContain('web-excessive-hyphens');
  });

  it('flags heavy percent-encoding in the path', () => {
    expect(ruleIds('https://example.com/%61%62%63%64%65%66%67')).toContain('web-excessive-encoding');
    expect(ruleIds('https://example.com/a%20b')).not.toContain('web-excessive-encoding');
  });

  it('flags an unusual port but not a common one', () => {
    expect(ruleIds('https://example.com:4444/')).toContain('web-unusual-port');
    expect(ruleIds('https://example.com:8443/')).not.toContain('web-unusual-port');
    expect(ruleIds('https://example.com:3000/')).not.toContain('web-unusual-port');
  });

  it('notes punycode without condemning it', () => {
    const result = assessUrl('https://xn--80ak6aa92e.com/', intel, AT);
    expect(result.reasons.map((r) => r.code)).toContain('web-punycode-hostname');
    expect(result.riskLevel).toBe(RiskLevel.LOW_RISK);
    expect(result.blocked).toBe(false);
    expect(result.warn).toBe(false);
  });

  it('notes an IP host without condemning it', () => {
    const result = assessUrl('https://192.168.1.50/dashboard', intel, AT);
    expect(result.reasons.map((r) => r.code)).toContain('web-ip-host');
    expect(result.riskLevel).toBe(RiskLevel.LOW_RISK);
    expect(result.blocked).toBe(false);
  });

  it('notes plain HTTP without calling it malicious', () => {
    const result = assessUrl('http://example.com/', intel, AT);
    expect(result.reasons.map((r) => r.code)).toContain('web-insecure-transport');
    expect(result.riskLevel).toBe(RiskLevel.LOW_RISK);
    expect(result.action).toBe(WebAction.RECORD);
  });
});

// ---------------------------------------------------------------------------
// Escalation behaviour — the core safety property
// ---------------------------------------------------------------------------

describe('risk escalation', () => {
  it('never reaches MALICIOUS from structural signals alone', () => {
    // A deliberately awful URL hitting many structural rules at once.
    const nasty =
      'https://user:pw@www.paypal.com.a-b-c-d-e-f-g.' +
      'x'.repeat(70) +
      '.test:4444/%61%62%63%64%65%66/setup.exe?' +
      'q='.repeat(60);
    const result = assessUrl(nasty, intel, AT);

    expect(result.reasons.length).toBeGreaterThanOrEqual(5);
    expect(result.riskLevel).not.toBe(RiskLevel.MALICIOUS);
    expect(result.blocked).toBe(false);
    // Saturates just below the blocking threshold rather than crossing it.
    expect(result.score).toBe(99);
  });

  it('saturates structural score below MALICIOUS but still reports every finding', () => {
    const nasty =
      'http://user:pw@www.paypal.com.a-b-c-d-e-f.test:4444/%61%62%63%64%65%66/setup.exe';
    const result = assessUrl(nasty, intel, AT);

    // Raw weights would total well past 100; the cap holds it at 99.
    expect(result.score).toBe(99);
    expect(result.riskLevel).toBe(RiskLevel.HIGH_RISK);
    expect(result.blocked).toBe(false);
    // Nothing is hidden by the cap - all the evidence is still present.
    expect(result.reasons.length).toBeGreaterThanOrEqual(7);
  });

  it('does not cap a score that includes confirmed threat intelligence', () => {
    addDomain('a-b-c-d-e-f.test');
    const result = assessUrl('http://a-b-c-d-e-f.test:4444/setup.exe', intel, AT);
    expect(result.score).toBeGreaterThan(99);
    expect(result.riskLevel).toBe(RiskLevel.MALICIOUS);
    expect(result.blocked).toBe(true);
  });

  it('does not escalate past LOW_RISK on a single weak signal', () => {
    for (const url of [
      'http://example.com/',
      'https://192.168.0.1/',
      'https://xn--80ak6aa92e.com/',
      'https://example.com:4444/',
      'https://a-b-c-d-e-f.test/',
    ]) {
      const result = assessUrl(url, intel, AT);
      expect([RiskLevel.CLEAN, RiskLevel.LOW_RISK], `${url} escalated to ${result.riskLevel}`).toContain(
        result.riskLevel,
      );
      expect(result.warn, `${url} should not warn`).toBe(false);
    }
  });

  it('reaches SUSPICIOUS when several weak signals combine', () => {
    // unusual port (10) + heavy hyphens (10) + http (5) = 25
    const result = assessUrl('http://a-b-c-d-e-f.test:4444/', intel, AT);
    expect(result.score).toBe(25);
    expect(result.riskLevel).toBe(RiskLevel.SUSPICIOUS);
    expect(result.action).toBe(WebAction.WARN);
  });

  it('reaches HIGH_RISK when many independent signals stack', () => {
    const result = assessUrl(
      'http://user@www.paypal.com.a-b-c-d-e-f.test:4444/%61%62%63%64%65%66/setup.exe',
      intel,
      AT,
    );
    expect(result.riskLevel).toBe(RiskLevel.HIGH_RISK);
    expect(result.action).toBe(WebAction.WARN_STRONGLY);
    expect(result.blocked).toBe(false);
  });

  it('lets intelligence override an otherwise ordinary-looking URL', () => {
    addDomain('plain.test');
    const result = assessUrl('https://plain.test/', intel, AT);
    expect(result.riskLevel).toBe(RiskLevel.MALICIOUS);
  });

  it('maps every level to its action', () => {
    expect(webActionFor(RiskLevel.CLEAN)).toBe(WebAction.ALLOW);
    expect(webActionFor(RiskLevel.LOW_RISK)).toBe(WebAction.RECORD);
    expect(webActionFor(RiskLevel.SUSPICIOUS)).toBe(WebAction.WARN);
    expect(webActionFor(RiskLevel.HIGH_RISK)).toBe(WebAction.WARN_STRONGLY);
    expect(webActionFor(RiskLevel.MALICIOUS)).toBe(WebAction.BLOCK);
  });

  it('only ever blocks at MALICIOUS', () => {
    for (const level of [RiskLevel.CLEAN, RiskLevel.LOW_RISK, RiskLevel.SUSPICIOUS, RiskLevel.HIGH_RISK]) {
      expect(webActionFor(level)).not.toBe(WebAction.BLOCK);
    }
  });
});

// ---------------------------------------------------------------------------
// Determinism, evidence, dedup
// ---------------------------------------------------------------------------

describe('determinism and evidence', () => {
  it('produces an identical assessment across repeated runs', () => {
    addDomain('evil.example');
    const runs = Array.from({ length: 15 }, () =>
      JSON.stringify(assessUrl('https://a.evil.example:4444/x.exe', intel, AT)),
    );
    expect(new Set(runs).size).toBe(1);
  });

  it('tags web evidence with the web source', () => {
    const result = assessUrl('http://example.com:4444/', intel, AT);
    expect(result.sources).toEqual([EvidenceSource.WEB]);
  });

  it('counts each rule once for a single URL', () => {
    const result = assessUrl('http://a-b-c-d-e-f.test:4444/', intel, AT);
    const ids = result.evidence.map((e) => e.id);
    expect(new Set(ids).size).toBe(ids.length);
    expect(result.evidence.every((e) => e.counted)).toBe(true);
  });

  it('does not double-count intelligence and structure for the same host', () => {
    addDomain('evil.example');
    const result = assessUrl('https://evil.example/', intel, AT);
    const intelHits = result.evidence.filter((e) => e.id === 'web-known-malicious-domain');
    expect(intelHits).toHaveLength(1);
    expect(result.score).toBe(100);
  });

  it('combines intelligence and structural evidence without losing either', () => {
    addDomain('evil.example', IndicatorClassification.SUSPICIOUS, 'grey');
    const result = assessUrl('http://evil.example:4444/', intel, AT);
    const ids = result.reasons.map((r) => r.code);
    expect(ids).toContain('web-known-suspicious-domain');
    expect(ids).toContain('web-unusual-port');
    expect(ids).toContain('web-insecure-transport');
  });
});

// ---------------------------------------------------------------------------
// Non-web and malformed input
// ---------------------------------------------------------------------------

describe('non-web and malformed input is inert', () => {
  it('never acts on a malformed URL', () => {
    for (const bad of ['', 'not a url', '///']) {
      const result = assessUrl(bad, intel, AT);
      expect(result.blocked).toBe(false);
      expect(result.warn).toBe(false);
      expect(result.action).toBe(WebAction.ALLOW);
      expect(result.reasons).toHaveLength(0);
    }
  });

  it('never acts on a non-web scheme', () => {
    for (const url of ['file:///C:/Windows', 'data:text/html,<h1>x', 'javascript:alert(1)']) {
      const result = assessUrl(url, intel, AT);
      expect(result.blocked, `${url} must not be blocked`).toBe(false);
      expect(result.warn).toBe(false);
      expect(result.reasons).toHaveLength(0);
    }
  });
});

// ---------------------------------------------------------------------------
// API surface
// ---------------------------------------------------------------------------

describe('/api/web/assess', () => {
  let server: Server;
  let port: number;
  let token: string;

  async function startApi() {
    const pairingToken = new PairingToken(dir);
    token = await pairingToken.load();
    server = createApiServer({
      token: pairingToken,
      blocklist: intel,
      store: store!,
      onWebAssessment: (a) =>
        store!.addWebEvent({
          id: `evt-${store!.getRecentWebEvents(500).length}`,
          occurredAt: a.assessedAt,
          hostname: a.hostname,
          scheme: a.scheme,
          riskLevel: a.riskLevel,
          riskScore: a.score,
          confidence: a.confidence,
          action: a.action,
          intelMatched: a.intelMatched,
          reasons: a.reasons,
        }),
    });
    port = await listen(server, 0);
  }

  function assess(url: string, headers: Record<string, string> = { 'X-Athoes-Token': token }) {
    return fetch(`http://${API_HOST}:${port}/api/web/assess`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', ...headers },
      body: JSON.stringify({ url }),
    });
  }

  afterEach(async () => {
    if (server) await new Promise((r) => server.close(r));
  });

  it('assesses a URL for an authenticated caller', async () => {
    await seed();
    await startApi();
    const body = await (await assess('https://malware.testing.google.test/')).json();

    expect(body.enabled).toBe(true);
    expect(body.blocked).toBe(true);
    expect(body.riskLevel).toBe('MALICIOUS');
    expect(body.hostname).toBe('malware.testing.google.test');
    expect(Array.isArray(body.reasons)).toBe(true);
  });

  it('rejects a request with no token', async () => {
    await startApi();
    const res = await fetch(`http://${API_HOST}:${port}/api/web/assess`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ url: 'https://example.com' }),
    });
    expect(res.status).toBe(401);
  });

  it('rejects a request with an invalid token', async () => {
    await startApi();
    const res = await assess('https://example.com', { 'X-Athoes-Token': 'wrong-token' });
    expect(res.status).toBe(401);
  });

  it('reports not-enabled and takes no action when Web Protection is OFF', async () => {
    await seed();
    await startApi();
    store!.updateSettings({ webProtectionEnabled: false });

    const body = await (await assess('https://malware.testing.google.test/')).json();
    expect(body.enabled).toBe(false);
    expect(body.blocked).toBe(false);
    expect(body.warn).toBe(false);
    expect(body.riskLevel).toBeNull();
  });

  it('respects the master protection switch too', async () => {
    await seed();
    await startApi();
    store!.updateSettings({ protectionEnabled: false });

    const body = await (await assess('https://malware.testing.google.test/')).json();
    expect(body.enabled).toBe(false);
    expect(body.blocked).toBe(false);
  });

  it('resumes blocking when Web Protection is switched back on', async () => {
    await seed();
    await startApi();
    store!.updateSettings({ webProtectionEnabled: false });
    store!.updateSettings({ webProtectionEnabled: true });

    const body = await (await assess('https://malware.testing.google.test/')).json();
    expect(body.blocked).toBe(true);
  });

  it('does not leak the indicator inventory in a response', async () => {
    await seed();
    await startApi();
    const raw = await (await assess('https://example.com/')).text();
    expect(raw).not.toContain('athoes-test-malware.invalid');
    expect(raw).not.toContain('275a021b');
  });

  it('only sets CORS headers for a chrome-extension origin', async () => {
    await seed();
    await startApi();

    const evil = await assess('https://example.com/', {
      'X-Athoes-Token': token,
      Origin: 'https://evil.example',
    });
    expect(evil.headers.get('access-control-allow-origin')).toBeNull();

    const ext = await assess('https://example.com/', {
      'X-Athoes-Token': token,
      Origin: 'chrome-extension://abcdef',
    });
    expect(ext.headers.get('access-control-allow-origin')).toBe('chrome-extension://abcdef');
  });

  it('serves web history to an authenticated caller only', async () => {
    await seed();
    await startApi();
    await assess('http://a-b-c-d-e-f.test:4444/');

    expect((await fetch(`http://${API_HOST}:${port}/api/web/history`)).status).toBe(401);

    const body = await (
      await fetch(`http://${API_HOST}:${port}/api/web/history`, { headers: { 'X-Athoes-Token': token } })
    ).json();
    expect(body.events.length).toBeGreaterThan(0);
    expect(body.events[0].hostname).toBe('a-b-c-d-e-f.test');
  });
});

// ---------------------------------------------------------------------------
// Web event history and privacy
// ---------------------------------------------------------------------------

describe('web event history', () => {
  it('records hostname and scheme but never the path or query string', () => {
    const assessment = assessUrl('https://a-b-c-d-e-f.test:4444/secret/path?token=SENSITIVE', intel, AT);
    store!.addWebEvent({
      id: 'evt-1',
      occurredAt: assessment.assessedAt,
      hostname: assessment.hostname,
      scheme: assessment.scheme,
      riskLevel: assessment.riskLevel,
      riskScore: assessment.score,
      confidence: assessment.confidence,
      action: assessment.action,
      intelMatched: assessment.intelMatched,
      reasons: assessment.reasons,
    });

    const [event] = store!.getRecentWebEvents(10);
    expect(event.hostname).toBe('a-b-c-d-e-f.test');
    expect(event.scheme).toBe('https:');

    const serialized = JSON.stringify(event);
    expect(serialized).not.toContain('SENSITIVE');
    expect(serialized).not.toContain('/secret/path');
  });

  it('reports counts of blocked and warned decisions', () => {
    const base = {
      occurredAt: AT,
      scheme: 'https:',
      confidence: 'HIGH' as const,
      intelMatched: true,
      reasons: [],
      riskScore: 100,
    };
    store!.addWebEvent({ ...base, id: 'a', hostname: 'a.test', riskLevel: RiskLevel.MALICIOUS, action: 'block' });
    store!.addWebEvent({ ...base, id: 'b', hostname: 'b.test', riskLevel: RiskLevel.SUSPICIOUS, action: 'warn' });
    store!.addWebEvent({
      ...base,
      id: 'c',
      hostname: 'c.test',
      riskLevel: RiskLevel.HIGH_RISK,
      action: 'warn-strongly',
    });
    store!.addWebEvent({ ...base, id: 'd', hostname: 'd.test', riskLevel: RiskLevel.LOW_RISK, action: 'record' });

    expect(store!.getWebStats()).toEqual({ assessed: 4, blocked: 1, warned: 2 });
  });

  it('survives a close and reopen', async () => {
    store!.addWebEvent({
      id: 'persisted',
      occurredAt: AT,
      hostname: 'persist.test',
      scheme: 'https:',
      riskLevel: RiskLevel.SUSPICIOUS,
      riskScore: 25,
      confidence: 'LOW',
      action: 'warn',
      intelMatched: false,
      reasons: [],
    });
    store!.close();

    const reopened = new Store(dir, path.join(dir, 'downloads'));
    await reopened.load();
    store = reopened;
    expect(reopened.getRecentWebEvents(10)[0].hostname).toBe('persist.test');
  });
});
