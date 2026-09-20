import { createServer, IncomingMessage, ServerResponse, Server } from 'http';
import { randomUUID } from 'crypto';
import type { PairingToken } from './token';
import type { ThreatIntelSource } from '../intel/types';
import type { Store } from '../database/store';
import { checkUrl } from '../scanner/urlScanner';
import { assessUrl, WebAction } from '../scanner/webRisk';
import { ActionEventType, ActionSubjectType } from '../incident/types';
import { restoreFromQuarantine, deleteQuarantined, QuarantinePathError } from '../scanner/quarantine';
import type { DownloadsWatcher } from '../watcher/downloadsWatcher';

export const API_HOST = '127.0.0.1';

/**
 * Web protection is the master switch AND the web-protection toggle. Both the
 * blocklist feed and the URL check consult this, so turning the setting off
 * actually stops the extension blocking instead of only relabelling a pill.
 */
export function webProtectionActive(store: Store): boolean {
  const settings = store.getSettings();
  return settings.protectionEnabled && settings.webProtectionEnabled;
}

export interface ServerDeps {
  token: PairingToken;
  blocklist: ThreatIntelSource;
  store: Store;
  /** Where quarantined files live — required to safely validate restore/delete paths. */
  quarantineDir?: string;
  watcher?: DownloadsWatcher;
  onDownloadDetected?: (info: { url: string; filename: string }) => void;
  /** Indicator counts for the authenticated status endpoint. */
  intelStats?: () => { sha256: number; domain: number; total: number };
  /** Records a web-protection decision in local history. */
  onWebAssessment?: (assessment: ReturnType<typeof assessUrl>) => void;
}

function send(res: ServerResponse, status: number, body: unknown, origin: string | undefined): void {
  const json = JSON.stringify(body);
  if (origin && origin.startsWith('chrome-extension://')) {
    res.setHeader('Access-Control-Allow-Origin', origin);
    res.setHeader('Vary', 'Origin');
  }
  res.writeHead(status, { 'Content-Type': 'application/json; charset=utf-8' });
  res.end(json);
}

async function readJsonBody(req: IncomingMessage): Promise<Record<string, unknown>> {
  const chunks: Buffer[] = [];
  let size = 0;
  for await (const chunk of req) {
    size += (chunk as Buffer).length;
    if (size > 64 * 1024) throw new Error('body too large');
    chunks.push(chunk as Buffer);
  }
  if (chunks.length === 0) return {};
  try {
    return JSON.parse(Buffer.concat(chunks).toString('utf8'));
  } catch {
    return {};
  }
}

function isAuthorized(req: IncomingMessage, token: PairingToken): boolean {
  const header = req.headers['x-athoes-token'];
  const presented = Array.isArray(header) ? header[0] : header;
  return typeof presented === 'string' && presented.length > 0 && presented === token.get();
}

export function createApiServer(deps: ServerDeps): Server {
  const { token, blocklist, store } = deps;

  return createServer(async (req, res) => {
    const origin = req.headers.origin;

    // Only local Chrome-extension origins are allowed cross-origin access.
    if (req.method === 'OPTIONS') {
      if (origin && origin.startsWith('chrome-extension://')) {
        res.setHeader('Access-Control-Allow-Origin', origin);
        res.setHeader('Access-Control-Allow-Headers', 'Content-Type, X-Athoes-Token');
        res.setHeader('Access-Control-Allow-Methods', 'GET, POST, OPTIONS');
      }
      res.writeHead(204);
      res.end();
      return;
    }

    const url = new URL(req.url ?? '/', `http://${API_HOST}`);

    try {
      // Unauthenticated health probe — deliberately returns nothing sensitive.
      if (req.method === 'GET' && url.pathname === '/api/health') {
        send(res, 200, { ok: true }, origin);
        return;
      }

      if (!isAuthorized(req, token)) {
        send(res, 401, { error: 'unauthorized' }, origin);
        return;
      }

      if (req.method === 'GET' && url.pathname === '/api/status') {
        send(res, 200, store.getStatus(), origin);
        return;
      }

      if (req.method === 'GET' && url.pathname === '/api/blocklist/domains') {
        // When web protection is off, serve an EMPTY list rather than relying
        // on the extension to honor the flag. An older or stale extension
        // then has nothing to block with, so the setting takes effect either
        // way. The flag is included so the popup can explain why.
        const enabled = webProtectionActive(store);
        send(
          res,
          200,
          {
            domains: enabled ? blocklist.listDomains().map((d) => d.domain) : [],
            webProtectionEnabled: enabled,
          },
          origin,
        );
        return;
      }

      if (req.method === 'POST' && url.pathname === '/api/check-url') {
        const body = await readJsonBody(req);
        const targetUrl = typeof body.url === 'string' ? body.url : '';
        if (!webProtectionActive(store)) {
          send(res, 200, { blocked: false, hostname: null, label: null }, origin);
          return;
        }
        send(res, 200, checkUrl(targetUrl, blocklist), origin);
        return;
      }

      if (req.method === 'POST' && url.pathname === '/api/download-detected') {
        const body = await readJsonBody(req);
        const info = {
          url: typeof body.url === 'string' ? body.url : '',
          filename: typeof body.filename === 'string' ? body.filename : '',
        };
        deps.onDownloadDetected?.(info);
        send(res, 202, { received: true }, origin);
        return;
      }

      // Phase 5: full web risk assessment for a navigation. The extension
      // calls this per main-frame navigation; the URL is analyzed in memory
      // and never stored in full, fetched, or sent anywhere.
      if (req.method === 'POST' && url.pathname === '/api/web/assess') {
        const body = await readJsonBody(req);
        const targetUrl = typeof body.url === 'string' ? body.url : '';

        // Web protection off means ATHOES makes no protection decision at
        // all - not "assessed and allowed", but "did not assess".
        if (!webProtectionActive(store)) {
          send(
            res,
            200,
            {
              enabled: false,
              action: WebAction.ALLOW,
              blocked: false,
              warn: false,
              riskLevel: null,
              score: null,
              hostname: null,
              reasons: [],
            },
            origin,
          );
          return;
        }

        const assessment = assessUrl(targetUrl, blocklist);
        deps.onWebAssessment?.(assessment);

        // Only what the extension needs to act and to explain itself. No
        // indicator inventory, no evidence weights, no internal scoring
        // details beyond the score itself.
        send(
          res,
          200,
          {
            enabled: true,
            action: assessment.action,
            blocked: assessment.blocked,
            warn: assessment.warn,
            riskLevel: assessment.riskLevel,
            score: assessment.score,
            confidence: assessment.confidence,
            hostname: assessment.hostname,
            intelMatched: assessment.intelMatched,
            matchedIndicator: assessment.matchedIndicator,
            reasons: assessment.reasons.map((r) => ({ code: r.code, message: r.message, severity: r.severity })),
          },
          origin,
        );
        return;
      }

      // Phase 5, additive and read-only: recent web-protection decisions.
      if (req.method === 'GET' && url.pathname === '/api/web/history') {
        const limit = Number(url.searchParams.get('limit') ?? '50');
        send(res, 200, { events: store.getRecentWebEvents(Number.isFinite(limit) ? limit : 50) }, origin);
        return;
      }

      // Phase 4, additive and read-only: how many local indicators are
      // loaded. Counts only - never the indicator values themselves, and
      // behind the same pairing-token auth as every other route.
      if (req.method === 'GET' && url.pathname === '/api/intel/stats') {
        const stats = deps.intelStats?.() ?? { sha256: 0, domain: 0, total: 0 };
        send(res, 200, { ...stats, seedOnly: true }, origin);
        return;
      }

      if (req.method === 'GET' && url.pathname === '/api/activity') {
        const limit = Number(url.searchParams.get('limit') ?? '50');
        send(res, 200, { activity: store.getRecentActivity(Number.isFinite(limit) ? limit : 50) }, origin);
        return;
      }

      if (req.method === 'GET' && url.pathname === '/api/quarantine') {
        send(res, 200, { quarantine: store.getQuarantineList() }, origin);
        return;
      }

      const restoreMatch = url.pathname.match(/^\/api\/quarantine\/([\w-]+)\/restore$/);
      if (req.method === 'POST' && restoreMatch) {
        if (!deps.quarantineDir) {
          send(res, 500, { error: 'quarantine directory not configured' }, origin);
          return;
        }
        const record = store.getQuarantineRecord(restoreMatch[1]);
        if (!record || record.restored) {
          send(res, 404, { error: 'not found' }, origin);
          return;
        }
        deps.watcher?.suppressNextScan(record.originalPath);
        await restoreFromQuarantine(record.quarantinePath, record.originalPath, deps.quarantineDir);
        store.markRestored(record.id);
        store.addActionEvent({
          action: ActionEventType.QUARANTINE_RESTORED,
          subjectType: ActionSubjectType.QUARANTINE,
          subjectId: record.id,
          sha256: record.sha256,
          fileName: record.fileName,
        });
        send(res, 200, { restored: true }, origin);
        return;
      }

      const deleteMatch = url.pathname.match(/^\/api\/quarantine\/([\w-]+)\/delete$/);
      if (req.method === 'POST' && deleteMatch) {
        if (!deps.quarantineDir) {
          send(res, 500, { error: 'quarantine directory not configured' }, origin);
          return;
        }
        const record = store.getQuarantineRecord(deleteMatch[1]);
        if (!record) {
          send(res, 404, { error: 'not found' }, origin);
          return;
        }
        if (!record.restored) await deleteQuarantined(record.quarantinePath, deps.quarantineDir);
        store.removeQuarantineRecord(record.id);
        store.addActionEvent({
          action: ActionEventType.QUARANTINE_DELETED,
          subjectType: ActionSubjectType.QUARANTINE,
          subjectId: record.id,
          sha256: record.sha256,
          fileName: record.fileName,
        });
        send(res, 200, { deleted: true }, origin);
        return;
      }

      send(res, 404, { error: 'not found' }, origin);
    } catch (err) {
      if (err instanceof QuarantinePathError) {
        console.error('[ATHOES api] rejected quarantine path', err.message);
        send(res, 400, { error: 'invalid quarantine path' }, origin);
        return;
      }
      console.error('[ATHOES api] request failed', err);
      send(res, 500, { error: 'internal error', id: randomUUID() }, origin);
    }
  });
}

export function listen(server: Server, port: number): Promise<number> {
  return new Promise((resolve, reject) => {
    server.once('error', reject);
    server.listen(port, API_HOST, () => {
      const addr = server.address();
      resolve(typeof addr === 'object' && addr ? addr.port : port);
    });
  });
}
