// ATHOES Web Protection — background service worker.
// Talks only to the local ATHOES desktop app at http://127.0.0.1:<port>.

const DEFAULT_API_PORT = 8765;
const REFRESH_ALARM = 'athoes-refresh';

async function getConfig() {
  const { athoesToken, athoesApiPort } = await chrome.storage.local.get(['athoesToken', 'athoesApiPort']);
  return { token: athoesToken || null, apiPort: athoesApiPort || DEFAULT_API_PORT };
}

async function apiFetch(path, options = {}) {
  const { token, apiPort } = await getConfig();
  if (!token) throw new Error('not paired');
  const res = await fetch(`http://127.0.0.1:${apiPort}${path}`, {
    ...options,
    headers: { 'Content-Type': 'application/json', 'X-Athoes-Token': token, ...(options.headers || {}) },
  });
  if (!res.ok) throw new Error(`ATHOES API ${path} -> ${res.status}`);
  return res.json();
}

function hostMatchesBlocklist(hostname, domains) {
  const h = hostname.toLowerCase();
  return domains.find((d) => h === d || h.endsWith(`.${d}`)) || null;
}

async function refreshBlocklist() {
  try {
    const data = await apiFetch('/api/blocklist/domains');
    // The desktop app already serves an empty list when web protection is
    // off; storing the flag too lets the popup say why nothing is blocked.
    await chrome.storage.local.set({
      athoesDomains: data.domains,
      athoesWebProtectionEnabled: data.webProtectionEnabled !== false,
      athoesConnected: true,
      athoesLastSync: Date.now(),
    });
  } catch (err) {
    await chrome.storage.local.set({ athoesConnected: false });
  }
}

/** Web protection must be on locally before this extension blocks anything. */
async function webProtectionEnabled() {
  const { athoesWebProtectionEnabled } = await chrome.storage.local.get(['athoesWebProtectionEnabled']);
  return athoesWebProtectionEnabled !== false;
}

async function recordBlock(hostname) {
  const { athoesBlockedCount = 0, athoesRecentBlocks = [] } = await chrome.storage.local.get([
    'athoesBlockedCount',
    'athoesRecentBlocks',
  ]);
  const recent = [{ hostname, at: Date.now() }, ...athoesRecentBlocks].slice(0, 10);
  await chrome.storage.local.set({ athoesBlockedCount: athoesBlockedCount + 1, athoesRecentBlocks: recent });
}

/**
 * Asks the ATHOES desktop app to assess a URL.
 *
 * All analysis lives in the desktop app so there is one Risk Engine and one
 * set of rules, unit-tested in one place. This goes to 127.0.0.1 only — the
 * URL never leaves the machine.
 *
 * Returns null when the desktop app cannot be reached, which is the signal to
 * fall back to the cached known-malicious list below.
 */
async function assessUrlWithAthoes(url) {
  try {
    return await apiFetch('/api/web/assess', { method: 'POST', body: JSON.stringify({ url }) });
  } catch {
    return null;
  }
}

/** Builds the interstitial URL, carrying only what the page needs to explain itself. */
function interstitialUrl({ url, hostname, mode, riskLevel, score, intelMatched, reasons }) {
  const params = new URLSearchParams({
    url,
    host: hostname,
    mode,
    risk: riskLevel || '',
    score: score === null || score === undefined ? '' : String(score),
    intel: intelMatched ? '1' : '0',
    ts: String(Date.now()),
  });
  // Cap the reason list so the interstitial URL stays a sane length.
  for (const reason of (reasons || []).slice(0, 4)) params.append('reason', reason.message);
  return chrome.runtime.getURL(`blocked.html?${params.toString()}`);
}

chrome.webNavigation.onBeforeNavigate.addListener(async (details) => {
  if (details.frameId !== 0) return; // main frame only
  if (!(await webProtectionEnabled())) return;

  let parsed;
  try {
    parsed = new URL(details.url);
  } catch {
    return;
  }
  // Only ordinary web navigations. Never act on the extension's own pages,
  // chrome:// internals, file:// or data: URLs.
  if (parsed.protocol !== 'http:' && parsed.protocol !== 'https:') return;
  const hostname = parsed.hostname;
  if (!hostname) return;

  const { athoesAllowOnce = {} } = await chrome.storage.local.get(['athoesAllowOnce']);
  if (athoesAllowOnce[details.url] && Date.now() - athoesAllowOnce[details.url] < 5 * 60 * 1000) return;

  const assessment = await assessUrlWithAthoes(details.url);

  if (assessment) {
    // The desktop app reports protection is off — respect that and do nothing.
    if (assessment.enabled === false) return;
    if (!assessment.blocked && !assessment.warn) return;

    if (assessment.blocked) {
      await recordBlock(hostname);
      chrome.notifications.create({
        type: 'basic',
        iconUrl: 'icons/icon-128.png',
        title: 'ATHOES blocked a site',
        message: `${hostname} matched a known-malicious domain indicator.`,
      });
    }

    chrome.tabs.update(details.tabId, {
      url: interstitialUrl({
        url: details.url,
        hostname,
        mode: assessment.blocked ? 'block' : 'warn',
        riskLevel: assessment.riskLevel,
        score: assessment.score,
        intelMatched: assessment.intelMatched,
        reasons: assessment.reasons,
      }),
    });
    return;
  }

  // Desktop app unreachable. Fall back to the cached known-malicious list so
  // protection against known-bad domains survives ATHOES being closed. Only
  // confirmed intelligence blocks here — structural heuristics need the
  // desktop analyzer and are simply skipped.
  const { athoesDomains = [] } = await chrome.storage.local.get(['athoesDomains']);
  const match = hostMatchesBlocklist(hostname, athoesDomains);
  if (!match) return;

  await recordBlock(hostname);
  chrome.notifications.create({
    type: 'basic',
    iconUrl: 'icons/icon-128.png',
    title: 'ATHOES blocked a site',
    message: `${hostname} is a known-malicious domain.`,
  });

  chrome.tabs.update(details.tabId, {
    url: interstitialUrl({
      url: details.url,
      hostname,
      mode: 'block',
      riskLevel: 'MALICIOUS',
      score: null,
      intelMatched: true,
      reasons: [{ message: 'Domain matched your local ATHOES known-malicious list (offline check).' }],
    }),
  });
});

chrome.downloads.onCreated.addListener(async (item) => {
  let hostname = null;
  try {
    hostname = new URL(item.url).hostname;
  } catch {
    /* ignore */
  }

  const { athoesDomains = [] } = await chrome.storage.local.get(['athoesDomains']);
  const protectionOn = await webProtectionEnabled();
  const match = protectionOn && hostname ? hostMatchesBlocklist(hostname, athoesDomains) : null;

  if (match) {
    try {
      await chrome.downloads.cancel(item.id);
      await chrome.downloads.erase({ id: item.id });
    } catch {
      /* best effort */
    }
    chrome.notifications.create({
      type: 'basic',
      iconUrl: 'icons/icon-128.png',
      title: 'ATHOES blocked a download',
      message: `Download from ${hostname} was cancelled (known-malicious source).`,
    });
    await recordBlock(hostname);
  }

  apiFetch('/api/download-detected', {
    method: 'POST',
    body: JSON.stringify({ url: item.url, filename: item.filename?.split(/[\\/]/).pop() || '' }),
  }).catch(() => {
    /* desktop app may be offline — the filesystem watcher still catches the file once it lands */
  });
});

chrome.alarms.onAlarm.addListener((alarm) => {
  if (alarm.name === REFRESH_ALARM) refreshBlocklist();
});

chrome.runtime.onInstalled.addListener(() => {
  chrome.alarms.create(REFRESH_ALARM, { periodInMinutes: 1 });
  refreshBlocklist();
});

chrome.runtime.onStartup.addListener(() => {
  refreshBlocklist();
});

// Let popup.js request an immediate refresh after pairing without waiting for the alarm.
chrome.runtime.onMessage.addListener((message, _sender, sendResponse) => {
  if (message?.type === 'ATHOES_REFRESH') {
    refreshBlocklist().then(() => sendResponse({ ok: true }));
    return true;
  }
  if (message?.type === 'ATHOES_ALLOW_ONCE') {
    chrome.storage.local.get(['athoesAllowOnce']).then(({ athoesAllowOnce = {} }) => {
      athoesAllowOnce[message.url] = Date.now();
      chrome.storage.local.set({ athoesAllowOnce }).then(() => sendResponse({ ok: true }));
    });
    return true;
  }
  return false;
});
