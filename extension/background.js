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

chrome.webNavigation.onBeforeNavigate.addListener(async (details) => {
  if (details.frameId !== 0) return; // main frame only
  if (!(await webProtectionEnabled())) return;

  let hostname;
  try {
    hostname = new URL(details.url).hostname;
  } catch {
    return;
  }
  if (!hostname) return;

  const { athoesDomains = [], athoesAllowOnce = {} } = await chrome.storage.local.get(['athoesDomains', 'athoesAllowOnce']);
  if (athoesAllowOnce[details.url] && Date.now() - athoesAllowOnce[details.url] < 5 * 60 * 1000) return;

  const match = hostMatchesBlocklist(hostname, athoesDomains);
  if (!match) return;

  await recordBlock(hostname);
  chrome.notifications.create({
    type: 'basic',
    iconUrl: 'icons/icon-128.png',
    title: 'ATHOES blocked a site',
    message: `${hostname} is a known-malicious domain.`,
  });

  const blockedUrl = chrome.runtime.getURL(
    `blocked.html?url=${encodeURIComponent(details.url)}&host=${encodeURIComponent(hostname)}&label=${encodeURIComponent(match)}`,
  );
  chrome.tabs.update(details.tabId, { url: blockedUrl });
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
