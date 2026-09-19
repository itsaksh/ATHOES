const views = {
  pair: document.getElementById('pairView'),
  offline: document.getElementById('offlineView'),
  connected: document.getElementById('connectedView'),
};
const statusPill = document.getElementById('statusPill');

function showView(name) {
  Object.values(views).forEach((v) => (v.hidden = true));
  views[name].hidden = false;
}

function setPill(text, cls) {
  statusPill.textContent = text;
  statusPill.className = `pill ${cls}`;
}

async function getConfig() {
  const { athoesToken, athoesApiPort } = await chrome.storage.local.get(['athoesToken', 'athoesApiPort']);
  return { token: athoesToken || null, apiPort: athoesApiPort || 8765 };
}

async function apiGet(path) {
  const { token, apiPort } = await getConfig();
  const res = await fetch(`http://127.0.0.1:${apiPort}${path}`, { headers: { 'X-Athoes-Token': token } });
  if (!res.ok) throw new Error(String(res.status));
  return res.json();
}

function timeAgo(ts) {
  const seconds = Math.floor((Date.now() - ts) / 1000);
  if (seconds < 60) return `${seconds}s ago`;
  const minutes = Math.floor(seconds / 60);
  if (minutes < 60) return `${minutes}m ago`;
  const hours = Math.floor(minutes / 60);
  return `${hours}h ago`;
}

async function renderConnected() {
  const status = await apiGet('/api/status');
  document.getElementById('filesScanned').textContent = status.filesScanned;
  document.getElementById('threatsDetected').textContent = status.threatsDetected;
  document.getElementById('quarantined').textContent = status.quarantined;

  const { athoesBlockedCount = 0, athoesRecentBlocks = [] } = await chrome.storage.local.get([
    'athoesBlockedCount',
    'athoesRecentBlocks',
  ]);
  document.getElementById('sitesBlocked').textContent = athoesBlockedCount;

  const list = document.getElementById('recentList');
  const empty = document.getElementById('recentEmpty');
  list.innerHTML = '';
  if (athoesRecentBlocks.length === 0) {
    empty.hidden = false;
  } else {
    empty.hidden = true;
    for (const block of athoesRecentBlocks) {
      const li = document.createElement('li');
      const host = document.createElement('span');
      host.className = 'host';
      host.textContent = block.hostname;
      const time = document.createElement('span');
      time.className = 'time';
      time.textContent = timeAgo(block.at);
      li.append(host, time);
      list.appendChild(li);
    }
  }

  if (!status.protectionEnabled) setPill('Protection off', 'warn');
  else if (!status.webProtectionEnabled) setPill('Web protection off', 'warn');
  else setPill('Protected', 'ok');

  showView('connected');
}

async function refresh() {
  const { token, apiPort } = await getConfig();
  if (!token) {
    setPill('Not paired', 'off');
    showView('pair');
    return;
  }

  try {
    await renderConnected();
  } catch {
    setPill('Offline', 'off');
    document.getElementById('offlinePort').textContent = apiPort;
    showView('offline');
  }
}

document.getElementById('pairButton').addEventListener('click', async () => {
  const port = Number(document.getElementById('portInput').value) || 8765;
  const token = document.getElementById('tokenInput').value.trim();
  const errorEl = document.getElementById('pairError');
  errorEl.hidden = true;

  if (!token) {
    errorEl.textContent = 'Paste the pairing token from the ATHOES dashboard first.';
    errorEl.hidden = false;
    return;
  }

  try {
    const res = await fetch(`http://127.0.0.1:${port}/api/status`, { headers: { 'X-Athoes-Token': token } });
    if (!res.ok) throw new Error('rejected');
    await chrome.storage.local.set({ athoesToken: token, athoesApiPort: port });
    await chrome.runtime.sendMessage({ type: 'ATHOES_REFRESH' });
    await refresh();
  } catch {
    errorEl.textContent = 'Could not verify that token against ATHOES on that port. Check the port and token, and make sure ATHOES is running.';
    errorEl.hidden = false;
  }
});

document.getElementById('retryButton').addEventListener('click', refresh);

async function unpair() {
  await chrome.storage.local.remove(['athoesToken', 'athoesApiPort']);
  await refresh();
}
document.getElementById('unpairButton').addEventListener('click', unpair);
document.getElementById('unpairFromOffline').addEventListener('click', unpair);

refresh();
