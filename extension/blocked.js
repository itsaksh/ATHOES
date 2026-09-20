// Renders the ATHOES interstitial from the parameters the service worker
// passed. Everything shown here was decided locally by the desktop app.

const params = new URLSearchParams(location.search);
const targetUrl = params.get('url') || '';
const host = params.get('host') || '';
const mode = params.get('mode') === 'warn' ? 'warn' : 'block';
const riskLevel = params.get('risk') || '';
const score = params.get('score') || '';
const intelMatched = params.get('intel') === '1';
const timestamp = Number(params.get('ts')) || Date.now();
const reasons = params.getAll('reason').filter(Boolean);

// Everything below is assigned via textContent, never innerHTML — the
// hostname and reason strings originate from a page the user was navigating
// to, so they are treated as untrusted text.
function setText(id, value) {
  document.getElementById(id).textContent = value;
}

const isBlock = mode === 'block';
const isHighRisk = riskLevel === 'HIGH_RISK';

setText('headline', isBlock ? 'ATHOES blocked this site' : 'ATHOES flagged this site');
setText(
  'lead',
  isBlock
    ? 'This address matched a known-malicious indicator in your local ATHOES database, so the page was not loaded.'
    : 'ATHOES noticed things about this address that are worth a second look before you continue. It has not been blocked.',
);
setText('host', host || targetUrl);

const riskBadge = document.getElementById('riskBadge');
riskBadge.textContent = riskLevel ? riskLevel.replace('_', ' ') : 'UNKNOWN';
riskBadge.className = `badge risk-${(riskLevel || 'unknown').toLowerCase()}`;

if (score !== '') {
  const scoreBadge = document.getElementById('scoreBadge');
  scoreBadge.textContent = `risk score ${score}`;
  scoreBadge.hidden = false;
}

const intelBadge = document.getElementById('intelBadge');
intelBadge.textContent = intelMatched ? 'matched local threat intelligence' : 'no threat-intelligence match';
intelBadge.hidden = false;

const list = document.getElementById('reasons');
if (reasons.length === 0) {
  const li = document.createElement('li');
  li.textContent = 'No specific reason was recorded for this warning.';
  list.appendChild(li);
} else {
  for (const reason of reasons) {
    const li = document.createElement('li');
    li.textContent = reason;
    list.appendChild(li);
  }
}

const recommendation = document.getElementById('recommendation');
if (isBlock) {
  recommendation.textContent =
    'ATHOES recommends not continuing. This domain is on your local known-malicious list.';
} else if (isHighRisk) {
  recommendation.textContent =
    'ATHOES recommends not continuing unless you are certain this address is genuine. Several independent signals looked wrong at once.';
} else {
  recommendation.className = 'recommendation caution';
  recommendation.textContent =
    'This may well be a legitimate site — these signals are common on ordinary pages too. Continue only if you were expecting to end up here.';
}

setText('timestamp', new Date(timestamp).toLocaleString());

document.getElementById('goBack').addEventListener('click', () => {
  if (history.length > 1) history.back();
  else chrome.tabs.getCurrent((tab) => tab && chrome.tabs.remove(tab.id));
});

const proceedButton = document.getElementById('proceed');
proceedButton.textContent = isBlock ? 'Continue anyway (not recommended)' : 'Continue to site';
proceedButton.addEventListener('click', async () => {
  if (!targetUrl) return;
  // The user's own choice, recorded for five minutes so the interstitial does
  // not immediately reappear. Navigation is performed by the browser as
  // normal — ATHOES never opens the URL itself.
  await chrome.runtime.sendMessage({ type: 'ATHOES_ALLOW_ONCE', url: targetUrl });
  location.href = targetUrl;
});
