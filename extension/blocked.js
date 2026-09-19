const params = new URLSearchParams(location.search);
const targetUrl = params.get('url') || '';
const host = params.get('host') || '';
const label = params.get('label') || '';

document.getElementById('host').textContent = host;
document.getElementById('label').textContent = label;

document.getElementById('goBack').addEventListener('click', () => {
  if (history.length > 1) history.back();
  else chrome.tabs.getCurrent((tab) => tab && chrome.tabs.remove(tab.id));
});

document.getElementById('proceed').addEventListener('click', async () => {
  if (!targetUrl) return;
  await chrome.runtime.sendMessage({ type: 'ATHOES_ALLOW_ONCE', url: targetUrl });
  location.href = targetUrl;
});
