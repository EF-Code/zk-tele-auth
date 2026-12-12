import { ZkTeleAuthClient } from '/client.js';

const element = id => document.getElementById(id);
const button = element('authenticate');
const session = element('session');
const status = element('status');
const webApp = window.Telegram?.WebApp;
const client = new ZkTeleAuthClient({ baseUrl: window.location.origin, timeoutMs: 45000 });
const config = await fetch('/config.json').then(response => response.json()).catch(() => null);
if (config?.maxTokenAgeSec) {
  element('time-label').textContent = 'Proof lifetime';
  element('time').textContent = config.maxTokenAgeSec === 3600 ? '1 hour' : config.maxTokenAgeSec + ' seconds';
}

webApp?.ready?.();
webApp?.expand?.();
button.disabled = false;
if (!webApp?.initData) {
  session.textContent = 'Outside app';
  status.textContent = 'Open the bot in Telegram, tap Start, then choose Authenticate.';
  button.textContent = 'Open in Telegram';
  if (config?.username) {
    button.onclick = () => window.location.assign('https://t.me/' + config.username + '?start=proof');
  } else {
    button.textContent = 'Reload';
    button.onclick = () => window.location.reload();
  }
} else {
  session.textContent = 'Ready';
  session.className = 'ok';
  button.onclick = authenticate;
}

async function authenticate() {
  button.disabled = true;
  button.textContent = 'Creating proof…';
  status.textContent = 'Checking your Telegram session and generating a private proof.';
  try {
    const { proofPayload, download } = await client.authenticate({ initData: webApp.initData });
    const signals = proofPayload.publicSignals;
    const expires = new Date((Number(signals[3]) + Number(signals[4])) * 1000);
    element('title').textContent = 'Proof verified';
    status.textContent = 'The gateway verified your proof. Nothing was sent to the blockchain.';
    session.textContent = 'Verified';
    element('time-label').textContent = 'Valid until';
    element('time').textContent = expires.toLocaleTimeString([], { hour: '2-digit', minute: '2-digit' });
    enableExport(proofPayload, download);
    element('note').textContent = 'Keep your proof private. It can be used until it expires.';
  } catch (error) {
    const refresh = error.status === 401 || error.status === 422;
    session.className = '';
    session.textContent = refresh ? 'Expired' : 'Retry';
    status.textContent = refresh ? 'Reopen the app from Telegram to start a fresh session.'
      : 'The gateway could not create your proof. Please try again shortly.';
    button.textContent = refresh ? 'Close app' : 'Try again';
    if (refresh) button.onclick = () => webApp.close();
  } finally {
    button.disabled = false;
  }
}

function enableExport(proofPayload, download) {
  const json = JSON.stringify(proofPayload);
  const filename = 'telegram-proof.json';
  const copy = element('copy');
  const field = element('proof');
  copy.hidden = false;
  copy.onclick = async () => {
    try {
      await navigator.clipboard.writeText(json);
      field.hidden = true;
      status.textContent = 'Proof copied. Paste it somewhere private.';
    } catch {
      field.value = json;
      field.hidden = false;
      field.focus();
      field.select();
      status.textContent = 'Select and copy the JSON below. Save it as telegram-proof.json.';
    }
  };

  button.textContent = 'Download proof';
  button.onclick = () => {
    const fresh = download?.token && Date.now() < download.expiresAt;
    if (fresh && webApp.downloadFile && webApp.isVersionAtLeast?.('8.0')) {
      const url = new URL('/api/download', window.location.origin);
      url.searchParams.set('ticket', download.token);
      status.textContent = 'Confirm the download in Telegram. If no prompt opens, use Copy proof.';
      try {
        webApp.downloadFile({ url: url.href, file_name: filename }, accepted => {
          status.textContent = accepted
            ? 'Download requested. Check Downloads for telegram-proof.json.'
            : 'Download cancelled. Try again or use Copy proof.';
        });
      } catch {
        status.textContent = 'Telegram could not open the download. Use Copy proof to save the JSON.';
      }
      return;
    }

    // Older clients and expired tickets can still export the in-memory proof.
    try {
      const url = URL.createObjectURL(new Blob([json], { type: 'application/json' }));
      const link = document.createElement('a');
      link.href = url;
      link.download = filename;
      document.body.append(link);
      link.click();
      link.remove();
      setTimeout(() => URL.revokeObjectURL(url), 60000);
      status.textContent = 'Check Downloads for telegram-proof.json. If it is missing, use Copy proof.';
    } catch {
      status.textContent = 'File downloads are unavailable. Use Copy proof to save the JSON.';
    }
  };
}
