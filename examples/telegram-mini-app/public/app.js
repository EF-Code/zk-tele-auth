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
    const { proofPayload } = await client.authenticate({ initData: webApp.initData });
    const signals = proofPayload.publicSignals;
    const expires = new Date((Number(signals[3]) + Number(signals[4])) * 1000);
    element('title').textContent = 'Proof verified';
    status.textContent = 'The gateway verified your proof. Nothing was sent to the blockchain.';
    session.textContent = 'Verified';
    element('time-label').textContent = 'Valid until';
    element('time').textContent = expires.toLocaleTimeString([], { hour: '2-digit', minute: '2-digit' });
    button.textContent = 'Download proof';
    button.onclick = () => {
      const url = URL.createObjectURL(new Blob([JSON.stringify(proofPayload)], { type: 'application/json' }));
      const link = document.createElement('a');
      link.href = url;
      link.download = 'telegram-proof.json';
      link.click();
      setTimeout(() => URL.revokeObjectURL(url), 60000);
    };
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
