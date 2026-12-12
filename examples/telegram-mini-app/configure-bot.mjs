import { FileSecretProvider } from '../../dist/gateway/secrets.js';

async function configure() {
  const apply = process.argv[2] === '--apply';
  if (process.argv.length !== (apply ? 3 : 2)) throw new Error('Usage: node configure-bot.mjs [--apply]');
  const token = process.env.TELEGRAM_BOT_TOKEN ||
    await new FileSecretProvider().get(process.env.TELEGRAM_BOT_TOKEN_REF || '');
  if (!token || !/^\d+:[\w-]+$/.test(token)) throw new Error('Missing or invalid server-side Telegram bot token');

  async function call(method, payload = {}) {
    // Never propagate exceptions containing Telegram's token-bearing request URL.
    try {
      const response = await fetch('https://api.telegram.org/bot' + token + '/' + method, {
        method: 'POST', redirect: 'error', signal: AbortSignal.timeout(15000),
        headers: { 'content-type': 'application/json' }, body: JSON.stringify(payload),
      });
      const data = await response.json();
      if (response.ok && data.ok) return data.result;
    } catch { /* report only the method below */ }
    throw new Error('Telegram Bot API request failed for ' + method);
  }

  const bot = await call('getMe');
  if (!bot.is_bot || !bot.username) throw new Error('Expected a Telegram bot');
  console.log('Verified @' + bot.username);
  if (!apply) return;
  if (bot.username !== process.env.TELEGRAM_BOT_USERNAME) throw new Error('Bot username mismatch');
  const origin = process.env.ZK_TELE_AUTH_CORS_ORIGIN;
  if (!origin?.startsWith('https://') || !URL.canParse(origin) || new URL(origin).origin !== origin) {
    throw new Error('Set ZK_TELE_AUTH_CORS_ORIGIN to the exact HTTPS origin without a trailing slash');
  }
  const url = origin + '/';
  const matches = menu => menu.type === 'web_app' && menu.web_app?.url === url;
  const menu = await call('getChatMenuButton');
  if (matches(menu)) return;
  if (!['default', 'commands'].includes(menu.type)) throw new Error('Existing custom menu left unchanged');
  await call('setChatMenuButton', { menu_button: { type: 'web_app', text: 'Authenticate', web_app: { url } } });
  // Telegram can acknowledge the write before default-menu reads converge.
  // Retry only reads so another administrator's changes cannot be overwritten.
  for (const delay of [0, 1000, 3000, 6000, 15000, 30000, 60000, 60000]) {
    if (delay) await new Promise(resolve => setTimeout(resolve, delay));
    const current = await call('getChatMenuButton');
    if (matches(current)) {
      console.log('Verified Mini App menu for @' + bot.username);
      return;
    }
    if (!['default', 'commands'].includes(current.type)) break;
  }
  throw new Error('Menu did not match after update');
}

configure().catch(error => {
  console.error(error.message);
  process.exitCode = 1;
});
