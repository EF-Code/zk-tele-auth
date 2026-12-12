import assert from 'node:assert/strict';
import { createServer } from 'node:http';
import { once } from 'node:events';
import telegram from '../examples/telegram-mini-app/vercel/api/telegram.js';

const original = process.env.TELEGRAM_WEBHOOK_SECRET;
const secret = 'a'.repeat(64);
const server = createServer(telegram).listen(0, '127.0.0.1');
await once(server, 'listening');
try {
  const url = 'http://127.0.0.1:' + server.address().port + '/api/telegram';
  const post = (message, token = secret) => fetch(url, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json', 'X-Telegram-Bot-Api-Secret-Token': token },
    body: JSON.stringify({ message }),
  });
  const start = { chat: { id: 123, type: 'private' }, from: { id: 123, is_bot: false }, text: '/start' };
  delete process.env.TELEGRAM_WEBHOOK_SECRET;
  assert.equal((await post(start)).status, 403);
  process.env.TELEGRAM_WEBHOOK_SECRET = secret;
  assert.equal((await post(start, 'b'.repeat(64))).status, 403);
  assert.equal((await fetch(url)).status, 405);
  for (const text of ['/start', '/start proof', '/start@ZkTeleAuthBot']) {
    const result = await post({ ...start, text });
    assert.equal(result.headers.get('cache-control'), 'no-store');
    const reply = await result.json();
    assert.equal(reply.method, 'sendMessage');
    assert.equal(reply.chat_id, 123);
    assert.deepEqual(reply.reply_markup.inline_keyboard, [[{
      text: 'Authenticate', web_app: { url: 'https://zk-tele-auth-testnet.vercel.app/' },
    }]]);
  }
  for (const patch of [{ text: 'hello' }, { text: '/start@another_bot' }, { text: 'x'.repeat(70000) },
    { chat: { id: 123, type: 'group' } }, { from: { id: 456, is_bot: false } }, { from: { id: 123, is_bot: true } }]) {
    const response = await post({ ...start, ...patch });
    assert.equal(response.status, 200);
    assert.equal(await response.text(), '');
  }
} finally {
  if (original === undefined) delete process.env.TELEGRAM_WEBHOOK_SECRET;
  else process.env.TELEGRAM_WEBHOOK_SECRET = original;
  server.close();
}
console.log('Telegram private start tests passed');
