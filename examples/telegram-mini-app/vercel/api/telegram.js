import { timingSafeEqual } from 'node:crypto';

const appUrl = 'https://zk-tele-auth-testnet.vercel.app/';

export default async function telegram(req, res) {
  res.setHeader('Cache-Control', 'no-store');
  if (req.method !== 'POST') return res.writeHead(405, { Allow: 'POST' }).end();

  const expected = process.env.TELEGRAM_WEBHOOK_SECRET;
  const supplied = req.headers['x-telegram-bot-api-secret-token'];
  if (!/^[a-f0-9]{64}$/.test(expected ?? '') || !/^[a-f0-9]{64}$/.test(supplied ?? '') ||
      !timingSafeEqual(Buffer.from(expected), Buffer.from(supplied))) {
    return res.writeHead(403).end();
  }

  // Telegram retries unsuccessful deliveries. Acknowledge unrelated updates
  // without storing them or returning any Telegram method.
  let message;
  try {
    const chunks = [];
    let bytes = 0;
    for await (const chunk of req) {
      bytes += chunk.length;
      if (bytes > 65536) return res.writeHead(200).end();
      chunks.push(chunk);
    }
    message = JSON.parse(Buffer.concat(chunks).toString('utf8')).message;
  } catch {
    return res.writeHead(200).end();
  }
  const id = message?.chat?.id;
  if (message?.chat?.type !== 'private' || !Number.isSafeInteger(id) || id <= 0 ||
      message.from?.id !== id || message.from.is_bot !== false ||
      !/^\/start(?:@ZkTeleAuthBot)?(?: [a-zA-Z0-9_-]{1,64})?$/i.test(message.text ?? '')) {
    return res.writeHead(200).end();
  }

  // Telegram executes this response itself. No Bot API token on the host.
  res.writeHead(200, { 'Content-Type': 'application/json' });
  res.end(JSON.stringify({
    method: 'sendMessage',
    chat_id: id,
    text: 'Create a private proof of your Telegram session for the TON testnet demo. No wallet or transaction is required.',
    reply_markup: { inline_keyboard: [[{ text: 'Authenticate', web_app: { url: appUrl } }]] },
  }));
}
