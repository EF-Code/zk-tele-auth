import fs from 'node:fs';
import path from 'node:path';
import http from 'node:http';
import { fileURLToPath } from 'node:url';
import { ZkTeleAuthGateway } from '../../dist/gateway/server.js';
import { FileSecretProvider } from '../../dist/gateway/secrets.js';
import { loadGatewayConfigFromSecretProvider } from '../../dist/gateway/config.js';

const root = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..', '..');
const publicRoot = path.join(path.dirname(fileURLToPath(import.meta.url)), 'public');
const gatewayConfig = await loadGatewayConfigFromSecretProvider({
  ...process.env,
  NODE_ENV: process.env.NODE_ENV || 'development',
  ZK_TELE_AUTH_CORS_ORIGIN: process.env.ZK_TELE_AUTH_CORS_ORIGIN || 'http://127.0.0.1:3000',
}, new FileSecretProvider());
const gateway = new ZkTeleAuthGateway(gatewayConfig);
await gateway.verifyStartupPolicy();
gateway.markReady();
const gatewayServer = gateway.createServer();
gatewayServer.listen(gatewayConfig.port, gatewayConfig.host, () => {
  console.log(`gateway listening on http://${gatewayConfig.host}:${gatewayConfig.port}`);
});

const files = new Map([
  ['/', path.join(publicRoot, 'index.html')],
  ['/index.html', path.join(publicRoot, 'index.html')],
  ['/app.js', path.join(publicRoot, 'app.js')],
  ['/style.css', path.join(publicRoot, 'style.css')],
  ['/client.js', path.join(root, 'dist/client/client.js')],
  ['/types.js', path.join(root, 'dist/client/types.js')],
]);

const username = process.env.TELEGRAM_BOT_USERNAME || 'ZkTeleAuthBot';
if (!/^[a-zA-Z0-9_]{5,32}$/.test(username)) throw new Error('Invalid Telegram bot username');
const staticServer = http.createServer((request, response) => {
  const pathname = request.url?.split('?', 1)[0];
  // Forward only the Mini App authentication route. Keep metrics and probes private.
  if (pathname === '/v1/authentications' && ['POST', 'OPTIONS'].includes(request.method)) {
    gatewayServer.emit('request', request, response);
    return;
  }
  if (pathname === '/config.json' && request.method === 'GET') {
    response.writeHead(200, { 'Content-Type': 'application/json', 'Cache-Control': 'no-store' });
    response.end(JSON.stringify({ username, maxTokenAgeSec: gatewayConfig.maxTokenAgeSec }));
    return;
  }
  const file = files.get(pathname);
  if (!file || request.method !== 'GET') {
    response.writeHead(404, { 'Content-Type': 'text/plain' });
    response.end('not found');
    return;
  }
  const contentType = file.endsWith('.css') ? 'text/css; charset=utf-8' : file.endsWith('.html') ? 'text/html; charset=utf-8' : 'text/javascript; charset=utf-8';
  response.writeHead(200, { 'Content-Type': contentType, 'Cache-Control': 'no-store' });
  response.end(fs.readFileSync(file));
});
staticServer.listen(3000, '127.0.0.1', () => {
  console.log('Mini App example at http://127.0.0.1:3000');
});

async function shutdown() {
  gateway.markNotReady();
  gateway.stopAccepting();
  await gateway.close();
  await Promise.all([
    new Promise((resolve) => staticServer.close(() => resolve())),
    new Promise((resolve) => gatewayServer.close(() => resolve())),
  ]);
}
for (const signal of ['SIGINT', 'SIGTERM']) process.once(signal, () => {
  void shutdown().finally(() => process.exit(0));
});
