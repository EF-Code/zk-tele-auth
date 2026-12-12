import { ZkTeleAuthGateway } from '../dist/gateway/server.js';
import { issueDownload } from '../lib/download.js';
import policy from '../canary.json' with { type: 'json' };

class MiniAppGateway extends ZkTeleAuthGateway {
  async handleAuthenticate(...args) {
    const result = await super.handleAuthenticate(...args);
    return { ...result, download: issueDownload(result.proofPayload) };
  }
}

async function createHandler() {
  const key = process.env.TELEGRAM_WEB_APP_KEY_HEX;
  if (!/^[a-f0-9]{64}$/.test(key ?? '')) throw new Error('Invalid verification key');
  const gateway = new MiniAppGateway({
    webAppDataKey: Buffer.from(key, 'hex'),
    issuerSecret: process.env.TESTNET_ISSUER_SECRET,
    expectedIssuerKeyHash: policy.issuerKeyHash,
    appDomain: policy.appDomain,
    maxTokenAgeSec: policy.maxTokenAgeSec,
    requirePremium: policy.requirePremium,
    maxConcurrentProofs: 1,
    maxQueueDepth: 0,
    rateLimit: { perMinute: 30, burst: 8 },
  });
  await gateway.verifyStartupPolicy();
  return gateway.createServer();
}

let server;
export default async function authenticate(req, res) {
  res.setHeader('Cache-Control', 'no-store');
  if (req.method !== 'POST') {
    res.writeHead(405, { Allow: 'POST' }).end();
    return;
  }
  if (req.headers.origin && req.headers.origin !== 'https://' + req.headers.host) {
    res.writeHead(403).end();
    return;
  }
  try {
    // Keep the raw stream for the gateway's size, schema and admission checks.
    // Never let the incoming URL select a gateway probe or an experimental API.
    req.url = '/v1/authentications';
    server ??= createHandler();
    (await server).emit('request', req, res);
  } catch {
    res.writeHead(503, { 'Content-Type': 'application/json' });
    res.end(JSON.stringify({ code: 'GATEWAY_UNAVAILABLE', error: 'gateway unavailable' }));
  }
}
