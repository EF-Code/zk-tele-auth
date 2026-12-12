import assert from 'node:assert/strict';
import { randomBytes } from 'node:crypto';
import { createServer } from 'node:http';
import { once } from 'node:events';
import { issueDownload, openDownload } from '../examples/telegram-mini-app/vercel/lib/download.js';
import download from '../examples/telegram-mini-app/vercel/api/download.js';

const original = process.env.PROOF_DOWNLOAD_KEY_HEX;
const server = createServer(download).listen(0, '127.0.0.1');
await once(server, 'listening');
try {
  const payload = { publicSignals: ['1234567890'], proof: { pi_a: ['42'] } };
  delete process.env.PROOF_DOWNLOAD_KEY_HEX;
  assert.equal(issueDownload(payload), undefined);
  process.env.PROOF_DOWNLOAD_KEY_HEX = randomBytes(32).toString('hex');
  const start = Date.now();
  const { token, expiresAt } = issueDownload(payload, start);
  assert.equal(expiresAt - start, 120000);
  assert.notEqual(issueDownload(payload, start).token, token);
  assert.deepEqual(openDownload(token, expiresAt - 1), payload);
  assert.equal(openDownload(token, expiresAt), null);
  const url = 'http://127.0.0.1:' + server.address().port + '/api/download?ticket=';
  for (const method of ['HEAD', 'GET']) {
    const response = await fetch(url + token, { method });
    assert.equal(response.status, 200);
    assert.equal(response.headers.get('content-disposition'), 'attachment; filename="telegram-proof.json"');
    assert.equal(response.headers.get('access-control-allow-origin'), 'https://web.telegram.org');
    assert.match(response.headers.get('cache-control'), /no-store/);
    assert.equal(Number(response.headers.get('content-length')), Buffer.byteLength(JSON.stringify(payload)));
    assert.equal(await response.text(), method === 'HEAD' ? '' : JSON.stringify(payload));
  }
  const modified = (token[0] === 'A' ? 'B' : 'A') + token.slice(1);
  for (const bad of ['', modified, 'A'.repeat(2000), issueDownload(payload, start - 120000).token]) {
    assert.equal((await fetch(url + bad)).status, 404);
  }
  assert.equal((await fetch(url + token, { method: 'POST' })).status, 405);
  process.env.PROOF_DOWNLOAD_KEY_HEX = randomBytes(32).toString('hex');
  assert.equal(openDownload(token), null);
} finally {
  if (original === undefined) delete process.env.PROOF_DOWNLOAD_KEY_HEX;
  else process.env.PROOF_DOWNLOAD_KEY_HEX = original;
  server.close();
}
console.log('Telegram encrypted download tests passed');
