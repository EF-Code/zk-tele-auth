import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { runInNewContext } from 'node:vm';
import { ZkTeleAuthClient } from '../dist/client/client.js';

const source = readFileSync('examples/telegram-mini-app/public/app.js', 'utf8')
  .replace("import { ZkTeleAuthClient } from '/client.js';", '');
const html = readFileSync('examples/telegram-mini-app/public/index.html', 'utf8');
const elements = Object.fromEntries([...html.matchAll(/ id="([\w-]+)"/g)].map(([, id]) => [id, {}]));
const origin = 'https://app.example';
const proofPayload = { publicSignals: ['1', '1', '2', '1740000000', '3600', '0', '3'] };
const download = { token: 'opaque', expiresAt: Date.now() + 120000 };
const webApp = { initData: 'synthetic-session', isVersionAtLeast: version => version === '8.0' };
let request, callback, copied, selected, clicked;
webApp.downloadFile = (params, done) => { request = params; callback = done; };
const navigator = { clipboard: { writeText: async data => { copied = data; } } };
const document = {
  getElementById: id => elements[id],
  body: { append() {} },
  createElement: () => ({ click() { clicked = this.download; }, remove() {} }),
};
const fetch = async url => ({ ok: true, json: async () => url === '/config.json' ? {} : {
  success: true, proofPayload, nullifierHash: '1', download,
} });
class TestClient extends ZkTeleAuthClient {
  constructor(options) { super({ ...options, fetch }); }
}
await runInNewContext('(async () => {' + source + '})()', {
  window: { Telegram: { WebApp: webApp }, location: { origin } },
  navigator, document, fetch, ZkTeleAuthClient: TestClient, Blob, URL, setTimeout: fn => fn(),
});
const { authenticate, copy, proof, status } = elements;
await authenticate.onclick();
assert.equal(authenticate.textContent, 'Download proof');
assert.equal(copy.hidden, false);
authenticate.onclick();
assert.equal(request.url, origin + '/api/download?ticket=opaque');
assert.equal(request.file_name, 'telegram-proof.json');
assert.match(status.textContent, /Confirm/);
callback(false);
assert.match(status.textContent, /cancelled/);
authenticate.onclick();
callback(true);
assert.match(status.textContent, /requested/);
webApp.downloadFile = () => { throw Error('unavailable'); };
authenticate.onclick();
assert.match(status.textContent, /Copy proof/);
await copy.onclick();
assert.equal(copied, JSON.stringify(proofPayload));
delete navigator.clipboard;
proof.focus = () => {};
proof.select = () => { selected = true; };
await copy.onclick();
assert.equal(selected, true);
assert.equal(proof.hidden, false);
assert.equal(proof.value, JSON.stringify(proofPayload));
download.expiresAt = 0;
authenticate.onclick();
assert.equal(clicked, 'telegram-proof.json');
clicked = undefined;
download.expiresAt = Date.now() + 120000;
webApp.isVersionAtLeast = () => false;
authenticate.onclick();
assert.equal(clicked, 'telegram-proof.json');
console.log('Telegram proof export UI tests passed');
