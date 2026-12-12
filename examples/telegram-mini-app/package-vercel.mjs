import { createHash } from 'node:crypto';
import { mkdirSync, mkdtempSync, readFileSync, writeFileSync } from 'node:fs';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';

const example = fileURLToPath(new URL('.', import.meta.url));
const root = join(example, '../..');
const read = file => readFileSync(join(root, file));
const sha256 = data => createHash('sha256').update(data).digest('hex');
const report = JSON.parse(read('deployments/testnet/telegram-canary.json'));
const manifest = read('artifacts/manifest.json');
if (report.network !== 'testnet' || report.artifactStatus !== 'development-only' ||
    sha256(manifest) !== report.artifactManifestDigest) {
  throw new Error('Expected the testnet canary artifact manifest');
}

// Always start with a fresh directory. Never deploy the repository or build/ itself.
mkdirSync(join(root, 'build'), { recursive: true });
const output = mkdtempSync(join(root, 'build/mini-app-'));
function put(file, content) {
  const path = join(output, file);
  mkdirSync(dirname(path), { recursive: true });
  writeFileSync(path, content);
}
for (const file of ['index.html', 'app.js', 'style.css']) {
  put('public/' + file, readFileSync(join(example, 'public', file)));
}
put('public/client.js', read('dist/client/client.js'));
put('public/config.json', JSON.stringify({ username: 'ZkTeleAuthBot', maxTokenAgeSec: report.policy.maxTokenAgeSec }));
put('canary.json', JSON.stringify({ appDomain: report.appDomain, ...report.policy }));
for (const file of ['api/authenticate.js', 'api/telegram.js', 'api/download.js', 'lib/download.js', 'vercel.json']) {
  put(file, readFileSync(join(example, 'vercel', file)));
}
for (const [dir, files] of Object.entries({
  gateway: ['metrics', 'prover-pool', 'prover-worker', 'rate-limit', 'secrets', 'server'],
  sdk: ['artifacts', 'crypto-utils', 'initdata-parser', 'nullifier', 'poseidon', 'priva-purchase',
    'proof-generator', 'proof-verifier', 'public-signals'],
})) {
  for (const name of files) {
    const file = 'dist/' + dir + '/' + name + '.js';
    put(file, read(file));
  }
}
const pins = JSON.parse(manifest).circuits.telegram_auth.runtimeFiles;
for (const name of ['telegram_auth.wasm', 'telegram_auth_final.zkey', 'telegram_auth_vkey.json']) {
  const file = 'artifacts/telegram_auth/' + name;
  const data = read(file);
  if (sha256(data) !== pins[file]) throw new Error('Artifact mismatch for ' + file);
  put(file, data);
}
const lock = read('package-lock.json');
put('package-lock.json', lock);
put('package.json', JSON.stringify({ ...JSON.parse(lock).packages[''], type: 'module', private: true }));
console.log(output);
