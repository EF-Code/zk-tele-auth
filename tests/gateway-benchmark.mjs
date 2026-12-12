import assert from 'node:assert/strict';
import { once } from 'node:events';
import { ZkTeleAuthGateway } from '../dist/gateway/server.js';
import { signedInitData } from './gateway-fixtures.mjs';

async function benchmark() {
  const samples = Number(process.env.BENCH_SAMPLES ?? 6);
  const budget = Number(process.env.BENCH_P95_MS ?? Infinity);
  assert.ok(Number.isSafeInteger(samples) && samples >= 2 && samples <= 1000);
  assert.ok(budget > 0);
  const botToken = '123456789:benchmark';
  const gateway = new ZkTeleAuthGateway({
    botToken, issuerSecret: '123456789', appDomain: 'benchmark.example',
    maxConcurrentProofs: 1, maxQueueDepth: 1,
  });
  const server = gateway.createServer().listen(0, '127.0.0.1');
  await once(server, 'listening');
  const url = 'http://127.0.0.1:' + server.address().port + '/v1/authentications';
  async function authenticate() {
    const body = JSON.stringify({ initData: signedInitData(botToken, Math.floor(Date.now() / 1000)) });
    const start = performance.now();
    const response = await fetch(url, {
      method: 'POST', headers: { 'content-type': 'application/json' }, body,
      signal: AbortSignal.timeout(65000),
    });
    assert.equal(response.status, 200);
    assert.equal((await response.json()).success, true);
    return performance.now() - start;
  }
  try {
    const coldMs = await authenticate();
    const times = [];
    const start = performance.now();
    while (times.length < samples) {
      const batch = Math.min(2, samples - times.length);
      times.push(...await Promise.all(Array.from({ length: batch }, authenticate)));
    }
    const elapsed = performance.now() - start;
    times.sort((a, b) => a - b);
    const percentile = p => times[Math.ceil(samples * p) - 1];
    const p95Ms = percentile(0.95);
    console.log(JSON.stringify({
      samples, concurrency: 2, workers: 1, coldMs, p50Ms: percentile(0.5),
      p95Ms, maxMs: times.at(-1), proofsPerSecond: samples * 1000 / elapsed,
    }));
    assert.ok(p95Ms <= budget, 'warm p95 exceeded BENCH_P95_MS');
  } finally {
    server.close();
    server.closeAllConnections();
    await gateway.close();
  }
}

// Groth16 verification leaves shared computation threads alive.
benchmark().then(() => process.exit(0), error => {
  console.error(error.message);
  process.exit(1);
});
