import { monitorEventLoopDelay } from 'node:perf_hooks';
import assert from 'node:assert/strict';
import { once } from 'node:events';
import { ZkTeleAuthGateway } from '../dist/gateway/server.js';
import { signedInitData } from './gateway-fixtures.mjs';

async function benchmark() {
  const samples = Number(process.env.BENCH_SAMPLES ?? 6);
  const workers = Number(process.env.BENCH_WORKERS ?? 1);
  const concurrency = Number(process.env.BENCH_CONCURRENCY ?? 2);
  assert.ok(Number.isInteger(concurrency) && concurrency >= 1 && concurrency <= Math.min(samples, 64), 'invalid concurrency');
  assert.ok(Number.isInteger(workers) && workers >= 1 && workers <= concurrency, 'invalid worker count');
  const budget = Number(process.env.BENCH_P95_MS ?? Infinity);
  assert.ok(Number.isSafeInteger(samples) && samples >= 2 && samples <= 1000);
  assert.ok(budget > 0);
  const botToken = '123456789:benchmark';
  const gateway = new ZkTeleAuthGateway({
    botToken, issuerSecret: '123456789', appDomain: 'benchmark.example',
    maxConcurrentProofs: workers, maxQueueDepth: concurrency - workers,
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
    if (workers > 1) await Promise.all(Array.from({ length: workers }, authenticate));
    const delay = monitorEventLoopDelay({ resolution: 10 });
    delay.enable();
    const times = [];
    const cpu = process.cpuUsage();
    let issued = 0;
    const start = performance.now();
    await Promise.all(Array.from({ length: concurrency }, async () => {
      while (issued < samples) {
        issued++;
        times.push(await authenticate());
      }
    }));
    delay.disable();
    const usage = process.cpuUsage(cpu);
    const elapsed = performance.now() - start;
    times.sort((a, b) => a - b);
    const percentile = p => times[Math.ceil(samples * p) - 1];
    const p95Ms = percentile(0.95);
    console.log(JSON.stringify({
      samples, concurrency, workers, coldMs,
      gatewayCpuMs: (usage.user + usage.system) / 1000,
      gatewayPeakRssKiB: process.resourceUsage().maxRSS,
      eventLoopP99Ms: delay.percentile(99) / 1e6,
      p50Ms: percentile(0.5),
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
