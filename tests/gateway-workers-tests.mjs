import assert from 'node:assert/strict';
import { CryptoUtils } from '../dist/sdk/index.js';
import { ZkTeleAuthGateway } from '../dist/gateway/server.js';

function signedInitData(botToken, authDate) {
  const params = new URLSearchParams({
    query_id: 'AAHdF6IQAAAAAN0XohDhrOrc',
    user: JSON.stringify({ id: 987654321, is_premium: false }),
    auth_date: String(authDate),
  });
  const dataCheck = [...params.entries()].sort(([a], [b]) => a.localeCompare(b)).map(([key, value]) => `${key}=${value}`).join('\n');
  const secretKey = CryptoUtils.hmacSha256('WebAppData', botToken);
  params.set('hash', CryptoUtils.hmacSha256Hex(secretKey, dataCheck));
  return params.toString();
}

class BlockingPool {
  closed = false;
  rejects = [];

  run() {
    if (this.closed) return Promise.reject(new Error('pool closed'));
    return new Promise((_, reject) => this.rejects.push(reject));
  }

  async close() {
    this.closed = true;
    for (const reject of this.rejects.splice(0)) reject(new Error('pool closed'));
  }
}

const pool = new BlockingPool();
const gateway = new ZkTeleAuthGateway({
  botToken: '123456789:token',
  issuerSecret: '123456789',
  appDomain: 'dapp.example',
  maxConcurrentProofs: 1,
  maxQueueDepth: 1,
  requestTimeoutMs: 1000,
  proverPool: pool,
});
const server = gateway.createServer();
await new Promise((resolve) => server.listen(0, '127.0.0.1', resolve));
const address = server.address();
const base = `http://127.0.0.1:${address.port}`;
const body = JSON.stringify({ initData: signedInitData('123456789:token', Math.floor(Date.now() / 1000)) });
const first = fetch(`${base}/v1/authentications`, { method: 'POST', headers: { 'content-type': 'application/json' }, body });
async function waitFor(check) {
  const deadline = performance.now() + 5000;
  while (!check()) {
    assert.ok(performance.now() < deadline, 'gateway state transition timed out');
    await new Promise(resolve => setTimeout(resolve, 10));
  }
}
await waitFor(() => pool.rejects.length === 1);
const post = (signal) => fetch(base + '/v1/authentications', {
  method: 'POST', headers: { 'content-type': 'application/json' }, body, signal,
});
const controller = new AbortController();
const cancelled = post(controller.signal);
await waitFor(() => gateway.readiness().queuedProofs === 1);
const busy = await post();
assert.equal(busy.status, 429);
assert.equal(busy.headers.get('retry-after'), '1');
controller.abort();
await assert.rejects(cancelled, { name: 'AbortError' });
await waitFor(() => gateway.readiness().queuedProofs === 0);
const expired = await post();
assert.equal(expired.status, 504);
assert.equal(pool.rejects.length, 1);
const second = post();
await waitFor(() => gateway.readiness().queuedProofs === 1);
const live = await fetch(`${base}/livez`);
assert.equal(live.status, 200);
assert.equal((await live.json()).status, 'ok');
const metrics = await (await fetch(base + '/metrics')).text();
for (const metric of ['queued_proofs 1', 'active_proofs 1', 'queue_timeouts_total 1',
  'queue_cancellations_total 1', 'queue_wait_seconds_count 2', 'queue_wait_seconds_bucket{le="+Inf"} 2']) {
  assert.ok(metrics.includes('zk_tele_auth_' + metric + '\n'), metric);
}
pool.rejects.shift()(new Error('prover worker failed'));
await first;
await waitFor(() => pool.rejects.length === 1);
const recovered = await (await fetch(base + '/metrics')).text();
assert.match(recovered, /zk_tele_auth_proof_duration_seconds_count 1\n/);
assert.match(recovered, /zk_tele_auth_worker_failures_total 1\n/);
assert.match(recovered, /zk_tele_auth_queued_proofs 0\n/);
gateway.stopAccepting();
await gateway.close();
await Promise.allSettled([first, second]);
await new Promise((resolve, reject) => server.close((error) => error ? reject(error) : resolve()));
console.log('gateway worker isolation and saturation tests: passed');

// Exercise IPC failure and recovery with real child processes.
const { ProverPool } = await import('../dist/gateway/prover-pool.js');
const workers = new ProverPool({ maxWorkers: 1, maxQueueDepth: 1, jobTimeoutMs: 5000 });
const invalid = { kind: 'authenticate', inputs: {} };
try {
  await assert.rejects(workers.run({ ...invalid, inputs: { invalid: 1n } }), /serialization failed/);
  assert.equal(workers.activeJobs, 0);
  const interrupted = assert.rejects(workers.run(invalid), /prover worker/);
  const queued = assert.rejects(workers.run({ ...invalid, inputs: { invalid: 1n } }), /serialization failed/);
  // Use an unserializable queued job to detect dispatch without running a proof.
  workers.slots[0].worker.kill('SIGKILL');
  await Promise.all([interrupted, queued]);
  assert.equal(workers.activeJobs, 0);
  assert.equal(workers.queuedJobs, 0);
  assert.equal(workers.workerCount, 1);
} finally {
  const closing = workers.close();
  assert.equal(workers.close(), closing);
  await closing;
}

const { shutdownGateway } = await import('../dist/gateway/shutdown.js');
const { createConnection } = await import('node:net');
const { once } = await import('node:events');
for (const stalled of [false, true]) {
  const executor = new BlockingPool();
  const instance = new ZkTeleAuthGateway({
    botToken: 'test', issuerSecret: '123', appDomain: 'test.example', proverPool: executor,
  });
  instance.markReady();
  const listener = instance.createServer().listen(0, '127.0.0.1');
  await once(listener, 'listening');
  if (stalled) {
    const socket = createConnection(listener.address().port, '127.0.0.1');
    await once(socket, 'connect');
    socket.write('POST /authenticate HTTP/1.1\r\nHost: localhost\r\nContent-Type: application/json\r\nContent-Length: 50\r\n\r\n{');
    await waitFor(() => instance.inFlightRequests === 1);
    assert.equal(await instance.drain(10), false);
    assert.equal(instance.drainWaiters.size, 0);
  }
  assert.equal(await shutdownGateway(listener, instance, 50), !stalled);
  assert.equal(executor.closed, true);
  assert.equal(instance.readiness().ready, false);
  assert.equal(await instance.drain(500), true);
}
