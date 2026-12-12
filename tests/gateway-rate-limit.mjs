import assert from 'node:assert/strict';
import { once } from 'node:events';
import { AdmissionBudget } from '../dist/gateway/rate-limit.js';
import { ZkTeleAuthGateway } from '../dist/gateway/server.js';

let clock = 0;
const budget = new AdmissionBudget(3, 2, () => clock);
assert.deepEqual([budget.take(), budget.take(), budget.take()], [0, 0, 20]);
clock = 19001;
assert.equal(budget.take(), 1);
clock = 20000;
assert.equal(budget.take(), 0);
clock = 3600000;
assert.deepEqual([budget.take(), budget.take(), budget.take()], [0, 0, 20]);
assert.throws(() => new AdmissionBudget(0, 1), /rate/);
assert.throws(() => new AdmissionBudget(1, 1.5), /burst/);

const gateway = new ZkTeleAuthGateway({
  botToken: 'test', issuerSecret: '123', appDomain: 'test.example',
  rateLimit: { perMinute: 1, burst: 1 },
});
const server = gateway.createServer().listen(0, '127.0.0.1');
await once(server, 'listening');
const base = 'http://127.0.0.1:' + server.address().port;
const post = path => fetch(base + path, {
  method: 'POST', headers: { 'content-type': 'application/json' }, body: '{}',
});
try {
  assert.equal((await fetch(base + '/authenticate', { method: 'OPTIONS' })).status, 204);
  assert.equal((await post('/authenticate')).status, 422);
  const response = await post('/v1/authentications');
  assert.equal(response.status, 429);
  assert.ok(Number(response.headers.get('retry-after')) > 0);
  assert.equal((await response.json()).code, 'RATE_LIMITED');
  assert.equal((await fetch(base + '/livez')).status, 200);
  const metrics = await (await fetch(base + '/metrics')).text();
  assert.match(metrics, /zk_tele_auth_prover_busy_total 0\n/);
  assert.match(metrics, /zk_tele_auth_rate_limited_total 1\n/);
} finally {
  server.close();
  await gateway.close();
}
