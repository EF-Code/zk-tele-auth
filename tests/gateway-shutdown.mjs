import assert from 'node:assert/strict';
import { spawn } from 'node:child_process';
import { once } from 'node:events';
import { createServer } from 'node:net';
import { createInterface } from 'node:readline';
import { signedInitData } from './gateway-fixtures.mjs';

const reservation = createServer().listen(0, '127.0.0.1');
await once(reservation, 'listening');
const port = reservation.address().port;
reservation.close();
await once(reservation, 'close');
const botToken = '123456789:shutdown';
const child = spawn(process.execPath, ['dist/gateway/main.js'], {
  env: {
    NODE_ENV: 'test', TELEGRAM_BOT_TOKEN: botToken, PORT: String(port),
    ZK_TELE_AUTH_ISSUER_SECRET: '123456789', ZK_TELE_AUTH_APP_DOMAIN: 'shutdown.example',
    ZK_TELE_AUTH_CORS_ORIGIN: 'https://shutdown.example', ZK_TELE_AUTH_REQUEST_LOGS: '1',
  },
  stdio: ['ignore', 'pipe', 'inherit'],
});
const exited = once(child, 'exit');
const lines = createInterface({ input: child.stdout });
const events = [];
lines.on('line', line => events.push(JSON.parse(line)));
try {
  await once(lines, 'line', { signal: AbortSignal.timeout(10000) });
  assert.equal(events[0].event, 'gateway_ready');
  const response = await fetch('http://127.0.0.1:' + port + '/v1/authentications', {
    method: 'POST', headers: { 'content-type': 'application/json' },
    body: JSON.stringify({ initData: signedInitData(botToken, Math.floor(Date.now() / 1000)) }),
    signal: AbortSignal.timeout(35000),
  });
  assert.equal(response.status, 200);
  assert.equal((await response.json()).success, true);
  const metrics = await (await fetch('http://127.0.0.1:' + port + '/metrics')).text();
  assert.match(metrics, /zk_tele_auth_success_duration_seconds_count 1\n/);
  assert.match(metrics, /zk_tele_auth_requests_completed_total 1\n/);
  assert.match(metrics, /zk_tele_auth_ready 1\n/);
  assert.match(metrics, /zk_tele_auth_workers 1\n/);
  assert.match(metrics, /zk_tele_auth_workers_reporting 1\n/);
  for (const scope of ['gateway', 'workers']) {
    for (const suffix of ['rss_bytes', 'cpu_seconds_total']) {
      const sample = metrics.split('\n').find(line => line.startsWith('zk_tele_auth_' + scope + '_' + suffix + ' '));
      assert.ok(sample && Number(sample.split(' ')[1]) > 0, scope + ' ' + suffix);
    }
  }
  child.kill('SIGTERM');
  const timer = setTimeout(() => child.kill('SIGKILL'), 5000);
  const result = await exited;
  clearTimeout(timer);
  assert.deepEqual(result, [0, null]);
  assert.ok(events.some(e => e.event === 'gateway_request' && e.status === 200));
  assert.ok(events.some(e => e.event === 'shutdown_complete' && e.drained));
  console.log('Gateway exited cleanly after proof verification');
} finally {
  if (child.exitCode === null && child.signalCode === null) child.kill('SIGKILL');
}
