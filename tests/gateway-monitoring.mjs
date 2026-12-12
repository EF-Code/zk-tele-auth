// Intended only for the local development Compose stack with synthetic credentials.
import assert from 'node:assert/strict';
import { setTimeout as sleep } from 'node:timers/promises';
import { signedInitData } from './gateway-fixtures.mjs';

assert.ok(process.env.GRAFANA_ADMIN_PASSWORD, 'missing GRAFANA_ADMIN_PASSWORD');
assert.ok(process.env.TELEGRAM_BOT_TOKEN, 'missing development token');
const auth = Buffer.from('admin:' + process.env.GRAFANA_ADMIN_PASSWORD).toString('base64');
const grafana = 'http://127.0.0.1:3000/api';
const gateway = 'http://127.0.0.1:8080';
const proxy = grafana + '/datasources/proxy/uid/zk-prometheus/api/v1';

async function json(url, options = {}) {
  const response = await fetch(url, {
    headers: url.startsWith(grafana) ? { authorization: 'Basic ' + auth } : {},
    redirect: 'error', signal: AbortSignal.timeout(5000), ...options,
  });
  assert.equal(response.status, 200, url + ' returned ' + response.status);
  return response.json();
}

async function eventually(check) {
  const deadline = Date.now() + 90_000;
  for (;;) {
    try {
      return await check();
    } catch (error) {
      if (Date.now() >= deadline) throw error;
      await sleep(2000);
    }
  }
}

async function query(expr) {
  const result = await json(proxy + '/query?query=' + encodeURIComponent(expr));
  assert.equal(result.status, 'success', expr);
  return result.data.result;
}

await eventually(async () => {
  assert.equal((await json(gateway + '/readyz')).ready, true);
  const [target] = await query('up{job="zk-tele-auth",instance="gateway:8080"}');
  assert.equal(target?.value[1], '1');
});

const before = await query('zk_tele_auth_requests_completed_total{job="zk-tele-auth"}');
const initData = signedInitData(process.env.TELEGRAM_BOT_TOKEN, Math.floor(Date.now() / 1000));
const proof = await json(gateway + '/v1/authentications', {
  method: 'POST', headers: { 'content-type': 'application/json' },
  body: JSON.stringify({ initData }), signal: AbortSignal.timeout(60000),
});
assert.equal(proof.success, true);
await eventually(async () => {
  const completed = await query('zk_tele_auth_requests_completed_total{job="zk-tele-auth"}');
  assert.ok(Number(completed[0].value[1]) > Number(before[0].value[1]));
  const [memory] = await query('zk_tele_auth_workers_rss_bytes{job="zk-tele-auth"}');
  assert.ok(Number(memory.value[1]) > 0);
  const group = (await json(proxy + '/rules')).data.groups.find(g => g.name === 'zk-tele-auth');
  assert.equal(group.rules.length, 7);
  assert.ok(group.rules.every(rule => rule.health === 'ok'));
});

for (const uid of ['zk-gateway', 'zk-workers']) {
  const { dashboard } = await json(grafana + '/dashboards/uid/' + uid);
  assert.equal(dashboard.uid, uid);
  assert.ok(dashboard.panels.length > 0);
  for (const panel of dashboard.panels) {
    assert.equal(panel.datasource.uid, 'zk-prometheus');
    assert.ok(panel.targets.length > 0);
    for (const target of panel.targets) {
      const expr = target.expr.replaceAll('$instance', 'gateway:8080').replaceAll('$__rate_interval', '5m');
      const series = await query(expr);
      assert.equal(series.length, 1, expr);
    }
  }
  console.log('Verified all queries on ' + dashboard.title);
}
