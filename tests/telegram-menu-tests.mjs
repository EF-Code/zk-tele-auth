import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';

function run(scenario, apply = true) {
  const mock = `
    let menu = {type:'default'};
    let pending = false;
    globalThis.fetch = async (url, options) => {
      console.log(url.split('/').at(-1));
      if (process.env.SCENARIO === 'error') throw Error(url);
      if (url.endsWith('/getMe')) return Response.json({ok:true,result:{is_bot:true,username:'test_bot'}});
      if (url.endsWith('/setChatMenuButton')) {
        menu = JSON.parse(options.body).menu_button;
        pending = process.env.SCENARIO === 'delayed';
        return Response.json({ok:true,result:true});
      }
      if (pending) {
        pending = false;
        return Response.json({ok:true,result:{type:'commands'}});
      }
      return Response.json({ok:true,result:menu});
    };
  `;
  return spawnSync(process.execPath, ['--import', 'data:text/javascript,' + encodeURIComponent(mock),
    'examples/telegram-mini-app/configure-bot.mjs', ...(apply ? ['--apply'] : [])], {
    encoding: 'utf8',
    env: {
      SCENARIO: scenario, TELEGRAM_BOT_TOKEN: '123:synthetic-token',
      TELEGRAM_BOT_USERNAME: scenario === 'wrong' ? 'other_bot' : 'test_bot',
      ZK_TELE_AUTH_CORS_ORIGIN: scenario === 'http' ? 'http://app.test' : 'https://app.test',
    },
  });
}
const verify = run('ok', false);
assert.equal(verify.status, 0, verify.stderr);
assert.doesNotMatch(verify.stdout, /setChatMenuButton/);
const apply = run('ok');
assert.equal(apply.status, 0, apply.stderr);
assert.match(apply.stdout, /setChatMenuButton\ngetChatMenuButton\nVerified Mini App/);
const delayed = run('delayed');
assert.equal(delayed.status, 0, delayed.stderr);
assert.equal(delayed.stdout.match(/setChatMenuButton/g)?.length, 1);
assert.match(delayed.stdout, /getChatMenuButton\ngetChatMenuButton\nVerified Mini App/);
for (const scenario of ['wrong', 'http', 'error']) {
  const result = run(scenario);
  assert.equal(result.status, 1);
  assert.doesNotMatch(result.stdout + result.stderr, /setChatMenuButton|synthetic-token/);
}
console.log('Telegram menu tests passed');
