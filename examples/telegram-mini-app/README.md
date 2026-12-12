# Telegram Mini App integration example

[Open the testnet bot](https://t.me/ZkTeleAuthBot?start=proof) in a private
Telegram chat. Tap **Start** and then **Authenticate**, or use the **Open app**
menu button. The [public website](https://zk-tele-auth-testnet.vercel.app/)
needs a Telegram launch for signed session data. The demo uses development
artifacts and the TON testnet canary policy. Never use it for real assets.

## Save a proof

Tap **Download proof** within two minutes of generation to request Telegram's
native download prompt on supported clients (Bot API 8.0+). Confirm the
prompt and check Downloads for `telegram-proof.json`. Older clients and
expired links use a local file download. **Copy proof** works independently
of the link. If clipboard access is denied, select and copy the displayed JSON.

The Vercel function encrypts the verified proof and a two-minute expiry into
a bearer link. Telegram gets this link when the user requests a download.
Anyone with the link can fetch the proof until the link expires. Keep URLs,
request logs and clipboard contents private. The link contains no Telegram
session data. Link expiry does not change the lifetime of a saved proof.

## Run locally

From the repository root:

```bash
npm run build
cp examples/telegram-mini-app/.env.example /tmp/zk-tele-auth-example.env
set -a
. /tmp/zk-tele-auth-example.env
set +a
npm --prefix examples/telegram-mini-app start
```

Use `http://127.0.0.1:3000` for a local page check. Telegram supplies signed
data only when it opens the Mini App. The browser calls the same origin's
`/v1/authentications` endpoint. The example forwards that route to the
gateway and keeps its operational endpoints on the separate gateway port.

## Configure the Telegram chat menu

Use a dedicated development bot created with `/newbot` in the verified
[@BotFather](https://t.me/BotFather) chat. Keep the account session on
the owner's device. Set the bot token as a server-side secret named
`TELEGRAM_BOT_TOKEN`, or unset that variable and point `TELEGRAM_BOT_TOKEN_REF`
at an absolute path to a private mounted secret file. The same file option
is available for `ZK_TELE_AUTH_ISSUER_SECRET_REF`.

Serve the app at the root of a dedicated HTTPS origin through a reverse
proxy to port 3000. Keep the gateway port private. Set
`ZK_TELE_AUTH_CORS_ORIGIN` to that exact origin without a trailing slash
before starting the server. Set `TELEGRAM_BOT_USERNAME` to the expected
bot username without the leading @.

From the repository root after building, verify the bot identity, then
apply and read back the default private chat menu button.

```bash
node examples/telegram-mini-app/configure-bot.mjs
node examples/telegram-mini-app/configure-bot.mjs --apply
```

The first command only calls `getMe`. The second leaves an existing custom
menu for another URL untouched. Open the bot's private chat in Telegram and
tap the menu button. The script labels new buttons **Authenticate** and keeps
an existing button pointing at the right URL. It retries reads for up to
about three minutes after a write. This configures a chat menu launch. Registering a Main
Mini App on the bot's profile is a separate BotFather setting.

Keep bot tokens, verification keys, issuer secrets, session data and proofs
out of source control. Do not commit the temporary environment file.

## Redeploy the Vercel testnet demo

From a clean, reviewed checkout, run the following commands.

```bash
npm ci
npm run build
node examples/telegram-mini-app/package-vercel.mjs
```

Deploy only the fresh directory printed by the last command to the
`zk-tele-auth-testnet` project. The package contains the static client, three
Node functions, locked dependencies and the three runtime artifacts checked
against the canary manifest. Uploading the repository or all of `build/`
could disclose unrelated files. The Vercel production domain hosts the
testnet demo. Git pushes alone do not deploy it.

Use sensitive, production-only project variables and redeploy after rotation.

| Variable | Server-side value |
| --- | --- |
| `TELEGRAM_WEB_APP_KEY_HEX` | Lowercase hex HMAC-SHA256 with key `WebAppData` and the bot token as the message. Treat it as a signing secret. |
| `TESTNET_ISSUER_SECRET` | Decimal field element matching the issuer commitment in `deployments/testnet/telegram-canary.json`. |
| `PROOF_DOWNLOAD_KEY_HEX` | Independent 32 random bytes encoded as lowercase hex for AES-256-GCM tickets. Rotation invalidates pending links. |
| `TELEGRAM_WEBHOOK_SECRET` | Independent 32 random bytes encoded as lowercase hex. |

Keep the bot token and wallet keys off Vercel. The authentication function
accepts a single proof at a time per instance. Rate limits are per instance.
Check that the public page and client load, unsigned requests fail, and
`/metrics` and `/readyz` stay private before wiring up the bot.

For this dedicated bot, register `/api/telegram` on the public HTTPS origin
with Telegram's `setWebhook`, the same `secret_token` and
`allowed_updates: ["message"]`. Check `getWebhookInfo` before and after.
An existing webhook or polling integration would conflict. Telegram forwards
incoming message updates to Vercel. The handler only answers private
`/start` commands from the sender, using Telegram's webhook response format.
It does not store or log message bodies. The public launch URL is pinned in
`vercel/api/telegram.js`. Update it and the bot username before adapting this
deployment to a different bot or domain.

## Application integration boundary

The browser receives a proof payload from the trusted gateway. Send it to your application backend, verify it with `ZkAuthProofVerifier` using an independently configured issuer commitment/domain/freshness policy, and persist nullifiers atomically if your application requires one-time claims. Never trust policy values returned by the gateway or log raw Telegram `initData`.

The generic TON transaction helper is available from `zk-tele-auth/ton`; this example does not broadcast a wallet transaction. Priva is intentionally absent because it is experimental and unsupported for production.
