# Telegram Mini App integration example

This example demonstrates the stable browser client calling the local gateway. It uses development artifacts only and is not a production deployment.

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
tap **Authenticate**. This configures a chat menu launch. Registering a Main
Mini App on the bot's profile is a separate BotFather setting.

The example does not contain a bot token, issuer secret, user data, proof, or deployment address. Replace the placeholders only in the shell environment or an approved local secret store. Do not commit the temporary environment file.

## Application integration boundary

The browser receives a proof payload from the trusted gateway. Send it to your application backend, verify it with `ZkAuthProofVerifier` using an independently configured issuer commitment/domain/freshness policy, and persist nullifiers atomically if your application requires one-time claims. Never trust policy values returned by the gateway or log raw Telegram `initData`.

The generic TON transaction helper is available from `zk-tele-auth/ton`; this example does not broadcast a wallet transaction. Priva is intentionally absent because it is experimental and unsupported for production.
