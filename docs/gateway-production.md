# Gateway production profile

Run `dist/gateway/main.js` only through a managed runtime with a secret manager, TLS/reverse proxy, edge rate limiting, structured redacted logs, metrics, alerting, and graceful shutdown.

Required environment variables are parsed by `loadGatewayConfig`. Production refuses development artifacts, requires an explicit `ZK_TELE_AUTH_ISSUER_KEY_HASH`, and the entrypoint verifies that commitment against the configured issuer secret before it marks readiness. The artifact readiness check requires a cryptographically valid trusted attestation, not a JSON status label. For local development, `ZK_TELE_AUTH_ALLOW_DEVELOPMENT_ARTIFACTS=1` is allowed only outside `NODE_ENV=production`.

The gateway uses a bounded child-process prover pool with worker crash/timeout recycling. The in-process admission bound is not a distributed rate limit; multi-replica deployments still need edge/application throttling. Request bodies use strict schemas, reject unknown/duplicate fields, enforce size/expiry limits, and time out proving. Do not log raw `initData`, user JSON/IDs, proof payloads, nullifiers, nonces, bot tokens, or issuer secrets; use the environment, mounted-file, or platform adapter secret-provider seam and redacted structured logger.

Recommended operational endpoints:

- `GET /livez`: cheap process liveness;
- `GET /readyz`: process/configuration readiness;
- `GET /metrics`: aggregate metrics only.

## Runtime templates

`compose.dev.yaml` is a loopback-only development profile. The
`compose.production.example.yaml` file is a reviewed-template starting point:
it requires an immutable image digest, external secret objects, a read-only
filesystem, dropped capabilities, and `no-new-privileges`. Replace every
`REPLACE_*` value through an operator-controlled deployment system and validate
the resulting image and evidence separately; this repository does not claim
that the template has been deployed.

## Admission and shutdown

The gateway grants proof slots in FIFO order. A full queue returns HTTP 429
with `Retry-After`. A disconnected client leaves the queue immediately.
Once a worker starts, the proof retains its slot until completion or timeout.
The gateway rechecks freshness at dispatch.

Queue waiting uses `ZK_TELE_AUTH_REQUEST_TIMEOUT_MS`. Proof generation has a
separate `ZK_TELE_AUTH_PROOF_TIMEOUT_MS` budget. Either timeout returns HTTP
504. Allow for both budgets plus upload and verification time when setting
proxy deadlines. A worker outage returns HTTP 503 with `PROVER_UNAVAILABLE`.
Respect `Retry-After` and check Telegram freshness before retrying.

On SIGTERM or SIGINT the standalone gateway stops accepting requests and
gives open connections up to `ZK_TELE_AUTH_REQUEST_TIMEOUT_MS` to finish.
Allow additional supervisor grace for worker teardown and log flushing.
A forced disconnect produces `shutdown_complete` with `drained=false` and a
nonzero exit status.

## Operational signals

Set `ZK_TELE_AUTH_REQUEST_LOGS=1` to emit JSON request events to stdout.
Embedded gateways can supply a synchronous `requestLogger(line)` callback.
Keep it fast. Each event carries a generated request ID matching the
`X-Request-Id` header, a fixed route category, status, duration in milliseconds,
and abort flag. Disconnected requests have a null status. Probes, scrapes
and requests refused during shutdown are excluded.

Scrape `/metrics` over the internal network. All names below use the
`zk_tele_auth_` prefix.

- Compare `active_proofs` and `queued_proofs` with `max_concurrent_proofs`
  and `max_queue_depth`. Zero queue depth disables waiting.
- `queue_wait_seconds` measures only requests that entered the queue,
  including cancelled and expired waits. Check `queue_timeouts_total`
  and `queue_cancellations_total` before increasing capacity.
- `proof_duration_seconds` includes failed attempts and excludes the
  gateway's verification step. Rising `proof_timeouts_total` or
  `worker_failures_total` warrants checking CPU and memory pressure.
- `success_duration_seconds` measures successful API requests from admission
  checks through HTTP response finish. It includes upload, queueing, proof
  generation and verification. It excludes network delivery to the client.
- `prover_busy_total` counts 429 responses caused by capacity exhaustion.
  Compare with `rate_limited_total` to identify the reason for throttling.
- `in_flight_requests` includes the scrape itself. `log_failures_total`
  counts synchronous logger exceptions.

For a five-minute p95 of worker execution time across replicas, use

```promql
histogram_quantile(0.95, sum by (le) (rate(zk_tele_auth_proof_duration_seconds_bucket[5m])))
```

## Optional per-instance rate limit

Set both environment variables to enable a token bucket. For example,
`ZK_TELE_AUTH_REQUESTS_PER_MINUTE=60` and `ZK_TELE_AUTH_BURST=4` start
each instance with four tokens and replenish one per second up to four.
Both settings accept integers from 1 to 1,000,000. Omitting both disables
the limit. Partial configuration fails startup. Embedded gateways can use
`rateLimit: { perMinute: 60, burst: 4 }`.

All enabled proof endpoints share the budget. A POST consumes a token after
route, content type and origin checks, before queue admission or body parsing.
Invalid payloads and full-queue attempts therefore count. OPTIONS requests,
health checks and metrics remain available. Exhaustion returns HTTP 429
with code `RATE_LIMITED` and a whole-second `Retry-After` estimate. Monitor
`zk_tele_auth_rate_limited_total` separately from queue saturation.

The bucket resets on restart and each replica has its own allowance. Keep
per-client and cluster-wide quotas at the edge. Choose a sustained rate below
measured proof capacity with headroom for verification and traffic variation.

See the [monitoring guide](../monitoring/README.md) for Prometheus alerts, Grafana dashboards and live verification.

## Keep bot administration separate from proof generation

Embedded gateways accept either the bot token or a 32-byte `webAppDataKey`
Buffer derived with HMAC-SHA256 using `WebAppData` as the key and the exact
bot token as the message. This key cannot administer the bot. It can sign
Telegram session data, so restrict it to the trusted gateway. Rotate it
whenever the bot token changes. Never include it in an app bundle or logs.
