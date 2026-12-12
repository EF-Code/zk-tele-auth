# Local gateway monitoring

This Docker Compose overlay adds Prometheus and Grafana to the development
gateway. All three ports bind to loopback. Use development credentials only.
Docker needs enough space for the gateway build, both monitoring images and
their writable layers. The Docker VFS storage driver copies complete layers
and can require considerably more space than overlay storage.

Prometheus and Grafana read their configuration through read-only bind
mounts. On a checkout created with umask 077, grant the container users
read access to the public monitoring files before starting Compose. For
example, run `chmod -R a+rX monitoring/prometheus monitoring/grafana`.
Keep credentials outside those directories.

## Start and verify

Run these commands from the repository root in Bash with Docker Compose v2,
Node 20 or newer and OpenSSL. The smoke test signs a synthetic Telegram
session locally and generates a real proof. No Telegram or TON account is
required. The example uses a public test issuer and must stay in development.

```bash
export COMPOSE_FILE=compose.dev.yaml:compose.monitoring.yaml
export TELEGRAM_BOT_TOKEN=123456789:monitoring
export ZK_TELE_AUTH_ISSUER_SECRET=123456789
read -rs -p 'Local Grafana admin password: ' GRAFANA_ADMIN_PASSWORD
export GRAFANA_ADMIN_PASSWORD
monitoring/check-rules.sh
docker compose up --build -d
node tests/gateway-monitoring.mjs
```

- Open [Gateway overview](http://127.0.0.1:3000/d/zk-gateway) or
  [Worker resources](http://127.0.0.1:3000/d/zk-workers). Sign in as
  `admin` with your local password. Grafana sets it on first initialization.
  Reuse it when a Grafana volume already exists.
- Inspect [alerts](http://127.0.0.1:9090/alerts) and
  [scrape targets](http://127.0.0.1:9090/targets). Scrapes and evaluations run
  every 15 seconds. Rates require two samples. Empty latency panels are
  expected when the selected time range contains no observations.
- Stop with `docker compose down`. The named volumes keep dashboard settings
  and samples. Prometheus retains up to seven days of blocks with a 512 MB
  retention target. Allow additional disk space for active samples and WAL.

The rule checker uses a local `promtool` if available, otherwise the pinned
Prometheus image. The live check waits for readiness, verifies the proof
completion counter advances through Grafana's datasource, checks worker RSS
and rule evaluation, then queries every provisioned panel. The dashboard
instance selector scopes each query. No identifier from a proof, Telegram
session, request or individual child process is a metric label.

## Diagnose an alert

| Alert | First checks |
| --- | --- |
| GatewayUnreachable | Inspect Prometheus target errors, Compose DNS, gateway logs and `/livez`. |
| GatewayNotReady | Check `/readyz`, configured issuer and artifact validation before routing traffic. |
| GatewayCapacityExhausted | Compare active proofs and queue depth with limits. Check CPU headroom before adding workers. Rate limiting has a separate counter. |
| GatewayProofTimeouts | Compare queue and execution histograms. A slow queue can use the entire wait budget before a worker starts. |
| GatewayWorkerChurn | Check process exits, proof timeouts, container OOM events and memory limits. |
| GatewayWorkerTelemetryMissing | Check live and reporting counts. Look for a stalled child process or IPC channel. |
| GatewayLogFailures | Check the embedded logger and its destination. The counter records synchronous exceptions. |

The bundled rules evaluate locally. They do not send notifications. For a
managed deployment, use private scrape targets with job label `zk-tele-auth`,
provision the dashboards with datasource UID `zk-prometheus`, tune thresholds
against measured traffic and connect an operator-managed Alertmanager.
The local Prometheus endpoint has no authentication. Keep it private.

## Interpret process measurements

Workers start on demand. Each reports its process CPU and resident memory on
startup, after successful generation and every five seconds while responsive.
Only reports received in the last 15 seconds contribute to worker RSS and
reporting count. A gap can make memory appear lower during a stall. CPU totals
retain previous workers' reported CPU across restarts until the gateway exits.
A sudden termination can lose CPU since the last sample. Retirements count
worker exits, timeouts and IPC failures once per slot, excluding pool shutdown.
Injected executors without resource reporting omit worker series.

CPU rates are measured in cores. Summed RSS can double-count shared pages.
Use cgroup measurements when sizing container limits. The resource panels
separate the gateway process, including local proof verification, from the
child processes generating proofs.
