# Gateway load-test methodology

Run `npm run test:gateway-load` after building. The test sends 100 concurrent
cheap liveness requests to a loopback gateway while the proving pool is
configured with one worker and a bounded queue. It asserts every liveness
response remains successful and that aggregate metrics contain no request,
user, or proof labels. The printed elapsed time is a local observation only; it
is not a capacity promise and must not be used as a production SLO without
repeating the test on the target runtime and network path.

## Real proof benchmark

After `npm run build`, run `node tests/gateway-benchmark.mjs`. The benchmark
binds to loopback and uses synthetic signed Telegram data. Each request runs
real proof generation and gateway verification. One cold request precedes
six measured requests in batches of two with one worker and one queue slot.
The JSON result reports cold latency, warm nearest-rank p50 and p95, maximum
latency in milliseconds and warm throughput in proofs per second.

Use `BENCH_SAMPLES=100 node tests/gateway-benchmark.mjs` for a longer run.
Repeat on an otherwise idle machine with the same CPU and memory quotas,
runtime and artifacts as the deployment. Set `BENCH_P95_MS` to a positive
millisecond budget to fail the run on a regression. With six observations
the reported p95 equals the maximum. Establish a budget from repeated longer
runs before enabling a CI threshold.

Run `npm run test:gateway-workers` for queue overload, cancelled and expired
waits, worker failure, stalled uploads and standalone shutdown after a real
proof. The suspended-worker timeout scenario requires POSIX signals.
