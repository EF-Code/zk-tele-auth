#!/bin/sh
set -eu
cd "$(dirname "$0")/prometheus"
if command -v promtool >/dev/null 2>&1; then
  promtool check config prometheus.yml
  promtool test rules gateway.test.yml
else
  # Stream only the public rules. A private checkout may be unreadable by
  # the image's unprivileged user, especially under rootless Docker.
  tar -cf - prometheus.yml gateway.rules.yml gateway.test.yml |
    docker run -i --rm --entrypoint /bin/sh -w /tmp \
      prom/prometheus:v3.5.1@sha256:38c3b05c3bc744ff1b0b7b4eb82196026442845e62a1e2073795565da506d7a2 \
      -ec 'tar -xf - && promtool check config prometheus.yml && promtool test rules gateway.test.yml'
fi
