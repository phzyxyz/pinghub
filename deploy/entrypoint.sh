#!/bin/sh
set -e
mkdir -p /app/data
if [ ! -f /app/data/config.yaml ]; then
  cp /usr/share/pinghub/config.yaml /app/data/config.yaml
fi
exec /usr/bin/tini -- /usr/local/bin/pinghubd --config /app/data/config.yaml "$@"
