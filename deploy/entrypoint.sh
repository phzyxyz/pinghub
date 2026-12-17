#!/bin/sh
set -eu
umask 077
mkdir -p /app/data
if [ ! -f /app/data/config.yaml ]; then
  template=config.yaml
  if [ "${PINGHUB_DEMO:-false}" = true ]; then template=config.demo.yaml; fi
  cat "/usr/share/pinghub/$template" > /app/data/config.yaml
fi
exec /usr/bin/tini -- /usr/local/bin/pinghubd --config /app/data/config.yaml "$@"
