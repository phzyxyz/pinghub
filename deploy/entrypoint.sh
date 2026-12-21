#!/bin/sh
set -eu
# The minimal image only ships the C locale. Do this before starting any
# child, even when Compose passes through locale settings from the host.
export LANG=C LC_ALL=C
unset LANGUAGE NLSPATH LOCPATH GCONV_PATH
umask 077
mkdir -p /app/data
if [ ! -f /app/data/config.yaml ]; then
  template=config.yaml
  if [ "${PINGHUB_DEMO:-false}" = true ]; then template=config.demo.yaml; fi
  cat "/usr/share/pinghub/$template" > /app/data/config.yaml
fi
exec /usr/bin/tini -- /usr/local/bin/pinghubd --config /app/data/config.yaml "$@"
