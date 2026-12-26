# Monitor sources

The offline system example and backup monitor use the same v1 contract as third-party packages. The Hostinger integration uses the fixed read-only broker. All are opt-in. See [author and operator guide](../docs/plugins.md).

## Operations

[Install and configure the optional operations exporter](../docs/operations-monitors.md). All sources and channels start disabled.

## Queue

Run either `python3 plugins/queue/write.py` or `node plugins/queue/write.mjs` to emit a demonstration sample. Import write() in your own worker and supply real measurements once a minute. Failed jobs cover the last five minutes.

## Restic

Use an existing job with restic backup --json. Set PINGHUB_PLUGIN_FEEDS to an absolute directory. Keep the private state and raw output in the backup account's private directory. For example, in Bash with a private working directory and a configured repository, use

    umask 077
    status=0
    restic backup --json /srv/project > result.json || status=$?
    python3 /opt/exporters/restic.py last.json --exit-code "$status" < result.json
    exit "$status"

Every minute, including after a failed backup, run the following in that directory under the same account. Serialize the timer and completion hook with your job manager.

    python3 /opt/exporters/restic.py last.json

Success is 1 for a completed snapshot and 0 for a failed attempt. Age refers to the last success. Bytes processed describes input size, independent of storage deduplication. A missing value means unknown. A stopped writer makes data stale. Test restoration separately. Run exporters under a trusted account, never inside the proxy. For separate users, grant Pinghub read via a dedicated group or ACL on each temporary file before rename. Default examples assume a shared UID.
