# Publish a new stable Linux image

The [container workflow](../.github/workflows/containers.yml) promotes **already
signed** AMD64 and ARM64 distribution bundles. It never makes a native release,
modifies a Git tag, changes package visibility or publishes a floating tag.
For the existing 0.1.2 signatures use the [original identity](https://github.com/phzyxyz/pinghub/blob/da539fbb7e6402f8726ed7c5ea9e091e8982a0bf/docs/container-install.md).

1. Build and review each [distribution bundle](docker-release.md#single-layer-registry-candidate)
   from one tagged commit. Check sources, licenses, the current advisory review,
   TLS routing and recovery on each CPU. Keep the release signing key offline.
2. [Sign both outer receipts](releases.md) after reviewing their hashes. Attach
   each tar, receipt and detached signature to the matching GitHub release.
   Record the full 40-character commit and both SHA-256 values independently.
3. In Actions choose **Verify or publish signed containers** on **main**.
   Enter the stable version without `v`, full revision and both outer tar
   hashes. Leave **Publish** unchecked. The run resolves the tag, authenticates
   both bundles with the pinned key and checks the OCI images before any push.
   Other automation can reuse this read-only job with `workflow_call`.
4. For a **new** stable release only, review the successful run and dispatch
   manually on main with identical inputs and publication enabled. This repeats
   validation before logging in. The workflow refuses versions through 0.1.2
   and any occupied target tag. Keep this the only writer during publication.
5. Confirm public pulls, the two signed child digests and the signed index.
   Use the exact index for Compose and both platform tests. Record the digests,
   source links and workflow identity in the installation guides after validation.
   The identity for new releases is
   `https://github.com/phzyxyz/pinghub/.github/workflows/containers.yml@refs/heads/main`
   with issuer `https://token.actions.githubusercontent.com`.

### Read-only rehearsal from a workflow on main

```yaml
permissions:
  contents: read
jobs:
  verify:
    uses: ./.github/workflows/containers.yml
    with:
      version: '0.1.2'
      revision: '18c4ddc2b5fdb7309f222402e68c9cb339c4cabc'
      amd64_sha256: '8541430a91bfed1c60d234ed5ee3fb1f54e7e4c5591357243c6c7005db648dea'
      arm64_sha256: '4ed52f68aaa5424625a7045685c89313dfc8b3561b71c2e8d79288ad3bb963e5'
```

### Interrupted publication

Registry writes are not atomic. If a run stops after a push, preserve the logs,
compare the registry manifests to the reviewed inventories and check signatures
before deciding on recovery. Do not overwrite a partial release or delete
existing tags to force a retry. Keep clients pinned to the last known-good
digest and matching volume snapshot. A corrected release needs a new version.
