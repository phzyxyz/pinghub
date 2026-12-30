# Before routing real traffic

Start with [one running application](first-use.md). Hosting, discovery, CI/CD and monitors are optional. A private console and a working copy of the configuration are enough for this checklist. Use a separate host or network namespace for rehearsal.

## Establish the baseline

1. Record the output of `pinghubd --version` and the selected image digest or native receipt. Keep the [verified previous build](releases.md), its configuration and its data together.
2. Test one hostname and one path against the origin and through Pinghub. Include an unknown hostname and a route that requires authentication. Check expected rejections as well as successful responses.
3. Check the certificate chain, hostname and expiry with normal client verification. Test a fresh connection and an existing stream. An open port alone says nothing about database authentication, streaming or application health.
4. Confirm the console is reachable through its intended private path. Verify an unauthenticated client cannot see metrics, secrets or configuration. Keep a separate administrative recovery path.

## Read the resource scope

The dashboard labels CPU and memory separately. On a VM, **Host** means the OS visible to the process. On Linux the sampler looks for a unified cgroup at `/sys/fs/cgroup`. It reads the process's own group and considers visible parent ceilings. A parent budget can be shared with siblings.

| Readout | Meaning |
|---|---|
| Cgroup CPU | Group CPU time divided by elapsed time and the available core count. For a half-core quota, 100% consumes half a core. The first sample waits for a second counter. |
| Cgroup memory, limit | Bytes charged to the group, including charged file cache, compared with the smallest visible hard ceiling below host RAM. |
| Cgroup memory, shared | Charged bytes compared with visible host RAM when there is no smaller visible ceiling. This is shared capacity. |
| Host CPU or Host memory | Machine scope. A controller may be absent, unreadable, on cgroup v1 or outside the supported hierarchy. Treat a host figure as machine usage even inside a container. |

The group can include other processes. Use Workloads to inspect individual managed workers. The API exposes optional `cpuCapacity`, `cpuWarming` and `memoryScope` fields under `system`. Skip CPU samples while warming. Do not compare a group history directly with an older host history. The separately installed storage exporter measures the filesystem containing its configured path. Inode and block-device counters depend on the OS and mount.

## Rehearse a migration

Use the [migration guide](operations.md) and review the selected service, bind addresses, aliases, private ports and routing order. A wildcard Apache virtual host on an explicit loopback listener must stay on loopback. Multiple catch-all destinations, conflicting binds and unresolved connector ports require operator review. Tomcat remains the application. For a named or remote connector, verify the address and create an explicit upstream. Check redirects with the actual backend and every public hostname. Install and validate target certificates separately. A preview cannot guarantee that application-generated redirects will match.

## Renew without losing the active certificate

Use a staging issuer and a dedicated test hostname. Record the leaf fingerprint, chain and expiry. Interrupt the staging challenge, confirm a failure is reported and make a new verified connection with the old valid pair. Correct the challenge, request renewal and verify a new pair on a new connection. Restart the test instance and verify it again. Record DNS cleanup separately for wildcard certificates. Never use a live production domain as a failure fixture. Short-lived certificates use the final third of their lifetime subject to the configured cap. Uploaded certificates remain operator-managed.

## Upgrade and recover

Listener handoff is restricted to eligible plain HTTP instances. TLS and TCP listeners, managed workloads, monitor state, discovery and CI/CD can require a supervised restart. A conflict response leaves the existing instance serving. Do not disable safeguards to force a handoff.

1. On a separate host, restore the previous release and a matched snapshot. Isolate its network before starting it. Prevent a second writer, scheduled job, service discovery, certificate challenge or notification from reaching production.
2. Validate the archive digest and complete authenticated decryption before extracting into a private, empty location. Verify the file manifest, ownership, permissions, versions and configuration paths. Restore encrypted secret stores with their matching keys. In a compromise, replace affected credentials before reconnecting.
3. Require an existing-owner login and check that first-run setup remains closed. Confirm the correct certificate, restricted administration, a real application request and the last monitor observation. Check a subsequent sample. Never put a release signing key on the restored server.
4. Drain at the existing upstream load balancer if one exists. On a single server, plan a maintenance window. Record the last good response, first new success and any dropped streams. Validate HTTP, TLS and a real protocol operation on every required route.
5. If verification fails, stop the candidate, restore the previous compatible state and binary, then repeat the probes. Reconcile database writes before restoring data volumes. Do not overwrite newer user data during binary rollback.

Run `PINGHUB_BIN=/absolute/path/to/pinghubd python3 scripts/lab-recovery.py` with the matching companion and age tools in an isolated Unix lab. The synthetic drill generates disposable credentials, rejects damaged ciphertext, restores a clean console and compares a signed sample before and after recovery. It cannot certify access to an operator's key, passphrase, DNS account or hardware-backed signer.

See [monitor review](monitor-review.md), [protocol coverage](protocol-monitoring.md), [container review](container-review.md) and [production reliability](production-reliability.md) for the detailed boundaries. Dated validation reports describe the revision and lab named in each report.

## Provision route keys

Use the dashboard generator for each caller. It generates 32 random bytes
and encodes them with the `phk_` prefix. Save the original once in a secret
store. A value made from a password or a predictable identifier can have
the correct shape and still be weak. Replace such keys and revoke the
old ones after checking the new credentials.

[Code scanning alert 2](https://github.com/phzyxyz/pinghub/security/code-scanning/2)
flags the SHA-256 fingerprint in [route access](https://github.com/phzyxyz/pinghub/blob/main/crates/pinghub-config/src/access.rs).
Pinghub validates the canonical token format and compares fixed-size
fingerprints in constant time. This design relies on random key generation.
It cannot measure the entropy of an externally supplied key. Dashboard
[passwords](https://github.com/phzyxyz/pinghub/blob/main/crates/pinghub-admin/src/security/accounts.rs) use Argon2.
Review the finding again if the generator, accepted format or token source
changes.
