# Build a queue monitor

Use the candidate companion beside the matching daemon. The signed package format remains v1. Copy the CLI and use an empty development directory. No provider credentials or compiler are needed.

    pinghub-plugin new queue --source feed
    pinghub-plugin lint queue
    pinghub-plugin test queue --json
    pinghub-plugin preview queue

Open queue/preview.html locally. Switch cases and themes. Bars compare independent fixtures in file order. Time series are available on the server. VS Code associations under .vscode are local. The Rust validator enforces additional cross-field constraints. Change the generated ID before distributing. One ID maps to one feed.

Change panels.json and fixture.json together. Map /queued, /oldestWaitSeconds, /failedLastFiveMinutes and /workersReady to numbers. Each case in fixtures/*.json has data and expected, one number or null per panel. Use at most 64 extra cases, each up to 64 KiB. Exercise absent, wrong type and zero separately. Expired modification times are a host check.

## Sign and verify

Sign and compare the exact source bytes. In a Git project, pin line endings before the first commit. For a repository rooted at your monitor directory, add these lines to `.gitattributes` and commit it alongside the source.

    *.json text eol=lf
    LICENSE text eol=lf
    *.wasm binary

When checking an older pinned commit that predates the attributes, extract it with `git archive --format=tar --output=monitor.tar COMMIT plugins` in the Pinghub repository and unpack into a clean directory. This avoids automatic CRLF conversion. Do not edit or normalize a package to make a failed comparison pass.

    pinghub-plugin keygen ../dev.phkey
    pinghub-plugin pack queue ../dev.phkey queue.phplug
    pinghub-plugin inspect queue.phplug
    pinghub-plugin compare queue queue.phplug
    pinghub-plugin diff queue.phplug next.phplug

Keep the key outside your project and backups of test output. Use an OS-private directory, including a restricted ACL on Windows. The public key printed by keygen is the only line needed in the test trust file. Start an isolated server with PINGHUB_PLUGIN_KEYS and PINGHUB_PLUGIN_FEEDS set to absolute paths. Copy the data object from fixture.json into local.queue.json in that feed directory. Refresh it once a minute with an atomic rename. The [example exporters](../plugins/README.md) use example.queue.json for the repository example. Use the generated ID for this walkthrough. Run pinghubctl plugins try queue.phplug. Check the four values, then add the package. Disable, remove and delete the development key's line from the trust file when done.

## Add a calculation

Follow the [Wasm example](plugins.md#optional-rust-calculation) to compute a bounded ratio. Handle a zero denominator explicitly. Test traps and missing inputs. No import, filesystem, network, clock or host callback is available. Supply source, toolchain and reproducible build instructions with any Wasm submission.

## Propose a provider

Prefer a numeric feed. If it cannot work, propose a reviewed core adapter with a fixed HTTPS origin, GET paths, explicit grants, redacted errors, response and time budgets, rate-limit behavior, identity checks and synthetic response fixtures. Define units, timestamps, unavailable fields and resource ownership. Never include a real token in fixtures. Demonstrate that a slow provider does not block a local monitor. Live read-only evidence requires the owner's consent.

## Review and maintenance

The directory pilot contains built-ins only. Community intake stays closed until independent reviewers and a recovery drill are in place. Prepare a versioned record using plugins/schemas/record.json. Set status to `experimental`. Only maintainers assign a review status. Include the full 40-character commit as a separate path segment in the HTTPS source link. Supply an immutable HTTPS artifact, exact source commit, issue tracker, security contact, license, prerequisites, grants and platform evidence. Authors maintain the package and exporter separately. No external code runs during directory metadata inspection.

    python3 scripts/monitor-directory.py /path/to/pinghub-plugin --submission record.json monitor.phplug

Use an isolated, unprivileged runner with read-only inputs, no secrets, network, token or host mounts. Obtain the pinned artifact independently. Review its size, source, license, namespace ownership and signer out of band. Compare the artifact to source. Only after source review, run the following in that disposable environment.

    pinghub-plugin compare source monitor.phplug
    pinghub-plugin test source --json

CI verifies the bundled examples. A maintainer explicitly exports the validated records with scripts/monitor-directory.py TOOL --snapshot PATH for a reviewed website change. The site cannot grant trust. Never execute author jobs in release signing CI. Human review is required for new grants, new publishers and signer changes. Experimental means no deployment assurance. Reviewed means one digest with compatibility evidence. After two host releases without retesting flag maintenance needed. Archive inactive packages. Mark compromised versions revoked, distribute deny entries and remove download links. Report corrections and appeals through the issue tracker, security issues privately through SECURITY.md. Delisting does not remove installed packages.

## Maintainer recovery

Generate an independent publisher key in offline custody. The signing script takes an explicit tool and private path and refuses to overwrite existing artifacts. Do not sign pull requests. Verify every source comparison before including the exact bundle in a release. For routine rotation, freeze updates, compare fingerprints independently and notify operators. Back up state, disable and remove the old monitor before approving a fresh install under the replacement. A compromised signer must be denied first, including for rollback. Never reuse bindings or import old state into a new identity. The recovery authority is an independently verified application distribution and operator policy.

Use the [review packet and compatibility checks](monitor-review.md) before proposing a change.
