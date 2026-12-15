# Contributing to Pinghub

Start with one problem you can reproduce or one part of the guide you found hard to follow.
For a suspected vulnerability, follow [the private reporting instructions](SECURITY.md) before opening a public issue.

## Choose a change

- For a bug, describe the expected result, the result you saw and the smallest example that reproduces it. Use a disposable configuration and fictional hostnames.
- For documentation, include the command or page you tried and the step that was unclear. Check that the revised instructions work on a fresh installation.
- For a new capability, describe a real deployment and what you cannot do today. Discuss the design before introducing a new dependency, background task or configuration format. The current release focuses on reliability and first use.

## Build a development copy

Work from a source checkout. The native checks use Rust 1.97.1, Node.js 26.15.0, CMake, a C/C++ toolchain and Python 3.14.
Use the native build tools for your OS. On Windows, use an MSVC developer shell. Keep CMake on PATH.
The console is embedded at compile time, so rebuild it before testing dashboard changes.

```sh
cd ui
npm ci
node node_modules/typescript/bin/tsc --noEmit
npm run build
cd ..
python3 scripts/check-console-size.py
cargo build --locked -p pinghubd -p pinghub-plugin
cargo test --workspace --locked
```

On Windows you can use `py -3` in place of `python3`. For a local run, start
`target/debug/pinghubd` (or `pinghubd.exe`) by absolute path with `--demo` from an empty temporary folder.
Use the [demo walkthrough](README.md#try-it-on-your-computer). Keep this instance separate from any real configuration and data directory.
Do not share its startup code, account data, private keys or logs.

## Match the checks to the change

| Change | What to check |
| --- | --- |
| Proxy, routing or certificates | Cover the expected request and a failure path. If the change affects reload, check that the last working route survives a rejected configuration. |
| Admin API or dashboard | Test a viewer and an administrator. Check both themes, keyboard navigation and a resized laptop window. Keep the initial compressed JS and CSS within 120 KiB. |
| Deployment, migration or storage | Use disposable services. Check interruption, recovery and who owns each resource. Leave user data intact. |
| Dependencies or packaging | Include any intentional lockfile changes. Review [notice and source requirements](THIRD_PARTY.md), then run the checks below. |

```sh
cargo fetch --locked
cargo audit
cargo deny --workspace --locked check licenses
cd ui
npm audit
cd ..
python3 scripts/lab-licenses.py
python3 scripts/lab-image-licenses.py
```

The dependency checks use the separate `cargo-audit` and `cargo-deny` tools. The notice tests need the installed dashboard dependencies and Cargo registry cache.
For browser and disposable-server fixtures, see `.github/CI.md` and the pinned commands in `.github/workflows/checks.yml` in the source checkout.

## Send a pull request

Branch from `main` in your fork. Keep the change focused, add a regression test for a fix and update the relevant guide when behavior changes.
Describe how to verify the result and list any checks you could not run. For a visual change, use screenshots with synthetic data.
Check the staged diff for credentials, private hostnames, local paths, logs and generated artifacts before committing.

Use a short, imperative commit subject. Follow the formatting around the code you touched and avoid unrelated formatting changes.
Pinghub is distributed under the [Apache License 2.0](LICENSE). Keep existing attribution and identify any added third-party material.
