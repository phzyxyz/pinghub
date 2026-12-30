# Dashboard protection validation

> Historical test record. For a current installation, follow the [operational checks](operational-checks.md) and the [release instructions](releases.md).

13 December 2026 · [Plan](dashboard-protections-plan.md) · [Setup and recovery](first-use.md#dashboard-protection)

The three release packages identify `cb818739664417a45ce846f4e4097e0cdcc428e2` on `dashboard-protections`, based on `7e5dea2`. All production code was complete before the campaign. The checks used disposable profiles and loopback listeners. The running dashboard and the real VPS were outside the test environment.

## Results

All three hosts completed a clean frontend install, TypeScript checks, Vite, a locked Rust release build and native package checks.

| Check | macOS 27.2.1 arm64 | Ubuntu 26.04.1 LTS x64 | Windows 11 Home Single Language x64, build 26300 |
|---|---:|---:|---:|
| Rust workspace | 407 passed | 407 passed | 411 passed |
| Dashboard security | 10/10 | 10/10 | 10/10 |
| First use | 7/7 | 7/7 | 7/7 |
| Plugin lifecycle, browser, Wasm and offline provider | 5/5 | 5/5 | 5/5 |
| Reliability | 28/28 | 28/28 | 27 passed, 1 skipped |
| Chromium dashboard | 52/52 | 52/52 | 52/52 |
| End to end | 11/11 | 11/11 | 11/11 |
| Additional browser | WebKit smoke passed | Firefox 52/52 | — |
| Timed policy and session checks | 3/3 | 3/3 | 3/3 |
| Host alerts, activity and storage error checks | 3/3 | 3/3 | 3/3 |
| Unpacked release smoke | Passed | Passed | Passed |
| Initial compressed JS and CSS | 105.69 KiB | 105.69 KiB | 105.85 KiB |
| Daemon bytes | 44,789,696 | 53,325,656 | 40,733,184 |

The Windows reliability case for a missing readiness tool requires POSIX PATH isolation. It passed on both Unix hosts. Windows ran natively. Windows Server was unavailable.

## Protection checks

- **Require MFA.** The owner could only enable enforcement after enrollment and confirmation of a recovery method. The preview counted another admin session, which ended on apply. A new administrator had to enroll as a viewer before promotion. The tests covered blocked factor removal and reset, scope of policy editing, password-only rejection after restart, recovery codes and disabling enforcement.
- **Restrict dashboard addresses.** The tests loaded an older account store with no new fields. They rejected invalid networks, an empty list, a zero prefix, a non-network address and a list excluding the current peer. They checked IPv4 and IPv6 normalization and duplicate removal. Reused, superseded and expired previews failed. After simulating a changed address on disk, the isolated console denied access. Loopback recovery still required sign-in. After repair, it restarted in normal mode.
- **Review alerts.** Two separate browser contexts exercised a new-browser alert. Tests also covered repeated failures, deduplication, a subsequent successful sign-in, recovery-code use, read state and viewer isolation. An opt-in host event appeared without the test password or recovery code. Notifications used a simulated browser receiver. The local alert inbox works without a delivery service. Browser notifications require an open dashboard.
- **Sign out everywhere.** Both browsers returned to sign-in. An unrelated viewer stayed signed in and could separately sign out everywhere. After 122 seconds a preview had expired. After another 181 seconds an ordinary sensitive action required confirmation while emergency sign-out still worked. A protected configuration write left its revision unchanged until confirmation, which rotated the session.
- **Activity.** The log included an authenticated denial and a configuration change with the route template. The fixtures checked the absence of test passwords, session values and raw resource names. They exercised a 32-entry limit, pause, persistence, viewer exclusion, filtering and Unix file permissions. A damaged file remained untouched after restart, the dashboard API reported a warning and an authenticated owner could still sign in.

The Chromium account journey checked seven sections in both themes at 1440×900, 1024×600, 900×900, 850×430 and 390×844. It checked horizontal overflow and captured 16 screenshots per OS. Passkeys used a virtual CTAP2 authenticator. Hardware keys, biometric prompts, real OS notification delivery and an external production network were outside this campaign.

## Size and operating cost

The largest first load left 14.15 KiB of the 120 KiB budget. The measurement sums the gzip level 9 sizes of the JS and CSS referenced by the built HTML. Relative to the previous local release, the Mac initial payload grew by 259 bytes and the daemon by 245 KiB. These changes add no package dependencies, new polling requests or middleware on public application routes. Unread counts use existing dashboard responses. Activity is fetched on demand.

In one isolated Mac run the idle daemon used 27,920 KiB RSS. Four sign-in, account view and sign-out cycles left it at 48,432 KiB, then 27,856 KiB after 105 seconds idle. The activity file held 381 bytes for four records. These are point samples. They do not establish a peak memory bound or proxy throughput.

## Retests and package verification

Two initial Mac checks needed fixture corrections. The Rust network test used an assertion requiring a debug formatter on the error type. The browser test could see a previous alert before the new notification arrived. Commit `84db172` changed only these tests. The corrected workspace, isolated browser check and complete account suite passed. The other hosts used the corrected fixtures against the same production revision.

The package check verified SHA-256, the embedded revision, all 915 manifest entries and 28 local guide links. From the extracted package we repeated the browser setup and passkey journey, network recovery, two first-use cases, the offline provider case and Chromium section navigation. These checks used local test data and no provider account.

| Temporary release archive | SHA-256 |
|---|---|
| darwin-arm64 | `b12a742c1beeef7997588f43c8535ed7d1b282eae743cf796c8e5dc1b2023105` |
| linux-x86_64 | `bc2a19701f2b755fd087d02339f28a87fafa91edd26193f1541660c4f05f1cb3` |
| windows-amd64 | `132c2ffdd33c0fd9873ad97e7d5c54bc9aba63fa6e3ba3ef0f9da13e5c35ad05` |

After checking the saved results, we removed the disposable build and test directories on Ubuntu and Windows and the temporary Mac environments and archives. The local test evidence includes the log files, additional lab checks and 48 security screenshots.
