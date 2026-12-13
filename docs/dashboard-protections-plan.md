# Dashboard protection plan

Branch `dashboard-protections` starts at `7e5dea2`. Keep policy on the local management listener. Existing operators retain their current sign-in path. No new proxy middleware, identity service, remote analytics, database, polling loop or frontend package.

| Owner or user task | Decision | Guard against mistakes |
|---|---|---|
| Require administrator MFA | Owner previews enforcement for all password-based admins. User-verified passkeys and single-use recovery codes continue to work. | List missing authenticators. Require a backup for the owner. Enroll new users as viewers before promotion. Keep verified replacement available. Require demotion before resetting an administrator. |
| Receive notifications | Bounded local inbox, optional host events and opt-in browser notifications. Alert on an unfamiliar browser, repeated failures, success after repeated failures or recovery use. | An opaque browser marker grants no access. Scope notices by stable identity. Deduplicate bursts. Tunable thresholds, no fingerprinting or external calls. |
| Restrict console IPs | Normalize literal IPs and CIDRs. Check the socket peer at the management boundary including assets, setup and sign-in. | Reject empty and self-excluding lists. Preview current peer and affected sessions. Revalidate on save. Provide a loopback-only host recovery mode that still requires normal authentication. |
| Sign out everywhere | One account-wide action for admins and viewers. End the current session, other browsers and pending challenges. | Show the scope, configurable confirmation and separate single-session controls. Emergency sign-out remains available if fresh confirmation expires. |
| Review admin activity | Persist a bounded, filterable log of authenticated management changes and outcomes. Keep login history separate. | Use typed actions, actor, peer, timestamp, HTTP status and route templates. Never capture bodies, query strings, credentials or raw URLs. Show write failures. |

## Execution and verification

1. Keep the version-one account file readable with defaults. Separate the activity file and serialize disk writes outside request workers. Limit settings to the owner and require a short-lived, session-bound preview. Discard stale previews. Apply changes without restarting the daemon.
2. Extend Account security with task-oriented tabs, on-demand activity and a compact notice in the console. Preserve viewer boundaries, keyboard access, desktop resizing and both themes. Retain the 120 KiB initial compressed UI limit.
3. Finish the operator guide, native fixtures and browser journeys before running any build or test. Use only isolated local accounts and listeners. Check opt-in defaults, restarts, recovery, scope, stale changes, expiry, bounded storage and redaction.
4. Validate one locked source revision on macOS, Ubuntu and native Windows. Run workspace, first-use, security, browser, end-to-end, plugins, reliability and package checks. Batch corrections and rerun affected checks. Record exclusions, preserve evidence and remove temporary lab data. Leave the running preview and main unchanged.

Design references include [OWASP MFA guidance](https://cheatsheetseries.owasp.org/cheatsheets/Multifactor_Authentication_Cheat_Sheet.html), [session management](https://cheatsheetseries.owasp.org/cheatsheets/Session_Management_Cheat_Sheet.html) and [application logging](https://cheatsheetseries.owasp.org/cheatsheets/Logging_Cheat_Sheet.html).
