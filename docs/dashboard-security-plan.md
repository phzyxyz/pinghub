# Local dashboard access

The release builds on 1368a6f. Keep the public proxy, route policies, CI publishing and webhook authentication unchanged. There is no identity service, SSO, OIDC or hosted dependency. Keep the first-load compressed CSS and JS under 120 KiB.

## Operator journeys

1. On a new installation without supplied credentials, show an initial owner setup. Use an unpredictable single-use setup code from the daemon console. Never let the first visitor claim the instance without proof. Choose a name and password, optionally enroll a factor, then start a signed-in session. Restart replaces an unused setup code. Supplied credentials keep headless deployments and the CLI operational.
2. Show a local QR code, manual secret and confirmation field. Verify a current TOTP before storing it. Return ten recovery codes once. Accept one in place of the second factor with a password, consume it durably and offer replacement codes. Show the count left. Keep external secrets under operator control.
3. Give users a view of their sessions with the current browser marked, peer address, device, creation and last use. Support one-session revocation, logout and ending other sessions. Admins can end sessions across the installation. Never expose an authentication cookie in this list.
4. Show time, account, source, method and outcome for recent successful and failed sign-ins. Limit history to 256 entries and scope it to the account for viewers. Retain it across restarts without storing passwords, OTPs, cookies or raw authentication bodies.
5. Use WebAuthn with device verification and a fixed relying party. Support named passkeys for both login and reauthentication. Registration requires a recently verified session. Bind short-lived single-use challenges to the right operation, account and origin. Keep the password option for unsupported browsers, recovery and CLI use.
6. Support multiple named administrators and viewers. Keep a protected owner, limit administrative actions on external identities, and prevent self-demotion and removal of the owner. Invalidate other sessions and pending operations when credentials or permissions change. Give viewers only aggregate monitoring and their personal account controls.

## Implementation order

- Extend the admin service with a restricted, versioned state file beside the active config, atomic replacement and a serialized bounded worker for expensive operations. Use Argon2id for new passwords, OS randomness for identifiers, and a small in-memory session and challenge table. Keep this work off proxy workers. Preserve existing login throttling, origin checks, session rotation, expiry and confirmation windows.
- Add first-use setup, sign-in options and a lazy-loaded security page with progressive disclosure, local help and both existing themes. Keep authentication material out of URLs, browser storage, telemetry and third-party services. Preserve keyboard access, paste, autofill and resizing.
- Update operational guidance and add disposable fixtures before running any tests. Include setup persistence, code use and replacement, account lifecycle, cross-role access, session ownership, restart, history bounds, stale operations, passwordless authentication and default and configured origin handling.
- Validate the locked project and packaged console on macOS, Ubuntu and native Windows. Use a virtual authenticator in a real Chromium browser, verify the UI budget and resized desktop views, and run workspace, browser, end-to-end, first-use, plugin and reliability regressions. Group fixes and repeat affected suites. Report any unverified hardware or platform behavior and remove temporary test resources.
