# First connection and console access

Start with the task you have today. The in-console guide is bundled locally. Press **?** outside a field, or use the question-mark button. Escape returns to the draft.

| What you have | Where to go | What Pinghub controls |
| --- | --- | --- |
| Running HTTP app or existing CI | System → Add reverse proxy | Route and service. Disconnect removes the attachment and leaves the app running. |
| Prepared FastAPI or Node directory | Deployments → Deploy application → Framework commands | Preview commands, add stopped processes, then start the ones you need. Install dependencies first. |
| Container image | Deployments → Deploy application → Container image | Plan by digest. Explicitly approved engines can run the container. |
| Existing Compose project | Deployments → Connect existing service | Selected endpoint or approved discovery route. The original owner controls container lifetime. |
| Database or cache | Deployments → Create database or cache | Private container network and persistent data. Back up before upgrading. |
| Compiled site | Hosting → Sites | Static files and optional route. |
| Existing proxy configuration | Proxy → Migration | Review unsupported behavior and rollback requirements before authorizing cutover. |

When the inventory is populated, choose **New deployment** first. A Compose export starts nothing. Review the YAML, supply required credentials separately, run it through your engine, then connect the endpoint. Keep database ports private.

## Connect a running application

1. Check the app from Pinghub's own network namespace. For a native daemon try `http://127.0.0.1:8000`. A container's loopback points to that container.
2. Enter the domain without a scheme or path. Use `api.localhost` for a local test. The suggested plan name is editable. Choose a readiness path returning 2xx or 3xx, for example `/health`. Readiness does not follow redirects.
3. Review the listener, owner, destination and issuer before connecting. The starter private CA needs [local client trust](local-https.md). For public HTTPS on a new domain select Let’s Encrypt and enter an account email. Review the [subscriber terms](https://letsencrypt.org/repository/) before applying. Verify DNS, inbound TCP 80 for [HTTP-01](https://letsencrypt.org/docs/challenge-types/) and 443 for HTTPS. Wildcard names need a separately configured DNS-01 resolver. Staging certificates are for tests only.
4. Review alone does not save a plan or place an order. Connecting checks readiness before moving the route. A failed attempt appears in the timeline. Check the cause and the recovery result. Reopen the plan to adjust an endpoint. Confirm issuance in Certificates and test from an external client. The preview cannot attest to DNS, reachability or browser trust. A conflicting installed certificate requires separate operator review.
5. Routes shows HTTP rules, destinations and ownership. Use the owning deployment to disconnect. Use Routers for matching rules and Services for pools. New creates only. Save applies immediately. For a full YAML change use Config, validate, inspect the diff and review history before restoring an older version.

## Management access

### Use YAML without a browser

Run `pinghubd --config /path/to/config.yaml` and restart after editing the file. Routes start independently of owner enrollment. The daemon always binds the management listener. Keep it on loopback even when you never open the UI. The CLI uses that same listener for migrations and plugins. Changing the port does not turn off the listener.

### Remote administration

SSH forwarding works without any third-party account. For an HTTPS gateway, keep the origin private, preserve Host and set `PINGHUB_ADMIN_ORIGIN` to the exact HTTPS origin before starting the daemon. The setting enables Secure cookies and binds passkeys to that origin. The gateway must terminate TLS. Keep the first setup code private and enroll an authenticator before inviting other administrators.

Apply client IP restrictions and rate limits at the gateway. Pinghub identifies dashboard peers by the socket address. A shared gateway can cause several users to share a lockout. Application `trustedProxies` settings do not change admin trust. Do not add the gateway IP to an allowlist expecting it to identify an individual user.

Cloudflare Access is optional. If used, scope it to the management hostname, allow only intended identities and verify the Access token at the connector. Keep a separate SSH recovery path. Stop forwarding before using loopback recovery.

### Prometheus access

Starting with 0.1.2, GET `/metrics` requires an authenticated administrator by default, including on loopback. For a local collector on a dedicated loopback console with no forwarding, set `PINGHUB_LOCAL_METRICS=1` and restart. This grants every local process read access to metrics. Remove the setting before adding any tunnel or proxy. The daemon rejects this opt-in with an external origin, Secure cookie mode or a non-loopback bind. Recovery mode suspends anonymous scraping. Block the metrics path at the gateway as well.

### First launch

Keep the admin listener on loopback. For remote administration use a private tunnel such as `ssh -N -L 19080:127.0.0.1:9080 user@host` and open `http://127.0.0.1:19080`. An administrator can run code with the daemon's privileges. Use a dedicated OS account. Never give an untrusted project or runner read access to the daemon's files. Environment filtering is not process isolation.

On a fresh host without an externally supplied password, copy the setup code from the current startup output. It is valid only until the first account is created or the daemon restarts. Enter it in the console and choose an owner name and a password of at least 15 characters. You can add an authenticator immediately. If you already supply an admin password, Pinghub keeps using it and skips initial setup. For headless installations use the file settings below before first launch.

### Account security

Open **Runtime → Account security**. Viewers can open their own **Account security** directly in the navigation.

- **Sign-in methods** supports password changes for local users. Scan the QR code with an authenticator or paste the manual setup key into the app. Confirm the six-digit code within five minutes. The browser and server generate the enrollment screen locally.
- Save all ten recovery codes in a separate secure location. Each code replaces the authenticator step once, alongside the password. After your password is accepted, choose **Use a recovery code** on the verification screen. This option appears only while unused codes remain. Generate a replacement set if codes run low or are lost. A replacement invalidates the previous set. Password changes, authenticator changes, recovery code rotation and passkey changes end other sessions for this account.
- **Passkeys** work in current browsers on `http://localhost` or an explicitly configured HTTPS origin. Use `http://localhost:19080` for an SSH forward. The numeric address `127.0.0.1` is suitable for password access. Keep using the original hostname and port for the same passkey. Select **Add passkey**, name the device and approve the browser prompt. Enter the account name and choose **Use a passkey** next time. Device verification replaces both password and OTP in that flow. Keep a password and recovery method available for CLI use and other browsers. Removing a passkey here revokes it on this installation. Your device may retain its own copy.
- **Sessions** displays the peer address, device, sign-in method, creation and most recent activity. A tunnel or frontend can make many peers appear under one address. Refresh the list on demand. Revoke a session to reject future authenticated calls. Use **Sign out** for this browser. An already running deployment continues. Sessions and pending challenges are held in memory and end on daemon restart.
- **Login history** lists the last 256 recorded sign-ins and confirmations across accounts, using local display time. Unknown users appear as Unknown. Rejected malformed requests, requests throttled before checking credentials, and cancelled browser prompts are excluded. The list is intended for administration, not long-term compliance logging.
- **Users** is for administrators. Create an administrator or a viewer and privately deliver the displayed temporary password. The user must replace it before accessing the dashboard. A role change or deletion revokes the affected sessions. **Reset access** removes the user's passkeys, authenticator and codes and issues a replacement temporary password. Administrators cannot reset or remove the owner or change their own role. Host-managed accounts stay under operator control. Capacity is 64 accounts, eight passkeys per account and 128 live sessions.

Keep the private `.console` directory alongside the active configuration on persistent storage writable only by the service identity. On Windows restrict its ACL to the service identity and administrators. It contains Argon2id password hashes, authenticator seeds, hashed recovery codes, passkey public credentials and recent login records. Keep it outside sites, shares, repository commits and build contexts. Protect backups like credentials. Keep a tested offline backup and an independent recovery method for the owner. A restore can revive older credentials and codes. Rotate them immediately. Protect the server account and any applications running under it. An administrator can execute code with that account's permissions.

### Host-managed credentials

Set these environment variables before starting Pinghub. Store files outside app directories and the repository, readable only by the daemon account. Restart to load changes. Maintain trusted console access to the machine for recovery.

| Variable | Use |
| --- | --- |
| `PINGHUB_ADMIN_PASSWORD_FILE` | Plaintext admin password file, preferred over a password in the environment. Keep supplying it for an externally provisioned owner. Never mix a local owner with an external password. |
| `PINGHUB_ADMIN_TOTP_FILE` | Optional Base32-encoded random key of at least 20 bytes. Configure your authenticator with this same secret, SHA-1, 6 digits and 30 seconds. |
| `PINGHUB_VIEWER_PASSWORD_FILE` | Enables the reserved username `viewer`. Use a distinct randomly generated password with at least 12 bytes. Aggregate System monitoring and personal security controls only. |
| `PINGHUB_VIEWER_TOTP_FILE` | Independent optional authenticator key for the viewer. |
| `PINGHUB_ADMIN_ORIGIN` | Exact HTTPS console origin with a DNS hostname, for example `https://admin.example.org`. Preserve the original Host header and port. HTTPS origins automatically enable Secure cookies. Without this setting, WebAuthn is limited to localhost. |
| `PINGHUB_ADMIN_SECURE_COOKIE=1` | Require HTTPS for the session cookie when using a trusted HTTPS frontend. Preserve the original Host and restrict direct listener access. This flag alone does not add TLS. |

To generate a key on Unix in a private directory use `(umask 077 && python3 -c 'import base64,secrets; open("admin.totp","xb").write(base64.b32encode(secrets.token_bytes(20)))')`. Enroll it privately, back it up offline, and point the file variable to its absolute path. Never paste keys into tickets or URLs. For lost access replace the file from the host and restart. Invalid configured files prevent startup. Keep clocks synchronized. Accepted [TOTP](https://www.rfc-editor.org/rfc/rfc6238) steps cannot be reused in the running daemon. The last accepted step is stored with the account. File-managed authenticators use host recovery and cannot be replaced or assigned recovery codes in the dashboard.

### Signing in and confirming changes

Enter your username and password. If the account has an authenticator, type or paste the six digits into the verification screen and choose **Verify**. You can switch to an unused recovery code without first failing a sign-in. **Back** discards the verification request. After two minutes or three incorrect codes, start again with your password. Network sign-in limits can also apply. If you use a host-managed authenticator, follow the host recovery instructions above.

The dashboard sends `step: "password"` with `user` and `password` to the login or confirmation endpoint. HTTP 202 with `authenticated: false` is an unfinished verification. It grants no access and never refreshes the current session. Send `step: "verify"`, the same `user`, the opaque `challenge` and a `code` to the same endpoint from the same peer. Confirmation also requires the original session cookie. To cancel, send `step: "cancel"`, `user` and `challenge`. HTTP 410 means start again. Keep challenges out of URLs and logs. Clients using the existing single request can continue sending all required credentials together.

The dashboard limits sessions to 30 minutes idle and 12 hours total. Passive polling does not refresh idle time. After five minutes confirm identity before the next protected non-read request, including POST previews. API clients receiving HTTP 428 with `reauth: true` should POST credentials to `/api/reauth`, retain the new cookie and retry once. A missing revision also uses HTTP 428 without that flag. Do not retry writes on uncertain network outcomes. A fresh CLI login accepts the current single-use code from `PINGHUB_ADMIN_CODE`. Remove it from your environment immediately afterwards.

The restricted viewer receives no proxy configuration, workload logs or per-service addresses. Its security page shows only its own sessions and login events. Independently authenticated webhooks and publisher endpoints retain their own authorization. See [Prometheus access](#prometheus-access) for local collectors. Review [session management](https://cheatsheetseries.owasp.org/cheatsheets/Session_Management_Cheat_Sheet.html) when exposing an admin frontend.

## Dashboard protection

Open **Runtime → Account security**. Viewers have a direct **Account security** link. The owner alone can change **Protection**. Existing installations start with optional MFA and no dashboard IP restrictions. Protection settings live in the private account store and apply independently of edits to the proxy configuration.

1. **Enroll administrators.** Add an authenticator under **Sign-in methods** and save the recovery codes offline. Enroll each administrator before enabling **Require MFA for administrators**. Host-managed factors count. Confirm the owner has recovery codes or working host recovery. Enabling enforcement ends the other administrator sessions. A user-verified passkey still works as a complete sign-in. For a password, an authenticator code or single-use recovery code is required.
2. **Invite new administrators safely.** Create a viewer, let them replace the temporary password and confirm an authenticator, then use **Make admin**. Under enforcement, demote an administrator to viewer before resetting their access. Use **Replace app** to rotate an authenticator. Disabling the factor directly is blocked. If a required host factor file is lost, restore it or configure its replacement on the host and restart. Removing a required file setting does not give password-only admin access.
3. **Limit network access if appropriate.** Check the address under **Allowed addresses**. Add your current address and a stable management network before enabling restrictions. Use at most 64 literal IPv4 or IPv6 addresses or CIDR networks. Use network boundaries and a nonzero prefix. Pinghub normalizes and deduplicates the list. Disabling restrictions retains the list for later. Check the preview and apply from the same session and address within two minutes. A change in policy or reauthentication invalidates the preview. Other sessions outside the new list end immediately.
4. **Verify access.** Keep a trusted host terminal open. Sign in from a second approved browser before leaving. The address is the direct socket peer. Client-supplied forwarding headers do not affect the decision. When using a tunnel, NAT or a proxy, clients may share one address. Restrict access at the actual entry point too. These rules cover the console, its assets and API. Public application routes, existing CI webhooks and badges, separately authorized release publishing and local loopback metrics keep their existing behavior.

### Recover a changed management address

With trusted host access, first stop any tunnels or proxies forwarding other users through loopback. Start the same instance with its normal files and credentials and the additional environment variable `PINGHUB_CONSOLE_RECOVERY=loopback`. In this mode only loopback peers can reach the dashboard. The normal password, MFA and role checks still apply. Use a local browser or a private SSH forward. Check the recovery banner, repair the address list and save. Remove the variable, restart and verify access from an approved address. This mode cannot recover lost passwords or replace owner credentials.

### Alerts and emergency sign-out

**Alerts** shows your own notices. The owner sees all accounts. New browser alerts and suspicious sign-in alerts start enabled. A separate 90-day HttpOnly marker recognizes a browser after a successful sign-in. It grants no access. Only hashes for the 12 most recent browsers per account are retained. Browser recognition needs browser fetch metadata. A cleared cookie, a different origin or private browsing can cause a new notice. Device recognition is a hint.

The default threshold is three unsuccessful checks in ten minutes. Adjust it to 2–20 checks and 1–60 minutes. Detection uses the bounded 256-entry sign-in history, grouping known identities by account and unknown attempts by peer. Repeated failures for the same account and peer are coalesced for one minute. A subsequent success after the threshold and recovery-code use also create alerts. Configure the threshold in conjunction with your login lockout. The inbox retains the newest 128 notices across accounts. Marking them read affects only your own view.

While the dashboard is open, ordinary overview and session responses carry an unread count. Open Alerts or refresh Account security to see the details. Enable browser notifications on a trusted HTTPS or localhost browser if desired. Notifications contain no account or network details. No extra polling, push subscriptions or third-party services are used. For unattended monitoring enable **Also send alerts to the host log** and collect the daemon warning events. These include account and peer IP. Protect access to the host logs and apply your own retention policy.

Use **Sessions → Sign out everywhere** to end all of your sessions, including this browser, and cancel pending account challenges. This action remains available when the normal five-minute confirmation window has expired. The owner can turn its confirmation prompt on or off. It cannot end another user's sessions. Existing jobs continue. If access is in doubt, review recent activity, change compromised credentials and remove any unfamiliar sign-in methods.

### Administrative activity

Administrators can search **Activity** by account, IP, action or result and filter errors. The separate `.console/activity.json` file stores the latest 256 authenticated management writes by default, including rejected actions. Keep 32–1,024 or set 0 to pause recording. Positive limit reductions trim older entries. Resuming starts recording again. The change that pauses recording is recorded. Account actions use fixed names. Other writes use the HTTP method and route template. Credentials, request bodies, full URLs and raw query strings are excluded. Sign-ins remain under **Login history**.

A status reports the immediate HTTP outcome. Follow the specific job for completion. A storage warning means the durable log may be incomplete. Fix disk space and permissions or restore an unreadable activity file while stopped. This bounded local record is for operations. Anyone controlling the host can alter it.

## Prefer YAML

The startup banner shows the active configuration file. To try one native app on a fresh host, merge the following keys into the supplied server configuration. Preserve existing entries under each map. The example uses the starter HTTPS listener and private CA.

```yaml
http:
  routers:
    orders:
      rule: Host(`orders.localhost`)
      entryPoints: [websecure]
      service: orders
      tls:
        certResolver: local
  services:
    orders:
      loadBalancer:
        servers:
          - url: http://127.0.0.1:8000
```

Use **Proxy → Config → YAML** to validate and review the diff before Apply. Check **Routes** and the issuing CA in **Certificates**. On a native starter configuration with port 443, verify a known endpoint using the downloaded CA file and `curl --cacert ca.pem --resolve orders.localhost:443:127.0.0.1 https://orders.localhost/health`. For the demo use port 8443 instead. To undo, remove the two entries and review the diff, or preview the matching previous revision in History. Edit the file directly only while the daemon is stopped.

After the first successful request, [verify recovery and traffic handling](operational-checks.md).
