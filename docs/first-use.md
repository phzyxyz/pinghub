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
3. Review the listener, owner, destination and issuer before connecting. The starter private CA needs local client trust. For public HTTPS on a new domain select Let’s Encrypt and enter an account email. Review the [subscriber terms](https://letsencrypt.org/repository/) before applying. Verify DNS, inbound TCP 80 for [HTTP-01](https://letsencrypt.org/docs/challenge-types/) and 443 for HTTPS. Wildcard names need a separately configured DNS-01 resolver. Staging certificates are for tests only.
4. Review alone does not save a plan or place an order. Connecting checks readiness before moving the route. A failed attempt appears in the timeline. Check the cause and the recovery result. Reopen the plan to adjust an endpoint. Confirm issuance in Certificates and test from an external client. The preview cannot attest to DNS, reachability or browser trust. A conflicting installed certificate requires separate operator review.
5. Routes shows HTTP rules, destinations and ownership. Use the owning deployment to disconnect. Use Routers for matching rules and Services for pools. New creates only. Save applies immediately. For a full YAML change use Config, validate, inspect the diff and review history before restoring an older version.

## Management access

Keep the admin listener on loopback. For remote administration use a private tunnel such as `ssh -N -L 19080:127.0.0.1:9080 user@host` and open `http://127.0.0.1:19080`. An administrator can run code with the daemon's privileges. Use a dedicated OS account. Never give an untrusted project or runner read access to the daemon's files. Environment filtering is not process isolation.

Set these environment variables before starting Pinghub. Store files outside app directories and the repository, readable only by the daemon account. Restart to load changes. Maintain trusted console access to the machine for recovery.

| Variable | Use |
| --- | --- |
| `PINGHUB_ADMIN_PASSWORD_FILE` | Plaintext admin password file, preferred over a password in the environment. |
| `PINGHUB_ADMIN_TOTP_FILE` | Optional Base32-encoded random key of at least 20 bytes. Configure your authenticator with this same secret, SHA-1, 6 digits and 30 seconds. |
| `PINGHUB_VIEWER_PASSWORD_FILE` | Enables the reserved username `viewer`. Use a distinct randomly generated password with at least 12 bytes. Only aggregate System monitoring is available. |
| `PINGHUB_VIEWER_TOTP_FILE` | Independent optional authenticator key for the viewer. |
| `PINGHUB_ADMIN_SECURE_COOKIE=1` | Require HTTPS for the session cookie when using a trusted HTTPS frontend. Preserve the original Host and restrict direct listener access. This flag alone does not add TLS. |

To generate a key on Unix in a private directory use `(umask 077 && python3 -c 'import base64,secrets; open("admin.totp","xb").write(base64.b32encode(secrets.token_bytes(20)))')`. Enroll it privately, back it up offline, and point the file variable to its absolute path. Never paste keys into tickets or URLs. For lost access replace the file from the host and restart. Invalid configured files prevent startup. Keep clocks synchronized. Accepted [TOTP](https://www.rfc-editor.org/rfc/rfc6238) steps cannot be reused in the running daemon. Replay state and sessions are in memory and reset on restart.

The dashboard limits sessions to 30 minutes idle and 12 hours total. Passive polling does not refresh idle time. After five minutes confirm identity before the next protected non-read request, including POST previews. API clients receiving HTTP 428 with `reauth: true` should POST credentials to `/api/reauth`, retain the new cookie and retry once. A missing revision also uses HTTP 428 without that flag. Do not retry writes on uncertain network outcomes. A fresh CLI login accepts the current single-use code from `PINGHUB_ADMIN_CODE`. Remove it from your environment immediately afterwards.

The restricted viewer does not receive configuration, logs or per-service addresses. Independently authenticated webhooks and publisher endpoints retain their own authorization. Local Prometheus access on loopback is separate. Review [session management](https://cheatsheetseries.owasp.org/cheatsheets/Session_Management_Cheat_Sheet.html) when exposing an admin frontend.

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
