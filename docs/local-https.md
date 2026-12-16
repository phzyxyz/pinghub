# Local HTTPS trust

## Design and boundaries

Pinghub signs local sites with a private root. A client can already check a single
connection with `curl --cacert data/certs/ca.pem https://localhost:8443/`.
This remains the narrowest option. Installing a CA gives its key holder the
ability to authenticate **other sites too**. Only trust your own protected CA.

1. **Offer once.** A first interactive native `pinghubd --demo` in a fresh
   directory can offer installation for a newly generated root. Show the scope,
   SHA-256 fingerprint, risk and undo command. Enter or declining leaves trust
   unchanged. `--no-trust` skips the offer. Reused data, explicit configurations,
   server starts, handoffs and unattended starts never need user input.
2. **Identify the client.** Run the CLI on the computer making the connection.
   A dashboard, container or SSH session cannot install trust on another device.
   No installation API, network fetch, daemon password, background worker or
   recurring trust check. No elevation of the proxy.
3. **Verify before consent.** Accept a single bounded, self-signed Pinghub CA
   with a valid signature, CA and signing constraints, and current validity.
   Compare SHA-256 over DER, never a filename or display name. For automation
   require both an explicit decision and the full expected fingerprint.
4. **Limit scope and verify changes.** Use the macOS user's login keychain with
   SSL policy, Windows CurrentUser Root, or Ubuntu's system CA bundle. Ubuntu
   requires administrator approval. Recheck the store, keep public-only
   receipts per fingerprint, and serialize concurrent changes. Do not claim a
   pre-existing root. Report partial changes with a recovery command.
5. **Undo offline.** After rotation or deletion, the saved public certificate
   allows exact removal. Never delete a same-named CA, another user's receipt,
   the server key or an unrelated certificate. Recheck removal.
6. **Validate.** Exercise selection, refusal, noninteractive use, malformed
   inputs, duplicate roots, failures and recovery, native stores in isolation,
   HTTPS verification before and after trust, and the dashboard instructions.
   Distinguish store presence from the result in any particular browser.

## First run

Use a new private working directory on your development computer. Run
`pinghubd --demo` in a foreground terminal. Review the displayed fingerprint
and scope. Type `yes` only if you control this fresh installation. You may
also see the operating system's own confirmation. Pressing Enter skips the
change. The demo still serves TLS. It redirects port 8080 to
<https://localhost:8443/>.

The automatic offer is limited to the built-in sample, a newly created
`data` directory and a foreground terminal. The daemon skips the offer for
explicit configurations, upgrades, redirected input or output, known SSH,
CI and container environments, Unix root, and `--no-trust`. The CLI remains
available for a later decision. Nothing changes the dashboard listener.

## Existing apps, containers and other devices

Run the following commands from the **client**, using the same OS account
for installation and removal. When the server and browser share a machine,
run these from the demo directory.

```sh
pinghubctl trust --status
pinghubctl trust
curl https://localhost:8443/
pinghubctl trust --list
pinghubctl untrust
```

For custom storage use `--ca /path/to/ca.pem`. For a remote server, Docker or
Podman, open **Certificates → Local HTTPS** on a trusted console and download
the public certificate. Compare its SHA-256 fingerprint with the server's
`pinghubctl trust --status --ca /path/to/ca.pem` over a trusted channel.
Never copy the key. In the client's downloads directory run
`pinghubctl trust --ca pinghub-local-ca.pem`. To undo, use the same file
with `untrust`. For a phone or another device without the CLI, use its
certificate settings only after verifying the root. A LAN hostname must
resolve to the server and match the certificate. The native demo binds
loopback and `localhost` always refers to the client itself.

| Platform | Scope and checks |
| --- | --- |
| macOS | The login keychain and the current user's SSL trust settings. Approve the Keychain dialog. A certificate without matching user settings is reported as incomplete. |
| Windows | The current user's trusted root authorities. Run from the desktop session that will use the site. Device policies may prevent changes. |
| Ubuntu / Debian | The system CA bundle is shared by all users. Install the OS `ca-certificates` package first. Run the CLI as yourself. Only the install, removal and refresh utilities request sudo. |
| Other stores | Restart the browser if necessary. Browsers, language runtimes, containers or managed devices may have separate stores. Check the actual HTTPS connection. For a single command, prefer an explicit CA file. |

## Windows and certificate status

Windows curl uses Schannel. It can trust the root and still reject a local
site if the server supplies no revocation information. Pinghub now includes
a signed OCSP response in the TLS handshake when a client requests one.
This works with a trusted root or a per-request CA file. An upgrade can
reuse an existing Pinghub root and current 90-day leaf. Restart the server
with its original data directory. No additional trust installation is needed.

The local issuer signs only for a current, verified internal leaf. The
certificate worker caches the response in memory for up to an hour and
attempts refresh 15 minutes before expiry. It never extends the response
past certificate expiry. Failed refreshes can reuse an unexpired response
for that exact certificate. Without a valid response, clients that require
revocation status may reject HTTPS. Check the server clock, certificate
worker logs and access to the original matching CA files. Keep verification
enabled.

For .NET clients using a custom trust store, set both
`SocketsHttpHandler.SslOptions.CertificateRevocationCheckMode` and
`X509ChainPolicy.RevocationMode` to `X509RevocationMode.Online`.
In the Windows 11 test with .NET 10.0.16, setting only the chain policy
returned `RevocationStatusUnknown` for both TLS 1.2 and TLS 1.3.

There is no public status endpoint or external lookup for this private CA.
A replaced certificate stops receiving new responses, but an existing
response can remain valid until its next update. Clients that do not check
OCSP may still accept the certificate until expiry. If a private key is
compromised, remove the old root from clients and replace it. Public ACME
and operator-supplied chains retain their own status handling.

## Automation and recovery

`--status` inspects the selected certificate and reports its local store
entry. `--list` enumerates your saved receipts, including old roots.
A store entry alone cannot guarantee trust for a particular browser,
hostname or application.

For automation, supply `--yes --fingerprint SHA256` with the full SHA-256
from a trusted source. The pin refers to the DER certificate. Never derive
the expected pin from the same unverified download. OS prompts and policy
still apply. Ubuntu fails closed when unattended sudo access is unavailable.

Each receipt is a copy of the public root under
`~/.pinghub/trust-v1` or `%LOCALAPPDATA%\.pinghub\trust-v1`. A receipt
may represent an interrupted change. Keep it until removal is verified.

- After moving a project, deleting a demo or rotating a CA, find the old
  fingerprint with `pinghubctl trust --list` and run
  `pinghubctl untrust --fingerprint SHA256`. Approve a new root separately.
- For an incomplete update, check OS permissions and repeat the original
  command, or remove the managed root by fingerprint. If a receipt was
  lost, use the operating system's certificate tools. Check the full
  fingerprint before removal.
- If the issuer reports a missing or mismatched CA pair, restore both
  original files from secure backup. Treat exposed private keys as compromised.
  Remove trust on every client and use a new private CA.
- Old Pinghub-generated local leaf certificates with the original year-4096
  expiry renew under the existing root. New local leaves carry a server
  authentication purpose and authority key identifier, and last 90 days.
  Uploaded certificates and public ACME orders are unaffected.

## Reproduce the checks

Build the UI, then build the daemon and CLI together with
`cargo build --locked -p pinghubd --bins`. Run
`cargo test --locked -p pinghub-trust -p pinghub-acme`. Set
`PINGHUB_BIN` to the daemon and run `python scripts/lab-trust.py`.
The default test checks TLS, authenticated CA download, the fingerprint
and refusal without consent. On Windows and macOS it also checks native
curl with the CA scoped to the command and rejects unknown roots and
incorrect hostnames. Where supported, OpenSSL independently requires a
valid TLS 1.3 staple. Only use `--disposable-ubuntu` inside an
expendable Ubuntu Docker container with system CA tools. That flag changes
the container's system trust and checks byte-for-byte restoration.
